package objectstore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/machms/mackms/internal/core"
)

type connKey struct{}
type Gateway struct {
	worker         *core.Runtime
	Transport      http.RoundTripper
	target, prefix string
	scheme         string
	clientBucket   string
	rewriteList    bool
	expires        time.Time
	sign           func(*http.Request, string) error
}

// Endpoint and bucket have already passed the generated target rules in core.Open.
func Endpoint(w *core.Runtime) string {
	raw := w.Config.Values["endpoint"]
	if w.Config.Kind == "s3" && strings.HasPrefix(raw, "http://") {
		raw = strings.TrimPrefix(raw, "http://")
	} else {
		raw = strings.TrimPrefix(raw, "https://")
	}
	return strings.TrimSuffix(raw, "/")
}

func New(w *core.Runtime, target, prefix string, sign func(*http.Request, string) error) (*Gateway, error) {
	v := w.Config.Values
	clientBucket := v["bucket"]
	if clientBucket == "" {
		return nil, errors.New("missing bucket")
	}
	switch w.Config.BucketMode {
	case "", "original":
		// No bucket translation or XML processing by default.
	case "alias":
		clientBucket = "files"
	default:
		return nil, errors.New("invalid bucket mode")
	}
	var expiry time.Time
	if v["token"] != "" {
		var err error
		expiry, err = time.Parse(time.RFC3339, v["expires"])
		if err != nil || !expiry.After(time.Now()) {
			return nil, errors.New("invalid or expired STS token")
		}
	}
	scheme := "https"
	if w.PlaintextUpstream() {
		scheme = "http"
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSClientConfig:     w.TLSConfig(host),
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 45 * time.Second,
		IdleConnTimeout: 60 * time.Second, MaxConnsPerHost: 32, DisableCompression: true,
	}
	return &Gateway{
		worker: w, Transport: transport, target: target, prefix: prefix, scheme: scheme,
		clientBucket: clientBucket, rewriteList: clientBucket != v["bucket"],
		expires: expiry, sign: sign,
	}, nil
}

func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

func (g *Gateway) Serve(l net.Listener) {
	server := http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0), ConnContext: ConnContext}
	server.SetKeepAlivesEnabled(false)
	server.Serve(l)
}

// Object traffic keeps the upstream wire format. No KMS management API is
// exposed here. Rebuild each outbound request from allowed fields only.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	trace := g.worker.Trace(conn)
	if conn == nil || r.Host != conn.LocalAddr().String() || r.URL.IsAbs() || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" ||
		!g.authorize(conn, r) {
		g.worker.AuthFailed(conn)
		trace.Log("object.local_rejected")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !g.expires.IsZero() && !time.Now().Before(g.expires) {
		trace.Log("object.expired")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// Match the whole first segment before unescaping the key. The client
	// cannot change the bucket used by the upstream URL and signer.
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/")
	bucket, rawKey, _ := strings.Cut(path, "/")
	key, err := url.PathUnescape(rawKey)
	if !ok || bucket != g.clientBucket || err != nil || !allowedOSS(r, key) || !plainPayload(r) {
		trace.Log("object.request_rejected")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	target := url.URL{Scheme: g.scheme, Host: g.target, Path: g.prefix + "/" + key,
		RawPath: g.prefix + "/" + rawKey, RawQuery: r.URL.RawQuery}
	// A matching path-style bucket needs no translation. Preserve the exact
	// escaping and whether the list URL had a trailing slash when signing.
	if g.prefix == "/"+bucket {
		target.Path, target.RawPath = r.URL.Path, r.URL.RawPath
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		trace.Log("object.request_invalid")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	out.ContentLength = r.ContentLength
	for _, name := range []string{"Content-Type", "Content-MD5", "Content-Disposition", "Cache-Control", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if v := r.Header.Get(name); v != "" {
			out.Header.Set(name, v)
		}
	}
	flow := g.worker.Flow(conn)
	start := time.Now()
	if flow.Enabled() {
		local := r.Clone(r.Context())
		if err = flow.HTTPRequest(local, "", key != ""); err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		out.Body = local.Body
	}
	if err := g.sign(out, key); err != nil {
		trace.Log("object.sign_failed")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	trace.Log("object.forward", "method", r.Method, "list", key == "", "bytes", r.ContentLength)
	resp, err := g.Transport.RoundTrip(out)
	if err != nil {
		trace.TransportError("object.forward_failed", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if flow.HTTPResponse(resp, start, key != "" && resp.StatusCode < 400) != nil {
		resp.Body.Close()
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	trace.Log("object.response", "status", resp.StatusCode, "bytes", resp.ContentLength)
	if resp.StatusCode >= 300 && resp.StatusCode != 304 {
		if resp.StatusCode < 400 {
			w.WriteHeader(http.StatusBadGateway)
		} else {
			w.WriteHeader(resp.StatusCode)
		}
		return
	}
	for _, name := range []string{"Content-Type", "Content-Disposition", "Cache-Control", "Last-Modified", "ETag", "Content-Range", "Accept-Ranges", "X-Oss-Hash-Crc64ecma", "X-Oss-Request-Id"} {
		if v := resp.Header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	if g.rewriteList && key == "" && resp.StatusCode == 200 {
		dst := &listWriter{w: w}
		if err := writeList(dst, resp.Body); err != nil {
			trace.Log("object.list_failed")
			if dst.started {
				// A successful status is already on the wire. Do not finish a
				// truncated XML page as a successful chunked response.
				panic(http.ErrAbortHandler)
			}
			clear(w.Header())
			w.WriteHeader(http.StatusBadGateway)
		}
		return
	}
	if n := resp.Header.Get("Content-Length"); n != "" {
		w.Header().Set("Content-Length", n)
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		trace.TransportError("object.copy_failed", err)
	}
}

// net/http removes the HTTP transfer framing, but not the AWS payload
// framing. Reject the latter before removing the client's signing headers.
func plainPayload(r *http.Request) bool {
	if len(r.Trailer) != 0 {
		return false
	}
	for _, name := range []string{"Content-Encoding", "Trailer", "X-Amz-Trailer", "X-Amz-Decoded-Content-Length"} {
		if len(r.Header.Values(name)) != 0 {
			return false
		}
	}
	for _, value := range r.Header.Values("X-Amz-Content-Sha256") {
		for marker := range strings.SplitSeq(value, ",") {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(marker)), "STREAMING-") {
				return false
			}
		}
	}
	return true
}

type listWriter struct {
	w       io.Writer
	started bool
}

func (w *listWriter) Write(data []byte) (int, error) {
	w.started = true
	return w.w.Write(data)
}

// Decode for structure only. Re-encoding resolved XML names alongside the
// original xmlns attributes can declare the same namespace twice.
func writeList(dst io.Writer, src io.Reader) error {
	// Limit one token including read-ahead, not the number of objects on a page.
	const maxToken = 1 << 20
	limited := &io.LimitedReader{R: src}
	var raw bytes.Buffer
	dec := xml.NewDecoder(io.TeeReader(limited, &raw))
	out := bufio.NewWriter(dst)
	var root xml.Name
	var bucket, replaced bool
	depth := 0
	for {
		limited.N = int64(maxToken + 1 - raw.Len())
		start := dec.InputOffset()
		token, err := dec.Token()
		if dec.InputOffset()-start > maxToken || limited.N == 0 && err != nil {
			return errors.New("object list XML token too large")
		}
		if err == io.EOF {
			if root.Local == "" || depth != 0 {
				return io.ErrUnexpectedEOF
			}
			return out.Flush()
		}
		if err != nil {
			return err
		}
		// Keep decoder read-ahead in raw for the next token.
		data := raw.Next(int(dec.InputOffset() - start))
		switch t := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				if root.Local != "" {
					return errors.New("multiple XML roots")
				}
				root = t.Name
			} else if depth > 64 {
				return errors.New("object list XML too deep")
			} else if depth == 2 {
				bucket = root.Local == "ListBucketResult" && t.Name.Space == root.Space && t.Name.Local == "Name"
				replaced = false
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return errors.New("invalid text outside XML root")
			}
			if depth == 2 && bucket {
				// Comments and CDATA can split one bucket name across tokens.
				if replaced {
					continue
				}
				data = []byte("files")
				replaced = true
			}
		case xml.EndElement:
			depth--
		}
		if _, err := out.Write(data); err != nil {
			return err
		}
	}
}

func allowedOSS(r *http.Request, key string) bool {
	if key != "" {
		// Some S3-compatible frontends normalize dot segments before routing.
		// Reject ambiguous keys instead of silently changing the object or bucket.
		for part := range strings.SplitSeq(key, "/") {
			if part == "." || part == ".." || strings.ContainsAny(part, "\\\x00") {
				return false
			}
		}
		// AWS SDKs may add a signed operation marker. No other object
		// query string is allowed, including pre-signed credentials.
		action := map[string]string{"GET": "GetObject", "HEAD": "HeadObject", "PUT": "PutObject"}[r.Method]
		return action != "" && (r.URL.RawQuery == "" || r.URL.RawQuery == "x-id="+action)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.Method != "GET" || q.Get("list-type") != "2" {
		return false
	}
	for name, values := range q {
		if len(values) != 1 {
			return false
		}
		switch name {
		case "list-type", "prefix", "delimiter", "max-keys", "start-after", "continuation-token", "encoding-type":
		default:
			return false
		}
	}
	return true
}
