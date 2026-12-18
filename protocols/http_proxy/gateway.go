package http_proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/locale"
)

type connectionKey struct{}
type grant struct {
	ctx     context.Context
	cancel  context.CancelFunc
	pool    *pool
	domains map[string]*scope
}
type gateway struct {
	r        *core.Runtime
	routes   table
	app      map[string]map[string]string
	upstream http.RoundTripper
	mu       sync.Mutex
	grants   map[string]*grant
	relays   map[string]core.Grant
}

var (
	thisNetwork    = netip.MustParsePrefix("0.0.0.0/8")
	ipv4Compatible = netip.MustParsePrefix("::/96")
)

func allowedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || thisNetwork.Contains(addr.Unmap()) || ipv4Compatible.Contains(addr) {
		return false
	}
	return ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!ip.Equal(net.ParseIP("100.100.100.200")) && !ip.Equal(net.ParseIP("fd00:ec2::254"))
}
func dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(addr)
	if e != nil {
		return nil, e
	}
	addresses, e := net.DefaultResolver.LookupIPAddr(ctx, host)
	if e != nil || len(addresses) == 0 {
		return nil, errDenied
	}
	for _, a := range addresses {
		if !allowedIP(a.IP) {
			return nil, errDenied
		}
	}
	for _, a := range addresses {
		c, e := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
		if e != nil {
			continue
		}
		if !c.RemoteAddr().(*net.TCPAddr).IP.Equal(a.IP) {
			c.Close()
			return nil, errDenied
		}
		return c, nil
	}
	return nil, errors.New(locale.Text("上游连接失败", "Could not connect to the upstream server"))
}
func transport() *http.Transport {
	return &http.Transport{DialContext: dial, DisableCompression: true, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10}
}
func strip(h http.Header) {
	for k := range h {
		key := strings.ToLower(k)
		if strings.HasPrefix(key, "x-kms-") || strings.HasPrefix(key, "x-forwarded-") || key == "forwarded" || key == "x-real-ip" {
			h.Del(k)
		}
	}
}
func result(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	if code != 0 {
		w.Header().Set("X-KMS-Error", fmt.Sprint(code))
	}
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(envelope(code, msg))
}

type message struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

func envelope(code int, msg string) message { return message{code, msg, nil} }

func Start(r *core.Runtime, l net.Listener) error {
	cfg := r.Config
	g := &gateway{r: r, upstream: transport(), grants: map[string]*grant{}, relays: map[string]core.Grant{}, app: map[string]map[string]string{}}
	if cfg.Router {
		if cfg.Socket != "" || len(cfg.Bindings) > 0 {
			return errDenied
		}
		r.Register = func(q core.Grant) bool {
			if q.App == "" || q.Socket == "" || q.Relay == "" || q.WorkerPID <= 0 {
				return false
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			g.relays[q.ID] = q
			return true
		}
	} else {
		var c Config
		if json.Unmarshal(cfg.HTTP, &c) != nil || cfg.Name == "" || (c.Group != "") != (cfg.Socket != "") || (cfg.Socket != "") != (cfg.Relay != "") {
			return errDenied
		}
		t, e := compile(c)
		if e != nil {
			return e
		}
		g.routes = t
		for _, d := range t {
			env := map[string]string{}
			for _, v := range d.Variables {
				val, ok := cfg.Bindings["kms://"+v.Path+"/"+v.Field]
				if !ok {
					return errors.New(locale.Text("未绑定域名变量", "A domain variable is not bound to a secret"))
				}
				env[v.Name] = val
			}
			g.app[d.ID] = env
		}
	}
	r.Revoked = g.revoke
	g.serve(l)
	return nil
}
func (g *gateway) serve(l net.Listener) {
	s := &http.Server{Handler: g, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 45 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(io.Discard, "", 0), ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, c)
		}}
	s.SetKeepAlivesEnabled(false)
	go s.Serve(l)
}
func (g *gateway) revoke(id string) {
	var retired []*pool
	g.mu.Lock()
	if id == "" {
		clear(g.relays)
	} else {
		delete(g.relays, id)
	}
	for k, s := range g.grants {
		if id == "" || id == k {
			s.cancel()
			retired = append(retired, s.pool)
			delete(g.grants, k)
		}
	}
	g.mu.Unlock()
	for _, p := range retired {
		p.close()
	}
}
func (g *gateway) begin(req *http.Request, m *Match, id string) (*transaction, context.CancelFunc, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.r.Sessions.Lookup(id); !ok {
		return nil, nil, errDenied
	}
	s := g.grants[id]
	if s == nil {
		ctx, cancel := context.WithCancel(context.Background())
		s = &grant{ctx, cancel, newPool(), map[string]*scope{}}
		g.grants[id] = s
	}
	if s.domains[m.d.ID] == nil {
		s.domains[m.d.ID] = &scope{}
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.ctx, cancel)
	t := s.domains[m.d.ID].begin(ctx, m, g.app[m.d.ID])
	if g.r.Config.Capture != nil {
		t.masks = make(map[string]struct{})
		for _, v := range t.snapshot {
			t.remember(v.Text)
		}
	}
	t.executor = s.pool
	t.active = func() bool { _, ok := g.r.Sessions.Lookup(id); return ok }
	t.headers = req.Header
	t.method = req.Method
	return t, func() { stop(); cancel() }, nil
}

// Do not let interim responses bypass the Post policy or carry upstream headers
// to a caller whose route returns only a local acknowledgement.
type finalWriter struct{ http.ResponseWriter }

func (w finalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w finalWriter) WriteHeader(code int) {
	if code >= 200 {
		w.ResponseWriter.WriteHeader(code)
	}
}
func validRequestHeaders(h http.Header) bool {
	if len(h.Values("Upgrade")) != 0 || len(h.Values("Content-Type")) > 1 || len(h.Values("Content-Encoding")) > 1 {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, key := range strings.Split(v, ",") {
			if k := strings.ToLower(strings.TrimSpace(key)); k != "close" && k != "keep-alive" {
				return false
			}
		}
	}
	return true
}

func (t *transaction) captureFlow(f *core.Flow) *core.Flow {
	if !f.Enabled() || len(t.masks) == 0 {
		return f
	}
	values := make([]string, 0, len(t.masks))
	for v := range t.masks {
		values = append(values, v)
	}
	return f.WithSecrets(values...)
}

func (t *transaction) captureResponse(f *core.Flow, res *http.Response, start time.Time) error {
	if t.omitSample {
		return f.OnOperation("http.status", core.Fields{"status": res.StatusCode, "elapsed_ms": time.Since(start).Milliseconds(), "omitted": true})
	}
	return t.captureFlow(f).HTTPResponse(res, start, false)
}

// Templates can insert secrets into arbitrary headers and bodies. Sample
// the validated client representation while forwarding the rendered bytes.
func (t *transaction) captureRequest(f *core.Flow, req *http.Request) error {
	if !f.Enabled() {
		return nil
	}
	if t.omitSample {
		return f.OnOperation("http.request", core.Fields{"method": req.Method, "omitted": true})
	}
	f = t.captureFlow(f)
	original := req.WithContext(req.Context())
	original.Header = t.headers
	if t.original == nil {
		err := f.HTTPRequest(original, t.match.ID, false)
		req.Body = original.Body
		return err
	}
	original.Body = io.NopCloser(bytes.NewReader(t.original))
	if err := f.HTTPRequest(original, t.match.ID, false); err != nil {
		return err
	}
	defer original.Body.Close()
	_, err := io.Copy(io.Discard, original.Body)
	return err
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Context().Value(connectionKey{}).(net.Conn)
	h := r.Header
	var trace core.DebugCapture
	if c != nil {
		trace = g.r.Trace(c)
	}
	fail := func(code int, message string) {
		trace.Log("http.error", "code", code)
		result(w, code, message)
	}
	reject := func() {
		if g.r != nil {
			g.r.AuthFailed(c)
		}
		fail(41001, locale.Text("本地应用或会话无效", "Invalid local app or session"))
	}
	if r.URL.IsAbs() || !strings.HasPrefix(r.RequestURI, "/") || len(h.Values("X-KMS-Session")) != 1 ||
		r.Method != "GET" && r.Method != "POST" || len(r.Trailer) > 0 || !validRequestHeaders(h) {
		reject()
		return
	}
	id, ok := g.r.Sessions.AuthorizeGrant(c, "", h.Get("X-KMS-Session"))
	if !ok || id == "" {
		reject()
		return
	}
	cfg := g.r.Config
	if cfg.Router {
		g.mu.Lock()
		q, ok := g.relays[id]
		g.mu.Unlock()
		if !ok || len(h.Values("X-KMS-App")) != 1 || h.Get("X-KMS-App") != q.App || len(h.Values("X-KMS-Relay")) > 0 {
			reject()
			return
		}
		g.relay(w, r, q)
		return
	}
	if cfg.Socket == "" {
		if len(h.Values("X-KMS-App")) != 0 || len(h.Values("X-KMS-Relay")) != 0 {
			reject()
			return
		}
	} else if len(h.Values("X-KMS-Relay")) != 1 || subtle.ConstantTimeCompare([]byte(h.Get("X-KMS-Relay")), []byte(cfg.Relay)) != 1 ||
		len(h.Values("X-KMS-App")) != 1 || h.Get("X-KMS-App") != cfg.Name {
		reject()
		return
	}
	strip(h)
	m, e := g.routes.match(r.Host, r.Method, r.RequestURI)
	if e != nil {
		fail(41002, e.Error())
		return
	}
	t, finish, e := g.begin(r, m, id)
	if e != nil {
		reject()
		return
	}
	defer finish()
	r = r.WithContext(t.ctx)
	if m.r != nil {
		if m.needsBody() {
			if !unencoded(h) {
				fail(41003, locale.Text("压缩正文不能使用模板", "Compressed request bodies cannot use templates"))
				return
			}
			t.original, e = readLimited(r.Body, limit)
			r.Body.Close()
			if e != nil {
				fail(41003, locale.Text("请求体无效或过大", "Invalid or oversized request body"))
				return
			}
		}
		headers, raw, e := t.pre()
		if e != nil {
			fail(41004, locale.Text("请求检查或前置脚本执行失败", "Request validation or the Pre script failed"))
			return
		}
		r.Header = headers
		if t.original != nil {
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			r.TransferEncoding = nil
			r.Header.Del("Content-Length")
		}
		if m.r.Response != "stream" {
			r.Header.Set("Accept-Encoding", "identity")
		}
	}
	if _, ok := g.r.Sessions.Lookup(id); !ok || t.ctx.Err() != nil {
		reject()
		return
	}
	target, err := url.Parse(m.URL)
	if err != nil {
		fail(41002, locale.Text("输出路径无效", "Invalid output path"))
		return
	}
	flow := g.r.Flow(c)
	start := time.Now()
	if err := t.captureRequest(flow, r); err != nil {
		fail(41006, locale.Text("请求录制失败", "Request recording failed"))
		return
	}
	trace.Log("http.forward", "method", r.Method, "matched", m.r != nil, "bytes", r.ContentLength)
	post := false
	proxy := httputil.ReverseProxy{
		Transport: g.upstream, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL = target
			p.Out.Host = m.Host
			p.Out.Close = true
			p.Out.Trailer = nil
			strip(p.Out.Header)
		},
		ModifyResponse: func(res *http.Response) error {
			trace.Log("http.response", "status", res.StatusCode, "bytes", res.ContentLength)
			post = true
			// Record only status for local acknowledgements, including errors
			// and rejected compressed responses. The upstream body is private.
			localAck := m.r != nil && m.r.Response == "local_ack"
			if localAck {
				if err := flow.OnOperation("http.status", core.Fields{"status": res.StatusCode, "elapsed_ms": time.Since(start).Milliseconds()}); err != nil {
					return err
				}
			}
			strip(res.Header)
			res.Trailer = nil
			if res.StatusCode < 200 {
				return errDenied
			}
			if m.r == nil {
				return t.captureResponse(flow, res, start)
			}
			reply := &response{Status: res.StatusCode, Headers: res.Header}
			if m.r.Response != "stream" {
				if !unencoded(res.Header) {
					return errTemplate
				}
				data, e := readLimited(res.Body, limit)
				res.Body.Close()
				if e != nil {
					return errLimit
				}
				reply.Body = data
				res.Body = io.NopCloser(bytes.NewReader(data))
			}
			if _, ok := g.r.Sessions.Lookup(id); !ok {
				return errDenied
			}
			if e := t.post(reply); e != nil {
				return e
			}
			if localAck {
				ack, _ := json.Marshal(envelope(0, "success"))
				res.StatusCode = 200
				res.Status = "200 OK"
				res.Header = http.Header{"Content-Type": {"application/json"}}
				res.TransferEncoding = nil
				res.ContentLength = int64(len(ack))
				res.Body = io.NopCloser(bytes.NewReader(ack))
				return nil
			}
			return t.captureResponse(flow, res, start)
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			if post {
				fail(41005, locale.Text("响应处理失败，上游可能已执行", "Response processing failed. The upstream server may have processed the request."))
			} else {
				trace.TransportError("http.forward_failed", err)
				fail(41006, locale.Text("无法完成上游请求", "Could not complete the upstream request"))
			}
		},
	}
	proxy.ServeHTTP(finalWriter{w}, r)
}

// The shared dispatcher only knows local grants and a private per-worker socket.
func (g *gateway) relay(w http.ResponseWriter, r *http.Request, q core.Grant) {
	tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", q.Socket)
			if err != nil {
				return nil, err
			}
			if !workerPeer(conn.(*net.UnixConn), q.WorkerPID) {
				conn.Close()
				return nil, errDenied
			}
			return conn, nil
		}}
	defer tr.CloseIdleConnections()
	proxy := httputil.ReverseProxy{
		Transport: tr, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "http"
			p.Out.URL.Host = "worker"
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = p.In.Host
			strip(p.Out.Header)
			p.Out.Header.Set("X-KMS-App", q.App)
			p.Out.Header.Set("X-KMS-Session", q.Secret)
			p.Out.Header.Set("X-KMS-Relay", q.Relay)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			result(w, 41007, locale.Text("应用已停止", "The app has stopped"))
		},
	}
	proxy.ServeHTTP(finalWriter{w}, r)
}
