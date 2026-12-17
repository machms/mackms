package core

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// HTTP headers are untrusted. Preserve useful business metadata but never
// record credentials, cookies, local session headers or signature material.
func businessHeaders(h http.Header) Fields {
	out := Fields{}
	for k, values := range h {
		lower := strings.ToLower(k)
		hide := false
		for _, private := range []string{"authorization", "cookie", "token", "password", "secret", "api-key", "apikey", "signature", "x-kms-", "x-amz-", "x-oss-"} {
			if strings.Contains(lower, private) {
				hide = true
				break
			}
		}
		if !hide {
			out[k] = strings.Join(values, ", ")
		}
	}
	return out
}

type sampleBody struct {
	io.Reader
	source io.Closer
	finish func()
	once   sync.Once
}

func (s *sampleBody) Read(p []byte) (int, error) {
	n, e := s.Reader.Read(p)
	if e != nil {
		s.once.Do(s.finish)
	}
	return n, e
}
func (s *sampleBody) Close() error {
	err := s.source.Close()
	s.once.Do(s.finish)
	return err
}

type prefixBuffer struct {
	mu    sync.Mutex
	data  []byte
	limit int
}

func (b *prefixBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p[:min(len(p), b.limit-len(b.data))]...)
	return len(p), nil
}

func (f *Flow) body(body io.ReadCloser, encoding, op string, fields Fields) (io.ReadCloser, error) {
	limit := f.Config().MaxBodyBytes + f.Redactor.Lookahead + 1
	sample := &prefixBuffer{limit: limit}
	save := func() error {
		sample.mu.Lock()
		defer sample.mu.Unlock()
		data := sample.data
		var decoded io.ReadCloser
		var err error
		switch strings.ToLower(strings.TrimSpace(encoding)) {
		case "gzip":
			decoded, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			decoded, err = zlib.NewReader(bytes.NewReader(data))
			if err != nil {
				decoded = flate.NewReader(bytes.NewReader(data))
				err = nil
			}
		case "", "identity":
		default:
			fields["omitted"] = true
			data = nil
		}
		if decoded != nil && err == nil {
			data, err = io.ReadAll(io.LimitReader(decoded, int64(limit)))
			decoded.Close()
		}
		if err != nil {
			fields["truncated"] = true
			if decoded == nil {
				data = nil
			}
		}
		if len(sample.data) == limit {
			fields["truncated"] = true
		}
		fields["body"] = string(data)
		return f.OnOperation(op, fields)
	}
	tee := io.TeeReader(body, sample)
	if f.Config().Mode == "sync" {
		// Only buffer the recorded prefix. It must be accepted before releasing
		// even its first byte to the transport. The tail remains streaming.
		if _, err := io.Copy(io.Discard, io.LimitReader(tee, int64(limit))); err != nil {
			return body, err
		}
		if err := save(); err != nil {
			return body, err
		}
		return struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(sample.data), body), body}, nil
	}
	return &sampleBody{Reader: tee, source: body, finish: func() { _ = save() }}, nil
}
func (f *Flow) HTTPRequest(req *http.Request, rule string, entity bool) error {
	if !f.Enabled() {
		return nil
	}
	fields := Fields{"domain": req.Host, "rule": rule, "method": req.Method, "path": req.URL.EscapedPath(), "query": req.URL.RawQuery, "headers": businessHeaders(req.Header)}
	if req.Body == nil || req.Body == http.NoBody || entity && !f.Config().Objects {
		return f.OnOperation("http.request", fields)
	}
	var err error
	req.Body, err = f.body(req.Body, req.Header.Get("Content-Encoding"), "http.request", fields)
	return err
}
func (f *Flow) HTTPResponse(res *http.Response, start time.Time, entity bool) error {
	if !f.Enabled() {
		return nil
	}
	fields := Fields{"status": res.StatusCode, "elapsed_ms": time.Since(start).Milliseconds()}
	if !f.Config().Responses {
		return f.OnOperation("http.status", fields)
	}
	fields["headers"] = businessHeaders(res.Header)
	if res.Body == nil || res.Body == http.NoBody || entity && !f.Config().Objects {
		return f.OnOperation("http.response", fields)
	}
	var err error
	res.Body, err = f.body(res.Body, res.Header.Get("Content-Encoding"), "http.response", fields)
	return err
}
