// Package trino proxies Trino's direct client protocol through a fixed HTTP or HTTPS coordinator.
package trino

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/locale"
	"github.com/machms/mackms/protocols/internal/interceptor"
)

const (
	statement = "/v1/statement"
	maxPage   = 16 << 20
)

type connKey struct{}

type policyFunc func(context.Context, any) (bool, error)

type gateway struct {
	r                        *core.Runtime
	local, scheme, authority string
	upstream                 *http.Transport
	queries                  queryTable
	reading                  chan struct{}
	policy                   policyFunc
	checking                 chan struct{}
}

func Start(r *core.Runtime, l net.Listener) error {
	var policy policyFunc
	if r.Config.Interceptor != "" {
		plugin, err := interceptor.Load("trino", r.Config.Interceptor)
		if err != nil || plugin.SHA256() != r.Config.InterceptorSHA256 {
			return errors.New("invalid or changed Trino interceptor")
		}
		policy = plugin.Allow
	}
	return start(r, l, policy)
}

func start(r *core.Runtime, l net.Listener, policy policyFunc) error {
	v := r.Config.Values
	if r.Config.Access != "session" || len(v["host"]) > 253 {
		return errors.New("invalid Trino configuration")
	}
	switch v["auth"] {
	case "PASSWORD":
		if v["password"] == "" {
			return errors.New("invalid Trino configuration")
		}
	case "JWT":
		if v["password"] == "" || strings.IndexFunc(v["password"], func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
			return errors.New("invalid Trino configuration")
		}
	case "NONE":
		if v["password"] != "" {
			return errors.New("invalid Trino configuration")
		}
	default:
		return errors.New("invalid Trino configuration")
	}
	host := v["host"]
	port, err := strconv.ParseUint(v["port"], 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid Trino port")
	}
	scheme := "https"
	if r.PlaintextUpstream() {
		scheme = "http"
	}
	g := &gateway{
		r:         r,
		local:     l.Addr().String(),
		scheme:    scheme,
		authority: net.JoinHostPort(host, strconv.Itoa(int(port))),
		upstream: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			TLSClientConfig:        r.TLSConfig(host),
			TLSHandshakeTimeout:    8 * time.Second,
			ResponseHeaderTimeout:  45 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			MaxConnsPerHost:        32,
			IdleConnTimeout:        60 * time.Second,
			DisableCompression:     true,
		},
		queries:  queryTable{active: make(map[string]*query)},
		reading:  make(chan struct{}, 4),
		policy:   policy,
		checking: make(chan struct{}, 4),
	}
	r.Revoked = func(id string) {
		g.queries.revoke(id)
		if id == "" {
			g.upstream.CloseIdleConnections()
		}
	}
	server := &http.Server{
		Handler: g, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 45 * time.Second,
		WriteTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	server.SetKeepAlivesEnabled(false)
	go server.Serve(l)
	return nil
}

// Trino clients inspect "error" even on HTTP 200. Without it a local failure
// could be mistaken for a successful statement with an empty result.
func reject(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-KMS-Error", strconv.Itoa(code))
	json.NewEncoder(w).Encode(map[string]any{
		"code": code, "message": msg, "data": nil,
		"error": map[string]any{"errorType": "EXTERNAL", "errorName": "MACKMS_PROXY", "errorCode": code, "message": msg},
	})
}

func (g *gateway) authorize(r *http.Request, c net.Conn) (string, bool) {
	h := r.Header
	if c == nil || r.Host != g.local || r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawQuery != "" ||
		r.RequestURI != r.URL.Path || len(r.Trailer) != 0 || h.Values("Origin") != nil ||
		h.Values("Sec-Fetch-Site") != nil || h.Values("Upgrade") != nil ||
		h.Values("Content-Encoding") != nil || len(h.Values("Authorization"))+len(h.Values("X-KMS-Session")) != 1 {
		return "", false
	}
	if h.Values("Authorization") != nil {
		user, pass, ok := r.BasicAuth()
		if !ok || user == "" {
			return "", false
		}
		return g.r.Sessions.AuthorizeLogin(c, user, pass)
	}
	return g.r.Sessions.AuthorizeGrant(c, "", h.Get("X-KMS-Session"))
}

// Only protocol fields cross the boundary. In particular, never forward
// client-supplied credentials, original user, cookies, or spooling negotiation.
var requestFields = []string{
	"Source", "Catalog", "Schema", "Time-Zone", "Language", "Trace-Token", "Session",
	"Role", "Prepared-Statement", "Transaction-Id", "Client-Info", "Client-Tags",
	"Client-Capabilities", "Resource-Estimate", "Path",
}
var responseFields = []string{
	"Set-Catalog", "Set-Schema", "Set-Path", "Set-Session", "Clear-Session", "Set-Role",
	"Added-Prepare", "Deallocated-Prepare", "Started-Transaction-Id", "Clear-Transaction-Id",
}

func copyFields(dst, src http.Header, fields []string) {
	for _, field := range fields {
		name := "X-Trino-" + field
		for _, value := range src.Values(name) {
			dst.Add(name, value)
		}
	}
}

func (g *gateway) forward(ctx context.Context, r *http.Request, path string, trace core.DebugCapture) (*http.Response, error) {
	var sql io.Reader
	if r.Method == http.MethodPost {
		sql = r.Body
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, g.scheme+"://"+g.authority+path, sql)
	if err != nil {
		return nil, err
	}
	if sql != nil {
		out.ContentLength = r.ContentLength
		out.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}
	copyFields(out.Header, r.Header, requestFields)
	v := g.r.Config.Values
	for _, field := range []string{"catalog", "schema"} {
		name := "X-Trino-" + field
		if out.Header.Get(name) == "" && v[field] != "" {
			out.Header.Set(name, v[field])
		}
	}
	var operation *core.Operation
	if sql != nil && (g.policy != nil || trace.Detail() || g.r.Config.Capture != nil) {
		c, _ := r.Context().Value(connKey{}).(net.Conn)
		flow := g.r.Flow(c)
		operation = flow.BeginOperation(ctx)
		if err := g.inspect(flow, operation, out, r, trace); err != nil {
			return nil, err
		}
	}
	out.Header.Set("X-Trino-User", v["username"])
	switch v["auth"] {
	case "JWT":
		out.Header.Set("Authorization", "Bearer "+v["password"])
	case "PASSWORD":
		out.SetBasicAuth(v["username"], v["password"])
	}
	// RoundTrip never follows redirects. Do not replay a SQL submission.
	trace.Log("trino.forward", "method", r.Method)
	if operation != nil && !operation.Commit() {
		return nil, errPolicy
	}
	return g.upstream.RoundTrip(out)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	trace := g.r.Trace(conn)
	if trace.Enabled() {
		started := time.Now()
		defer func() { trace.Log("trino.complete", "duration", time.Since(started)) }()
	}
	grant, ok := g.authorize(r, conn)
	if !ok || grant == "" {
		g.r.AuthFailed(conn)
		trace.Log("trino.auth_failed")
		reject(w, 42001, locale.Text("Trino 本地认证失败", "Trino local authentication failed"))
		return
	}
	link, ok := g.queries.resolve(grant, r.Method, r.RequestURI)
	if !ok || r.Method != http.MethodPost && r.ContentLength != 0 {
		trace.Log("trino.invalid_link")
		reject(w, 42002, locale.Text("查询地址无效或已过期", "Invalid or expired query link"))
		return
	}
	if r.Method == http.MethodPost {
		if !g.queries.reserve() {
			trace.Log("trino.query_limit")
			reject(w, 42006, locale.Text("Trino 查询数已达上限", "Too many active Trino queries"))
			return
		}
		defer g.queries.release()
	}
	session := g.r.Sessions.Context(conn)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	stop := context.AfterFunc(session, cancel)
	defer stop()
	if session.Err() != nil {
		return
	}
	started := time.Now()
	flow := g.r.Flow(conn)
	res, err := g.forward(ctx, r, link.target, trace)
	if err != nil {
		switch err {
		case errUnsupportedSQL:
			reject(w, 42007, locale.Text("拦截器无法确认 SQL 操作或表名，请检查语句和默认库", "The interceptor could not resolve the SQL operation or tables. Check the statement and defaults."))
			return
		case errDeniedSQL:
			reject(w, 42008, locale.Text("SQL 已被拦截规则拒绝", "The interceptor denied this SQL statement"))
			return
		case errPolicy:
			reject(w, 42009, locale.Text("拦截脚本不可用或执行失败，未提交 SQL", "The interceptor was unavailable or failed. SQL was not submitted."))
			return
		}
		trace.TransportError("trino.forward_failed", err)
		if msg := core.TLSFailureMessage(err); msg != "" {
			reject(w, 42003, msg)
			return
		}
		reject(w, 42003, locale.Text("Trino 请求失败，请确认查询状态", "Trino request failed. Check the query status."))
		return
	}
	defer res.Body.Close()
	trace.Log("trino.response", "status", res.StatusCode)
	if flow.OnOperation("status", core.Fields{"status": res.StatusCode, "elapsed_ms": time.Since(started).Milliseconds()}) != nil {
		reject(w, 42003, locale.Text("响应录制失败", "Response recording failed"))
		return
	}
	invalid := func() {
		trace.Log("trino.invalid_response")
		reject(w, 42004, locale.Text("Trino 返回了无效或不支持的响应", "Invalid or unsupported Trino response"))
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 && res.StatusCode < 400 {
		invalid()
		return
	}
	if res.StatusCode >= 400 {
		// Preserve wire-level retry signals, without exposing upstream error
		// pages, authentication challenges or cookies to the local client.
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable {
			if v := res.Header.Values("Retry-After"); len(v) == 1 {
				_, secondsErr := strconv.ParseUint(v[0], 10, 32)
				_, dateErr := http.ParseTime(v[0])
				if secondsErr == nil || dateErr == nil {
					w.Header().Set("Retry-After", v[0])
				}
			}
		}
		w.WriteHeader(res.StatusCode)
		return
	}
	switch r.Method {
	case http.MethodDelete:
		g.queries.cancel(link)
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodHead:
		w.WriteHeader(res.StatusCode)
		return
	}
	// Limit concurrent page buffers, without blocking heartbeats or cancellation.
	select {
	case g.reading <- struct{}{}:
		defer func() { <-g.reading }()
	case <-ctx.Done():
		reject(w, 42003, locale.Text("等待 Trino 结果超时", "Timed out waiting for Trino results"))
		return
	}
	raw, err := readPage(res)
	if err != nil {
		invalid()
		return
	}
	result, err := parsePage(raw, g.scheme, g.authority)
	if err != nil {
		invalid()
		return
	}
	if flow.Enabled() && flow.Config().Responses {
		var summary struct {
			Stats       struct{ State string }
			Error       struct{ Message string }
			UpdateCount int64
		}
		if json.Unmarshal(raw, &summary) != nil || flow.OnOperation("result", core.Fields{"query_id": result.links.id, "state": summary.Stats.State, "error": summary.Error.Message, "affected": summary.UpdateCount, "elapsed_ms": time.Since(started).Milliseconds()}) != nil {
			invalid()
			return
		}
	}
	localPath, ok := g.queries.advance(session, grant, link, result.links)
	if !ok {
		trace.Log("trino.expired")
		reject(w, 42005, locale.Text("查询已失效或分页不一致", "Query expired or the page did not match"))
		return
	}
	trace.Log("trino.page", "bytes", len(raw), "more", result.links.next != "")
	if trace.Detail() && result.preview != nil {
		g.logSample(trace, r, result.previewKey, result.preview)
	}
	copyFields(w.Header(), res.Header, responseFields)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	result.write(w, raw, "http://"+g.local+localPath)
}

func readPage(res *http.Response) ([]byte, error) {
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Encoding")) > 1 || res.Header.Get("X-Trino-Query-Data-Encoding") != "" {
		return nil, errPage
	}
	var src io.Reader = res.Body
	switch strings.ToLower(res.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		reader, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		src = reader
	default:
		return nil, errPage
	}
	data, err := io.ReadAll(io.LimitReader(src, maxPage+1))
	if err != nil || len(data) > maxPage {
		return nil, errPage
	}
	return data, nil
}
