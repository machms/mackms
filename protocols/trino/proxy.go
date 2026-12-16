// Package trino proxies Trino's direct client protocol through a fixed HTTPS coordinator.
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
)

const (
	statement = "/v1/statement"
	maxPage   = 16 << 20
)

type connKey struct{}

type gateway struct {
	r                *core.Runtime
	local, authority string
	upstream         *http.Transport
	queries          queryTable
	reading          chan struct{}
}

func Start(r *core.Runtime, l net.Listener) error {
	v := r.Config.Values
	if r.Config.Access != "session" || len(v["host"]) > 253 ||
		(v["auth"] == "JWT" && strings.IndexFunc(v["password"], func(c rune) bool { return c < 33 || c > 126 }) >= 0) {
		return errors.New("invalid Trino configuration")
	}
	host := v["host"]
	port, err := strconv.ParseUint(v["port"], 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid Trino port")
	}
	g := &gateway{
		r:         r,
		local:     l.Addr().String(),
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
		queries: queryTable{active: make(map[string]*query)},
		reading: make(chan struct{}, 4),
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

func (g *gateway) forward(ctx context.Context, r *http.Request, path string) (*http.Response, error) {
	var sql io.Reader
	if r.Method == http.MethodPost {
		sql = r.Body
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, "https://"+g.authority+path, sql)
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
	out.Header.Set("X-Trino-User", v["username"])
	if v["auth"] == "JWT" {
		out.Header.Set("Authorization", "Bearer "+v["password"])
	} else {
		out.SetBasicAuth(v["username"], v["password"])
	}
	// RoundTrip never follows redirects. Do not replay a SQL submission.
	return g.upstream.RoundTrip(out)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	grant, ok := g.authorize(r, conn)
	if !ok || grant == "" {
		reject(w, 42001, locale.Text("Trino 本地认证失败", "Trino local authentication failed"))
		return
	}
	link, ok := g.queries.resolve(grant, r.Method, r.RequestURI)
	if !ok || r.Method != http.MethodPost && r.ContentLength != 0 {
		reject(w, 42002, locale.Text("查询地址无效或已过期", "Invalid or expired query link"))
		return
	}
	if r.Method == http.MethodPost {
		if !g.queries.reserve() {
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
	res, err := g.forward(ctx, r, link.target)
	if err != nil {
		reject(w, 42003, locale.Text("Trino 请求失败，请确认查询状态", "Trino request failed. Check the query status."))
		return
	}
	defer res.Body.Close()
	invalid := func() {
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
	result, err := parsePage(raw, g.authority)
	if err != nil {
		invalid()
		return
	}
	localPath, ok := g.queries.advance(session, grant, link, result.links)
	if !ok {
		reject(w, 42005, locale.Text("查询已失效或分页不一致", "Query expired or the page did not match"))
		return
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
