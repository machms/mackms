package trino

import (
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"
)

const (
	testSQL     = "SELECT '中文', 12345678901234567890, '[[kms:NOT_A_TEMPLATE]]'\n"
	pagePath    = "/v1/statement/executing/demo/upstream-slug/1"
	partialPath = "/v1/statement/executing/partialCancel/demo/3/upstream-slug/1"
)

type fixture struct {
	r    *core.Runtime
	base string
	hits atomic.Int32
}

func startProxy(t *testing.T, auth string, handler http.HandlerFunc) *fixture {
	t.Helper()
	return startProxyWithTrust(t, auth, true, handler)
}

func startProxyWithTrust(t *testing.T, auth string, trustCoordinator bool, handler http.HandlerFunc) *fixture {
	t.Helper()
	return startProxyWithPolicy(t, auth, trustCoordinator, nil, handler)
}

func startProxyWithPolicy(t *testing.T, auth string, trustCoordinator bool, policy policyFunc, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.TLS == nil || r.Header.Get("X-KMS-Session") != "" || r.Header.Get("X-Trino-Query-Data-Encoding") != "" {
			t.Error("expected a TLS request without local credentials or spooling negotiation")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		handler(w, r)
	}))
	t.Cleanup(upstream.Close)
	host, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.base = "http://" + listener.Addr().String()
	localPort := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	cfg := core.Profile{Kind: "trino", Access: "session", Port: localPort, Values: map[string]string{
		"host": host, "port": port, "auth": auth, "username": "analyst", "password": "upstream-secret",
		"catalog": "hive", "schema": "sales",
	}}
	f.r, err = core.Open(cfg, func(r *core.Runtime, l net.Listener) error {
		r.Roots = x509.NewCertPool()
		if trustCoordinator {
			r.Roots.AddCert(upstream.Certificate())
		}
		if policy != nil {
			return start(r, l, policy)
		}
		return Start(r, l)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.r.Close)
	if !f.r.Grant(core.Grant{ID: "fixed-id", Username: "local", Secret: "local-pass"}) ||
		!f.r.Grant(core.Grant{ID: "temp-id", Secret: "temp-token"}) {
		t.Fatal("register test grants")
	}
	return f
}

type reply struct {
	status int
	header http.Header
	body   string
}

var localClient = &http.Client{
	Timeout:       8 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (f *fixture) request(t *testing.T, method, target string, headers http.Header) *http.Request {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = f.base + target
	}
	if !strings.HasPrefix(target, f.base+"/") {
		t.Fatalf("expected local URI: %q", target)
	}
	var body io.Reader
	if method == "POST" {
		body = strings.NewReader(testSQL)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = headers.Clone()
	return req
}

func (f *fixture) do(t *testing.T, method, target string, headers http.Header) reply {
	t.Helper()
	res, err := localClient.Do(f.request(t, method, target, headers))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{res.StatusCode, res.Header, string(raw)}
}

func (f *fixture) pending(t *testing.T, method, next string, login http.Header, started <-chan struct{}) <-chan reply {
	t.Helper()
	req := f.request(t, method, next, login)
	done := make(chan reply, 1)
	go func() {
		res, err := localClient.Do(req)
		if err != nil {
			done <- reply{}
			return
		}
		res.Body.Close()
		done <- reply{status: res.StatusCode, header: res.Header}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream request did not start")
	}
	return done
}

func (out reply) links(t *testing.T) (string, string) {
	t.Helper()
	var page struct{ NextURI, PartialCancelURI string }
	if out.status != 200 || json.Unmarshal([]byte(out.body), &page) != nil ||
		!strings.HasPrefix(page.NextURI, "http://127.0.0.1:") ||
		strings.Contains(out.body, "upstream-slug") || strings.Contains(out.body, "upstream-secret") {
		t.Fatalf("expected a page with opaque continuation links: %.300s", out.body)
	}
	return page.NextURI, page.PartialCancelURI
}

func (out reply) rejected(t *testing.T) {
	t.Helper()
	var problem struct {
		Code    int
		Message string
		Data    json.RawMessage
		Error   struct{ Message string }
	}
	if out.status != 200 || out.header.Get("Location") != "" || json.Unmarshal([]byte(out.body), &problem) != nil ||
		problem.Code == 0 || out.header.Get("X-KMS-Error") != strconv.Itoa(problem.Code) ||
		problem.Message == "" || string(problem.Data) != "null" || problem.Error.Message == "" ||
		strings.Contains(out.body, "upstream-slug") || strings.Contains(out.body, "upstream-secret") {
		t.Fatalf("expected a local error without continuation or redirect: %d %.300s", out.status, out.body)
	}
}

func basic(user, password string) http.Header {
	req := http.Request{Header: http.Header{}}
	req.SetBasicAuth(user, password)
	return req.Header
}

func TestUntrustedCoordinator(t *testing.T) {
	f := startProxyWithTrust(t, "PASSWORD", false, func(http.ResponseWriter, *http.Request) {
		t.Error("an untrusted coordinator received credentials or SQL")
	})
	out := f.do(t, "POST", statement, basic("local", "local-pass"))
	out.rejected(t)
	if out.header.Get("X-KMS-Error") != "42003" || f.hits.Load() != 0 {
		t.Fatal("expected a failed TLS handshake")
	}
}

func TestDirectPagination(t *testing.T) {
	const rows = `[[{"nextUri":"literal","partialCancelUri":"also literal"},12345678901234567890,1.20]]`
	const queued = "/v1/statement/queued/demo/upstream-slug/0"
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		for _, header := range []string{"X-Trino-Original-User", "X-Trino-Extra-Credential", "Cookie", "X-Forwarded-Host"} {
			if r.Header.Get(header) != "" {
				t.Errorf("client control header forwarded: %s", header)
			}
		}
		switch r.Method + " " + r.RequestURI {
		case "POST /v1/statement":
			user, pass, ok := r.BasicAuth()
			raw, err := io.ReadAll(r.Body)
			if !ok || user != "analyst" || pass != "upstream-secret" || r.Header.Get("X-Trino-User") != "analyst" ||
				r.Header.Get("X-Trino-Catalog") != "hive" || r.Header.Get("X-Trino-Schema") != "sales" ||
				r.Header.Get("X-Trino-Source") != "python" || err != nil || string(raw) != testSQL {
				t.Error("wrong upstream credentials, metadata or SQL")
			}
			w.Header().Add("X-Trino-Set-Session", "a=1")
			w.Header().Add("X-Trino-Set-Session", "b=2")
			w.Header().Set("Set-Cookie", "private=upstream-secret")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			fmt.Fprintf(gz, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, queued)
			gz.Close()
		case "GET " + queued:
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s","data":%s}`, r.Host, pagePath, rows)
		case "GET " + pagePath:
			fmt.Fprint(w, `{"id":"demo","data":[[42]],"stats":{"state":"FINISHED"}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
		}
	})
	login := basic("local", "local-pass")
	headers := login.Clone()
	headers.Set("X-Trino-User", "local")
	headers.Set("X-Trino-Source", "python")
	headers.Set("X-Trino-Original-User", "other")
	headers.Set("X-Trino-Extra-Credential", "name=value")
	headers.Set("Cookie", "session=local")
	headers.Set("X-Forwarded-Host", "other.example")
	headers.Set("X-Trino-Query-Data-Encoding", "json+zstd,json")
	first := f.do(t, "POST", "/v1/statement", headers)
	firstNext, _ := first.links(t)
	if strings.Join(first.header.Values("X-Trino-Set-Session"), ",") != "a=1,b=2" || first.header.Get("Set-Cookie") != "" {
		t.Fatal("unexpected response headers")
	}
	second := f.do(t, "GET", firstNext, login)
	next, _ := second.links(t)
	if !strings.Contains(second.body, rows) {
		t.Fatal("rewriting changed query data")
	}
	// A lost page can be fetched again, but cannot fork a second cursor.
	retry, _ := f.do(t, "GET", firstNext, login).links(t)
	if retry != next || retry == firstNext {
		t.Fatal("retried page returned a different or stale link")
	}
	f.do(t, "DELETE", firstNext, login).rejected(t)
	last := f.do(t, "GET", next, login)
	if last.status != 200 || !strings.Contains(last.body, `[[42]]`) || strings.Contains(last.body, "nextUri") {
		t.Fatal("lost terminal page", last)
	}
	if f.hits.Load() != 4 {
		t.Fatal("unexpected number of page requests")
	}
}

func TestSessionBoundCancellation(t *testing.T) {
	f := startProxy(t, "JWT", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.RequestURI {
		case "POST /v1/statement":
			if r.Header.Get("Authorization") != "Bearer upstream-secret" || r.Header.Get("X-Trino-User") != "analyst" ||
				r.Header.Get("X-Trino-Catalog") != "iceberg" || r.Header.Get("X-Trino-Schema") != "custom" {
				t.Error("wrong JWT auth or client catalog/schema not respected")
			}
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s","partialCancelUri":"https://%s%s"}`, r.Host, pagePath, r.Host, partialPath)
		case "DELETE " + partialPath, "DELETE " + pagePath:
			w.WriteHeader(http.StatusNoContent)
		case "HEAD " + pagePath:
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
		}
	})
	login := http.Header{"X-Kms-Session": {"temp-token"}}
	headers := login.Clone()
	headers.Set("X-Trino-Catalog", "iceberg")
	headers.Set("X-Trino-Schema", "custom")
	first := f.do(t, "POST", "/v1/statement", headers)
	next, partial := first.links(t)
	if partial == "" || partial == next {
		t.Fatal("missing partial cancel link")
	}
	for _, method := range []string{"GET", "DELETE"} {
		f.do(t, method, next, basic("local", "local-pass")).rejected(t)
		f.do(t, method, next+"?changed", login).rejected(t)
		f.do(t, method, pagePath, login).rejected(t)
	}
	f.do(t, "GET", partial, login).rejected(t)
	if f.hits.Load() != 1 {
		t.Fatal("unbound link reached upstream")
	}
	if f.do(t, "DELETE", partial, login).status != 204 || f.do(t, "HEAD", next, login).status != 200 ||
		f.do(t, "DELETE", next, login).status != 204 {
		t.Fatal("partial cancellation, heartbeat or cancellation failed")
	}
	f.do(t, "DELETE", next, login).rejected(t)
	if f.hits.Load() != 4 {
		t.Fatal("cancelled query still active")
	}
	next, _ = f.do(t, "POST", "/v1/statement", headers).links(t)
	f.r.Revoke("temp-id")
	if !f.r.Grant(core.Grant{ID: "temp-id", Secret: "temp-token"}) {
		t.Fatal("reopen session")
	}
	f.do(t, "GET", next, login).rejected(t)
	if f.hits.Load() != 5 {
		t.Fatal("retired grant's link survived revocation")
	}
}

func TestLocalAuthentication(t *testing.T) {
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"demo","data":[[1]]}`)
	})
	both := basic("local", "local-pass")
	both.Set("X-KMS-Session", "temp-token")
	duplicate := basic("local", "local-pass")
	duplicate.Add("Authorization", duplicate.Get("Authorization"))
	for _, h := range []http.Header{
		{}, basic("wrong", "local-pass"), basic("local", "wrong"), basic("fixed-id", "local-pass"),
		basic("default", "temp-token"), basic("", "temp-token"),
		{"X-Kms-Session": {"local-pass"}}, {"X-Kms-Session": {"temp-token", "temp-token"}}, both, duplicate,
		{"X-Kms-Session": {"temp-token"}, "Origin": {"https://other.example"}},
	} {
		f.do(t, "POST", "/v1/statement", h).rejected(t)
	}
	f.do(t, "POST", "/v1/statement?other", basic("local", "local-pass")).rejected(t)
	f.do(t, "GET", "/v1/info", basic("local", "local-pass")).rejected(t)
	if f.hits.Load() != 0 {
		t.Fatal("unauthenticated request reached upstream")
	}
	if out := f.do(t, "POST", "/v1/statement", basic("temp-id", "temp-token")); out.status != 200 || f.hits.Load() != 1 {
		t.Fatal("temporary Basic credentials failed", out)
	}
	if !f.r.Grant(core.Grant{ID: "named", Username: "default", Secret: "named-pass"}) {
		t.Fatal("could not register explicit default login")
	}
	if out := f.do(t, "POST", "/v1/statement", basic("default", "named-pass")); out.header.Get("X-KMS-Error") != "" || f.hits.Load() != 2 {
		t.Fatal("explicit default login failed", out)
	}
}

func TestRevokePendingPage(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, pagePath)
			return
		}
		if r.Method != "GET" || r.URL.Path != pagePath {
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-t.Context().Done():
		}
	})
	login := http.Header{"X-Kms-Session": {"temp-token"}}
	next, _ := f.do(t, "POST", "/v1/statement", login).links(t)
	done := f.pending(t, "GET", next, login, started)
	f.r.Revoke("temp-id")
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation did not interrupt the upstream page request")
	}
	if out := <-done; out.status != 0 && out.header.Get("X-KMS-Error") == "" {
		t.Fatal("revoked grant received a successful page", out)
	}
}

func TestQueryIDCannotChangeBetweenPages(t *testing.T) {
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, pagePath)
			return
		}
		// Even a self-consistent second response cannot switch the query ID.
		fmt.Fprintf(w, `{"id":"other","nextUri":"https://%s/v1/statement/executing/other/upstream-slug/2"}`, r.Host)
	})
	login := basic("local", "local-pass")
	next, _ := f.do(t, "POST", "/v1/statement", login).links(t)
	f.do(t, "GET", next, login).rejected(t)
	if f.hits.Load() != 2 {
		t.Fatal("expected one query and one page request")
	}
}

func TestCancelRacingWithPage(t *testing.T) {
	// Both requests have reached the coordinator. A delayed DELETE must also
	// invalidate the new cursor returned by a faster GET.
	started, release := make(chan struct{}), make(chan struct{})
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST":
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, pagePath)
		case "GET":
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s/v1/statement/executing/demo/x/2"}`, r.Host)
		case "DELETE":
			close(started)
			select {
			case <-release:
				w.WriteHeader(http.StatusNoContent)
			case <-t.Context().Done():
			}
		}
	})
	login := basic("local", "local-pass")
	next, _ := f.do(t, "POST", "/v1/statement", login).links(t)
	done := f.pending(t, "DELETE", next, login, started)
	second, _ := f.do(t, "GET", next, login).links(t)
	close(release)
	if (<-done).status != 204 {
		t.Fatal("cancellation failed")
	}
	f.do(t, "GET", second, login).rejected(t)
	f.do(t, "GET", next, login).rejected(t)
	if f.hits.Load() != 3 {
		t.Fatal("cancelled query survived")
	}
}

func TestRefuseUnexpectedLinks(t *testing.T) {
	for name, template := range map[string]string{
		"cross-origin":     `{"nextUri":"https://other.example` + pagePath + `"}`,
		"downgrade":        `{"nextUri":"http://HOST` + pagePath + `"}`,
		"userinfo":         `{"nextUri":"https://other@HOST` + pagePath + `"}`,
		"fragment":         `{"nextUri":"https://HOST` + pagePath + `#fragment"}`,
		"unrelated":        `{"nextUri":"https://HOST/v1/info"}`,
		"wrong-id":         `{"nextUri":"https://HOST/v1/statement/queued/other/upstream-slug/1"}`,
		"wrong-stage-id":   `{"nextUri":"https://HOST` + pagePath + `","partialCancelUri":"https://HOST/v1/statement/executing/partialCancel/other/1/x/0"}`,
		"traversal":        `{"nextUri":"https://HOST/v1/statement/executing/%2e%2e/x/0"}`,
		"bad-partial":      `{"nextUri":"https://HOST` + pagePath + `","partialCancelUri":"https://other.example` + partialPath + `"}`,
		"duplicate":        `{"nextUri":"https://HOST` + pagePath + `","next\u0055ri":"https://HOST` + pagePath + `"}`,
		"wrong-type":       `{"nextUri":["https://HOST` + pagePath + `"]}`,
		"unexpected-spool": `{"data":{"encoding":"json","segments":[{"type":"spooled","uri":"https://other.example/data"}]}}`,
		"redirect":         "",
	} {
		t.Run(name, func(t *testing.T) {
			f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
				if template == "" {
					w.Header().Set("Location", "https://"+r.Host+pagePath)
					w.WriteHeader(307)
					return
				}
				fmt.Fprint(w, `{"id":"demo",`+strings.ReplaceAll(template[1:], "HOST", r.Host))
			})
			f.do(t, "POST", "/v1/statement", basic("local", "local-pass")).rejected(t)
			if f.hits.Load() != 1 {
				t.Fatal("unexpected upstream request count", f.hits.Load())
			}
		})
	}
}

func startCustomProxy(t *testing.T, plaintext bool, extra map[string]string, trustCoordinator bool, pinCert bool, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{}
	wrap := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if plaintext && r.TLS != nil {
			t.Error("expected a plaintext HTTP request")
		}
		if !plaintext && r.TLS == nil {
			t.Error("expected a TLS request")
		}
		if r.Header.Get("X-KMS-Session") != "" || r.Header.Get("X-Trino-Query-Data-Encoding") != "" {
			t.Error("expected no local credentials or spooling negotiation")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		handler(w, r)
	})
	var upstream *httptest.Server
	if plaintext {
		upstream = httptest.NewServer(wrap)
	} else {
		upstream = httptest.NewTLSServer(wrap)
	}
	t.Cleanup(upstream.Close)
	host, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.base = "http://" + listener.Addr().String()
	localPort := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	values := map[string]string{
		"host": host, "port": port, "auth": "PASSWORD", "username": "analyst", "password": "upstream-secret",
		"catalog": "hive", "schema": "sales",
	}
	if plaintext {
		values["upstream_transport"] = "plaintext"
	}
	if pinCert && upstream.Certificate() != nil {
		sum := sha256.Sum256(upstream.Certificate().Raw)
		values["tls_cert_sha256"] = hex.EncodeToString(sum[:])
	}
	for k, v := range extra {
		if v == "" {
			delete(values, k)
		} else {
			values[k] = v
		}
	}
	cfg := core.Profile{Kind: "trino", Access: "session", Port: localPort, Values: values}
	f.r, err = core.Open(cfg, func(r *core.Runtime, l net.Listener) error {
		r.Roots = x509.NewCertPool()
		if trustCoordinator && upstream.Certificate() != nil {
			r.Roots.AddCert(upstream.Certificate())
		}
		return Start(r, l)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.r.Close)
	if !f.r.Grant(core.Grant{ID: "fixed-id", Username: "local", Secret: "local-pass"}) {
		t.Fatal("register test grant")
	}
	return f
}

func TestTrinoPlaintextAndNoAuth(t *testing.T) {
	const queued = "/v1/statement/queued/demo/upstream-slug/0"
	login := basic("local", "local-pass")

	t.Run("plaintext-no-auth-pagination", func(t *testing.T) {
		f := startCustomProxy(t, true, map[string]string{"auth": "NONE", "password": ""}, false, false, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Trino-User") != "analyst" || r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected upstream auth headers: user=%q auth=%q", r.Header.Get("X-Trino-User"), r.Header.Get("Authorization"))
			}
			switch r.Method + " " + r.RequestURI {
			case "POST /v1/statement":
				fmt.Fprintf(w, `{"id":"demo","nextUri":"http://%s%s"}`, r.Host, queued)
			case "GET " + queued:
				fmt.Fprintf(w, `{"id":"demo","nextUri":"http://%s%s","data":[[1]]}`, r.Host, pagePath)
			case "GET " + pagePath:
				fmt.Fprint(w, `{"id":"demo","data":[[42]],"stats":{"state":"FINISHED"}}`)
			default:
				t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
			}
		})
		firstNext, _ := f.do(t, "POST", statement, login).links(t)
		secondNext, _ := f.do(t, "GET", firstNext, login).links(t)
		last := f.do(t, "GET", secondNext, login)
		if last.status != 200 || !strings.Contains(last.body, `[[42]]`) || !strings.Contains(last.body, `"FINISHED"`) {
			t.Fatalf("unexpected final page: %+v", last)
		}
		if f.hits.Load() != 3 {
			t.Fatalf("got %d upstream hits, want 3", f.hits.Load())
		}
	})

	t.Run("plaintext-rejects-https-nextUri", func(t *testing.T) {
		f := startCustomProxy(t, true, map[string]string{"auth": "NONE", "password": ""}, false, false, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, pagePath)
		})
		out := f.do(t, "POST", statement, login)
		out.rejected(t)
		if out.header.Get("X-KMS-Error") != "42004" || f.hits.Load() != 1 {
			t.Fatalf("expected 42004 for https nextUri on plaintext profile: %+v hits=%d", out, f.hits.Load())
		}
	})

	t.Run("tls-rejects-http-nextUri", func(t *testing.T) {
		f := startCustomProxy(t, false, map[string]string{"auth": "NONE", "password": ""}, true, false, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"id":"demo","nextUri":"http://%s%s"}`, r.Host, pagePath)
		})
		out := f.do(t, "POST", statement, login)
		out.rejected(t)
		if out.header.Get("X-KMS-Error") != "42004" || f.hits.Load() != 1 {
			t.Fatalf("expected 42004 for http nextUri on TLS profile: %+v hits=%d", out, f.hits.Load())
		}
	})

	t.Run("start-auth-validation", func(t *testing.T) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, tc := range []struct {
			name   string
			values map[string]string
		}{
			{"invalid-auth", map[string]string{"host": "127.0.0.1", "port": "8443", "auth": "BASIC", "username": "analyst", "password": "secret"}},
			{"none-with-password", map[string]string{"host": "127.0.0.1", "port": "8443", "auth": "NONE", "username": "analyst", "password": "secret"}},
			{"password-missing", map[string]string{"host": "127.0.0.1", "port": "8443", "auth": "PASSWORD", "username": "analyst"}},
			{"jwt-missing", map[string]string{"host": "127.0.0.1", "port": "8443", "auth": "JWT", "username": "analyst"}},
			{"jwt-non-ascii", map[string]string{"host": "127.0.0.1", "port": "8443", "auth": "JWT", "username": "analyst", "password": "bad token"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := core.New(core.Profile{Kind: "trino", Access: "session", Values: tc.values})
				defer r.Close()
				if err := start(r, l, nil); err == nil {
					t.Fatalf("expected start error for %s", tc.name)
				}
			})
		}
	})
}

func TestTrinoCustomTLSAndErrorMessage(t *testing.T) {
	login := basic("local", "local-pass")

	t.Run("untrusted-cert-error-message", func(t *testing.T) {
		f := startCustomProxy(t, false, nil, false, false, func(http.ResponseWriter, *http.Request) {
			t.Error("untrusted coordinator received request")
		})
		out := f.do(t, "POST", statement, login)
		out.rejected(t)
		if out.header.Get("X-KMS-Error") != "42003" ||
			!strings.Contains(out.body, "upstream TLS certificate verification failed (unknown authority)") ||
			f.hits.Load() != 0 {
			t.Fatalf("expected 42003 with unknown authority message, got: %+v", out)
		}
	})

	t.Run("pinned-cert-sha256", func(t *testing.T) {
		f := startCustomProxy(t, false, nil, false, true, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"id":"demo","data":[[42]],"stats":{"state":"FINISHED"}}`)
		})
		out := f.do(t, "POST", statement, login)
		if out.status != 200 || !strings.Contains(out.body, `[[42]]`) || f.hits.Load() != 1 {
			t.Fatalf("pinned cert query failed: %+v", out)
		}
	})

	t.Run("tls-server-name-mismatch", func(t *testing.T) {
		f := startCustomProxy(t, false, map[string]string{"tls_server_name": "wrong.example.test"}, true, false, func(http.ResponseWriter, *http.Request) {
			t.Error("mismatched server name received request")
		})
		out := f.do(t, "POST", statement, login)
		out.rejected(t)
		if out.header.Get("X-KMS-Error") != "42003" ||
			!strings.Contains(out.body, "upstream TLS certificate verification failed (hostname mismatch)") ||
			f.hits.Load() != 0 {
			t.Fatalf("expected 42003 hostname mismatch, got: %+v", out)
		}
	})

	t.Run("statementPath-default-port-normalization", func(t *testing.T) {
		got, err := statementPath("http://trino.example/v1/statement/queued/id/s/0", "http", "trino.example:80", "id", nextPath)
		if err != nil || got != "/v1/statement/queued/id/s/0" {
			t.Fatalf("http default port failed: got=%q err=%v", got, err)
		}
		got, err = statementPath("https://trino.example/v1/statement/queued/id/s/0", "https", "trino.example:443", "id", nextPath)
		if err != nil || got != "/v1/statement/queued/id/s/0" {
			t.Fatalf("https default port failed: got=%q err=%v", got, err)
		}
		if _, err := statementPath("http://trino.example/v1/statement/queued/id/s/0", "http", "trino.example:443", "id", nextPath); err == nil {
			t.Fatal("http default port unexpectedly matched :443")
		}
		if _, err := statementPath("https://trino.example/v1/statement/queued/id/s/0", "https", "trino.example:80", "id", nextPath); err == nil {
			t.Fatal("https default port unexpectedly matched :80")
		}
		if _, err := statementPath("https://trino.example/v1/statement/queued/id/s/0", "http", "trino.example:443", "id", nextPath); err == nil {
			t.Fatal("https URL unexpectedly accepted on http scheme")
		}
		if _, err := statementPath("http://trino.example/v1/statement/queued/id/s/0", "https", "trino.example:80", "id", nextPath); err == nil {
			t.Fatal("http URL unexpectedly accepted on https scheme")
		}
	})
}
