package http_proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"
)

func sample() Config {
	const pattern = `^/(?P<region>[a-z]{2})/orders/(?P<id>[0-9]+)$`
	return Config{Hosts: []Domain{
		{ID: "orders", Input: "orders.test", Origin: "https://orders.example.com", Variables: []Variable{{"API_KEY", "dev/orders", "key"}},
			Routes: []Route{
				{ID: "details", Name: "订单详情", Method: "GET", Regex: true, Path: pattern, Output: "/v2/purchases/${id}", Response: "stream"},
				{ID: "confirm", Name: "确认订单", Method: "POST", Regex: true, Path: pattern, Output: "/v2/purchases/${2}/confirm", Response: "buffer",
					Uses: []Use{{"API_KEY", "header:Authorization", "Bearer [[kms:API_KEY]]"}, {"USER", "json:/items/0/id", ""}}},
				{ID: "login", Name: "登录", Method: "POST", Path: "/login", Output: "/oauth/token", Response: "local_ack"},
			}},
		{ID: "stock", Input: "inventory.test", Origin: "http://stock.example.com:8888", Routes: []Route{
			{ID: "stock-route", Name: "库存", Method: "GET", Regex: true, Path: pattern, Output: "/reservations/${region}/${id}", Response: "stream"},
		}},
	}}
}

func TestRoutes(t *testing.T) {
	c := sample()
	table, e := compile(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ host, method, path, want string }{
		{"ORDERS.TEST:80", "GET", "/xx/orders/008?tag=b&tag=a", "https://orders.example.com/v2/purchases/008?tag=b&tag=a"},
		{"orders.test", "POST", "/eu/orders/42", "https://orders.example.com/v2/purchases/42/confirm"},
		{"inventory.test", "GET", "/us/orders/42?x=%2F", "http://stock.example.com:8888/reservations/us/42?x=%2F"},
		{"orders.test", "GET", "/health/%41?b=%3D&b=1", "https://orders.example.com/health/%41?b=%3D&b=1"},
		{"orders.test", "POST", "/login", "https://orders.example.com/oauth/token"},
	} {
		m, e := table.match(tc.host, tc.method, tc.path)
		if e != nil || m.URL != tc.want {
			t.Fatal(tc, e, m)
		}
	}
	for _, s := range []string{"//host", "/a/%2f", "/a/..", "/%2E", "/x%5Cy", "/a%252Fb", "/%00", "/a#part", "/a?x=%gg", "/a?x=[[kms:AK]]", "https://other/"} {
		if _, e := table.match("orders.test", "GET", s); e == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"https://", "ftp://x.test", "https://a.test/path", "https://*.example", "https://${name}", "https://u:p@x", "http://169.254.169.254", "https://127.0.0.1"} {
		if _, e := parseOrigin(s); e == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"//host", "/a/..", "/a?b", "/${3}", "/${uid}", "/$1"} {
		c.Hosts[0].Routes[0].Output = s
		if _, e := compile(c); e == nil {
			t.Fatal(s)
		}
	}
	c = sample()
	c.Hosts[0].Routes = append(c.Hosts[0].Routes, Route{ID: "exact", Name: "精确", Method: "GET", Path: "/us/orders/42", Response: "stream"})
	t2, _ := compile(c)
	if m, e := t2.match("orders.test", "GET", "/us/orders/42"); e != nil || m.ID != "exact" || len(m.Candidates) != 2 {
		t.Fatal("precedence", m, e)
	}
}
func TestVariables(t *testing.T) {
	c := sample()
	c.Hosts[0].Routes[0].Uses = []Use{{"AK", "json:/ak", ""}}
	table, _ := compile(c)
	m, _ := table.match("orders.test", "GET", "/us/orders/42")
	s := &scope{}
	next := func() *transaction { return s.begin(context.Background(), m, map[string]string{"AK": "123"}) }
	a, b := next(), next()
	scr := Script{RequestWrites: "AK", SessionWrites: "AK"}
	newVal := "124"
	if e := a.write(scr, "AK", "request", &newVal, nil); e != nil {
		t.Fatal(e)
	}
	a.headers = http.Header{"Content-Type": {"application/json"}}
	a.original = []byte(`{"ak":"[[kms:AK]]"}`)
	raw, e := a.renderBody()
	if e != nil || string(raw) != `{"ak":"124"}` {
		t.Fatal(string(raw), e)
	}
	if e = a.write(scr, "AK", "session", &newVal, nil); e == nil {
		t.Fatal("mutated frozen dependency")
	}
	if v, _ := next().get("AK"); v != "123" {
		t.Fatal("request crossed sessions")
	}
	a.sent = true
	if e = a.write(scr, "AK", "session", &newVal, nil); e != nil {
		t.Fatal(e)
	}
	if e = a.commit(); e != nil {
		t.Fatal(e)
	}
	if v, _ := next().get("AK"); v != "124" {
		t.Fatal("session was not saved")
	}
	if e = b.write(scr, "AK", "session", nil, nil); e != nil || b.commit() == nil {
		t.Fatal("late write accepted")
	}
	tx := next()
	ttl := 1
	if tx.write(scr, "AK", "app", &newVal, nil) == nil || tx.write(scr, "AK", "request", &newVal, &ttl) == nil || tx.write(Script{}, "AK", "request", nil, nil) == nil {
		t.Fatal("invalid scope allowed")
	}
	if e = tx.write(scr, "AK", "session", nil, nil); e != nil {
		t.Fatal(e)
	}
	if v, _ := tx.get("AK"); v != "123" {
		t.Fatal("delete fallback")
	}
	tx.changes["AK"] = value{Text: "expired", Expires: time.Now().Add(-time.Second)}
	if v, _ := tx.get("AK"); v != "123" {
		t.Fatal("expired fallback")
	}
}
func TestTemplates(t *testing.T) {
	rr := render{uses: sample().Hosts[0].Routes[1].Uses, lookup: func(k string) (string, bool) { return "汉字\"\\\n[[kms:NEXT]]", true }}
	h := http.Header{"Content-Type": {"application/json"}}
	raw, e := rr.body(h, []byte(`{ "items":[{"id":"[[kms:USER]]","other":"[[[kms:USER]]]"}], "amount":1.20 }`))
	if e != nil || string(raw) != `{ "items":[{"id":"汉字\"\\\n[[kms:NEXT]]","other":"[[kms:USER]]"}], "amount":1.20 }` {
		t.Fatal(string(raw), e)
	}
	for _, body := range []string{`{"items":[{"id":"[[kms:USER]]","id":"123"}]}`, `{"note":"[[kms:USER]]"}`, `{"[[kms:USER]]":"x"}`, `{"items":[{"id":"[[kms:OTHER]]"}]}`, `{"n":"[[kms:"}`} {
		if _, e := rr.body(h, []byte(body)); e == nil {
			t.Fatal("invalid template accepted", body)
		}
	}
	for _, head := range []string{"Bearer raw", "Bearer [[kms:USER]]", "Bearer [[kms:API_KEY]]"} {
		if _, e := rr.headers(http.Header{"Authorization": {head}}); e == nil {
			t.Fatal("unsafe header accepted")
		}
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func testGateway(t *testing.T, c Config, up http.RoundTripper) (*gateway, string) {
	t.Helper()
	table, e := compile(c)
	if e != nil {
		t.Fatal(e)
	}
	r := core.New(core.Profile{Kind: "http", Name: "orders-dev", Access: "session"})
	g := &gateway{r: r, routes: table, app: map[string]map[string]string{"orders": {"API_KEY": "synthetic", "USER": "u"}}, grants: map[string]*grant{}, upstream: up}
	l, e := r.ListenExtra()
	if e != nil {
		t.Fatal(e)
	}
	r.Revoked = g.revoke
	r.Sessions.Grant("a", "test-token")
	g.serve(l)
	t.Cleanup(r.Close)
	return g, "http://" + l.Addr().String()
}
func invoke(t *testing.T, base, method, path, host, token, body string, headers map[string]string) *http.Response {
	t.Helper()
	r, e := http.NewRequest(method, base+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Host = host
	r.Header.Set("X-KMS-Session", token)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	res, e := (&http.Client{Timeout: 8 * time.Second}).Do(r)
	if e != nil {
		t.Fatal(e)
	}
	return res
}
func responseData(t *testing.T, r *http.Response) string {
	t.Helper()
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestBasicDebugMetadata(t *testing.T) {
	g, base := testGateway(t, sample(), transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("forwarded credential changed")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("private-response"))}, nil
	}))
	if _, err := g.r.Debug.Command("basic", "http"); err != nil {
		t.Fatal(err)
	}
	res := invoke(t, base, "POST", "/eu/orders/42?key=private-query", "orders.test", "test-token",
		`{"items":[{"id":"[[kms:USER]]"}],"memo":"private-body"}`,
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer [[kms:API_KEY]]"})
	if got := responseData(t, res); got != "private-response" {
		t.Fatal("response changed")
	}
	res = invoke(t, base, "GET", "/health", "orders.test", "invalid-token", "", nil)
	res.Body.Close()
	body, err := g.r.Debug.Command("read", "http")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"connection.open conn=1", "http.forward conn=1", "http.response conn=1 status=200", "http.error conn=2 code=41001"} {
		if !strings.Contains(string(body), want) {
			t.Error("missing event", want)
		}
	}
	for _, hidden := range []string{"invalid-token", "test-token", "synthetic", "API_KEY", "private-", "orders", "Authorization"} {
		if strings.Contains(string(body), hidden) {
			t.Error("debug log exposed a secret or request content")
		}
	}
}

func TestRealHTTP(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host != "orders.example.com" || r.Header.Get("X-KMS-Session") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-KMS-X") != "" {
			t.Error("headers", r.Header)
		}
		w.Header().Set("X-KMS-Session", "untrusted")
		if r.URL.Path == "/oauth/token" {
			w.Header().Set("Set-Cookie", "private")
			fmt.Fprint(w, "private")
			return
		}
		if r.URL.Path == "/v2/purchases/42/confirm" && r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("header not rendered")
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", r.RequestURI, b)
	}))
	defer server.Close()
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	g, base := testGateway(t, sample(), tr)
	for _, tc := range []struct {
		host, token string
		extra       map[string]string
	}{
		{"invalid.test", "test-token", nil}, {"orders.test", "wrong", nil}, {"orders.test", "test-token", map[string]string{"X-KMS-App": "wrong"}},
		{"orders.test", "test-token", map[string]string{"Authorization": "Bearer raw"}},
	} {
		res := invoke(t, base, "POST", "/eu/orders/42", tc.host, tc.token, "", tc.extra)
		var msg message
		if res.StatusCode != 200 || json.Unmarshal([]byte(responseData(t, res)), &msg) != nil || msg.Code == 0 || msg.Data != nil {
			t.Fatal("missing wrapped error")
		}
	}
	if hits.Load() != 0 {
		t.Fatal("rejected request reached upstream")
	}
	res := invoke(t, base, "POST", "/eu/orders/42?tag=b&tag=a", "orders.test", "test-token", `{"items":[{"id":"[[kms:USER]]"}]}`, map[string]string{"Authorization": "Bearer [[kms:API_KEY]]", "Forwarded": "x", "X-KMS-X": "x", "Content-Type": "application/json"})
	if b := responseData(t, res); b != `/v2/purchases/42/confirm?tag=b&tag=a {"items":[{"id":"u"}]}` || res.Header.Get("X-KMS-Session") != "" {
		t.Fatal(b)
	}
	res = invoke(t, base, "POST", "/login", "orders.test", "test-token", "", nil)
	if b := responseData(t, res); b != `{"code":0,"message":"success","data":null}` || res.Header.Get("Set-Cookie") != "" {
		t.Fatal(b)
	}
	res = invoke(t, base, "POST", "/health?x=%2F&x=b", "orders.test", "test-token", "[[kms:API_KEY]]", nil)
	if b := responseData(t, res); b != "/health?x=%2F&x=b [[kms:API_KEY]]" {
		t.Fatal(b)
	}
	g.r.Revoke("a")
	res = invoke(t, base, "GET", "/health", "orders.test", "test-token", "", nil)
	if res.Header.Get("X-KMS-Error") == "" || hits.Load() != 3 {
		t.Fatal("revoked grant")
	}
	res.Body.Close()
}

func TestSharedPort(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin socket peer identity")
	}
	// Use a private, short path below /tmp (Darwin sockaddr_un is limited).
	dir, e := os.MkdirTemp("/tmp", "kms-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	config := sample()
	config.Group = "shared"
	cfg, _ := json.Marshal(config)
	router := core.New(core.Profile{Kind: "http", Access: "session", Router: true})
	l, e := router.ListenExtra()
	if e != nil {
		t.Fatal(e)
	}
	if e = Start(router, l); e != nil {
		t.Fatal(e)
	}
	defer router.Close()
	for _, app := range []string{"a", "b"} {
		sock := filepath.Join(dir, app)
		r, e := core.Open(core.Profile{Kind: "http", Access: "session", Port: 18080, Name: app, Socket: sock, Relay: "private-" + app, HTTP: cfg, Bindings: map[string]string{"kms://dev/orders/key": "fixture"}}, Start)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		r.Sessions.Grant(app, "token-"+app)
		router.Sessions.Grant(app, "token-"+app)
		router.Register(core.Grant{ID: app, App: app, Secret: "token-" + app, Relay: "private-" + app, Socket: sock, WorkerPID: os.Getpid()})
	}
	base := "http://" + l.Addr().String()
	cross := invoke(t, base, "GET", "/health", "orders.test", "token-a", "", map[string]string{"X-KMS-App": "b"})
	if cross.Header.Get("X-KMS-Error") != "41001" {
		t.Fatal("cross-session request")
	}
	cross.Body.Close()
	router.Revoke("a")
	// A local unknown host reaches the second worker's route check without an external connection.
	res := invoke(t, base, "GET", "/health", "unknown.test", "token-b", "", map[string]string{"X-KMS-App": "b"})
	if b := responseData(t, res); res.Header.Get("X-KMS-Error") != "41002" {
		t.Fatal(b)
	}
}
func TestDialRestrictions(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "224.1.2.3", "0.0.0.0", "fe80::1"} {
		if allowedIP(net.ParseIP(ip)) {
			t.Fatal(ip)
		}
	}
	if _, e := dial(context.Background(), "tcp", "127.0.0.1:80"); e == nil {
		t.Fatal("loopback")
	}
}

func TestCaptureBeforeRenderAndAfterLogin(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		t.Run(mode, func(t *testing.T) {
			up := transportFunc(func(r *http.Request) (*http.Response, error) {
				header := http.Header{"X-Login": {"login-private"}}
				body := "login-private"
				if strings.HasSuffix(r.URL.Path, "/confirm") {
					b, _ := io.ReadAll(r.Body)
					if !strings.Contains(string(b), "rendered-private") {
						t.Error("template not rendered")
					}
					body = "echo rendered-private"
					header = http.Header{}
				} else if r.URL.RawQuery == "bad" {
					header.Set("Content-Encoding", "gzip")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Header: header}, nil
			})
			sc := &scope{values: map[string]value{"USER": {Text: "rendered-private"}}}
			base, recording := recordingGateway(t, mode, sample(), sc, newPool(), up)
			for _, path := range []string{"/login", "/login?bad", "/eu/orders/42"} {
				body := ""
				if path == "/eu/orders/42" {
					body = `{"items":[{"id":"[[kms:USER]]"}]}`
				}
				resp := invoke(t, base, "POST", path, "orders.test", "test-token", body, map[string]string{"Content-Type": "application/json"})
				b := responseData(t, resp)
				if (resp.Header.Get("X-KMS-Error") != "") != (path == "/login?bad") || (body != "" && b != "echo rendered-private") {
					t.Fatal(path, b)
				}
			}
			out := recording()
			if strings.Contains(out, "-private") || strings.Contains(out, "test-token") || !strings.Contains(out, "[[kms:USER]]") || !strings.Contains(out, "echo [redacted]") || strings.Count(out, "http.status") != 2 {
				t.Fatalf("capture %s", out)
			}
		})
	}
}

func recordingGateway(t *testing.T, mode string, config Config, sc *scope, executor *pool, up http.RoundTripper) (string, func() string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err = syscall.Stat(root, &st); err != nil {
		t.Fatal(err)
	}
	temp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := temp.Addr().(*net.TCPAddr).Port
	base := "http://" + temp.Addr().String()
	temp.Close()
	cfg := core.Profile{Kind: "http", Name: "capture", Access: "session", Port: port, Capture: &core.CaptureConfig{Root: root, Device: uint64(st.Dev), Inode: st.Ino, Mode: mode, Responses: true, MaxPayloadBytes: 1024, MaxBodyBytes: 512, FileMiB: 1, QuotaMiB: 2, Days: 7}}
	routes, err := compile(config)
	if err != nil {
		t.Fatal(err)
	}
	r, err := core.Open(cfg, func(r *core.Runtime, l net.Listener) error {
		g := &gateway{r: r, routes: routes, grants: map[string]*grant{}, upstream: up}
		ctx, cancel := context.WithCancel(context.Background())
		g.grants["a"] = &grant{ctx: ctx, cancel: cancel, pool: executor, domains: map[string]*scope{"orders": sc}}
		r.Revoked = g.revoke
		g.serve(l)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if !r.Grant(core.Grant{ID: "a", Secret: "test-token"}) {
		t.Fatal("grant")
	}

	return base, func() string {
		t.Helper()
		r.Close()
		files, _ := filepath.Glob(filepath.Join(root, "http", "capture", "*", "*.jsonl"))
		if len(files) != 1 {
			t.Fatal(files)
		}
		raw, err := os.ReadFile(files[0])
		out := string(raw)

		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func TestPostHistorySurvivesRollbackAndReplacement(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		for _, tc := range []struct {
			name        string
			status      int
			after, want string
		}{
			{"rollback", 401, "", "original-private"},
			{"replace", 200, "    ctx.env.set('ACCESS_TOKEN','next-private',scope='session')\n", "next-private"},
			{"delete", 200, "    ctx.env.unset('ACCESS_TOKEN',scope='session')\n", ""},
			{"budget", 200, "    for i in range(6): ctx.env.set('TEMP',str(i)+'x'*60000)\n", "first-private"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				cfg := sample()
				d := &cfg.Hosts[0]
				d.Routes[2].Response = "buffer"
				d.Routes[2].Post = Script{Name: "save_login", Source: login, Mode: "oneshot", Body: true, SessionWrites: "ACCESS_TOKEN"}
				if tc.after != "" {
					d.Post = Script{Name: "update_login", Source: "def post(ctx):\n" + tc.after, Mode: "oneshot", SessionWrites: "ACCESS_TOKEN", RequestWrites: "TEMP"}
				}
				const raw = `{"data":{"token":"first-private","detail":"visible"}}`
				sc := &scope{values: map[string]value{"ACCESS_TOKEN": {Text: "original-private"}}}
				base, recording := recordingGateway(t, mode, cfg, sc, pythonPool(t), transportFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(raw)), Header: http.Header{"X-Custom": {"first-private"}}, ContentLength: int64(len(raw))}, nil
				}))
				res := invoke(t, base, "POST", "/login", "orders.test", "test-token", "", nil)
				if b := responseData(t, res); b != raw || res.StatusCode != tc.status || res.Header.Get("X-Custom") != "first-private" {
					t.Fatalf("response changed %d %s", res.StatusCode, b)
				}
				out := recording()
				sc.mu.Lock()
				final := sc.values["ACCESS_TOKEN"]
				sc.mu.Unlock()
				if final.Text != tc.want || final.Deleted != (tc.name == "delete") {
					t.Fatal("unexpected committed state")
				}
				if strings.Contains(out, "-private") {
					t.Error("recorded a credential from Post")
				}
				if tc.name == "budget" {
					if !strings.Contains(out, `"omitted":true`) || strings.Contains(out, "visible") {
						t.Error("unsafe sample retained over budget")
					}
				} else if !strings.Contains(out, "visible") || !strings.Contains(out, "[redacted]") {
					t.Error("missing masked response")
				}
			})
		}
	}
}
