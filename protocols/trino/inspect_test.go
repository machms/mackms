package trino

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/machms/mackms/internal/core"
)

func (f *fixture) submit(t *testing.T, sql string, h http.Header) reply {
	t.Helper()
	req := f.request(t, "POST", statement, h)
	req.Body = io.NopCloser(strings.NewReader(sql))
	req.ContentLength = -1
	res, err := localClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{res.StatusCode, res.Header, string(data)}
}

func (f *fixture) debug(t *testing.T, mode string) string {
	t.Helper()
	b, err := f.r.Debug.Command(mode, "trino")
	var log struct{ Lines []string }
	if err != nil || json.Unmarshal(b, &log) != nil {
		t.Fatal("invalid debug snapshot", err)
	}
	return strings.Join(log.Lines, "\n")
}

func TestPolicyBeforeSubmission(t *testing.T) {
	const allowed = "/* raw SQL */ WITH x AS (SELECT * FROM orders) SELECT * FROM x"
	var checks atomic.Int32
	policy := func(ctx context.Context, input any) (bool, error) {
		checks.Add(1)
		info := input.(statementInfo)
		if info.SQL == "select 2" {
			return true, errors.New("internal policy error")
		}
		return info.Operation == "select" && slices.Equal(info.Tables, []string{"ice.sales.orders"}), nil
	}
	f := startProxyWithPolicy(t, "PASSWORD", true, policy, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != allowed || r.Header.Get("X-Trino-Catalog") != "ice" || r.Header.Get("X-Trino-Schema") != "sales" {
				t.Error("inspected SQL or defaults differed from upstream")
			}
			fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, pagePath)
		} else {
			fmt.Fprint(w, `{"id":"demo","data":[[1]]}`)
		}
	})
	f.debug(t, "basic")
	h := basic("local", "local-pass")
	h.Set("X-Trino-Catalog", "ice")
	f.submit(t, allowed, basic("local", "bad")).rejected(t)
	for _, sql := range []string{"select * from t; delete from t", "EXECUTE IMMEDIATE 'select 1'", "SELECT 1 FROM", strings.Repeat(" ", maxSQL) + "select 1"} {
		f.submit(t, sql, h).rejected(t)
	}
	for _, k := range []string{"X-Trino-Catalog", "X-Trino-Schema", "X-Trino-Prepared-Statement"} {
		headers := h.Clone()
		headers.Add(k, "one")
		headers.Add(k, "two")
		f.submit(t, allowed, headers).rejected(t)
	}
	if checks.Load() != 0 {
		t.Fatal("unknown SQL or failed authentication was sent to plugin")
	}
	for _, sql := range []string{"select * from private.orders", "select * from orders join other on true", "delete from orders", "select 2"} {
		r := f.submit(t, sql, h)
		r.rejected(t)
		want := "42008"
		if sql == "select 2" {
			want = "42009"
		}
		if r.header.Get("X-KMS-Error") != want || strings.Contains(r.body, "internal policy error") {
			t.Fatal(r)
		}
	}
	if f.hits.Load() != 0 {
		t.Fatal("blocked SQL forwarded")
	}
	next, _ := f.submit(t, allowed, h).links(t)
	if resp := f.do(t, "GET", next, h); !strings.Contains(resp.body, "[[1]]") || checks.Load() != 5 || f.hits.Load() != 2 {
		t.Fatalf("pagination ran policy or changed output: %v checks=%d", resp, checks.Load())
	}
	log := f.debug(t, "read")
	if !strings.Contains(log, "trino.policy_failed") || !strings.Contains(log, "allow=false") || strings.Contains(log, "orders") {
		t.Fatal(log)
	}
}

func TestDebugLevelsAndPayload(t *testing.T) {
	sql := "SELECT '中文', 'upstream-secret', 'local-pass', '" + strings.Repeat("x", maxSQL) + "tail'"
	rows := `[["visible row","upstream-secret","local-pass","x` + strings.Repeat("x", 600) + `tail"]]`
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != sql {
				t.Error("diagnostics changed the request")
			}
			fmt.Fprintf(w, `{"id":"demo","data":%s,"infoUri":"private","nextUri":"https://%s%s"}`, rows, r.Host, pagePath)
		} else {
			fmt.Fprint(w, `{"id":"demo","error":{"message":"bad column","failureInfo":{"trace":"private"}}}`)
		}
	})
	h := basic("local", "local-pass")
	run := func() {
		r := f.submit(t, sql, h)
		var page struct{ NextURI string }
		if json.Unmarshal([]byte(r.body), &page) != nil || !strings.Contains(r.body, rows) {
			t.Error("diagnostics changed the response")
		}
		f.do(t, "GET", page.NextURI, h)
	}
	run()
	if log := f.debug(t, "read"); log != "" {
		t.Fatal("debug is on by default", log)
	}
	f.debug(t, "basic")
	run()
	log := f.debug(t, "read")
	if !strings.Contains(log, "trino.page") || !strings.Contains(log, "bytes=") || !strings.Contains(log, "duration=") ||
		strings.Contains(log, "bad column") || strings.Contains(log, "visible row") || strings.Contains(log, "SELECT") {
		t.Fatal(log)
	}
	f.debug(t, "detail")
	run()
	log = f.debug(t, "read")
	for _, want := range []string{"SELECT '中文'", "visible row", "bad column", "truncated=true", "[redacted]"} {
		if !strings.Contains(log, want) {
			t.Fatalf("missing %q in %.100s", want, log)
		}
	}
	for _, hidden := range []string{"private", "upstream-slug", "tail", "local-pass", "upstream-secret", h.Get("Authorization")} {
		if strings.Contains(log, hidden) {
			t.Fatalf("unexpected %q in diagnostics", hidden)
		}
	}
	if f.debug(t, "off") != "" {
		t.Error("switching off retained sensitive logs")
	}
}

func TestDebugCredentialBoundary(t *testing.T) {
	const secret = "secret-crosses-boundary"
	const local = "special-quote-\"user"
	sql := strings.Repeat("x", sqlPreview-7) + secret
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":"demo","data":[[%q,%q]]}`, local, r.Header.Get("Authorization"))
	})
	if !f.r.Grant(core.Grant{ID: "boundary", Username: "edge", Secret: secret}) ||
		!f.r.Grant(core.Grant{ID: "special", Username: "quoted", Secret: local}) {
		t.Fatal("grant")
	}
	f.debug(t, "detail")
	f.submit(t, "select 1", basic("quoted", local))
	log := f.debug(t, "read")
	if strings.Contains(log, "special-quote") || strings.Contains(log, basic("analyst", "upstream-secret").Get("Authorization")) || !strings.Contains(log, "[redacted]") {
		t.Fatal("unmasked credential echo")
	}
	f.debug(t, "clear")
	f.submit(t, sql, basic("edge", secret))
	if log := f.debug(t, "read"); strings.Contains(log, "secret-") || !strings.Contains(log, "truncated=true") {
		t.Fatal("credential crossing preview limit leaked")
	}
}
