package http_proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Use the real HTTP listener, Python executor and a controlled upstream.
// Only this test injects an interpreter path. Live workers always use the sibling binary.
func TestLoginLifecycle(t *testing.T) {
	pool := pythonPool(t)
	c := sample()
	d := &c.Hosts[0]
	d.Routes[2].Post = Script{Name: "save_login", Source: login + "    if data.get('reject'): raise ValueError('discard')\n", Mode: "oneshot", Body: true, SessionWrites: "ACCESS_TOKEN"}
	d.Routes[0].Uses = []Use{{"ACCESS_TOKEN", "header:Authorization", "Bearer [[kms:ACCESS_TOKEN]]"}}
	var hits atomic.Int32
	g, base := testGateway(t, c, transportFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		var body string
		status := 200
		switch r.URL.RawQuery {
		case "bad":
			body = `{"data":{"token":"do-not-commit","reject":true}}`
		case "denied":
			status = 403
			body = `{"data":{"token":"do-not-commit"}}`
		case "large":
			body = strings.Repeat("x", limit+1)
		case "ok":
			body = `{"data":{"token":"stored"}}`
		default:
			if r.Header.Get("Authorization") != "Bearer stored" {
				t.Error("invalid session state")
			}
			body = "accepted"
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Set-Cookie": {"private"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
	}))
	g.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	g.grants["a"] = &grant{ctx: ctx, cancel: cancel, pool: pool, domains: map[string]*scope{}}
	g.mu.Unlock()
	g.r.Sessions.Grant("b", "other-token")
	for _, step := range []string{"ok", "bad", "large", "denied"} {
		r := invoke(t, base, "POST", "/login?"+step, "orders.test", "test-token", "", nil)
		b := responseData(t, r)
		var msg message
		if json.Unmarshal([]byte(b), &msg) != nil || (msg.Code == 0) != (step == "ok") || strings.Contains(b, "token") || r.Header.Get("Set-Cookie") != "" {
			t.Fatal(step, b)
		}
		auth := map[string]string{"Authorization": "Bearer [[kms:ACCESS_TOKEN]]"}
		res := invoke(t, base, "GET", "/eu/orders/42", "orders.test", "test-token", "", auth)
		if responseData(t, res) != "accepted" {
			t.Fatal(step, "lost session")
		}
		other := invoke(t, base, "GET", "/eu/orders/42", "orders.test", "other-token", "", auth)
		if other.Header.Get("X-KMS-Error") != "41004" {
			t.Fatal("cross-grant read")
		}
		other.Body.Close()
	}
	if hits.Load() != 8 {
		t.Fatal("unexpected replay", hits.Load())
	}
	g.r.Revoke("a")
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.grants["a"] != nil || !pool.closed {
		t.Fatal("session not collected")
	}
}

func TestStreamingAndRevoke(t *testing.T) {
	ended := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(ended)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-KMS-Private", "upstream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()
	tr := upstream.Client().Transport
	g, base := testGateway(t, sample(), transportFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme = "http"
		req.URL.Host = upstream.Listener.Addr().String()
		return tr.RoundTrip(req)
	}))
	defer g.r.Revoke("a")
	res := invoke(t, base, "GET", "/us/orders/42", "orders.test", "test-token", "", nil)
	defer res.Body.Close()
	first, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || first != "data: first\n" || res.Header.Get("X-KMS-Private") != "" {
		t.Fatal("stream not delivered")
	}
	g.r.Revoke("a")
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not cancel stream")
	}
}

func TestFrameAndTemplateBounds(t *testing.T) {
	for _, frame := range []string{"", "\x00\x00\x00\x00", "\xff\xff\xff\xff", "\x00\x00\x00\x03{}"} {
		if readFrame(strings.NewReader(frame), new(rpc)) == nil {
			t.Fatal("invalid frame")
		}
	}
	var buf bytes.Buffer
	if sendFrame(&buf, strings.Repeat("x", 4*limit)) == nil || buf.Len() != 0 {
		t.Fatal("oversized frame sent")
	}
	lookup := func(name string) (string, bool) { return "x+y&z", name == "KEY" }
	renderer := render{uses: []Use{{"KEY", "form:a", ""}}, lookup: lookup}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	data, e := renderer.body(h, []byte("a=%5B%5Bkms%3AKEY%5D%5D&b=x%20y&b="))
	if e != nil || string(data) != "a=x%2By%26z&b=x%20y&b=" {
		t.Fatal(string(data), e)
	}
	for _, s := range []string{"a=[[kms:KEY]]&%61=value", "b=[[kms:KEY]]", "a=%zz"} {
		if _, e := renderer.body(h, []byte(s)); e == nil {
			t.Fatal("unapproved or ambiguous form")
		}
	}
	renderer.uses = []Use{{"KEY", "text", "data=[[kms:KEY]]"}}
	h.Set("Content-Type", "text/plain")
	if _, e := renderer.body(h, []byte("other=[[kms:KEY]]")); e == nil {
		t.Fatal("invalid format")
	}
	if b, e := renderer.body(h, []byte("data=[[kms:KEY]]")); e != nil || string(b) != "data=x+y&z" {
		t.Fatal(e)
	}
}

func TestStaleCommit(t *testing.T) {
	table, _ := compile(sample())
	m, _ := table.match("orders.test", "GET", "/eu/orders/42")
	sc := &scope{}
	for _, status := range []int{403, 200} {
		tx := sc.begin(context.Background(), m, nil)
		tx.active = func() bool { return false }
		tx.changes["KEY"] = value{Text: "discard"}
		e := tx.post(&response{Status: status})
		if (status == 200) != (e != nil) || len(sc.values) != 0 || status == 403 && len(tx.changes) != 0 {
			t.Fatal("stale commit")
		}
	}
}

func TestInterpreterIsolationBetweenPools(t *testing.T) {
	one, two := pythonPool(t), pythonPool(t)
	tab, _ := compile(sample())
	m, _ := tab.match("orders.test", "GET", "/us/orders/42")
	script := Script{Name: "counter", Mode: "pooled", RequestWrites: "VALUE", Source: `import math
def pre(ctx):
    math.counter = getattr(math, "counter", 0)+1
    ctx.env.set('VALUE',str(math.counter))
`}
	for _, step := range []struct {
		p    *pool
		want string
	}{{one, "1"}, {one, "2"}, {two, "1"}} {
		tx := (&scope{}).begin(context.Background(), m, nil)
		tx.executor = step.p
		if e := tx.execute(script, nil, false); e != nil || tx.local["VALUE"] != step.want {
			t.Fatal("interpreter state", e)
		}
	}
	// Code copied between a domain and a route must not share module state.
	tx := (&scope{}).begin(context.Background(), m, nil)
	tx.executor = one
	if e := tx.execute(script, nil, true); e != nil || tx.local["VALUE"] != "1" {
		t.Fatal("cross-binding process reuse", e)
	}
	// Never fall back to an external interpreter.
	if _, e := startPython(filepath.Join(t.TempDir(), "missing")); e == nil {
		t.Fatal("fallback interpreter")
	}
}
