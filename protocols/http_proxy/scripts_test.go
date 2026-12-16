package http_proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pythonPool(t *testing.T) *pool {
	t.Helper()
	path, err := filepath.Abs("../../build/test-python/Helpers/kms-python")
	if err != nil {
		t.Fatal(err)
	}
	if _, e := os.Stat(path); e != nil {
		t.Skip("make test builds the isolated interpreter")
	}
	p := newPool()
	p.path = path
	t.Cleanup(p.close)
	return p
}

func idleProcesses(p *pool) []*process {
	interpreters.Lock()
	defer interpreters.Unlock()
	var idle []*process
	for _, entry := range interpreters.idle {
		if entry.owner == p {
			idle = append(idle, entry.proc)
		}
	}
	return idle
}

const sign = `import hashlib,hmac
def pre(ctx):
    clock = ctx.http.get("clock", timeout_ms=1000)
    clock.raise_for_status()
    ts = str(clock.json()["unix"])
    ctx.env.set("TS", ts)
    body = ctx.request.render_body()
    key = ctx.env.require("API_KEY").encode()
    message = ctx.request.path_query.encode()+b"\n"+ts.encode()+b"\n"+body
    ctx.env.set("SIGN", hmac.new(key, message, hashlib.sha256).hexdigest())
`
const login = `def post(ctx):
    data = ctx.response.json()["data"]
    ctx.env.set("ACCESS_TOKEN",data["token"],scope="session",ttl=30)
`

func TestPython(t *testing.T) {
	p := pythonPool(t)
	c := sample()
	c.Hosts[0].Helpers = []Helper{{"clock", "GET", "https://clock.example.com/time"}}
	r := &c.Hosts[0].Routes[1]
	r.Pre = Script{Name: "sign", Source: sign, Mode: "pooled", Read: "API_KEY, USER", RequestWrites: "TS SIGN", Body: true, Helpers: "clock"}
	r.Uses = append(r.Uses, Use{"SIGN", "header:X-Signature", ""}, Use{"TS", "header:X-Time", ""}, Use{"ACCESS_TOKEN", "header:X-Token", ""})
	c.Hosts[0].Routes[2].Post = Script{Name: "login", Source: login, Mode: "oneshot", Body: true, SessionWrites: "ACCESS_TOKEN"}
	table, e := compile(c)
	if e != nil {
		t.Fatal(e)
	}
	m, _ := table.match("orders.test", "POST", "/login")
	s := &scope{}
	tx := s.begin(context.Background(), m, nil)
	tx.executor = p
	if e := p.check(r.Pre, "pre"); e != nil {
		t.Fatal(e)
	}
	if e := p.check(r.Pre, "post"); e == nil {
		t.Fatal("missing post")
	}
	if e := tx.post(&response{200, nil, []byte(`{"data":{"token":"fake-token"}}`)}); e != nil {
		t.Fatal(e)
	}
	m, _ = table.match("orders.test", "POST", "/eu/orders/42?tag=b&tag=a")
	for i := 0; i < 2; i++ {
		tx = s.begin(context.Background(), m, map[string]string{"API_KEY": "sample", "USER": "101"})
		tx.executor = p
		tx.method = "POST"
		tx.original = []byte(`{"items":[{"id":"[[kms:USER]]"}]}`)
		tx.headers = http.Header{"Content-Type": {"application/json"}, "X-Signature": {"[[kms:SIGN]]"}, "X-Time": {"[[kms:TS]]"}, "X-Token": {"[[kms:ACCESS_TOKEN]]"}}
		tx.mock = map[string]string{"clock": `{"unix":123}`}
		h, b, e := tx.pre()
		if e != nil {
			t.Fatal(e)
		}
		mac := hmac.New(sha256.New, []byte("sample"))
		mac.Write([]byte("/v2/purchases/42/confirm?tag=b&tag=a\n123\n"))
		mac.Write(b)
		if hex.EncodeToString(mac.Sum(nil)) != h.Get("X-Signature") || h.Get("X-Token") != "fake-token" || h.Get("X-Time") != "123" {
			t.Fatal("signature or session")
		}
	}
	if len(idleProcesses(p)) != 1 {
		t.Fatal("missing pool")
	}
	for _, proc := range idleProcesses(p) {
		if proc.used != 2 {
			t.Fatal("did not reuse")
		}
	}
}
func TestPythonRestrictions(t *testing.T) {
	p := pythonPool(t)
	table, _ := compile(sample())
	m, _ := table.match("orders.test", "POST", "/login")
	temp := filepath.Join(t.TempDir(), "forbidden")
	for _, src := range []string{`open("/etc/hosts","rb").read()`, `open("` + temp + `","x")`, `__import__("socket").socket()`, `__import__("os").system("true")`, `ctx.env.require("K")`, `ctx.env.set("X","x",scope="session")`, `ctx.http.get("other")`, `raise ValueError("do-not-echo")`, `while True: pass`} {
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		tx := (&scope{}).begin(ctx, m, map[string]string{"K": "do-not-echo"})
		tx.executor = p
		e := tx.execute(Script{Name: "test", Source: "def pre(ctx):\n    " + src, Mode: "pooled"}, nil, false)
		cancel()
		if e == nil || strings.Contains(e.Error(), "do-not-echo") || len(idleProcesses(p)) != 0 {
			t.Fatalf("unsafe operation %s: %v", src, e)
		}
	}
}

func TestInterpreterCapacity(t *testing.T) {
	table, err := compile(sample())
	if err != nil {
		t.Fatal(err)
	}
	m, err := table.match("orders.test", "POST", "/login")
	if err != nil {
		t.Fatal(err)
	}
	run := func(p *pool, name, mode string) {
		tx := (&scope{}).begin(context.Background(), m, nil)
		tx.executor = p
		if err := tx.execute(Script{Name: name, Mode: mode, Source: "def pre(ctx): pass"}, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	pools := []*pool{pythonPool(t), pythonPool(t), pythonPool(t)}
	for _, p := range pools {
		for _, name := range []string{"first", "second", "third", "fourth"} {
			run(p, name, "pooled")
		}
	}
	if len(slots) != cap(slots) {
		t.Fatalf("expected full pool, have %d", len(slots))
	}
	first := idleProcesses(pools[0])[0]
	run(pythonPool(t), "isolated", "oneshot")
	remaining := idleProcesses(pools[0])
	if len(remaining) != 3 || remaining[0] == first || len(slots) != cap(slots)-1 {
		t.Fatal("missing eviction or leaked slot")
	}
	for _, p := range pools {
		p.close()
		if _, err := p.borrow([32]byte{}); err != errDenied {
			t.Fatal("closed pool accepted work")
		}
	}
	if len(slots) != 0 {
		t.Fatal("worker slot leak")
	}
}

func TestIdleExpiryAfterReuse(t *testing.T) {
	p := pythonPool(t)
	s := Script{Name: "example", Source: "def pre(ctx): pass"}
	if err := p.check(s, "pre"); err != nil {
		t.Fatal(err)
	}
	interpreters.Lock()
	old := interpreters.idle[0]
	interpreters.Unlock()
	if err := p.check(s, "pre"); err != nil {
		t.Fatal(err)
	}
	old.expire()
	if idle := idleProcesses(p); len(idle) != 1 || idle[0] != old.proc {
		t.Fatal("stale timer retired a new lease")
	}
	if err := p.check(s, "post"); err == nil || strings.Contains(err.Error(), "第 0 行") || len(idleProcesses(p)) != 0 {
		t.Fatalf("failed check must discard interpreter without fake line: %v", err)
	}
}

func TestRPCLimit(t *testing.T) {
	p := pythonPool(t)
	table, _ := compile(sample())
	m, _ := table.match("orders.test", "POST", "/login")
	for _, count := range []string{"127", "128"} {
		tx := (&scope{}).begin(context.Background(), m, nil)
		tx.executor = p
		s := Script{Name: "read", Mode: "oneshot", Read: "KEY", Source: "def pre(ctx):\n    for _ in range(" + count + "): ctx.env.get('KEY')"}
		err := tx.execute(s, nil, false)
		if count == "127" && err != nil || count == "128" && (err == nil || !strings.Contains(err.Error(), "RPC")) {
			t.Fatal(count, err)
		}
	}
}

// Mark one real reply for retirement without burning the worker's CPU budget.
type retireReply struct {
	io.ReadCloser
	reply *bytes.Buffer
}

func (r *retireReply) Read(dst []byte) (int, error) {
	if r.reply == nil {
		var msg map[string]any
		if err := readFrame(r.ReadCloser, &msg); err != nil {
			return 0, err
		}
		msg["retire"] = true
		r.reply = new(bytes.Buffer)
		if err := sendFrame(r.reply, msg); err != nil {
			return 0, err
		}
	}
	return r.reply.Read(dst)
}

func TestRetireAfterSuccessfulScript(t *testing.T) {
	p := pythonPool(t)
	table, _ := compile(sample())
	m, _ := table.match("orders.test", "POST", "/login")
	s := Script{Name: "noop", Mode: "pooled", Source: "def pre(ctx): pass"}
	run := func() {
		t.Helper()
		tx := (&scope{}).begin(context.Background(), m, nil)
		tx.executor = p
		if err := tx.execute(s, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	run()
	interpreters.Lock()
	old := interpreters.idle[0].proc
	old.out = &retireReply{ReadCloser: old.out}
	interpreters.Unlock()
	run()
	if len(idleProcesses(p)) != 0 || old.cmd.ProcessState == nil {
		t.Fatal("retiring process was kept alive")
	}
	run()
	if idle := idleProcesses(p); len(idle) != 1 || idle[0] == old {
		t.Fatal("fresh interpreter was not started")
	}
}
