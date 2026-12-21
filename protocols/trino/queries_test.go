package trino

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryDuringDispatch(t *testing.T) {
	// Trino's queued endpoint derives its response from the current scheduler
	// state. A retry of the same queued page may already point to execution.
	const queued = "/v1/statement/queued/demo/slug/1"
	const running = "/v1/statement/executing/demo/exec/0"
	var attempt atomic.Int32
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		var path string
		switch r.RequestURI {
		case statement:
			path = queued
		case queued:
			path = running
			if attempt.Add(1) == 1 {
				path = "/v1/statement/queued/demo/other/2"
			}
		case running:
			fmt.Fprint(w, `{"id":"demo","data":[[7]]}`)
			return
		default:
			t.Errorf("wrong coordinator URI %q", r.RequestURI)
		}
		fmt.Fprintf(w, `{"id":"demo","nextUri":"https://%s%s"}`, r.Host, path)
	})
	h := basic("local", "local-pass")
	initial, _ := f.do(t, "POST", statement, h).links(t)
	next, _ := f.do(t, "GET", initial, h).links(t)
	retried, _ := f.do(t, "GET", initial, h).links(t)
	if retried != next {
		t.Fatal("retry forked the query")
	}
	if got := f.do(t, "GET", retried, h); !strings.Contains(got.body, "[[7]]") {
		t.Fatal("queued retry did not advance to execution")
	}
	f.do(t, "GET", initial, h).rejected(t)
	f.do(t, "GET", retried, h).rejected(t)
	if f.hits.Load() != 4 {
		t.Fatal("terminal links still reachable")
	}
}

func TestGrantCapacityAndExpiry(t *testing.T) {
	table := queryTable{active: make(map[string]*query)}
	for i := 0; i < maxQueries; i++ {
		if !table.reserve() {
			t.Fatal("premature overload")
		}
	}
	if table.reserve() {
		t.Fatal("too many outstanding requests")
	}
	table.release()
	path, ok := table.advance(t.Context(), "one", route{}, links{id: "demo", next: pagePath})
	if !ok || table.reserve() {
		t.Fatal("active query did not count towards capacity")
	}
	table.active[path].expires = time.Now().Add(-time.Minute)
	if _, ok := table.resolve("one", "GET", path); ok || !table.reserve() {
		t.Fatal("expired link still usable or taking capacity")
	}
}

func TestPageBytesAndDefaultHTTPSPort(t *testing.T) {
	const rows = ` [ [1234567890123456789012, 0.0200, {"nextUri": "literal"}] ] `
	raw := []byte(`{"next\u0055ri": "https://COORDINATOR.test` + pagePath + `?a=1&a=2","data":` + rows + `,"partialCancelUri":null,"id":"demo"}`)
	page, err := parsePage(raw, "https", "coordinator.test:443")
	if err != nil || page.links.next != pagePath+"?a=1&a=2" {
		t.Fatal("lost coordinator path or query", err)
	}
	var out bytes.Buffer
	page.write(&out, raw, "http://127.0.0.1:18082/test")
	if want := `{"next\u0055ri": "http://127.0.0.1:18082/test","data":` + rows + `,"partialCancelUri":null,"id":"demo"}`; out.String() != want {
		t.Fatalf("unrelated query result bytes changed: %s", out.String())
	}
}

func TestCoordinatorBackoff(t *testing.T) {
	f := startProxy(t, "PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Set-Cookie", "private")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, "internal coordinator response")
	})
	out := f.do(t, "POST", statement, basic("local", "local-pass"))
	if out.status != 429 || out.header.Get("Retry-After") != "30" || out.header.Get("Set-Cookie") != "" || out.body != "" || f.hits.Load() != 1 {
		t.Fatal("lost retry signal, replayed SQL or exposed upstream error")
	}
}
