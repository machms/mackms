package http_proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Matched, Header-only routes must work with streams too. Neither a MIME
// substring nor leftover checkboxes on empty scripts enable body rendering.
func TestOpaqueBodyGatewayAndPreview(t *testing.T) {
	c := sample()
	d := &c.Hosts[0]
	d.Pre.Body, d.Post.Body = true, true
	rule := &d.Routes[1]
	rule.Uses = rule.Uses[:1]
	rule.Response = "stream"
	_, base := testGateway(t, c, transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("header template lost")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: r.Body}, nil
	}))
	for _, tc := range []struct{ typ, body string }{
		{"application/x-ndjson", "{}\n"},
		{"application/json", "{}" + strings.Repeat(" ", limit)},
		{"text/plain", "[[kms:USER]]"},
		{"", "raw"},
	} {
		const path = "/eu/orders/42"
		const template = "Bearer [[kms:API_KEY]]"
		headers := map[string]string{"Content-Type": tc.typ, "Authorization": template}
		res := invoke(t, base, "POST", path, "orders.test", "test-token", tc.body, headers)
		if got := responseData(t, res); got != tc.body {
			t.Fatal(tc.typ, "opaque body changed", len(got))
		}
		q := previewInput{Action: "pre", Host: "orders.test", Method: "POST", Path: path, Config: c, Variables: "API_KEY=synthetic", Headers: "Authorization: " + template + "\nContent-Type: " + tc.typ, Body: tc.body}
		var out report
		if err := out.preview(q); err != nil || !strings.HasSuffix(out.Output, tc.body) || !strings.Contains(out.Output, "Authorization: Bearer synthetic") {
			t.Fatal(tc.typ, "preview mismatch", err)
		}
	}
}

func TestPreviewBodyPolicy(t *testing.T) {
	q := previewInput{Action: "pre", Host: "orders.test", Method: "POST", Path: "/eu/orders/42", Config: sample(), Variables: "USER=sample\r\nOTHER=x", Headers: "Content-Type: application/json\nContent-Encoding: Identity", Body: `{"items":[{"id":"[[kms:USER]]"}]}`}
	var out report
	if err := out.preview(q); err != nil || !strings.HasSuffix(out.Output, `{"items":[{"id":"sample"}]}`) {
		t.Fatal("CRLF or identity", err, out.Output)
	}
	for _, extra := range []string{"Content-Type: application/json", "Content-Encoding: identity", "Connection: Upgrade", "Upgrade: websocket"} {
		bad := q
		bad.Headers += "\n" + extra
		if err := out.preview(bad); err == nil {
			t.Fatal("invalid preview header accepted", extra)
		}
	}
	for _, body := range []string{`{"private":"[[kms:USER]]"}`, `{"items":[{"id":"[[kms:OTHER]]"}]}`, strings.Repeat(" ", limit+1)} {
		bad := q
		bad.Body = body
		if err := out.preview(bad); err == nil {
			t.Fatal("unauthorized or oversized template accepted")
		}
	}
	q.Action = "post"
	q.Status = 200
	if err := out.preview(q); err != nil {
		t.Fatal(err)
	}
	q.Headers = "Content-Encoding: gzip"
	if err := out.preview(q); err == nil {
		t.Fatal("compressed buffered response")
	}
}

func TestValidateCompleteFormats(t *testing.T) {
	format := "[[kms:A]] [[kms:B]] [[[kms:C]]]"
	if err := validateUses([]Use{{"A", "header:X-Auth", format}, {"B", "header:x-auth", format}}); err != nil {
		t.Fatal(err)
	}
	for _, uses := range [][]Use{
		{{"KEY", "text", "[[[kms:KEY]]]"}},
		{{"KEY", "text", "[[kms:KEY]] [[kms:OTHER"}},
		{{"KEY", "text", "[[kms:KEY]] [[kms:OTHER]]"}},
		{{"KEY", "header:X-Token", "[[kms:KEY]]\n"}},
		{{"A", "header:X-Auth", format}, {"B", "header:x-auth", "[[kms:B]]"}},
	} {
		if validateUses(uses) == nil {
			t.Fatal("incomplete or inconsistent format accepted", uses)
		}
	}
}

func TestHelperValidation(t *testing.T) {
	for _, origin := range []string{"http://0.8.0.1", "https://[::1234]", "https://2130706433", "https://0x7f000001", "https://example.test:0443"} {
		if _, err := parseOrigin(origin); err == nil {
			t.Fatal("ambiguous or restricted origin", origin)
		}
	}
	c := sample()
	h := Helper{Name: "clock", Method: "GET", URL: "https://clock.example.com/time"}
	for _, suffix := range []string{"?", "#"} {
		bad := h
		bad.URL += suffix
		c.Hosts[0].Helpers = []Helper{bad}
		if _, err := compile(c); err == nil {
			t.Fatal("ambiguous helper endpoint", suffix)
		}
	}
	c.Hosts[0].Helpers = []Helper{h}
	tab, err := compile(c)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := tab.match("orders.test", "POST", "/login")
	tx := (&scope{}).begin(context.Background(), m, nil)
	tx.mock = map[string]string{"clock": "mock"}
	q := rpc{Name: "clock", Method: "GET", Timeout: 500, Headers: map[string]string{"X-Value": "example\x00"}}
	s := Script{Helpers: "clock"}
	if _, err := tx.helper(tx.ctx, s, q); err == nil {
		t.Fatal("control byte accepted")
	}
	q.Headers["X-Value"] = "example"
	if res, err := tx.helper(tx.ctx, s, q); err != nil || string(res.Body) != "mock" {
		t.Fatal("mock helper failed", err)
	}
}

type unreadBody struct{ t *testing.T }

func (r unreadBody) Read([]byte) (int, error) { r.t.Error("encoded body read"); return 0, io.EOF }
func (r unreadBody) Close() error             { return nil }

func TestRejectEncodingBeforeReading(t *testing.T) {
	_, base := testGateway(t, sample(), transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: unreadBody{t}}, nil
	}))
	res := invoke(t, base, "POST", "/login", "orders.test", "test-token", "", nil)
	defer res.Body.Close()
	if res.Header.Get("X-KMS-Error") != "41005" {
		t.Fatal("unexpected error", res.Header)
	}
}
