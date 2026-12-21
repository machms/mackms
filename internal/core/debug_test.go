package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unicode/utf8"
)

func debugReply(t *testing.T, log *DebugLog, command, mode string) []string {
	t.Helper()
	body, err := log.Command(command, "trino")
	if err != nil || len(body) > 64<<10 {
		t.Fatalf("%s returned %d bytes, err %v", command, len(body), err)
	}
	var reply struct {
		Mode  string
		Lines []string
	}
	if json.Unmarshal(body, &reply) != nil || reply.Mode != mode || reply.Lines == nil {
		t.Fatalf("invalid debug reply to %s", command)
	}
	return reply.Lines
}

func TestDebugSessions(t *testing.T) {
	r := New(Profile{Kind: "trino"})
	log := &r.Debug
	off := log.Capture()
	off.Log("omitted")
	if off.Enabled() || len(debugReply(t, log, "read", "off")) != 0 {
		t.Fatal("logging enabled by default")
	}
	debugReply(t, log, "basic", "basic")
	basic := log.Capture()
	basic.Log("open", "count", 3)
	basic.LogDetail("omitted")
	basic.Log("error", "cause", errors.New("sensitive transport error"))
	basic.Log("forged\nline")
	off.Log("omitted")
	if lines := debugReply(t, log, "read", "basic"); len(lines) != 1 || !strings.Contains(lines[0], "open count=3") {
		t.Fatal("unexpected events", lines)
	}
	debugReply(t, log, "detail", "detail")
	first := log.Capture()
	if basic.Enabled() || !first.Detail() {
		t.Fatal("stale or missing capture")
	}
	first.LogDetail("query", "sql", "中文\r\nforged\x1b")
	if lines := debugReply(t, log, "read", "detail"); len(lines) != 1 || !strings.HasSuffix(lines[0], `query sql="中文\r\nforged\x1b"`) {
		t.Fatal("unsafe content", lines)
	}
	for _, command := range []string{"clear", "basic", "off"} {
		active := log.Capture()
		active.LogDetail("sensitive")
		mode := command
		if command == "clear" {
			mode = "detail"
		}
		if len(debugReply(t, log, command, mode)) != 0 || active.Detail() {
			t.Fatal("sensitive entries survived", command)
		}
		debugReply(t, log, "detail", "detail")
		active.LogDetail("late")
		if len(debugReply(t, log, "read", "detail")) != 0 {
			t.Fatal("previous request leaked into new capture")
		}
	}
	log.Log("last")
	r.Close()
	if len(debugReply(t, log, "read", "off")) != 0 {
		t.Fatal("closed runtime retained debug data")
	}
}

func TestDebugRingBounds(t *testing.T) {
	var log DebugLog
	debugReply(t, &log, "detail", "detail")
	for i := range 300 {
		log.Log("event", "sequence", i)
	}
	lines := debugReply(t, &log, "read", "detail")
	if len(lines) != 256 || !strings.HasSuffix(lines[0], "sequence=44") || !strings.HasSuffix(lines[255], "sequence=299") {
		t.Fatal("ring order")
	}
	for _, input := range []string{"<", "&", "\x00", "中文"} {
		long := strings.Repeat(input, lineLimit*2)
		for i := range 16 {
			log.Log("large", "sequence", i, "value", long)
		}
		lines = debugReply(t, &log, "read", "detail")
		if len(lines) < 1 || len(lines) >= 16 || !strings.Contains(lines[len(lines)-1], "sequence=15") {
			t.Fatal("wrong eviction order")
		}
		for _, line := range lines {
			if len(line) > lineLimit || !strings.HasSuffix(line, "…") || !utf8.ValidString(line) {
				t.Fatal("bad truncation")
			}
		}
	}
}

func TestTransportErrorsHideDetails(t *testing.T) {
	var log DebugLog
	debugReply(t, &log, "basic", "basic")
	certErr := &tls.CertificateVerificationError{Err: errors.New("secret")}
	log.Capture().TransportError("network.error", certErr)
	lines := debugReply(t, &log, "basic", "basic")
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " reason=\"tls_certificate\" cause=\"invalid\"") ||
		strings.Contains(lines[0]+TLSFailureMessage(certErr), "secret") {
		t.Fatal("certificate failure leaked details")
	}
	debugReply(t, &log, "clear", "basic")
	for _, test := range []struct {
		err    error
		reason string
	}{
		{&net.DNSError{Name: "secret.test"}, "dns"},
		{tls.RecordHeaderError{Msg: "secret"}, "tls_record"},
		{context.DeadlineExceeded, "timeout"},
		{context.Canceled, "canceled"},
		{syscall.ECONNREFUSED, "connection_refused"},
		{syscall.ECONNRESET, "connection_reset"},
		{errors.New("unknown secret"), "other"},
	} {
		log.Capture().TransportError("network.error", &net.OpError{Op: "secret", Err: test.err})
		lines := debugReply(t, &log, "read", "basic")
		if len(lines) != 1 || !strings.HasSuffix(lines[0], ` reason="`+test.reason+`"`) || strings.Contains(lines[0], "secret") {
			t.Error("bad reason or leaked error", test.reason)
		}
		debugReply(t, &log, "clear", "basic")
	}
}

func TestConcurrentDebugControl(t *testing.T) {
	var log DebugLog
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for range 400 {
				trace := log.Capture()
				trace.Log("event", "worker", i)
				trace.LogDetail("query")
			}
		})
	}
	for range 10 {
		debugReply(t, &log, "detail", "detail")
		debugReply(t, &log, "read", "detail")
		debugReply(t, &log, "clear", "detail")
		debugReply(t, &log, "off", "off")
	}
	wg.Wait()
	if len(debugReply(t, &log, "read", "off")) != 0 {
		t.Fatal("a concurrent event survived")
	}
}

func TestInterceptorBinding(t *testing.T) {
	cfg := config(t)
	cfg.Interceptor, cfg.InterceptorSHA256 = "example.py", "digest"
	start := func(*Runtime, net.Listener) error { t.Fatal("invalid binding dispatched"); return nil }
	if _, err := Open(cfg, start); err == nil {
		t.Fatal("other protocol accepted an interceptor")
	}
	cfg.Kind = "trino"
	cfg.Values["auth"], cfg.Values["username"] = "PASSWORD", "analyst"
	r, err := Open(cfg, func(*Runtime, net.Listener) error { return nil })
	if err != nil {
		t.Fatal("paired configuration did not reach the module", err)
	}
	r.Close()
	for _, pair := range [][2]string{{"example.py", ""}, {"", "digest"}} {
		cfg.Interceptor, cfg.InterceptorSHA256 = pair[0], pair[1]
		if _, err := Open(cfg, start); err == nil {
			t.Fatal("unpaired interceptor accepted")
		}
	}
}
