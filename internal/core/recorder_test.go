package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func captureFixture(t *testing.T, kind, mode string) (*Runtime, *Flow, string) {
	t.Helper()
	path, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	cfg := &CaptureConfig{Root: path, Device: uint64(st.Dev), Inode: st.Ino, Mode: mode, Responses: true, MaxPayloadBytes: 1024, MaxBodyBytes: 512, Days: 7, FileMiB: 1, QuotaMiB: 2, Compress: true}
	p := Profile{Kind: kind, Name: "test/app", Access: "session", Capture: cfg, Values: map[string]string{"password": "upstream-only", "sk": "secret-sk", "token": "sts-token"}}
	r := New(p)
	r.recorder, e = newRecorder(p)
	if e != nil {
		t.Fatal(e)
	}
	c, peer := net.Pipe()
	t.Cleanup(func() { r.Close(); peer.Close() })
	if !r.Sessions.Track(c) || !r.Grant(Grant{ID: "grant", Secret: "session-secret"}) || !r.Sessions.Authorize(c, "grant", "session-secret") {
		t.Fatal("session")
	}
	return r, r.Flow(c), filepath.Join(path, kind, "test%2Fapp", time.Now().Format(time.DateOnly))
}
func recorded(t *testing.T, path, glob string) []byte {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(path, glob))
	if len(names) != 1 {
		t.Fatalf("%s: %v", glob, names)
	}
	info, err := os.Stat(names[0])
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe file")
	}
	dir, err := os.Stat(path)
	if err != nil || dir.Mode().Perm() != 0700 {
		t.Fatal("unsafe directory")
	}
	data, e := os.ReadFile(names[0])
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if !json.Valid(line) {
			t.Fatal("invalid record")
		}
	}
	return data
}

func TestRecorderRedactionAndBinary(t *testing.T) {
	r, f, dir := captureFixture(t, "redis", "async")
	data := "upstream-only session-secret secret-sk sts-token " + base64.StdEncoding.EncodeToString([]byte("session-secret"))
	if f.OnOperation("redis.command", Fields{"args": []any{data, "\xff\x00", strings.Repeat("中文", 1000)}}) != nil {
		t.Fatal("record")
	}
	r.Close()
	text := string(recorded(t, dir, "*.jsonl"))
	for _, secret := range strings.Fields(data) {
		if strings.Contains(text, secret) {
			t.Fatal("credential escaped")
		}
	}
	if !strings.Contains(text, "base64") || !strings.Contains(text, "truncated") || !utf8.ValidString(text) {
		t.Fatal("bad encoding")
	}
}
func TestRecordingPathIdentityAndFailureModes(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		r, f, _ := captureFixture(t, "http", mode)
		root := f.Config().Root
		if e := os.Rename(root, root+".moved"); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(root + ".moved") })
		if e := os.Mkdir(root, 0700); e != nil {
			t.Fatal(e)
		}
		err := f.OnOperation("test", nil)
		if (err != nil) != (mode == "sync") {
			t.Error("wrong failure policy")
		}
		r.Close()
		if r.Drops() == 0 {
			t.Error("drop was not reported")
		}
		if entries, _ := os.ReadDir(root); len(entries) != 0 {
			t.Error("wrote to replacement")
		}
	}
	r, f, dir := captureFixture(t, "mysql", "sync")
	if e := os.Symlink(t.TempDir(), dir); e != nil {
		t.Fatal(e)
	}
	if f.OnOperation("QUERY", nil) == nil {
		t.Fatal("followed symlink")
	}
	r.Close()
}
func TestCaptureHTTPBoundedAndCompressed(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		r, f, dir := captureFixture(t, "http", mode)
		var compressed bytes.Buffer
		z := gzip.NewWriter(&compressed)
		io.WriteString(z, "hello upstream-only "+strings.Repeat("a", 1<<20))
		z.Close()
		res := &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(compressed.Bytes())), Header: http.Header{"Content-Encoding": {"gzip"}, "Set-Cookie": {"private-cookie"}}}
		if err := f.HTTPResponse(res, time.Now(), false); err != nil {
			t.Fatal(err)
		}
		got, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || !bytes.Equal(got, compressed.Bytes()) {
			t.Fatal("modified body")
		}
		r.Close()
		out := string(recorded(t, dir, "*.jsonl"))
		if len(out) > 2048 || !strings.Contains(out, "hello [redacted]") || strings.Contains(out, "private-cookie") || !strings.Contains(out, "truncated") {
			t.Fatal("invalid HTTP sample")
		}
	}
}
func TestCastFragmentsAndInputGate(t *testing.T) {
	r, f, dir := captureFixture(t, "ssh", "sync")
	cast, e := f.StartCast(80, 25)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"ready session-", "secret ", "中", "文"} {
		if err := cast.Write("o", []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	cast.Write("i", []byte("hidden keyboard"))
	cast.Resize(90, 31)
	cast.Close()
	r.Close()
	text := string(recorded(t, dir, "*.cast"))
	for _, want := range []string{"\"version\":2", "\"width\":80", "[redacted]", "90x31"} {
		if !strings.Contains(text, want) {
			t.Error("missing", want)
		}
	}
	for _, bad := range []string{"session-", "secret", "hidden keyboard", "\"i\""} {
		if strings.Contains(text, bad) {
			t.Error("leaked", bad)
		}
	}
}
func TestRollCompressAndQuota(t *testing.T) {
	r, _, dir := captureFixture(t, "redis", "sync")
	frame := record{data: bytes.Repeat([]byte("a"), 600<<10)}
	for range 5 {
		if err := r.recorder.send(frame); err != nil {
			t.Fatal(err)
		}
	}
	r.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "*.gz"))
	if len(files) != 4 {
		t.Fatal("missing gzip segments")
	}
	f, e := os.Open(files[0])
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	reader, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	got, e := io.ReadAll(reader)
	if e != nil || !bytes.Equal(got, frame.data) {
		t.Fatal("invalid gzip")
	}
}

func TestSingleUseConfirmation(t *testing.T) {
	r := New(Profile{})
	defer r.Close()
	flow := r.Flow(nil)
	ask := func(context.Context, any) (bool, error) { return false, ErrConfirm }
	for _, answer := range []bool{true, false} {
		done := make(chan bool, 1)
		go func() {
			allow, _ := flow.CheckPolicy(t.Context(), "exec", Fields{"command": "test"}, ask)
			done <- allow
		}()
		deadline := time.Now().Add(time.Second)
		for r.PendingApproval() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		id := r.PendingApproval()
		if id>>24 != 2 {
			t.Fatal("missing fixed category")
		}
		r.AnswerApproval(id+1, true)
		if r.PendingApproval() != id {
			t.Fatal("stale answer accepted")
		}
		if allow, e := flow.CheckPolicy(t.Context(), "exec", nil, ask); allow || e == nil {
			t.Fatal("unbounded confirmation queue")
		}
		r.AnswerApproval(id, answer)
		if <-done != answer || r.PendingApproval() != 0 {
			t.Fatal("incorrect approval state")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if allowed, err := flow.CheckPolicy(ctx, "QUERY", nil, ask); allowed || err == nil {
		t.Fatal("approved revoked session")
	}
}
func TestRedactorPrefixAndOverlaps(t *testing.T) {
	m := NewRedactor("aaaa", "aabb", "secret'quoted", "hidden-value-that-is-longer-than-the-mask")
	text, _ := m.Trim("aaaabb", 5)
	if text != "[reda" {
		t.Fatalf("overlap %q", text)
	}
	text, _ = m.Trim("secret''quoted", 100)
	if text != "[redacted]" {
		t.Fatal("SQL quoting")
	}
	if value, cut := TrimToMaxSize("中文", 4); value != "中" || !cut {
		t.Fatal("UTF8 boundary")
	}
	secret := "hidden-value-that-is-longer-than-the-mask"
	result, _ := m.Trim(secret+strings.Repeat("a", 20)+secret, 55)
	if strings.Contains(result, "hidden") {
		t.Fatal("lookahead escaped after contraction")
	}
}
func TestQuotaAndFileReplacement(t *testing.T) {
	r, _, dir := captureFixture(t, "redis", "sync")
	old := filepath.Join(filepath.Dir(dir), "2000-01-01")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	name := "mkms-" + strings.Repeat("1", 32) + ".jsonl"
	if err := os.WriteFile(filepath.Join(old, name), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "user.jsonl"), []byte("mine"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), make([]byte, 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.recorder.send(record{data: []byte("{}\n")}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, old} {
		if _, err := os.Stat(filepath.Join(path, name)); !os.IsNotExist(err) {
			t.Fatal("retention")
		}
	}
	if _, err := os.Stat(filepath.Join(old, "user.jsonl")); err != nil {
		t.Fatal("deleted unrelated data")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if len(files) != 1 {
		t.Fatal("expected new segment")
	}
	if err := os.Rename(files[0], files[0]+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := r.recorder.send(record{data: []byte("{}\n")}); err == nil {
		t.Fatal("continued writing after rename")
	}
	r.Close()
}
func TestBasicTrafficAggregation(t *testing.T) {
	var log DebugLog
	debugReply(t, &log, "basic", "basic")
	log.Log("authentication.failed")
	for range 2000 {
		log.Log("redis.forward", "bytes", 12)
	}
	lines := debugReply(t, &log, "read", "basic")
	if len(lines) != 3 || !strings.Contains(lines[0], "authentication.failed") || !strings.Contains(lines[2], "count=2000 bytes=24000") {
		t.Fatal("flooded diagnostics")
	}
}

func TestCastProgressAndStrictAcknowledgement(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		r, f, dir := captureFixture(t, "ssh", mode)
		f.Config().MaxPayloadBytes = 256
		c, err := f.StartCast(80, 24)
		if err != nil {
			t.Fatal(err)
		}
		invalid := strings.Repeat("\x80", 257)
		if part, _ := TrimToMaxSize(invalid, 256); len(part) == 0 {
			t.Fatal("no progress")
		}
		for _, chunk := range []string{invalid, "hello \xe4", "\xb8\xad", " session-", "secret!"} {
			if err := c.Write("o", []byte(chunk)); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		r.Close()
		out := string(recorded(t, dir, "*.cast"))
		if !strings.Contains(out, "中") || !strings.Contains(out, "[redacted]") || strings.Contains(out, "session-") || strings.Contains(out, "secret") || strings.Contains(out, `"o",""`) {
			t.Fatalf("bad cast %q", out)
		}
	}
	r, f, dir := captureFixture(t, "ssh", "sync")
	c, err := f.StartCast(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Write("o", []byte("session-")); err != nil || !bytes.Contains(recorded(t, dir, "*.cast"), []byte("[redacted]")) {
		t.Fatal("unacknowledged prefix", err)
	}
	r.recorder.failed.Store(true)
	if c.Write("o", []byte("s")) == nil || c.Close() == nil {
		t.Fatal("ignored failed writer")
	}
}

func TestAsyncCloseReservedAtCapacity(t *testing.T) {
	r, _, _ := captureFixture(t, "ssh", "async")
	w := r.recorder
	// Populate an identical queue without a running consumer, then drain it.
	q := &recorder{config: w.config, kind: w.kind, alias: w.alias, queue: make(chan record, cap(w.queue)), streams: make(map[string]bool), files: make(map[string]*segment)}
	for range 2 {
		for i := range 128 {
			if err := q.send(record{stream: strconv.Itoa(i), header: []byte("{}\n")}); err != nil {
				t.Fatal(err)
			}
		}
		for range 129 {
			q.send(record{data: []byte("{}\n")})
		}
		for i := range 128 {
			q.send(record{stream: strconv.Itoa(i), end: true})
		}
		if len(q.queue) != 384 || len(q.streams) != 0 {
			t.Fatal("missing end frames")
		}
		for len(q.queue) > 0 {
			if err := q.append(<-q.queue); err != nil {
				t.Fatal(err)
			}
		}
		if len(q.files) != 1 || q.files[""] == nil {
			t.Fatal("cast handles retained")
		}
	}
	if q.drops.Load() != 2 || q.finishAll(false) != nil {
		t.Fatal("queue accounting")
	}
}

func TestRecordingNumericSecretsAndBrokenGzip(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		r, f, dir := captureFixture(t, "http", mode)
		f = f.WithSecrets("92715364")
		args := []any{int64(92715364), uint64(92715364), int64(101)}
		if err := f.OnOperation("EXECUTE", Fields{"args": args}); err != nil {
			t.Fatal(err)
		}
		if args[0] != int64(92715364) {
			t.Fatal("changed policy parameters")
		}
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		z.Name = strings.Repeat("a", 450)
		io.WriteString(z, "upst")
		z.Close()
		wire := buf.Bytes()[:buf.Len()-6]
		res := &http.Response{StatusCode: 200, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(bytes.NewReader(wire))}
		if err := f.HTTPResponse(res, time.Now(), false); err != nil {
			t.Fatal(err)
		}
		got, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || !bytes.Equal(got, wire) {
			t.Fatal("changed wire data")
		}
		r.Close()
		out := string(recorded(t, dir, "*.jsonl"))
		if !strings.Contains(out, `["[redacted]","[redacted]",101]`) || !strings.Contains(out, `"omitted":true`) || strings.Contains(out, "upst") {
			t.Fatal(out)
		}
	}
}
