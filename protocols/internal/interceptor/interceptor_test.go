package interceptor

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/machms/mackms/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const policy = `calls = 0
def intercept(ctx):
    global calls
    calls += 1
    assert calls == 1
    assert set(ctx) == {"operation", "sql"}
    return ctx["operation"] == "select" and ctx["sql"] == "SELECT '示例'"
`

func fixture(t *testing.T) (string, string) {
	t.Helper()
	// Temporary directories on macOS may start with the /var symlink.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, "Library", "Application Support", "MacKMS", "Interceptors", "trino")
	if err = os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "select-only.py")
	if err = os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, path
}

func python(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("../../../build/test-python/Helpers/kms-python")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); os.IsNotExist(err) {
		t.Skip("make test builds the isolated interpreter")
	} else if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSelectedFile(t *testing.T) {
	home, path := fixture(t)
	helper := python(t)
	const name = "select-only.py"
	t.Setenv("HOME", "")
	p, err := load(home, "trino", name, helper)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("def intercept(ctx): return False"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p.SHA256() != fmt.Sprintf("%x", sha256.Sum256([]byte(policy))) {
		t.Fatal("unexpected source fingerprint")
	}
	input := map[string]string{"operation": "select", "sql": "SELECT '示例'"}
	for _, operation := range []string{"select", "update", "select"} {
		input["operation"] = operation
		ok, err := p.Allow(t.Context(), input)
		if err != nil || ok != (operation == "select") {
			t.Fatalf("operation %s: got %t, %v", operation, ok, err)
		}
	}
	next, err := load(home, "trino", name, helper)
	if err != nil || next.SHA256() == p.SHA256() {
		t.Fatal("did not reload policy")
	}
	if ok, err := next.Allow(t.Context(), input); err != nil || ok {
		t.Fatalf("expected explicit deny, got %t, %v", ok, err)
	}
}

func TestUnsafeFiles(t *testing.T) {
	home, path := fixture(t)
	helper := python(t)
	dir := filepath.Dir(path)
	name := filepath.Base(path)
	reject := func(kind, file string) {
		t.Helper()
		if p, err := load(home, kind, file, helper); p != nil || err == nil {
			t.Fatalf("accepted %s/%s", kind, file)
		}
	}
	reject("../Interceptors/trino", name)
	reject("trino", "../trino/"+name)
	reject("trino", "missing.py")
	for _, file := range []string{"strange name.py", ".hidden.py", strings.Repeat("a", 65) + ".py", "policy.txt"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		reject("trino", file)
	}
	if err := os.Symlink(name, filepath.Join(dir, "link.py")); err != nil {
		t.Fatal(err)
	}
	reject("trino", "link.py")
	if err := os.Symlink("trino", filepath.Join(filepath.Dir(dir), "alias")); err != nil {
		t.Fatal(err)
	}
	reject("alias", name)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.py"), 0o600); err != nil {
		t.Fatal(err)
	}
	reject("trino", "pipe.py")
	for _, item := range []string{path, dir} {
		if err := os.Chmod(item, 0o770); err != nil {
			t.Fatal(err)
		}
		reject("trino", name)
		if err := os.Chmod(item, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, src := range []string{
		"", policy + "#\xff", policy + strings.Repeat(" ", maxSource),
		"def wrong(ctx): return True", "def intercept(ctx)", policy + policy,
		"def intercept(ctx, extra): return True", "def intercept(ctx, *args): return True",
	} {
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		reject("trino", name)
	}
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "hardlink.py")); err != nil {
		t.Fatal(err)
	}
	reject("trino", "hardlink.py")
}

func TestPolicyFailure(t *testing.T) {
	helper := python(t)
	t.Setenv("KMS_PRIVATE_TEST_MARKER", "private")
	p := &Plugin{helper: helper, source: `import os
def intercept(ctx):
    return "KMS_PRIVATE_TEST_MARKER" not in os.environ`}
	if ok, err := p.Allow(t.Context(), map[string]string{}); !ok || err != nil {
		t.Fatalf("worker environment reached interceptor: %t %v", ok, err)
	}
	for _, stmt := range []string{
		"return 1", "return None", "return 'true'", "return {}", "raise ValueError('private')",
		"open('/etc/hosts'); return True", "__import__('socket').socket(); return True",
		"ctx.env.get('secret'); return True", "ctx.http.get('other'); return True",
	} {
		p := &Plugin{helper: helper, source: "def intercept(ctx): " + stmt}
		if ok, err := p.Allow(t.Context(), map[string]string{"sql": "private"}); ok || err != errRun {
			t.Fatalf("unexpected result for %s: %t %v", stmt, ok, err)
		}
	}
	p.source = "def intercept(ctx): return True"
	for _, input := range []any{nil, "private", map[string]string{"sql": strings.Repeat("x", maxFrame)}} {
		if ok, err := p.Allow(t.Context(), input); ok || err != errRun {
			t.Fatalf("accepted invalid input: %t %v", ok, err)
		}
	}
	p.source = "def intercept(ctx):\n    while True: pass"
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if ok, err := p.Allow(ctx, map[string]string{}); ok || err != errRun || ctx.Err() == nil {
		t.Fatalf("did not respect the context timeout: %t %v", ok, err)
	}
	if len(slots) != 0 {
		t.Fatal("leaked process slot")
	}
}

func TestBusy(t *testing.T) {
	p := &Plugin{helper: python(t), source: "def intercept(ctx): return True"}
	for range cap(slots) {
		slots <- struct{}{}
		defer func() { <-slots }()
	}
	if ok, err := p.Allow(t.Context(), map[string]string{}); ok || err != errRun {
		t.Fatal("policy skipped or executed without a free slot")
	}
}

func TestInMemoryPreview(t *testing.T) {
	helper := python(t)
	for _, source := range []string{"", "\xff", policy + strings.Repeat(" ", maxSource)} {
		if plugin, err := compile(t.Context(), source, helper, true); plugin != nil || err == nil {
			t.Error("invalid in-memory source compiled")
		}
	}
	checkFailure := func(err error, line int) {
		t.Helper()
		e, ok := err.(*PreviewError)
		if !ok || e.Line != line || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected only a diagnostic at line %d, got %#v", line, err)
		}
	}
	_, err := compile(t.Context(), "def intercept(ctx):\n    return (", helper, true)
	checkFailure(err, 2)
	_, err = compile(t.Context(), "def wrong(ctx): return True", helper, true)
	checkFailure(err, 0)
	const src = `def intercept(ctx):
    if ctx["operation"] == "delete":
        raise ValueError("private")
    return ctx["operation"] == "select"`
	plugin, err := compile(t.Context(), src, helper, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"select", "update", "delete", "select"} {
		allow, err := plugin.Allow(t.Context(), map[string]string{"operation": op})
		if op == "delete" {
			checkFailure(err, 3)
		} else if err != nil {
			t.Fatal(err)
		}
		if allow != (op == "select") {
			t.Errorf("unexpected permission for %s", op)
		}
	}
}

func TestShippedPolicies(t *testing.T) {
	home, path := fixture(t)
	helper := python(t)
	for _, name := range []string{"read_only.py", "allowlist.py"} {
		src, err := os.ReadFile("../../../macos/Resources/Interceptors/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, src, 0600); err != nil {
			t.Fatal(err)
		}
		p, err := load(home, "trino", filepath.Base(path), helper)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, tc := range []struct {
			op              string
			tables, targets []string
			want            bool
		}{
			{"select", []string{"hive.reports.visits", "hive.sales.orders"}, []string{}, true},
			{"select", []string{"hive.sales.orders", "hive.sales.customers"}, []string{}, name == "read_only.py"},
			{"update", []string{"hive.sales.orders"}, []string{"hive.sales.orders"}, false},
			{"ddl", []string{}, []string{}, false},
		} {
			ok, err := p.Allow(t.Context(), map[string]any{"operation": tc.op, "tables": tc.tables, "targets": tc.targets})
			if ok != tc.want || err != nil {
				t.Errorf("%s %v = %t, %v", name, tc, ok, err)
			}
		}
	}
}

func TestInteractiveDecision(t *testing.T) {
	p := &Plugin{helper: python(t), source: "def intercept(ctx): return 'confirm'"}
	if ok, e := p.Allow(t.Context(), map[string]string{"operation": "exec"}); ok || !errors.Is(e, core.ErrConfirm) {
		t.Fatalf("confirmation was not requested: %v", e)
	}
	p.preview = true
	if ok, e := p.Allow(t.Context(), map[string]string{}); ok || e == nil || errors.Is(e, core.ErrConfirm) {
		t.Fatal("preview requested confirmation")
	}
}
