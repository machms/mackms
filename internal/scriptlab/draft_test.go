//go:build darwin

package scriptlab

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func draftHome(t *testing.T) (string, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return home, filepath.Join(home, "Library", "Application Support", "MacKMS", "Interceptors", "trino")
}

func TestSaveDraft(t *testing.T) {
	home, dir := draftHome(t)
	const name = "orders-v1_test.py"
	const source = "# 示例\ndef intercept(ctx): return True\n"
	if err := SaveDraft(home, "trino", name, source); err != nil {
		t.Fatal(err)
	}
	if err := SaveDraft(home, "trino", name, "replacement"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate: %v", err)
	}
	path := filepath.Join(dir, name)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != source {
		t.Fatalf("saved content changed: %q, %v", data, err)
	}
	for path, want := range map[string]os.FileMode{path: 0o600, dir: 0o700 | os.ModeDir} {
		if st, err := os.Lstat(path); err != nil || st.Mode() != want {
			t.Fatalf("expected mode %v, got %v (%v)", want, st, err)
		}
	}
	if err := os.Symlink("missing.py", filepath.Join(dir, "alias.py")); err != nil {
		t.Fatal(err)
	}
	if err := SaveDraft(home, "trino", "alias.py", source); !errors.Is(err, os.ErrExist) {
		t.Fatalf("dangling symlink: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatalf("leftover files: %v %v", files, err)
	}
}

func TestInvalidDraft(t *testing.T) {
	home, _ := draftHome(t)
	for _, tc := range []struct{ home, protocol, name, source string }{
		{"relative", "trino", "ok.py", "x"},
		{home + "/..", "trino", "ok.py", "x"},
		{home, "../trino", "ok.py", "x"},
		{home, "trino", "../bad.py", "x"},
		{home, "trino", ".hidden.py", "x"},
		{home, "trino", "bad.txt", "x"},
		{home, "trino", strings.Repeat("a", 65) + ".py", "x"},
		{home, "trino", "ok.py", ""},
		{home, "trino", "ok.py", "\xff"},
		{home, "trino", "ok.py", strings.Repeat("x", MaxSource+1)},
	} {
		if err := SaveDraft(tc.home, tc.protocol, tc.name, tc.source); !errors.Is(err, os.ErrInvalid) {
			t.Fatalf("expected invalid input, got %v", err)
		}
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatalf("invalid input created files: %v %v", files, err)
	}
}

func TestDraftRejectsUnsafeDirectories(t *testing.T) {
	home, dir := draftHome(t)
	reject := func(root string) {
		t.Helper()
		err := SaveDraft(root, "trino", "ok.py", "x")
		if err == nil || strings.Contains(err.Error(), root) {
			t.Fatalf("unsafe path or leaked home: %v", err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{home, filepath.Dir(dir), dir} {
		if err := os.Chmod(path, 0o770); err != nil {
			t.Fatal(err)
		}
		reject(home)
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := draftHome(t)
	if err := os.Symlink(home, filepath.Join(other, "Library")); err != nil {
		t.Fatal(err)
	}
	reject(other)
	reject(filepath.Join(other, "Library", "Library"))
	if _, err := os.Stat(filepath.Join(home, "Application Support")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("followed a symlink")
	}
}

func TestConcurrentSaveDraft(t *testing.T) {
	home, dir := draftHome(t)
	const count = 8
	results := make(chan error, count)
	for i := range count {
		go func() {
			results <- SaveDraft(home, "trino", "same.py", strings.Repeat(string(rune('a'+i)), MaxSource))
		}()
	}
	saved := 0
	for range count {
		if err := <-results; err == nil {
			saved++
		} else if !errors.Is(err, os.ErrExist) {
			t.Error(err)
		}
	}
	if saved != 1 {
		t.Fatalf("saved %d concurrent drafts", saved)
	}
	data, err := os.ReadFile(filepath.Join(dir, "same.py"))
	if err != nil || len(data) != MaxSource || string(data) != strings.Repeat(string(data[0]), MaxSource) {
		t.Fatalf("incomplete or mixed contents (%d bytes): %v", len(data), err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("leftover files: %v %v", files, err)
	}
}
