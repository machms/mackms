package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestProfileArguments(t *testing.T) {
	for _, flag := range []string{"-p", "--profile"} {
		expected := []string{"python", "./xx.py", "-p", "8080", "--", "two words"}
		argv, refs, name, err := plan(append([]string{flag, "orders-dev", "--env", "EXTRA=kms://dev/maps/key", "--"}, expected...), nil)
		if err != nil || name != "orders-dev" || !slices.Equal(argv, expected) || refs["EXTRA"] != "kms://dev/maps/key" {
			t.Fatal(argv, refs, name, err)
		}
	}
	for _, args := range [][]string{{"-p", "--", "x"}, {"-p", "../dev", "--", "x"}, {"-p", "dev", "--profile", "other", "--", "x"}, {"-p", "dev", "--"}, {"-p", "dev", "x"}, {"--profile", "", "--", "x"}} {
		if _, _, _, err := plan(args, nil); err == nil {
			t.Fatal("accepted invalid options", args)
		}
	}
	for _, bad := range []reply{{}, {ProfileRefs: references{"BAD": "proxy://db/password"}}, {ProfileRefs: references{"X": "kms://billing/key"}, Env: map[string]string{"OTHER": "value"}}} {
		if err := run([]string{"-p", "orders-dev", "--", "/bin/true"}, func(request) (reply, error) { return bad, nil }); err == nil {
			t.Fatal("bad reply")
		}
	}
}

func TestProfileProcess(t *testing.T) {
	if os.Getenv("KMS_PROFILE_TEST") == "1" {
		err := cli([]string{"run", "-p", "orders-dev", "--", "/bin/sh", "-c", `test "$BILLING_TOKEN" = sample && test "$1" = "-p" && exit 23`, "./xx.py", "-p"}, func(q request) (reply, error) {
			if q.Action != "run-profile" || q.Name != "orders-dev" || len(q.Refs) != 0 || q.Argv[0] != "/bin/sh" {
				return reply{}, errors.New("wrong profile")
			}
			return reply{ProfileRefs: references{"BILLING_TOKEN": "kms://dev/billing/token"}, Env: map[string]string{"BILLING_TOKEN": "sample"}}, nil
		})
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProfileProcess$")
	cmd.Env = []string{"KMS_PROFILE_TEST=1", "BILLING_TOKEN=parent"}
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatalf("%v %s", err, out)
	}
}

// Launch the same argv shown in the GUI. No daemon, real credentials or shell
// parsing is involved, and the test process is replaced only in the child.
func TestProfilePythonArgv(t *testing.T) {
	if os.Getenv("KMS_PYTHON_ARGV_TEST") == "1" {
		err := cli([]string{"run", "-p", "orders-dev", "--", "python", "./xx.py"}, func(q request) (reply, error) {
			if q.Action != "run-profile" || q.Name != "orders-dev" || len(q.Argv) != 2 ||
				!filepath.IsAbs(q.Argv[0]) || q.Argv[1] != "./xx.py" {
				return reply{}, errors.New("incorrect python arguments")
			}
			return reply{ProfileRefs: references{"BILLING_TOKEN": "kms://dev/billing/token", "MAPS_API_KEY": "kms://dev/maps/api_key"},
				Env: map[string]string{"BILLING_TOKEN": "sample", "MAPS_API_KEY": "example"}}, nil
		})
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	dir := t.TempDir()
	if err := os.Symlink(python, filepath.Join(dir, "python")); err != nil {
		t.Fatal(err)
	}
	script := `import os, sys
assert sys.argv == ["./xx.py"]
assert os.environ["BILLING_TOKEN"] == "sample"
assert os.environ["MAPS_API_KEY"] == "example"
`
	if err := os.WriteFile(filepath.Join(dir, "xx.py"), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run=^TestProfilePythonArgv$")
	cmd.Dir = dir
	cmd.Env = []string{"KMS_PYTHON_ARGV_TEST=1", "PATH=" + dir, "BILLING_TOKEN=parent"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
