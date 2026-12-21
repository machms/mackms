package redis

import (
	"bufio"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"
)

// Run an isolated Redis with TCP and persistence disabled. The separate TLS
// fixture exercises certificate checks and ACL selection over TCP.
func TestRedisStandalone(t *testing.T) {
	binary, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server unavailable")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "s")
	proc := exec.Command(binary, "-")
	proc.Dir = dir
	proc.Stdin = strings.NewReader("port 0\nunixsocket s\nsave \"\"\nappendonly no\nrequirepass fixture-only\n")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { proc.Process.Kill(); proc.Wait() }()
	var remote net.Conn
	for range 60 {
		remote, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	w := core.New(core.Profile{Values: map[string]string{"password": "fixture-only", "db": "2"}})
	app, p := net.Pipe()
	defer app.Close()
	defer p.Close()
	app.SetDeadline(time.Now().Add(4 * time.Second))
	go forwardRedis(w, p, p, bufio.NewReader(p), remote, nil)
	r := bufio.NewReader(app)
	if result, err := line(r); err != nil || result != "+OK" {
		t.Fatal(result, err)
	}
	for _, command := range [][]string{{"SET", "sample", "test"}, {"GET", "sample"}} {
		if err := sendCommand(app, command...); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"+OK", "$4", "test"} {
		if got, err := line(r); err != nil || got != want {
			t.Fatal("redis reply", got, err)
		}
	}
}
