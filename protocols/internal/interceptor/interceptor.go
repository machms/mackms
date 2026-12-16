// Package interceptor runs a selected protocol policy in the isolated Python helper.
package interceptor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxSource = 64 << 10
	maxFrame  = 4 << 20
)

var (
	protocol = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	fileName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.py$`)
	slots    = make(chan struct{}, 4)
	errLoad  = errors.New("invalid interceptor")
	errRun   = errors.New("interceptor failed")
)

// Plugin is an immutable snapshot, shared by concurrent requests in one worker.
type Plugin struct {
	helper string
	source string
}

// SHA256 identifies the exact source bytes checked at startup.
func (p *Plugin) SHA256() string {
	digest := sha256.Sum256([]byte(p.source))
	return hex.EncodeToString(digest[:])
}

// Load reads only the selected file. Workers receive a minimal environment
// without HOME or PATH, so resolve the account through the OS.
func Load(kind, filename string) (*Plugin, error) {
	account, err := user.Current()
	if err != nil {
		return nil, errLoad
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, errLoad
	}
	return load(account.HomeDir, kind, filename, filepath.Join(filepath.Dir(exe), "kms-python"))
}

func load(home, kind, filename, helper string) (*Plugin, error) {
	if !filepath.IsAbs(home) || !protocol.MatchString(kind) || !fileName.MatchString(filename) {
		return nil, errLoad
	}
	dir := home
	for _, part := range []string{"", "Library", "Application Support", "MacKMS", "Interceptors", kind} {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !owned(info) {
			return nil, errLoad
		}
	}
	noFollow := syscall.O_NOFOLLOW
	if runtime.GOOS == "darwin" {
		// Darwin's O_NOFOLLOW_ANY checks intermediate components atomically.
		noFollow = 0x20000000
	}
	f, err := os.OpenFile(filepath.Join(dir, filename), os.O_RDONLY|syscall.O_NONBLOCK|noFollow, 0)
	if err != nil {
		return nil, errLoad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !owned(info) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > maxSource {
		return nil, errLoad
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSource+1))
	if err != nil || len(data) == 0 || len(data) > maxSource || int64(len(data)) != info.Size() || !utf8.Valid(data) {
		return nil, errLoad
	}
	p := &Plugin{helper: helper, source: string(data)}
	if ok, err := p.invoke(context.Background(), nil, true); err != nil || !ok {
		return nil, errLoad
	}
	return p, nil
}

func owned(info os.FileInfo) bool {
	return info.Mode().Perm()&0o022 == 0 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// Allow accepts a protocol-specific JSON object. An explicit false decision
// is distinct from an unavailable or failed policy. Both deny forwarding.
func (p *Plugin) Allow(ctx context.Context, input any) (bool, error) {
	return p.invoke(ctx, input, false)
}

func (p *Plugin) invoke(ctx context.Context, input any, check bool) (bool, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return false, errRun
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// One job and one reply on fresh pipes, with no request correlation or
	// interpreter reuse across clients. The helper reads fd 3 and writes fd 4.
	var frame bytes.Buffer
	frame.Write(make([]byte, 4))
	enc := json.NewEncoder(&frame)
	enc.SetEscapeHTML(false)
	job := map[string]any{"run": "intercept", "phase": "intercept", "source": p.source, "check": check, "input": input}
	if err := enc.Encode(job); err != nil || frame.Len()-4 > maxFrame || ctx.Err() != nil {
		return false, errRun
	}
	binary.BigEndian.PutUint32(frame.Bytes(), uint32(frame.Len()-4))
	reader, inputPipe, err := os.Pipe()
	if err != nil {
		return false, errRun
	}
	output, writer, err := os.Pipe()
	if err != nil {
		reader.Close()
		inputPipe.Close()
		return false, errRun
	}
	cmd := exec.CommandContext(ctx, p.helper)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{reader, writer}
	err = cmd.Start()
	reader.Close()
	writer.Close()
	if err != nil {
		inputPipe.Close()
		output.Close()
		return false, errRun
	}
	_, err = frame.WriteTo(inputPipe)
	inputPipe.Close()
	// Only a single framed JSON boolean followed by EOF is valid. This also
	// bounds untrusted output without decoding arbitrary errors or RPCs.
	reply, readErr := io.ReadAll(io.LimitReader(output, 10))
	output.Close()
	if err != nil || readErr != nil || len(reply) >= 10 {
		cancel()
	}
	if cmd.Wait() != nil || ctx.Err() != nil {
		return false, errRun
	}
	switch string(reply) {
	case "\x00\x00\x00\x04true":
		return true, nil
	case "\x00\x00\x00\x05false":
		return false, nil
	default:
		return false, errRun
	}
}
