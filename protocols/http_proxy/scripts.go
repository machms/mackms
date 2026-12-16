package http_proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/machms/mackms/internal/locale"
)

type process struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	used int
}

type pool struct {
	path   string
	closed bool
}

type idleProcess struct {
	owner *pool
	key   [32]byte
	proc  *process
	timer *time.Timer
}

// One proxy has a shared limit, but an interpreter may only be reused by the
// same grant and binding. The lock protects the idle queue and pool.closed.
// The owner of a detached process is responsible for reaping it outside the lock.
var slots = make(chan struct{}, 12)
var interpreters struct {
	sync.Mutex
	idle []*idleProcess // oldest first, at most cap(slots) entries
}

func takeIdle(i int) *process {
	entry := interpreters.idle[i]
	entry.timer.Stop()
	interpreters.idle = slices.Delete(interpreters.idle, i, i+1)
	return entry.proc
}

func startPython(path string) (*process, error) {
	interpreters.Lock()
	var victim *process
	select {
	case slots <- struct{}{}:
	default:
		if len(interpreters.idle) == 0 {
			interpreters.Unlock()
			return nil, errors.New(locale.Text("脚本进程已满", "All script workers are busy"))
		}
		// Transfer the victim's reserved slot only after the old process exits.
		victim = takeIdle(0)
	}
	interpreters.Unlock()
	if victim != nil {
		victim.terminate()
	}
	cmd := exec.Command(path)
	cmd.Dir = "/"
	cmd.Env = []string{}
	// Keep stdin/stdout/stderr disconnected. The interpreter sees only the
	// request pipe at descriptor 3 and the result pipe at descriptor 4.
	failure := errors.New(locale.Text("无法启动脚本执行器", "Could not start the script runner"))
	childRead, input, err := os.Pipe()
	if err != nil {
		<-slots
		return nil, failure
	}
	defer childRead.Close()
	output, childWrite, err := os.Pipe()
	if err != nil {
		input.Close()
		<-slots
		return nil, failure
	}
	defer childWrite.Close()
	cmd.ExtraFiles = []*os.File{childRead, childWrite}
	if err := cmd.Start(); err != nil {
		input.Close()
		output.Close()
		<-slots
		return nil, failure
	}
	return &process{cmd: cmd, in: input, out: output}, nil
}
func (p *process) terminate() {
	p.cmd.Process.Kill()
	p.in.Close()
	p.out.Close()
	p.cmd.Wait()
}

func (p *process) stop() {
	p.terminate()
	<-slots
}

func newPool() *pool {
	exe, _ := os.Executable()
	return &pool{path: filepath.Join(filepath.Dir(exe), "kms-python")}
}
func (p *pool) close() {
	interpreters.Lock()
	p.closed = true
	var retired []*process
	for i := len(interpreters.idle) - 1; i >= 0; i-- {
		if interpreters.idle[i].owner == p {
			retired = append(retired, takeIdle(i))
		}
	}
	interpreters.Unlock()
	for _, proc := range retired {
		proc.stop()
	}
}
func (p *pool) borrow(key [32]byte) (*process, error) {
	interpreters.Lock()
	if p.closed {
		interpreters.Unlock()
		return nil, errDenied
	}
	for i, entry := range interpreters.idle {
		if entry.owner == p && entry.key == key {
			proc := takeIdle(i)
			interpreters.Unlock()
			return proc, nil
		}
	}
	interpreters.Unlock()
	proc, err := startPython(p.path)
	if err != nil {
		return nil, err
	}
	interpreters.Lock()
	closed := p.closed
	interpreters.Unlock()
	if closed {
		proc.stop()
		return nil, errDenied
	}
	return proc, nil
}
func (p *pool) put(key [32]byte, proc *process) {
	interpreters.Lock()
	count := 0
	for _, entry := range interpreters.idle {
		if entry.owner == p {
			count++
			if entry.key == key {
				interpreters.Unlock()
				proc.stop()
				return
			}
		}
	}
	if p.closed || count >= 4 || proc.used >= 100 {
		interpreters.Unlock()
		proc.stop()
		return
	}
	entry := &idleProcess{owner: p, key: key, proc: proc}
	interpreters.idle = append(interpreters.idle, entry)
	entry.timer = time.AfterFunc(15*time.Second, entry.expire)
	interpreters.Unlock()
}

func (entry *idleProcess) expire() {
	interpreters.Lock()
	// A delayed callback must not retire the same process after it was
	// borrowed and returned under a new idle entry.
	i := slices.Index(interpreters.idle, entry)
	if i < 0 {
		interpreters.Unlock()
		return
	}
	proc := takeIdle(i)
	interpreters.Unlock()
	proc.stop()
}

type rpc struct {
	Run, Op, Scope, Name, Method string
	ID, Line, Timeout            int
	Retire                       bool
	Value                        *string
	TTL                          *int
	Params, Headers              map[string]string
	Data                         json.RawMessage
}

func sendFrame(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > 4*limit {
		return errLimit
	}
	if e = binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
		return e
	}
	_, e = w.Write(b)
	return e
}
func readFrame(r io.Reader, v any) error {
	var n uint32
	if e := binary.Read(r, binary.BigEndian, &n); e != nil {
		return e
	}
	if n == 0 || n > 4*limit {
		return errLimit
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func visibleHeaders(s Script, h http.Header) http.Header {
	out := http.Header{}
	for _, k := range names(s.Headers) {
		if values := h.Values(k); values != nil {
			out[http.CanonicalHeaderKey(k)] = values
		}
	}
	return out
}
func (t *transaction) execute(s Script, resp *response, domainLevel bool) error {
	if s.Source == "" {
		return nil
	}
	phase := "pre"
	if resp != nil {
		phase = "post"
	}
	signature, _ := json.Marshal(struct {
		Script      Script
		DomainLevel bool
	}{s, domainLevel})
	key := sha256.Sum256(append([]byte(t.match.d.ID+"\x00"+t.match.r.ID+"\x00"+phase+"\x00"), signature...))
	proc, e := t.executor.borrow(key)
	if e != nil {
		return e
	}
	proc.used++
	ctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { proc.cmd.Process.Kill() })
	reuse := false
	defer func() {
		if stop() && reuse && s.Mode == "pooled" {
			t.executor.put(key, proc)
		} else {
			proc.stop()
		}
	}()
	id := rand.Text()
	job := map[string]any{"run": id, "phase": phase, "source": s.Source, "headers": visibleHeaders(s, t.headers), "method": t.method, "host": t.match.Host, "path": strings.TrimPrefix(t.match.URL, t.match.d.target.String())}
	if resp != nil {
		visible := response{Status: resp.Status, Headers: visibleHeaders(s, resp.Headers)}
		if s.Body {
			visible.Body = append([]byte{}, resp.Body...)
		}
		job["response"] = visible
	} else if s.Body {
		job["template"] = append([]byte{}, t.original...)
	}
	fail := errors.New(locale.Text("脚本执行器未响应或执行超时", "The script runner did not respond or execution timed out"))
	if ctx.Err() != nil || sendFrame(proc.in, job) != nil {
		return fail
	}
	const maxRPC = 127
	for i := 0; ; i++ {
		var q rpc
		if readFrame(proc.out, &q) != nil || q.Run != id || ctx.Err() != nil {
			return fail
		}
		if q.Op != "done" && q.Op != "failed" {
			if i == maxRPC {
				return fmt.Errorf(locale.Text("脚本 RPC 调用超过 %d 次", "The script exceeded the limit of %d RPC calls"), maxRPC)
			}
			if q.ID != i+1 {
				return errDenied
			}
		}
		var result any
		switch q.Op {
		case "done":
			reuse = !q.Retire
			return nil
		case "failed":
			if q.Line <= 0 {
				return fmt.Errorf(locale.Text("脚本 %s 执行失败", "Script %s failed"), s.Name)
			}
			return fmt.Errorf(locale.Text("脚本 %s 第 %d 行执行失败", "Script %s failed on line %d"), s.Name, q.Line)
		case "get":
			if !permits(s.Read, q.Name) {
				return errDenied
			}
			if v, ok := t.get(q.Name); ok {
				result = v
			}
		case "set", "unset":
			if (q.Op == "set") != (q.Value != nil) {
				return errDenied
			}
			if e := t.write(s, q.Name, q.Scope, q.Value, q.TTL); e != nil {
				return e
			}
		case "render":
			if !s.Body || resp != nil {
				return errDenied
			}
			var e error
			result, e = t.renderBody()
			if e != nil {
				return e
			}
			for name := range t.frozen {
				if !permits(s.Read, name) {
					return errDenied
				}
			}
		case "http":
			var e error
			result, e = t.helper(ctx, s, q)
			if e != nil {
				return errors.New(locale.Text("辅助接口未获授权或调用失败", "Helper access was denied or the call failed"))
			}
		default:
			return errDenied
		}
		if sendFrame(proc.in, map[string]any{"run": id, "id": q.ID, "result": result}) != nil {
			return fail
		}
	}
}
func (t *transaction) helper(ctx context.Context, s Script, q rpc) (*response, error) {
	t.calls++
	if !permits(s.Helpers, q.Name) || t.calls > 3 || q.Timeout < 1 || q.Timeout > 3000 || len(q.Data) > 256<<10 {
		return nil, errDenied
	}
	var endpoint string
	for _, h := range t.match.d.Helpers {
		if h.Name == q.Name && h.Method == q.Method {
			endpoint = h.URL
		}
	}
	if endpoint == "" {
		return nil, errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(q.Timeout)*time.Millisecond)
	defer cancel()
	values := url.Values{}
	for k, v := range q.Params {
		values.Set(k, v)
	}
	if len(values) > 0 {
		endpoint += "?" + values.Encode()
	}
	if len(endpoint) > 8192 {
		return nil, errDenied
	}
	var body io.Reader
	if len(q.Data) > 0 && string(q.Data) != "null" {
		if q.Method != "POST" {
			return nil, errDenied
		}
		body = bytes.NewReader(q.Data)
	}
	req, e := http.NewRequestWithContext(ctx, q.Method, endpoint, body)
	if e != nil {
		return nil, e
	}
	size := 0
	for k, v := range q.Headers {
		size += len(k) + len(v)
		if size > 65536 || !businessHeader(k) || !validHeaderValue(v) {
			return nil, errDenied
		}
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept-Encoding", "identity")
	if t.mock != nil {
		data, ok := t.mock[q.Name]
		if !ok || len(data) > 256<<10 {
			return nil, errDenied
		}
		return &response{Status: 200, Body: []byte(data)}, nil
	}
	tr := transport()
	defer tr.CloseIdleConnections()
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if !unencoded(res.Header) {
		return nil, errDenied
	}
	data, e := readLimited(res.Body, 256<<10)
	if e != nil {
		return nil, e
	}
	strip(res.Header)
	return &response{res.StatusCode, res.Header, data}, nil
}
