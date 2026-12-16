package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	debugLimit = 64 << 10 // entire control response, including JSON escaping
	lineLimit  = 8 << 10
)

// DebugLog is local to one worker. Its zero value is off. Keep encoded lines so
// even highly escaped data cannot exceed the daemon's response budget.
type DebugLog struct {
	active            atomic.Pointer[debugSession]
	mu                sync.Mutex
	lines             [256]json.RawMessage
	head, count, size int
}

type debugSession struct{ mode string }

// A request keeps only a session identity, never the old buffer. Clearing or
// changing modes invalidates in-flight captures, even after an immediate re-enable.
type DebugCapture struct {
	log     *DebugLog
	session *debugSession
	conn    uint64
}

func (l *DebugLog) Capture() DebugCapture {
	return DebugCapture{log: l, session: l.active.Load()}
}

// Trace adds a worker-local sequence number, without exposing addresses,
// usernames, session IDs or the shared listener's socket path.
func (r *Runtime) Trace(c net.Conn) DebugCapture {
	d := r.Debug.Capture()
	if client, ok := c.(*connection); ok {
		d.conn = client.id
	}
	return d
}

func (d DebugCapture) Enabled() bool {
	return d.session != nil && d.session == d.log.active.Load()
}

func (d DebugCapture) Detail() bool {
	return d.Enabled() && d.session.mode == "detail"
}

func (l *DebugLog) Log(event string, fields ...any) {
	l.Capture().Log(event, fields...)
}

func (d DebugCapture) LogDetail(event string, fields ...any) {
	if d.Detail() {
		d.Log(event, fields...)
	}
}

// Network errors can embed credentials, hostnames or paths. Report only
// stable categories for troubleshooting across different protocols.
func (d DebugCapture) TransportError(event string, err error) {
	if !d.Enabled() {
		return
	}
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var network net.Error
	reason := "other"
	switch {
	case errors.Is(err, context.Canceled):
		reason = "canceled"
	case errors.As(err, &dns):
		reason = "dns"
	case errors.As(err, &cert):
		reason = "tls_certificate"
	case errors.As(err, &network) && network.Timeout():
		reason = "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		reason = "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		reason = "connection_reset"
	}
	d.Log(event, "reason", reason)
}

// Event and field names are fixed by the protocol. Accept only scalars, never
// stringify error objects (which can contain URLs), headers or request structs.
func (d DebugCapture) Log(event string, fields ...any) {
	if !d.Enabled() || !debugName(event) || len(fields)%2 != 0 {
		return
	}
	line := time.Now().AppendFormat(nil, "2006-01-02 15:04:05.000 ")
	line = append(line, event...)
	if d.conn != 0 {
		line = strconv.AppendUint(append(line, " conn="...), d.conn, 10)
	}
	for i := 0; i < len(fields); i += 2 {
		k, ok := fields[i].(string)
		if !ok || !debugName(k) {
			return
		}
		line = append(line, ' ')
		line = append(line, k...)
		line = append(line, '=')
		switch v := fields[i+1].(type) {
		case string:
			line = strconv.AppendQuote(line, v[:min(len(v), lineLimit)])
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, bool, time.Duration:
			line = fmt.Append(line, v)
		default:
			return
		}
		if len(line) > lineLimit {
			n := lineLimit - len("…")
			for !utf8.RuneStart(line[n]) {
				n--
			}
			line = append(line[:n], "…"...)
			break
		}
	}
	b, _ := json.Marshal(string(line))
	if len(b)+1 > debugLimit-64 {
		return
	}
	l := d.log
	l.mu.Lock()
	defer l.mu.Unlock()
	if !d.Enabled() {
		return
	}
	// Reserve space for the wrapper and one comma per encoded string.
	for l.count == len(l.lines) || l.size+len(b)+1 > debugLimit-64 {
		l.size -= len(l.lines[l.head]) + 1
		clear(l.lines[l.head])
		l.lines[l.head] = nil
		l.head = (l.head + 1) % len(l.lines)
		l.count--
	}
	l.lines[(l.head+l.count)%len(l.lines)] = b
	l.count++
	l.size += len(b) + 1
}

func debugName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (l *DebugLog) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reset("off")
}

func (l *DebugLog) reset(mode string) {
	var next *debugSession
	if mode != "off" {
		next = &debugSession{mode}
	}
	l.active.Store(next)
	for _, line := range l.lines[:] {
		clear(line)
	}
	clear(l.lines[:])
	l.head, l.count, l.size = 0, 0, 0
}

// Command is only called by the inherited control pipe. The protocol kind
// comes from the worker's validated startup profile, never a debug command.
func (l *DebugLog) Command(command, kind string) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	mode := "off"
	if active := l.active.Load(); active != nil {
		mode = active.mode
	}
	switch {
	case command == "read":
	case command == "clear":
		l.reset(mode)
	case command == "off" || command == "basic" || command == "detail" && kind == "trino":
		if command != mode {
			mode = command
			l.reset(mode)
		}
	default:
		return nil, errors.New("invalid debug command")
	}
	lines := make([]json.RawMessage, l.count)
	for i := range lines {
		lines[i] = l.lines[(l.head+i)%len(l.lines)]
	}
	return json.Marshal(struct {
		Mode  string            `json:"mode"`
		Lines []json.RawMessage `json:"lines"`
	}{mode, lines})
}
