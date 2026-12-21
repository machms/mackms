package redis

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/machms/mackms/internal/core"
)

var invalidFrame = errors.New("invalid RESP frame")

func line(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(b) < 3 || b[len(b)-2] != '\r' {
		return "", invalidFrame
	}
	return string(b[:len(b)-2]), nil
}

func size(r *bufio.Reader, kind byte, max int) (int, error) {
	header, err := line(r)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(header[1:])
	if header[0] != kind || err != nil || n < 0 || n > max {
		return 0, invalidFrame
	}
	return n, nil
}

// Redis clients use arrays of bulk strings even after negotiating RESP3.
// Decode each command to prevent subsequent AUTH or RESET changing identity.
func readCommand(r *bufio.Reader) ([]string, error) {
	count, err := size(r, '*', 4096)
	if err != nil || count == 0 {
		return nil, invalidFrame
	}
	args := make([]string, count)
	left := 8 << 20
	for i := range args {
		n, err := size(r, '$', left)
		if err != nil {
			return nil, err
		}
		left -= n
		b := make([]byte, n+2)
		if _, err = io.ReadFull(r, b); err != nil || !bytes.Equal(b[n:], []byte("\r\n")) {
			return nil, invalidFrame
		}
		args[i] = string(b[:n])
	}
	return args, nil
}

func sendCommand(w io.Writer, args ...string) error {
	frame := bufio.NewWriter(w)
	fmt.Fprintf(frame, "*%d\r\n", len(args))
	for _, s := range args {
		fmt.Fprintf(frame, "$%d\r\n", len(s))
		frame.WriteString(s)
		frame.WriteString("\r\n")
	}
	return frame.Flush()
}

// Remove the local AUTH bytes before any upstream write.
func firstCommand(args []string) (cmd []string, user, pass string, hasAuth, ok bool) {
	switch strings.ToUpper(args[0]) {
	case "AUTH":
		if len(args) == 2 {
			return nil, "", args[1], true, true
		}
		if len(args) == 3 {
			return nil, args[1], args[2], true, true
		}
		return nil, "", "", false, false
	case "HELLO":
		if len(args) < 2 {
			return args, "", "", false, true
		}
		cmd = args[:2:2]
		for i := 2; i < len(args); {
			switch strings.ToUpper(args[i]) {
			case "AUTH":
				if i+2 >= len(args) || hasAuth {
					return nil, "", "", false, false
				}
				hasAuth = true
				user, pass = args[i+1], args[i+2]
				i += 3
			case "SETNAME":
				if i+1 >= len(args) {
					return nil, "", "", false, false
				}
				cmd = append(cmd, args[i:i+2]...)
				i += 2
			default:
				return nil, "", "", false, false
			}
		}
		return cmd, user, pass, hasAuth, true
	default:
		return args, "", "", false, true
	}
}

func Start(w *core.Runtime, l net.Listener) error {
	localTLS, err := w.LoopbackTLS()
	if err != nil {
		return err
	}
	core.ServeTCP(l, func(c net.Conn) { handle(w, c, localTLS) })
	return nil
}

// Peek may buffer part or all of the ClientHello. TLS must read those bytes
// before it reads the underlying connection.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func handle(w *core.Runtime, c net.Conn, localTLS *tls.Config) {
	// Keep c as the revocable session identity even when the wire uses TLS.
	stream := c
	reader := bufio.NewReader(c)
	if localTLS != nil {
		first, err := reader.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x16 { // TLS handshake record. RESP arrays begin with '*'.
			conn := tls.Server(bufferedConn{c, reader}, localTLS)
			if err := conn.HandshakeContext(w.Sessions.Context(c)); err != nil {
				w.Trace(c).TransportError("redis.local_tls_failed", err)
				return
			}
			stream = conn
			reader = bufio.NewReader(conn)
			w.Trace(c).Log("redis.local_tls_connected")
		}
	}
	first, err := readCommand(reader)
	if err != nil {
		return
	}
	args, user, pass, _, ok := firstCommand(first)
	if !ok || !w.Sessions.Authorize(c, user, pass) {
		w.AuthFailed(c)
		w.Trace(c).Log("redis.local_auth_failed")
		io.WriteString(stream, "-NOAUTH local session required\r\n")
		return
	}
	v := w.Config.Values
	addr := net.JoinHostPort(v["host"], v["port"])
	var remote net.Conn
	if w.PlaintextUpstream() {
		remote, err = core.UpstreamDialer(c)(w.Sessions.Context(c), "tcp", addr)
		if err != nil {
			w.Trace(c).TransportError("upstream.dial_failed", err)
		} else {
			w.Trace(c).Log("upstream.plaintext_connected")
		}
	} else {
		remote, err = w.DialTLS(c, addr)
	}
	if err != nil {
		message := core.TLSFailureMessage(err)
		if message == "" {
			message = "upstream unavailable (check upstream transport and port)"
		}
		io.WriteString(stream, "-ERR "+message+"\r\n")
		return
	}
	defer remote.Close()
	forwardRedis(w, c, stream, reader, remote, args)
}

func forwardRedis(w *core.Runtime, c net.Conn, downstream io.Writer, reader *bufio.Reader, up net.Conn, args []string) {
	v := w.Config.Values
	commands := [][]string{{"AUTH", v["password"]}}
	if v["username"] != "" {
		commands[0] = []string{"AUTH", v["username"], v["password"]}
	}
	if v["db"] != "" {
		commands = append(commands, []string{"SELECT", v["db"]})
	}
	upstream := bufio.NewReaderSize(up, 64<<10)
	writer := bufio.NewWriter(up)
	for _, cmd := range commands {
		if sendCommand(writer, cmd...) != nil {
			return
		}
		if reply, err := line(upstream); err != nil || reply != "+OK" {
			w.Trace(c).Log("redis.upstream_setup_failed")
			io.WriteString(downstream, "-ERR upstream authentication or selection failed\r\n")
			return
		}
	}
	up.SetDeadline(time.Time{})
	c.SetDeadline(time.Time{})
	w.Trace(c).Log("redis.ready")
	if args == nil {
		if _, err := io.WriteString(downstream, "+OK\r\n"); err != nil {
			return
		}
	}
	flow := w.Flow(c)
	db := v["db"]
	if db == "" {
		db = "0"
	}
	var state *database
	if flow.Enabled() {
		state = &database{current: db}
	}
	go func() { relayFrames(downstream, upstream, flow, state); c.Close() }()
	for {
		if args != nil {
			switch strings.ToUpper(args[0]) {
			case "AUTH", "RESET", "CLUSTER", "SENTINEL":
				w.Trace(c).Log("redis.command_rejected")
				return
			case "HELLO":
				_, _, _, hasAuth, ok := firstCommand(args)
				if !ok || hasAuth {
					return
				}
			}
			if flow.Enabled() {
				op := strings.ToUpper(args[0])
				params := make([]any, 0, len(args)-1)
				for _, arg := range args[1:] {
					params = append(params, arg)
				}
				if flow.OnOperation("redis.command", core.Fields{"db": state.command(op, args), "command": op, "args": params}) != nil {
					return
				}
			}
			if sendCommand(writer, args...) != nil {
				w.Trace(c).Log("redis.forward_failed")
				return
			}
			if trace := w.Trace(c); trace.Enabled() {
				n := 0
				for _, arg := range args {
					n += len(arg)
				}
				trace.Log("redis.forward", "arguments", len(args)-1, "bytes", n)
			}
		}
		var err error
		args, err = readCommand(reader)
		if err != nil {
			return
		}
	}
}

const redirect = "-ERR cluster redirects not supported\r\n"

// Simple replies can exceed the input buffer. Stream their chunks without
// allowing an error to expose a cluster endpoint or treating a later chunk
// as another response header.
func relaySimple(dst io.Writer, src *bufio.Reader, state *database) error {
	chunk, err := src.ReadSlice('\n')
	if state != nil && (err == nil || err == bufio.ErrBufferFull) {
		state.frame(strings.TrimSuffix(string(chunk[:min(32, len(chunk))]), "\r\n"))
	}
	hide := bytes.HasPrefix(chunk, []byte("-MOVED ")) || bytes.HasPrefix(chunk, []byte("-ASK "))
	var previousCR bool
	for {
		if err == nil {
			if len(chunk) > 1 {
				previousCR = chunk[len(chunk)-2] == '\r'
			}
			if !previousCR {
				return invalidFrame
			}
			if hide {
				_, err = io.WriteString(dst, redirect)
			} else {
				_, err = dst.Write(chunk)
			}
			return err
		}
		if err != bufio.ErrBufferFull {
			return err
		}
		if !hide {
			if _, err := dst.Write(chunk); err != nil {
				return err
			}
		}
		previousCR = chunk[len(chunk)-1] == '\r'
		chunk, err = src.ReadSlice('\n')
	}
}

// Preserve response order, including push messages. Binary bodies must not be
// parsed as RESP headers or rewritten if they happen to contain a redirect.
func relayResponses(dst io.Writer, src *bufio.Reader) { relayFrames(dst, src, nil, nil) }
func relayFrames(dst io.Writer, src *bufio.Reader, flow *core.Flow, state *database) {
	for {
		kind, err := src.Peek(1)
		if err != nil {
			return
		}
		if kind[0] == '+' || kind[0] == '-' {
			out := dst
			if flow != nil && flow.Enabled() && flow.Config().Responses {
				out = &responseWriter{Writer: dst, flow: flow}
			}
			if relaySimple(out, src, state) != nil {
				return
			}
			if tap, ok := out.(*responseWriter); ok && tap.flush() != nil {
				return
			}
			continue
		}
		h, err := line(src)
		if err != nil {
			return
		}
		state.frame(h)
		var bulk int64 = -1
		hide := false
		switch h[0] {
		case '$', '!', '=', ';':
			if h == "$?" || h == "$-1" || h == ";0" {
				break
			}
			n, e := strconv.ParseInt(h[1:], 10, 32)
			if e != nil || n < 0 {
				return
			}
			bulk = n
			if h[0] == '!' {
				prefix, err := src.Peek(min(int(n), len("MOVED ")))
				if err != nil {
					return
				}
				hide = bytes.HasPrefix(prefix, []byte("MOVED ")) || bytes.HasPrefix(prefix, []byte("ASK "))
			}
		}
		out := dst
		if hide {
			out = io.Discard
		}
		if !hide && flow != nil && flow.Enabled() && flow.Config().Responses {
			if bulk >= 0 {
				cap := min(bulk, int64(flow.Config().MaxPayloadBytes+flow.Redactor.Lookahead+1))
				prefix := make([]byte, cap)
				if _, err := io.ReadFull(src, prefix); err != nil {
					return
				}
				if flow.OnOperation("redis.response", core.Fields{"value": string(prefix), "bytes": bulk}) != nil {
					return
				}
				if _, err = io.WriteString(out, h+"\r\n"); err != nil {
					return
				}
				if _, err = out.Write(prefix); err != nil {
					return
				}
				bulk -= cap
			} else {
				if flow.OnOperation("redis.response", core.Fields{"frame": h}) != nil {
					return
				}
				if _, err = io.WriteString(out, h+"\r\n"); err != nil {
					return
				}
			}
		} else if _, err = io.WriteString(out, h+"\r\n"); err != nil {
			return
		}
		if bulk >= 0 {
			if _, err = io.CopyN(out, src, bulk); err != nil {
				return
			}
			var tail [2]byte
			if _, err = io.ReadFull(src, tail[:]); err != nil || tail != [2]byte{'\r', '\n'} {
				return
			}
			if hide {
				_, err = io.WriteString(dst, redirect)
			} else {
				_, err = dst.Write(tail[:])
			}
			if err != nil {
				return
			}
		}
	}
}

// A long simple reply may straddle multiple bufio chunks. Accumulate only
// its bounded prefix so credentials crossing a chunk are masked together.
type responseWriter struct {
	io.Writer
	flow     *core.Flow
	prefix   []byte
	recorded bool
}

func (w *responseWriter) flush() error {
	if w.recorded {
		return nil
	}
	if err := w.flow.OnOperation("redis.response", core.Fields{"value": string(w.prefix)}); err != nil {
		return err
	}
	w.recorded = true
	_, err := w.Writer.Write(w.prefix)
	w.prefix = nil
	return err
}
func (w *responseWriter) Write(data []byte) (int, error) {
	if w.recorded {
		return w.Writer.Write(data)
	}
	limit := w.flow.Config().MaxPayloadBytes + w.flow.Redactor.Lookahead + 1
	n := min(len(data), limit-len(w.prefix))
	w.prefix = append(w.prefix, data[:n]...)
	if len(w.prefix) < limit {
		return n, nil
	}
	if err := w.flush(); err != nil {
		return 0, err
	}
	if n == len(data) {
		return n, nil
	}
	rest, err := w.Writer.Write(data[n:])
	return n + rest, err
}
