package sshproxy

import (
	"context"
	"io"
	"net"
	"regexp"
	"strconv"
	"sync"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/core"
	"golang.org/x/crypto/ssh"
)

type direct struct {
	Host   string
	Port   uint32
	Origin string
	Source uint32
}
type window struct{ Width, Height, X, Y uint32 }
type pty struct {
	Term                string
	Width, Height, X, Y uint32
	Modes               string
}
type env struct{ Name, Value string }

var localeName = regexp.MustCompile("^(TERM|LANG|LC_[A-Z_]+)$")
var localeValue = regexp.MustCompile("^[a-zA-Z0-9_@.+-]{0,128}$")

func (g *gateway) channel(ctx context.Context, f *core.Flow, client *ssh.Client, ch ssh.NewChannel, trace core.DebugCapture) {
	reject := func() { ch.Reject(ssh.Prohibited, "denied") }
	switch ch.ChannelType() {
	case "direct-tcpip":
		var d direct
		if ssh.Unmarshal(ch.ExtraData(), &d) != nil {
			reject()
			return
		}
		target, ok := catalog.BrokerAddress(net.JoinHostPort(d.Host, strconv.FormatUint(uint64(d.Port), 10)))
		allowed := ok && g.forwards[target]
		if f.OnPolicyDecision("direct-tcpip", allowed) != nil || !allowed || f.OnOperation("ssh.forward", core.Fields{"target": target}) != nil {
			reject()
			return
		}
		up, err := client.DialContext(ctx, "tcp", target)
		if err != nil {
			reject()
			return
		}
		defer up.Close()
		down, req, err := ch.Accept()
		if err != nil {
			return
		}
		defer down.Close()
		go ssh.DiscardRequests(req)
		sent := make(chan int64, 1)
		go func() {
			n, _ := io.Copy(up, down)
			if half, ok := up.(interface{ CloseWrite() error }); ok {
				half.CloseWrite()
			}
			sent <- n
		}()
		n, _ := io.Copy(down, up)
		down.Close()
		up.Close()
		_ = f.OnOperation("ssh.forward.end", core.Fields{"target": target, "received": n, "sent": <-sent})
	case "session":
		if len(ch.ExtraData()) != 0 {
			reject()
			return
		}
		up, req, err := client.OpenChannel("session", nil)
		if err != nil {
			trace.TransportError("ssh.session_open_failed", err)
			ch.Reject(ssh.ConnectionFailed, "upstream SSH session unavailable")
			return
		}
		defer up.Close()
		trace.Log("ssh.session_opened")
		down, local, err := ch.Accept()
		if err != nil {
			return
		}
		defer down.Close()
		channelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(channelCtx, func() { up.Close() })
		defer stop()
		s := &bridge{gateway: g, ctx: channelCtx, flow: f, trace: trace, down: down, up: up}
		s.run(watchRequests(channelCtx, cancel, local), req)
	default:
		reject()
	}
}

// Read channel closure independently of the serial approval/forwarding loop.
// A peer can close one pending exec and keep its SSH connection alive.
func watchRequests(ctx context.Context, cancel context.CancelFunc, local <-chan *ssh.Request) <-chan *ssh.Request {
	requests := make(chan *ssh.Request, 32)
	go func() {
		defer close(requests)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case q, ok := <-local:
				if !ok {
					return
				}
				select {
				case requests <- q:
				default:
					return
				}
			}
		}
	}()
	return requests
}

type bridge struct {
	*gateway
	ctx             context.Context
	flow            *core.Flow
	trace           core.DebugCapture
	operation       *core.Operation
	down, up        ssh.Channel
	cast            *core.Cast
	files           *sftpAudit
	started, hasPTY bool
	size            window
}

func (s *bridge) permit(q *ssh.Request) bool {
	v := s.r.Config.Values
	if q.Type == "window-change" {
		var size window
		if !s.hasPTY || ssh.Unmarshal(q.Payload, &size) != nil || size.Width == 0 || size.Height == 0 {
			return false
		}
		s.size = size
		return s.cast.Resize(size.Width, size.Height) == nil
	}
	if s.started {
		return false
	}
	switch q.Type {
	case "env":
		var e env
		return ssh.Unmarshal(q.Payload, &e) == nil && localeName.MatchString(e.Name) && localeValue.MatchString(e.Value)
	case "pty-req":
		var p pty
		if s.hasPTY || v["shell"] == "disabled" || ssh.Unmarshal(q.Payload, &p) != nil || !localeValue.MatchString(p.Term) || p.Width == 0 || p.Height == 0 {
			return false
		}
		s.size = window{p.Width, p.Height, p.X, p.Y}
		return true
	case "shell":
		return v["shell"] != "disabled" && len(q.Payload) == 0
	case "exec":
		var cmd struct{ Command string }
		if v["exec"] == "disabled" || len(q.Payload) > 128<<10 || ssh.Unmarshal(q.Payload, &cmd) != nil {
			return false
		}
		fields := core.Fields{"command": cmd.Command}
		if s.flow.OnOperation("ssh.exec", fields) != nil {
			return false
		}
		if s.policy != nil {
			ok, e := s.operation.CheckPolicy("exec", fields, s.policy)
			return ok && e == nil
		}
		return true
	case "subsystem":
		var sub struct{ Name string }
		return !s.hasPTY && v["sftp"] != "disabled" && ssh.Unmarshal(q.Payload, &sub) == nil && sub.Name == "sftp"
	default:
		return false
	}
}

func (s *bridge) run(local, remote <-chan *ssh.Request) {
	var wg sync.WaitGroup
	done := make(chan struct{})
	defer func() {
		if err := s.cast.Close(); err != nil {
			s.r.Debug.Log("ssh.recording_failed")
			s.down.Close()
			s.up.Close()
		}
	}()
	for {
		select {
		case q, ok := <-local:
			if !ok {
				return
			}
			s.operation = s.flow.BeginOperation(s.ctx)
			allowed := s.permit(q)
			switch q.Type {
			case "shell", "exec", "subsystem", "pty-req":
				if s.flow.OnPolicyDecision(q.Type, allowed) != nil {
					return
				}
			}
			if !allowed {
				q.Reply(false, nil)
				if q.Type == "window-change" && s.hasPTY {
					return
				}
				continue
			}
			start := q.Type == "shell" || q.Type == "exec" || q.Type == "subsystem"
			if start {
				if q.Type == "subsystem" {
					s.files = newSFTP(s.flow)
				}
				if s.hasPTY {
					cast, err := s.flow.StartCast(s.size.Width, s.size.Height)
					if err != nil {
						return
					}
					s.cast = cast
				}
				if s.flow.OnOperation("ssh."+q.Type+".start", nil) != nil {
					return
				}
			}
			reply := q.WantReply || start || q.Type == "pty-req"
			if !s.operation.Commit() {
				return
			}
			accepted, e := s.up.SendRequest(q.Type, reply, q.Payload)
			if start || q.Type == "pty-req" {
				s.trace.Log("ssh.upstream_request", "operation", q.Type, "accepted", e == nil && accepted)
			}
			if e != nil {
				return
			}
			if !reply {
				accepted = true
			}
			q.Reply(accepted, nil)
			if !accepted {
				if start {
					return
				}
				continue
			}
			if q.Type == "pty-req" {
				s.hasPTY = true
			}
			if start {
				s.started = true
				go s.copy(s.up, s.down, "i")
				wg.Add(2)
				go func() { defer wg.Done(); s.copy(s.down, s.up, "o") }()
				go func() { defer wg.Done(); s.copy(s.down.Stderr(), s.up.Stderr(), "e") }()
				go func() { wg.Wait(); close(done) }()
			}
		case q, ok := <-remote:
			if !ok {
				if s.started {
					<-done
				}
				return
			}
			fields := core.Fields{}
			switch q.Type {
			case "exit-status":
				var status struct{ Code uint32 }
				if ssh.Unmarshal(q.Payload, &status) != nil {
					return
				}
				fields["status"] = status.Code
			case "exit-signal":
				var signal struct {
					Signal            string
					Core              bool
					Message, Language string
				}
				if ssh.Unmarshal(q.Payload, &signal) != nil {
					return
				}
				fields["signal"] = signal.Signal
			default:
				q.Reply(false, nil)
				continue
			}
			if s.flow.OnOperation("ssh."+q.Type, fields) != nil {
				return
			}
			accepted, e := s.down.SendRequest(q.Type, q.WantReply, q.Payload)
			q.Reply(accepted, nil)
			if e != nil {
				return
			}
		case <-s.ctx.Done():
			return
		}
	}
}
func (s *bridge) copy(dst io.Writer, src io.Reader, kind string) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			data := buf[:n]
			var e error
			if s.files != nil && kind != "e" {
				e = s.files.feed(kind == "i", data)
			} else if s.cast != nil {
				direction := kind
				if direction == "e" {
					direction = "o"
				}
				e = s.cast.Write(direction, data)
			}
			if e == nil {
				_, e = dst.Write(data)
			}
			if e != nil {
				s.up.Close()
				s.down.Close()
				return
			}
		}
		if err != nil {
			break
		}
	}
	if kind == "i" {
		s.up.CloseWrite()
	}
}
