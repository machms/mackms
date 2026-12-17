package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/session"
	"golang.org/x/crypto/ssh"
)

func fixture(t *testing.T, jump bool) (string, string) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	config := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() != "up" || string(p) != "remote-only" {
			return nil, denied
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.SetDeadline(time.Now().Add(8 * time.Second))
			go func() {
				defer c.Close()
				server, channels, reqs, e := ssh.NewServerConn(c, config)
				if e != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(reqs)
				for raw := range channels {
					if jump {
						var d direct
						if raw.ChannelType() != "direct-tcpip" || ssh.Unmarshal(raw.ExtraData(), &d) != nil || d.Host != "127.0.0.1" {
							raw.Reject(ssh.Prohibited, "denied")
							continue
						}
						conn, e := net.DialTCP("tcp", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(d.Port)})
						if e != nil {
							raw.Reject(ssh.ConnectionFailed, "unavailable")
							continue
						}
						ch, requests, e := raw.Accept()
						if e != nil {
							conn.Close()
							continue
						}
						go ssh.DiscardRequests(requests)
						go func() { io.Copy(ch, conn); ch.Close() }()
						go func() { io.Copy(conn, ch); conn.Close() }()
						continue
					}
					ch, requests, e := raw.Accept()
					if e != nil {
						return
					}
					if raw.ChannelType() == "direct-tcpip" {
						go ssh.DiscardRequests(requests)
						go func() { defer ch.Close(); io.Copy(ch, ch) }()
						continue
					}
					go func() {
						defer ch.Close()
						for q := range requests {
							q.Reply(true, nil)
							if q.Type == "exec" {
								io.WriteString(ch, "hello")
								io.WriteString(ch.Stderr(), "stderr")
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{7}))
								return
							}
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().String(), ssh.FingerprintSHA256(signer.PublicKey())
}

func TestSSHDualTermination(t *testing.T) {
	addr, pin := fixture(t, false)
	host, port, _ := net.SplitHostPort(addr)
	jump, jumpPin := fixture(t, true)
	_, jp, _ := net.SplitHostPort(jump)
	chain, _ := json.Marshal([]map[string]string{{"host": host, "port": jp, "username": "up", "password": "remote-only", "fingerprint": jumpPin}})
	for _, tc := range []string{"password", "key", "jump", "changed"} {
		t.Run(tc, func(t *testing.T) {
			v := map[string]string{"host": host, "port": port, "username": "up", "password": "remote-only", "fingerprint": pin}
			if tc == "jump" {
				v["jump_hosts"] = string(chain)
				v["forwards"] = "127.0.0.1:9001"
			}
			if tc == "changed" {
				v["fingerprint"] = jumpPin
			}
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			r := core.New(core.Profile{Kind: "ssh", Values: v, Access: "session", SSHHostKey: key.Seed()})
			defer r.Close()
			l, err := r.ListenExtra()
			if err != nil {
				t.Fatal(err)
			}
			if err = Start(r, l); err != nil {
				t.Fatal(err)
			}
			if !r.Grant(core.Grant{ID: "grant", Secret: "session-only"}) {
				t.Fatal("grant")
			}
			expected, _ := ssh.NewPublicKey(key.Public())
			config := &ssh.ClientConfig{User: "grant", Auth: []ssh.AuthMethod{ssh.Password("session-only")}, HostKeyCallback: ssh.FixedHostKey(expected), Timeout: 3 * time.Second}
			if tc == "key" {
				key, _ := ssh.NewSignerFromKey(session.SSHKey("session-only"))
				config.Auth = []ssh.AuthMethod{ssh.PublicKeys(key)}
			}
			client, e := ssh.Dial("tcp", l.Addr().String(), config)
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			sess, e := client.NewSession()
			if tc == "changed" {
				if e == nil || r.HostFailures() != 1 {
					t.Fatal("accepted changed host key")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if tc == "key" {
				duplicate, e := ssh.Dial("tcp", l.Addr().String(), config)
				if e == nil {
					duplicate.Close()
					t.Fatal("one-shot key accepted twice")
				}
			}
			if ok, _, e := client.SendRequest("tcpip-forward", true, nil); e != nil || ok {
				t.Fatal("reverse tunnel allowed")
			}
			if _, e := client.Dial("tcp", "127.0.0.1:9000"); e == nil {
				t.Fatal("unexpected tunnel")
			}
			if tc == "jump" {
				stream, err := client.Dial("tcp", "127.0.0.1:9001")
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
				if _, err = io.WriteString(stream, "test"); err != nil {
					t.Fatal(err)
				}
				var got [4]byte
				if _, err = io.ReadFull(stream, got[:]); err != nil || string(got[:]) != "test" {
					t.Fatal("allowed tunnel did not echo")
				}
			}
			if sess.Setenv("DYLD_INSERT_LIBRARIES", "danger") == nil || sess.Setenv("LANG", "en_US.UTF-8") != nil {
				t.Fatal("environment policy")
			}
			if ok, _ := sess.SendRequest("auth-agent-req@openssh.com", true, nil); ok {
				t.Fatal("forwarded agent")
			}
			if ok, _ := sess.SendRequest("x11-req", true, nil); ok {
				t.Fatal("forwarded X11")
			}
			out, e := sess.Output("hello")
			var exit *ssh.ExitError
			if !errors.As(e, &exit) || exit.ExitStatus() != 7 || string(out) != "hello" {
				t.Fatalf("exec: %q %v", out, e)
			}
			extra, e := client.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			if e = extra.RequestPty("xterm-256color", 24, 80, nil); e != nil {
				t.Fatal(e)
			}
			if e = extra.Shell(); e != nil {
				t.Fatal(e)
			}
			if e = extra.WindowChange(42, 120); e != nil {
				t.Fatal(e)
			}
			transfer, e := client.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			if e = transfer.RequestSubsystem("sftp"); e != nil {
				t.Fatal(e)
			}
			r.Revoke("grant")
			closed := make(chan struct{})
			go func() { client.Wait(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("revocation left session alive")
			}
		})
	}
}

func TestSFTPBoundedFrameParsing(t *testing.T) {
	s := &sftpAudit{flow: core.New(core.Profile{}).Flow(nil), pending: map[uint32]operation{}, handles: map[string]*fileInfo{}}
	run := func(in bool, kind byte, id uint32, payload []byte) {
		packet := binary.BigEndian.AppendUint32(nil, uint32(5+len(payload)))
		packet = append(packet, kind)
		packet = binary.BigEndian.AppendUint32(packet, id)
		packet = append(packet, payload...)
		for len(packet) > 0 {
			n := min(len(packet), 19)
			if err := s.feed(in, packet[:n]); err != nil {
				t.Fatal(err)
			}
			packet = packet[n:]
		}
	}
	str := func(v string) []byte { return ssh.Marshal(struct{ Value string }{v}) }
	run(true, 3, 1, str("/report"))
	run(false, 102, 1, str("handle"))
	data := append(str("handle"), make([]byte, 8)...)
	data = binary.BigEndian.AppendUint32(data, 1<<20)
	run(true, 6, 2, append(data, make([]byte, 1<<20)...))
	run(false, 101, 2, make([]byte, 4))
	h := s.handles["handle"]
	if h == nil || h.path != "/report" || h.written != 1<<20 || len(s.pending) != 0 || cap(s.input.prefix) > 16<<10 {
		t.Fatal("SFTP tracking")
	}
	run(true, 4, 3, str("handle"))
	run(false, 101, 3, make([]byte, 4))
	if len(s.handles) != 0 {
		t.Fatal("handle leaked")
	}
}

func TestChannelFlags(t *testing.T) {
	s := &bridge{gateway: &gateway{r: core.New(core.Profile{Values: map[string]string{"shell": "disabled", "exec": "disabled", "sftp": "disabled"}})}, ctx: context.Background()}
	for _, k := range []string{"pty-req", "shell", "exec", "subsystem", "unknown"} {
		if s.permit(&ssh.Request{Type: k, Payload: ssh.Marshal(struct{ Value string }{"sftp"})}) {
			t.Fatalf("permitted %s", k)
		}
	}
}
