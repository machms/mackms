package sshproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/session"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func fixture(t *testing.T, jump bool) (string, string) { return mockSSH(t, jump, nil) }
func mockSSH(t *testing.T, jump bool, hits *atomic.Int32) (string, string) {
	t.Helper()
	config := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() != "up" || string(p) != "remote-only" {
			return nil, denied
		}
		return nil, nil
	}}
	return serveSSH(t, config, jump, hits)
}

func serveSSH(t *testing.T, config *ssh.ServerConfig, jump bool, hits *atomic.Int32) (string, string) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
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
						hasPTY := false
						for q := range requests {
							if q.Type == "pty-req" {
								hasPTY = true
							}
							q.Reply(true, nil)
							if q.Type == "shell" && hasPTY {
								io.WriteString(ch, "shell-ready\r\n")
								var input [4]byte
								if _, err := io.ReadFull(ch, input[:]); err == nil && string(input[:]) == "ping" {
									io.WriteString(ch, "pong\r\n")
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									return
								}
							}
							if q.Type == "exec" {
								if hits != nil {
									hits.Add(1)
								}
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

func startSSH(t *testing.T, values map[string]string, grant core.Grant) (*core.Runtime, string, *ssh.ClientConfig) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	r := core.New(core.Profile{Kind: "ssh", Values: values, Access: "session", SSHHostKey: key.Seed()})
	t.Cleanup(r.Close)
	l, err := r.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if err = Start(r, l); err != nil {
		t.Fatal(err)
	}
	if !r.Grant(grant) {
		t.Fatal("grant")
	}
	user := grant.Username
	if user == "" {
		user = grant.ID
	}
	expected, _ := ssh.NewPublicKey(pub)
	config := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(grant.Secret)}, HostKeyCallback: ssh.FixedHostKey(expected), Timeout: 3 * time.Second}
	return r, l.Addr().String(), config
}

func TestFixedSSHLogin(t *testing.T) {
	for _, tc := range []string{"slow-input", "multiple-keys", "keyboard-info", "second-prompt", "wrong-local", "wrong-upstream", "wrong-pin"} {
		t.Run(tc, func(t *testing.T) {
			var attempts atomic.Int32
			server := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				attempts.Add(1)
				if m.User() != "upstream-user" || string(password) != "remote-only" {
					return nil, denied
				}
				return nil, nil
			}}
			switch tc {
			case "slow-input":
				if testing.Short() {
					t.Skip("waits beyond the initial handshake deadline")
				}
			case "multiple-keys", "wrong-pin":
				key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				signer, _ := ssh.NewSignerFromKey(key)
				server.AddHostKey(signer)
			case "keyboard-info", "second-prompt":
				server.PasswordCallback = nil
				server.KeyboardInteractiveCallback = func(m ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					attempts.Add(1)
					answers, err := ask("", "", []string{"Password:"}, []bool{false})
					if err != nil || m.User() != "upstream-user" || len(answers) != 1 || answers[0] != "remote-only" {
						return nil, denied
					}
					if tc == "second-prompt" {
						_, err = ask("", "", []string{"private challenge"}, []bool{false})
					} else {
						_, err = ask("", "private notice", nil, nil)
					}
					return nil, err
				}
			}
			addr, pin := serveSSH(t, server, false, nil)
			host, port, _ := net.SplitHostPort(addr)
			v := map[string]string{"host": host, "port": port, "username": "upstream-user", "password": "remote-only", "fingerprint": pin}
			if tc == "wrong-upstream" {
				v["password"] = "incorrect"
			}
			if tc == "wrong-pin" {
				v["fingerprint"] = "incorrect"
			}
			grant := core.Grant{ID: "opaque-grant", Username: "local-user", Secret: "local-only"}
			r, local, config := startSSH(t, v, grant)
			if _, err := r.Debug.Command("basic", "ssh"); err != nil {
				t.Fatal(err)
			}
			if tc == "slow-input" {
				config.Auth = []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) {
					time.Sleep(catalog.HandshakeTimeout + 100*time.Millisecond)
					return grant.Secret, nil
				})}
			} else if tc == "wrong-local" {
				config.Auth = []ssh.AuthMethod{ssh.Password("incorrect")}
			}
			client, err := ssh.Dial("tcp", local, config)
			if tc == "wrong-local" {
				if err == nil || attempts.Load() != 0 || r.AuthFailures() == 0 {
					t.Fatal("invalid local login was not rejected before upstream authentication")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			s, err := client.NewSession()
			if tc == "wrong-upstream" || tc == "second-prompt" || tc == "wrong-pin" {
				event, want := "ssh.upstream_auth_failed", int32(1)
				if tc == "wrong-pin" {
					event, want = "ssh.host_key_rejected", 0
				}
				var failure *ssh.OpenChannelError
				if !errors.As(err, &failure) || failure.Reason != ssh.ConnectionFailed || attempts.Load() != want {
					t.Fatal("unexpected channel result or upstream authentication count")
				}
				log, e := r.Debug.Command("read", "ssh")
				if e != nil || !strings.Contains(string(log), event) {
					t.Fatal("missing failure stage", event)
				}
				for _, sensitive := range []string{host, grant.ID, grant.Username, grant.Secret, v["username"], v["password"], pin, "private challenge", "ssh: handshake failed"} {
					if strings.Contains(string(log), sensitive) || strings.Contains(failure.Message, sensitive) {
						t.Fatal("sensitive detail in handshake diagnostic")
					}
				}
				return
			}
			if err != nil || attempts.Load() != 1 || r.HostFailures() != 0 {
				t.Fatal("failed to establish trusted session", err)
			}
			if err = s.RequestPty("xterm-256color", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
			var output strings.Builder
			s.Stdin, s.Stdout = strings.NewReader("ping"), &output
			if err = s.Shell(); err != nil {
				t.Fatal(err)
			}
			if err = s.Wait(); err != nil || output.String() != "shell-ready\r\npong\r\n" {
				t.Fatal("incomplete shell exchange", err)
			}
			r.Revoke(grant.ID)
			waitClosed(t, client)
		})
	}
}

func TestKnownHostAlternatives(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := ssh.NewPublicKey(key.Public())
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := ssh.NewPublicKey(other.Public())
	mismatch := &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Key: ed}}}
	if algos := otherHostKeys(nil, ec, mismatch); len(algos) != 1 || algos[0] != ed.Type() {
		t.Fatal("expected only the known host key format")
	}
	mismatch.Want = append(mismatch.Want, knownhosts.KnownKey{Key: ec})
	for _, err := range []error{&knownhosts.KeyError{}, &knownhosts.RevokedError{}, denied, mismatch} {
		if len(otherHostKeys(nil, ed, err)) != 0 {
			t.Fatal("retried unknown, revoked or changed host key")
		}
	}
}

func waitClosed(t *testing.T, client *ssh.Client) {
	t.Helper()
	closed := make(chan struct{})
	go func() { client.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("revocation left session alive")
	}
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
			r, local, config := startSSH(t, v, core.Grant{ID: "grant", Secret: "session-only"})
			if tc == "key" {
				key, _ := ssh.NewSignerFromKey(session.SSHKey("session-only"))
				config.Auth = []ssh.AuthMethod{ssh.PublicKeys(key)}
			}
			client, e := ssh.Dial("tcp", local, config)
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
				duplicate, e := ssh.Dial("tcp", local, config)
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
			waitClosed(t, client)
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
	for _, tc := range []struct {
		kind           byte
		payload        []byte
		name, path, to string
	}{
		{9, str("/report"), "SETSTAT", "/report", ""},
		{10, str("handle"), "FSETSTAT", "/report", ""},
		{16, str("/report"), "REALPATH", "/report", ""},
		{19, str("/link"), "READLINK", "/link", ""},
		{20, append(str("/report"), str("/link")...), "SYMLINK", "/report", "/link"},
		{200, append(str("opaque"), str("private")...), "EXTENDED", "", ""},
		{99, str("private"), "UNKNOWN", "", ""},
	} {
		run(true, tc.kind, 7, tc.payload)
		op := s.pending[7]
		if op.kind != tc.kind || op.name != tc.name || op.path != tc.path || op.to != tc.to {
			t.Fatal("wrong SFTP request", op)
		}
		run(false, 101, 7, []byte{0, 0, 0, 3})
		if len(s.pending) != 0 {
			t.Fatal("unmatched status")
		}
	}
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

func TestClosingOnlyPendingExec(t *testing.T) {
	var hits atomic.Int32
	addr, pin := mockSSH(t, false, &hits)
	host, port, _ := net.SplitHostPort(addr)
	r := core.New(core.Profile{Kind: "ssh", Access: "loopback"})
	defer r.Close()
	l, err := r.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	g := &gateway{r: r, host: signer, policy: func(_ context.Context, v any) (bool, error) {
		if v.(core.Fields)["command"] == "pending" {
			return false, core.ErrConfirm
		}
		return true, nil
	}}
	if err := g.addHop(map[string]string{"host": host, "port": port, "username": "up", "password": "remote-only", "fingerprint": pin}); err != nil {
		t.Fatal(err)
	}
	core.ServeTCP(l, g.handle)
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "kms", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ch, _, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ch.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"pending"})); err != nil {
		t.Fatal(err)
	}
	waitFor := func(pending bool) uint32 {
		t.Helper()
		end := time.Now().Add(2 * time.Second)
		for time.Now().Before(end) {
			if id := r.PendingApproval(); (id != 0) == pending {
				return id
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("wrong prompt state")
		return 0
	}
	id := waitFor(true)
	ch.Close()
	waitFor(false)
	if r.AnswerApproval(id, true) {
		t.Fatal("stale channel approved")
	}
	next, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := next.Output("other")
	if string(out) != "hello" || hits.Load() != 1 {
		t.Fatal("wrong upstream exec count", hits.Load())
	}
}
