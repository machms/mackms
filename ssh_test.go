package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/machms/mackms/internal/session"
	"golang.org/x/crypto/ssh"
)

// Exercise the platform OpenSSH client with an in-memory grant. The test
// server accepts only the derived public key, never a password.
func TestSSHWrapper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(priv)
	expected, _ := ssh.NewPublicKey(session.SSHKey("temporary-local").Public())
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "local-user" || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(expected) {
			return nil, errors.New("wrong key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		server, channels, req, e := ssh.NewServerConn(c, cfg)
		if e != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(req)
		for incoming := range channels {
			ch, req, e := incoming.Accept()
			if e != nil {
				return
			}
			for q := range req {
				if q.Type == "exec" {
					var cmd struct{ Command string }
					if ssh.Unmarshal(q.Payload, &cmd) != nil || cmd.Command != "-V" {
						q.Reply(false, nil)
						return
					}
					q.Reply(true, nil)
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{19}))
					ch.Close()
					break
				}
				q.Reply(false, nil)
			}
		}
	}()
	err := cli([]string{"ssh", "dev/alias", "-V"}, func(q request) (reply, error) {
		if q.Name != "dev/alias" || q.Action != "ssh" {
			t.Fatal("wrong service request")
		}
		return reply{SSHPublicKey: pub, Env: map[string]string{"host": "127.0.0.1", "port": port, "username": "local-user", "password": "temporary-local"}}, nil
	})
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 19 {
		t.Fatalf("unexpected ssh status %v", err)
	}
}
