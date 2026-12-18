package mysql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/packet"
	"github.com/go-mysql-org/go-mysql/server"
)

func TestClientDisconnectCancelsUnsentQuery(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	commands := readCommands(ctx, cancel, &server.Conn{Conn: packet.NewConn(local)})
	go func() {
		_, _ = peer.Write([]byte{2, 0, 0, 0, mysql.COM_QUERY, '1'})
		peer.Close()
	}()
	if msg := <-commands; len(msg.packet) != 6 || msg.packet[4] != mysql.COM_QUERY {
		t.Fatal("missing query")
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("query still pending after client disconnect")
	}
}

type upstreamHandler struct {
	server.EmptyHandler
	db string
}

func (h *upstreamHandler) UseDB(name string) error {
	h.db = name
	return nil
}

func TestMySQLBridge(t *testing.T) {
	for _, tc := range []struct {
		name, clientDB, defaultDB, wantDB string
	}{
		{"client overrides default", "orders", "inventory", "orders"},
		{"default only", "", "inventory", "inventory"},
		{"client only", "orders", "", "orders"},
		{"no database", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testMySQLBridge(t, tc.clientDB, tc.defaultDB, tc.wantDB, true, true)
		})
	}
	t.Run("loopback TLS", func(t *testing.T) { testMySQLBridge(t, "", "tls-db", "tls-db", true, true) })
	t.Run("legacy result format", func(t *testing.T) { testMySQLBridge(t, "", "", "", false, false) })
	t.Run("incompatible result format", func(t *testing.T) { testMySQLBridge(t, "", "", "", true, false) })
}

func testMySQLBridge(t *testing.T, clientDB, defaultDB, wantDB string, clientDeprecatesEOF, serverDeprecatesEOF bool) {
	tlsServer := httptest.NewTLSServer(nil)
	defer tlsServer.Close()
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	host, port, _ := net.SplitHostPort(upstream.Addr().String())
	mysqlServer := server.NewServer("8.0.36-test", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, tlsServer.TLS.Clone())
	if !serverDeprecatesEOF {
		if err := mysqlServer.UnsetCapability(mysql.CLIENT_DEPRECATE_EOF); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		handler := &upstreamHandler{}
		backend, err := mysqlServer.NewConn(c, "upstream", "remote-only", handler)
		if err != nil {
			done <- err
			return
		}
		if handler.db != wantDB {
			t.Errorf("upstream handshake database = %q, want %q", handler.db, wantDB)
		}
		if clientDeprecatesEOF && !serverDeprecatesEOF {
			backend.ResetSequence()
			if _, err := backend.ReadPacket(); err == nil {
				done <- fmt.Errorf("incompatible session forwarded a command")
				return
			}
			done <- nil
			return
		}
		done <- backend.HandleCommand()
	}()
	values := map[string]string{"username": "upstream", "password": "remote-only", "host": host, "port": port}
	if defaultDB != "" {
		values["database"] = defaultDB
	}
	if defaultDB == "tls-db" {
		values["local_tls"] = "enabled"
	}
	w := core.New(core.Profile{Kind: "mysql", Access: "session", Values: values})
	w.Roots = x509.NewCertPool()
	w.Roots.AddCert(tlsServer.Certificate())
	w.Sessions.Grant("session", "local-only")
	defer w.Close()
	local, err := w.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if err := Start(w, local); err != nil {
		t.Fatal(err)
	}
	connect := func(pass string) (*client.Conn, error) {
		return client.ConnectWithTimeout(local.Addr().String(), "session", pass, clientDB, 3*time.Second, func(c *client.Conn) error {
			c.ReadTimeout = 5 * time.Second
			if defaultDB == "tls-db" {
				// The fixture is ephemeral. Production upstream verification is exercised separately.
				c.SetTLSConfig(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
			}
			if !clientDeprecatesEOF {
				c.UnsetCapability(mysql.CLIENT_DEPRECATE_EOF)
			}
			return nil
		})
	}
	if c, err := connect("invalid"); err == nil {
		c.Close()
		t.Fatal("bad credentials accepted")
	}
	c, err := connect("local-only")
	if clientDeprecatesEOF && !serverDeprecatesEOF {
		if err == nil {
			c.Close()
			t.Fatal("incompatible EOF modes accepted")
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		select {
		case e := <-done:
			t.Fatal(fmt.Errorf("remote: %w", e))
		default:
		}
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type confirmQuery struct{}

func (confirmQuery) Allow(context.Context, any) (bool, error) { return false, core.ErrConfirm }

func TestApprovalAndClientExit(t *testing.T) {
	for _, mode := range []string{"quit", "extra-command", "close", "online"} {
		t.Run(mode, func(t *testing.T) {
			fixture := httptest.NewTLSServer(nil)
			defer fixture.Close()
			upstream, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			host, port, _ := net.SplitHostPort(upstream.Addr().String())
			backend := server.NewServer("8.0.36-test", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, fixture.TLS.Clone())
			received := make(chan int, 1)
			go func() {
				c, e := upstream.Accept()
				if e != nil {
					received <- -1
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				srv, e := backend.NewConn(c, "up", "remote", &upstreamHandler{})
				if e != nil {
					received <- -1
					return
				}
				srv.ResetSequence()
				p, e := srv.ReadPacket()
				if e != nil {
					received <- 0
					return
				}
				if len(p) == 0 || p[0] != mysql.COM_QUERY || string(p[1:]) != "SELECT 1" {
					received <- -1
					return
				}
				received <- 1
			}()
			w := core.New(core.Profile{Kind: "mysql", Access: "session", Values: map[string]string{"username": "up", "password": "remote", "host": host, "port": port}})
			defer w.Close()
			w.Roots = x509.NewCertPool()
			w.Roots.AddCert(fixture.Certificate())
			w.Sessions.Grant("session", "local")
			l, err := w.ListenExtra()
			if err != nil {
				t.Fatal(err)
			}
			core.ServeTCP(l, func(c net.Conn) {
				handle(w, c, nil, confirmQuery{})
			})
			c, err := client.ConnectWithTimeout(l.Addr().String(), "session", "local", "", 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			send := func(code byte, body string) {
				c.ResetSequence()
				if err := c.WritePacket(append([]byte{0, 0, 0, 0, code}, body...)); err != nil {
					t.Fatal(err)
				}
			}
			send(mysql.COM_QUERY, "SELECT 1")
			until := time.Now().Add(time.Second)
			for w.PendingApproval() == 0 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			id := w.PendingApproval()
			if id == 0 {
				t.Fatal("no pending approval")
			}
			switch mode {
			case "quit":
				if err := c.Quit(); err != nil {
					t.Fatal(err)
				}
			case "extra-command":
				send(mysql.COM_PING, "")
				c.Close()
			case "close":
				c.Close()
			}
			want := 0
			if mode == "online" {
				want = 1
			} else {
				until = time.Now().Add(500 * time.Millisecond)
				for w.PendingApproval() != 0 && time.Now().Before(until) {
					time.Sleep(time.Millisecond)
				}
			}
			accepted := w.AnswerApproval(id, true)
			select {
			case got := <-received:
				if got != want || accepted != (want == 1) {
					t.Fatalf("approved=%t upstream=%d, want %d", accepted, got, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("upstream left pending")
			}
		})
	}
}
