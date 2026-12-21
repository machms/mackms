package core

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/machms/mackms/internal/session"
)

func config(t *testing.T) Profile {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return Profile{Kind: "redis", Access: "session", Port: l.Addr().(*net.TCPAddr).Port, Values: map[string]string{"host": "localhost", "port": "1", "password": "fixture"}}
}

func TestRejectBeforeDispatch(t *testing.T) {
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Kind = "missing" },
		func(p *Profile) { p.Access = "invalid" },
		func(p *Profile) { p.Port = 100 },
		func(p *Profile) { delete(p.Values, "password") },
		func(p *Profile) { p.Values["other"] = "x" },
		func(p *Profile) { p.Values["port"] = "0" },
		func(p *Profile) { p.Router = true },
		func(p *Profile) { p.Relay = "invalid" },
		func(p *Profile) {
			p.Kind = "s3"
			p.Values = map[string]string{"endpoint": "example.test", "region": "test", "bucket": "example", "ak": "id", "sk": "fixture"}
			p.BucketMode = "unknown"
		},
		func(p *Profile) {
			p.Kind = "s3"
			p.Values = map[string]string{"endpoint": "ftp://bad.example", "region": "test", "bucket": "example", "ak": "id", "sk": "fixture"}
		},
		func(p *Profile) {
			p.Kind = "aliyun-oss"
			p.Values = map[string]string{"endpoint": "http://oss-cn-hangzhou.aliyuncs.com", "region": "cn-hangzhou", "bucket": "example", "ak": "id", "sk": "fixture"}
		},
	} {
		cfg := config(t)
		change(&cfg)
		if _, err := Open(cfg, func(*Runtime, net.Listener) error { t.Fatal("invalid profile dispatched"); return nil }); err == nil {
			t.Fatal("invalid profile accepted")
		}
	}
}

func TestGrantPublicationAndCleanup(t *testing.T) {
	r := New(Profile{Access: "session"})
	registered := map[string]bool{}
	r.Register = func(q Grant) bool {
		if _, ok := r.Sessions.Lookup(q.ID); ok {
			t.Fatal("credential was visible before registration")
		}
		if q.ID == "invalid" {
			return false
		}
		registered[q.ID] = true
		return true
	}
	closed := 0
	r.Revoked = func(id string) {
		if id == "" {
			closed++
		}
		delete(registered, id)
	}
	grant := Grant{ID: "one", Secret: "test", Expires: time.Now().Add(time.Hour).Unix()}
	if r.Grant(Grant{ID: "old", Secret: "test", Expires: 1}) || r.Grant(Grant{ID: "invalid", Secret: "test"}) ||
		!r.Grant(grant) || r.Grant(grant) || r.Grant(Grant{ID: "duplicate", Secret: "test"}) {
		t.Fatal("wrong grant result")
	}
	r.Revoke("")
	if closed != 0 || len(registered) != 1 || !registered["one"] {
		t.Fatal("empty revoke or failed registration changed live routes", registered)
	}
	old := r.expiry["one"]
	r.Revoke("one")
	if old == nil || old.Stop() || len(r.expiry) != 0 || len(registered) != 0 {
		t.Fatal("early revoke left expiry or route behind")
	}
	if !r.Grant(grant) {
		t.Fatal("grant not released")
	}
	reopened := r.expiry["one"]
	r.Close()
	r.Close()
	if !r.Closed() || closed != 1 || reopened.Stop() || len(r.expiry) != 0 || r.Grant(grant) {
		t.Fatal("runtime shutdown left a grant timer alive")
	}
}

func TestUntilStoppedGrantAlongsideTimedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Profile{Access: "session"})
		defer r.Close()
		fixed := Grant{ID: "local", Username: "orders", Secret: "saved", Expires: 0}
		cli := Grant{ID: "run", Secret: "temporary", Expires: time.Now().Add(8 * time.Hour).Unix()}
		if !r.Grant(fixed) || !r.Grant(cli) {
			t.Fatal("could not start both grants")
		}
		connect := func(user, secret string) net.Conn {
			t.Helper()
			c, peer := net.Pipe()
			t.Cleanup(func() { peer.Close() })
			if !r.Sessions.Track(c) || !r.Sessions.Authorize(c, user, secret) {
				t.Fatal("connection rejected")
			}
			return c
		}
		direct := connect(fixed.Username, fixed.Secret)
		temporary := connect(cli.ID, cli.Secret)
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if r.Sessions.Context(temporary).Err() == nil || r.Sessions.Context(direct).Err() != nil ||
			r.Sessions.Count() != 1 || !r.Sessions.Authorize(direct, fixed.Username, fixed.Secret) {
			t.Fatal("only the timed grant should expire")
		}
		if _, ok := r.Sessions.Lookup(cli.ID); ok {
			t.Fatal("expired grant still authenticates")
		}
		connect(fixed.Username, fixed.Secret)
		r.Revoke(fixed.ID)
		if _, ok := r.Sessions.Lookup(fixed.Username); ok || r.Sessions.Count() != 0 || !r.Grant(fixed) {
			t.Fatal("revoked credentials or connections survived")
		}
		connect(fixed.Username, fixed.Secret)
		r.Close()
		if _, ok := r.Sessions.Lookup(fixed.Username); ok || r.Sessions.Count() != 0 || r.Grant(fixed) {
			t.Fatal("shutdown left fixed access active")
		}
	})
}

type transientListener struct {
	net.Listener
	err error
}

func (l *transientListener) Accept() (net.Conn, error) {
	if err := l.err; err != nil {
		l.err = nil
		return nil, err
	}
	return l.Listener.Accept()
}

func TestAcceptFailure(t *testing.T) {
	r := New(Profile{Access: "session"})
	defer r.Close()
	socket, err := r.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	l := socket.(*listener)
	backend := &transientListener{l.Listener, &net.OpError{Op: "accept", Err: syscall.EMFILE}}
	l.Listener = backend
	client, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r.Closed() {
		t.Fatal("temporary failure shut down worker")
	}
	backend.err = errors.New("unrecoverable")
	if _, err = l.Accept(); err == nil || !r.Closed() || r.Sessions.Count() != 0 {
		t.Fatal("permanent error left worker healthy")
	}
}

func TestRevokeInterruptsUpstreamWrite(t *testing.T) {
	r := New(Profile{Access: "session"})
	defer r.Close()
	c, peer := net.Pipe()
	defer peer.Close()
	if !r.Sessions.Track(c) || !r.Grant(Grant{ID: "one", Secret: "test"}) || !r.Sessions.Authorize(c, "", "test") {
		t.Fatal("authorize")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	up, err := UpstreamDialer(c)(r.Sessions.Context(c), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	slow, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	if err := up.(*net.TCPConn).SetWriteBuffer(1024); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := up.Write(buf); err != nil {
				done <- err
				return
			}
		}
	}()
	slow.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := slow.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	r.Revoke("one")
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revoked handler blocked on upstream")
	}
}

func TestStartupRollback(t *testing.T) {
	var addresses []string
	simulated := errors.New("module failed after second bind")
	_, err := Open(config(t), func(r *Runtime, l net.Listener) error {
		extra, err := r.ListenExtra()
		if err != nil {
			return err
		}
		addresses = []string{l.Addr().String(), extra.Addr().String()}
		return simulated
	})
	if !errors.Is(err, simulated) {
		t.Fatal(err)
	}
	for _, addr := range addresses {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal("listener was not released", err)
		}
		l.Close()
	}
}

func TestListenerTracksRevokedClients(t *testing.T) {
	r := New(Profile{Access: "session"})
	r.Sessions = session.New("session", 1)
	defer r.Close()
	l, err := r.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if !r.Sessions.Grant("session", "token") {
		t.Fatal("grant")
	}
	accepted := make(chan net.Conn, 1)
	ServeTCP(l, func(c net.Conn) {
		if !r.Sessions.Authorize(c, "session", "token") {
			return
		}
		accepted <- c
		c.Read(make([]byte, 1))
	})
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	client := dial()
	defer client.Close()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("no authorized connection")
	}
	second := dial()
	defer second.Close()
	checkClosed := func(c net.Conn) {
		t.Helper()
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("unexpected data")
		} else if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("connection still open")
		}
	}
	checkClosed(second)
	if r.Sessions.Count() != 1 {
		t.Fatal("unexpected count")
	}
	r.Sessions.Revoke("session")
	checkClosed(client)
	if r.Sessions.Count() != 0 {
		t.Fatal("uncleared client")
	}
}
