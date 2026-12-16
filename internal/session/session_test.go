package session

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestGrantRevocation(t *testing.T) {
	w := New("session", 2)
	clients := map[string]net.Conn{}
	for _, key := range []string{"one", "two"} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		clients[key] = b
		w.Track(a)
		w.Grant(key, "pass"+key)
		if w.Authorize(a, key, "wrong") || !w.Authorize(a, key, "pass"+key) {
			t.Fatal("identity")
		}
	}
	w.Revoke("one")
	if w.Count() != 1 {
		t.Fatal("unexpected connection count")
	}
	clients["one"].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := clients["one"].Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	if w.Authorize(clients["one"], "one", "passone") {
		t.Fatal("reused revoked credentials")
	}
	w = New("loopback", 1)
	w.Track(clients["one"])
	if !w.Authorize(clients["one"], "", "") {
		t.Fatal("loopback")
	}
}

func TestNamedAndTemporaryGrants(t *testing.T) {
	m := New("session", 2)
	defer m.Close()
	fixed, fp := net.Pipe()
	defer fp.Close()
	cli, cp := net.Pipe()
	defer cp.Close()
	if !m.Track(fixed) || !m.Track(cli) || !m.GrantWithUsername("id-a", "fixed-pass", "orders") ||
		!m.Grant("id-b", "temporary") {
		t.Fatal("failed to create grants")
	}
	if m.GrantWithUsername("id-c", "different", "orders") || m.Grant("orders", "different") ||
		m.GrantWithUsername("id-c", "different", "id-b") || m.Grant("id-c", "fixed-pass") {
		t.Fatal("ambiguous grant accepted")
	}
	for _, user := range []string{"", "default", "id-a", "id-b", "wrong"} {
		if m.Authorize(fixed, user, "fixed-pass") {
			t.Fatalf("accepted a named login with %q", user)
		}
	}
	if _, ok := m.Lookup("id-a"); ok {
		t.Fatal("revocation ID must not double as a fixed username")
	}
	if p, ok := m.Lookup("orders"); !ok || p != "fixed-pass" || m.Authorize(fixed, "orders", "temporary") {
		t.Fatal("named challenge failed")
	}
	id, ok := m.AuthorizeGrant(fixed, "orders", "fixed-pass")
	if !ok || id != "id-a" || !m.Authorize(cli, "", "temporary") || !m.Authorize(cli, "default", "temporary") {
		t.Fatal("wrong grant binding")
	}
	m.Revoke("id-a")
	if _, ok := m.Lookup("orders"); ok || m.Count() != 1 || !m.Authorize(cli, "id-b", "temporary") {
		t.Fatal("revocation affected the wrong grant")
	}
	if !m.GrantWithUsername("new-id", "fixed-pass", "orders") {
		t.Fatal("could not reopen fixed login")
	}
	m.Revoke("id-a")
	if _, ok := m.Lookup("orders"); !ok {
		t.Fatal("stale expiration revoked the new grant")
	}
}

func TestSharedTokenMustBeUnique(t *testing.T) {
	m := New("session", 1)
	defer m.Close()
	if !m.Grant("first", "shared") || m.Grant("second", "shared") {
		t.Fatal("duplicate token accepted")
	}
	m.Revoke("first")
	if !m.Grant("second", "shared") {
		t.Fatal("token not released")
	}
}

func TestGrantBindingAndCancellation(t *testing.T) {
	m := New("session", 2)
	defer m.Close()
	first, p := net.Pipe()
	defer p.Close()
	second, q := net.Pipe()
	defer q.Close()
	defer second.Close()
	if !m.Grant("first", "one") || !m.Grant("second", "two") || !m.Track(first) || !m.Track(second) {
		t.Fatal("setup failed")
	}
	ctx := m.Context(first)
	if !m.Authorize(first, "", "one") || !m.Authorize(second, "", "two") ||
		m.Authorize(first, "", "two") || m.Track(first) {
		t.Fatal("changed the identity of an established connection")
	}
	m.Revoke("first")
	if ctx.Err() == nil || m.Context(first).Err() == nil || m.Context(second).Err() != nil || m.Count() != 1 {
		t.Fatal("cancellation did not follow connection ownership")
	}
	ctx = m.Context(second)
	m.Untrack(second)
	if ctx.Err() == nil {
		t.Fatal("normal close did not cancel upstream")
	}
}
