// Package session binds local connections to revocable grants for a single profile.
package session

import (
	"context"
	"crypto/subtle"
	"net"
	"sync"
)

type credential struct {
	username string // Empty for temporary grants and token-only protocols.
	secret   string
	sshUsed  bool
}

type binding struct {
	grant  string
	ctx    context.Context
	cancel context.CancelFunc
}

type Manager struct {
	mu               sync.Mutex
	loopback, closed bool
	limit            int
	grants           map[string]credential
	clients          map[net.Conn]*binding
}

func New(access string, limit int) *Manager {
	return &Manager{loopback: access == "loopback", limit: limit, grants: make(map[string]credential), clients: make(map[net.Conn]*binding)}
}

func (m *Manager) Track(c net.Conn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || len(m.clients) >= m.limit || m.clients[c] != nil {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.clients[c] = &binding{ctx: ctx, cancel: cancel}
	return true
}

// Context follows a single downstream connection, including the period before
// authentication. A late dial after revocation must not start a new upstream.
func (m *Manager) Context(c net.Conn) context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b := m.clients[c]; b != nil {
		return b.ctx
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func (m *Manager) Untrack(c net.Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b := m.clients[c]; b != nil {
		delete(m.clients, c)
		b.cancel()
	}
}

// Bound returns the authenticated grant, never a credential from another session.
func (m *Manager) Bound(c net.Conn) (string, string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b := m.clients[c]; b != nil {
		g := m.grants[b.grant]
		return b.grant, g.username, g.secret
	}
	return "", "", ""
}

func (m *Manager) Count() uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uint32(len(m.clients))
}

func (m *Manager) Grant(id, secret string) bool {
	return m.GrantWithUsername(id, secret, "")
}

// The random grant ID is always the revocation key, even for a user-chosen login.
func (m *Manager) GrantWithUsername(id, secret, username string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.loopback || id == "" || secret == "" || id == username {
		return false
	}
	for key, g := range m.grants {
		// A shared listener must never resolve one token to multiple applications.
		if key == id || key == username || g.username == id || (username != "" && g.username == username) ||
			subtle.ConstantTimeCompare([]byte(secret), []byte(g.secret)) == 1 {
			return false
		}
	}
	m.grants[id] = credential{username: username, secret: secret}
	return true
}

// Lookup is for challenge-response protocols. Authorize must still succeed
// after the handshake, in case the grant was revoked while it was in progress.
func (m *Manager) Lookup(id string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.grants[id]; ok && g.username == "" {
		return g.secret, true
	}
	for _, g := range m.grants {
		if g.username != "" && g.username == id {
			return g.secret, true
		}
	}
	return "", false
}

func (m *Manager) Authorize(c net.Conn, id, secret string) bool {
	_, ok := m.AuthorizeGrant(c, id, secret)
	return ok
}

func (m *Manager) AuthorizeGrant(c net.Conn, id, secret string) (string, bool) {
	return m.authorize(c, id, secret, false)
}

// AuthorizeLogin requires a named login. Temporary grants use their exact ID,
// without the empty or Redis "default" username aliases.
func (m *Manager) AuthorizeLogin(c net.Conn, username, secret string) (string, bool) {
	return m.authorize(c, username, secret, true)
}

func (m *Manager) authorize(c net.Conn, id, secret string, named bool) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.clients[c]
	if b == nil || m.closed {
		return "", false
	}
	if m.loopback {
		return "", true
	}
	for key, g := range m.grants {
		match := id == g.username
		if g.username == "" {
			match = id == key || !named && (id == "" || id == "default")
		}
		if match && subtle.ConstantTimeCompare([]byte(g.secret), []byte(secret)) == 1 {
			if b.grant != "" && b.grant != key {
				return "", false
			}
			b.grant = key
			return key, true
		}
	}
	return "", false
}

func (m *Manager) Revoke(id string) {
	if id != "" {
		m.disconnect(id)
	}
}

func (m *Manager) Close() { m.disconnect("") }

func (m *Manager) disconnect(id string) {
	m.mu.Lock()
	if id == "" {
		m.closed = true
		clear(m.grants)
	} else {
		delete(m.grants, id)
	}
	var drop []net.Conn
	for c, b := range m.clients {
		if id == "" || b.grant == id {
			delete(m.clients, c)
			b.cancel()
			drop = append(drop, c)
		}
	}
	m.mu.Unlock()
	// Close may itself call Untrack.
	for _, c := range drop {
		c.Close()
	}
}
