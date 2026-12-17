package session

import (
	"crypto/ed25519"
	"crypto/sha256"
	"net"
)

// Derive a short-lived key from a random, process-bound grant. The CLI
// exposes only the public half and the agent socket to system ssh.
func SSHKey(secret string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("MacKMS SSH grant\x00" + secret))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Never expose a public verifier derived from a user-chosen password. Only
// random process grants can use the one-shot key, consumed after proof.
func (m *Manager) TemporarySSHSecret(id string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok || g.username != "" || g.sshUsed {
		return "", false
	}
	return g.secret, true
}

func (m *Manager) BindSSHKey(c net.Conn, id, secret string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	b := m.clients[c]
	if !ok || m.closed || b == nil || b.grant != "" || g.username != "" || g.sshUsed || g.secret != secret {
		return false
	}
	g.sshUsed = true
	m.grants[id] = g
	b.grant = id
	return true
}
