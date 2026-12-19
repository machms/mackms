// Package sshproxy terminates both SSH transports. Each local connection
// owns its entire chain, including every multiplexed upstream channel.
package sshproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/session"
	"github.com/machms/mackms/protocols/internal/interceptor"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var (
	denied     = errors.New("SSH access denied")
	errHostKey = errors.New("SSH host key rejected")
)

type hop struct {
	address, username, password, pin string
	signer                           ssh.Signer
}
type gateway struct {
	r        *core.Runtime
	host     ssh.Signer
	hops     []hop
	forwards map[string]bool
	policy   func(context.Context, any) (bool, error)
}

func knownHost(address string, key ssh.PublicKey) error {
	var paths []string
	u, err := user.Current()
	if err != nil {
		return denied
	}
	for _, path := range []string{"/etc/ssh/ssh_known_hosts", filepath.Join(u.HomeDir, ".ssh", "known_hosts")} {
		if _, e := os.Stat(path); e == nil {
			paths = append(paths, path)
		} else if !os.IsNotExist(e) {
			return denied
		}
	}
	if len(paths) == 0 {
		return denied
	}
	check, e := knownhosts.New(paths...)
	if e != nil {
		return denied
	}
	// Check against the intended hostname even when the TCP peer is a jump host.
	return check(address, &net.TCPAddr{}, key)
}

func (g *gateway) addHop(v map[string]string) error {
	port := v["port"]
	if port == "" {
		port = "22"
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 || v["host"] == "" || v["username"] == "" || strings.ContainsAny(v["host"], " \t\n\r\x00") {
		return denied
	}
	h := hop{address: net.JoinHostPort(v["host"], port), username: v["username"], password: v["password"], pin: v["fingerprint"]}
	if (v["private_key"] == "") == (v["password"] == "") {
		return denied
	}
	if h.password == "" {
		raw := []byte(v["private_key"])
		if decoded, e := base64.StdEncoding.DecodeString(string(raw)); e == nil {
			raw = decoded
		}
		var signer ssh.Signer
		var err error
		if v["passphrase"] != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(v["passphrase"]))
		} else {
			signer, err = ssh.ParsePrivateKey(raw)
		}
		if err != nil {
			return denied
		}
		if cert := v["certificate"]; cert != "" {
			key, _, _, _, e := ssh.ParseAuthorizedKey([]byte(cert))
			certificate, ok := key.(*ssh.Certificate)
			if e != nil || !ok || certificate.CertType != ssh.UserCert {
				return denied
			}
			signer, err = ssh.NewCertSigner(certificate, signer)
			if err != nil {
				return denied
			}
		}
		h.signer = signer
	}
	g.hops = append(g.hops, h)
	return nil
}

func (h hop) auth() []ssh.AuthMethod {
	if h.signer != nil {
		return []ssh.AuthMethod{ssh.PublicKeys(h.signer)}
	}
	answered := false
	return []ssh.AuthMethod{ssh.Password(h.password), ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
		// RFC 4256 permits informational messages even after the password.
		if len(questions) == 0 && len(echo) == 0 {
			return nil, nil
		}
		if answered || len(questions) != 1 || len(echo) != 1 || echo[0] {
			return nil, denied
		}
		answered = true
		return []string{h.password}, nil
	})}
}

func (h hop) verify(key ssh.PublicKey) error {
	if h.pin == "" {
		return knownHost(h.address, key)
	}
	if ssh.FingerprintSHA256(key) != h.pin {
		return errHostKey
	}
	return nil
}

func keyFormat(algo string) string {
	switch algo {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		return ssh.KeyAlgoRSA
	case ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01:
		return ssh.CertAlgoRSAv01
	}
	return algo
}

// A pin does not encode the key type. For known_hosts, only consider
// formats actually listed for this address, never unknown or revoked keys.
func otherHostKeys(algos []string, key ssh.PublicKey, checkErr error) []string {
	var known map[string]bool
	if checkErr != errHostKey {
		var mismatch *knownhosts.KeyError
		if !errors.As(checkErr, &mismatch) || len(mismatch.Want) == 0 {
			return nil
		}
		known = make(map[string]bool)
		for _, want := range mismatch.Want {
			known[want.Key.Type()] = true
		}
		if known[key.Type()] {
			return nil // A previously trusted key of this type changed.
		}
	}
	if algos == nil {
		algos = ssh.SupportedAlgorithms().HostKeys
	}
	var next []string
	for _, algo := range algos {
		format := keyFormat(algo)
		if format != key.Type() && (known == nil || known[format]) {
			next = append(next, algo)
		}
	}
	return next
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (g *gateway) connect(ctx context.Context, h hop, dial dialFunc, trace core.DebugCapture) (net.Conn, *ssh.Client, error) {
	var algorithms []string
	for {
		link, err := dial(ctx, "tcp", h.address)
		if err != nil {
			if algorithms != nil {
				g.r.HostFailed()
			}
			trace.TransportError("ssh.upstream_dial_failed", err)
			return nil, nil, err
		}
		cfg := ssh.ClientConfig{User: h.username, Auth: h.auth(), HostKeyAlgorithms: algorithms}
		stage := "ssh.upstream_handshake_failed"
		cfg.AuthCallback = func(*ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			stage = "ssh.upstream_auth_failed"
			return nil, nil
		}
		var verified bool
		var next []string
		cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			checkErr := h.verify(key)
			if checkErr == nil {
				verified = true
				return nil
			}
			// Rekey failures must terminate the established transport.
			if verified {
				g.r.HostFailed()
				return denied
			}
			next = otherHostKeys(algorithms, key, checkErr)
			return errHostKey
		}
		conn, ch, req, err := ssh.NewClientConn(link, h.address, &cfg)
		if err == nil {
			return link, ssh.NewClient(conn, ch, req), nil
		}
		if errors.Is(err, errHostKey) && len(next) > 0 {
			algorithms = next
			continue
		}
		if errors.Is(err, errHostKey) || algorithms != nil && !verified {
			g.r.HostFailed()
		} else {
			trace.TransportError(stage, err)
		}
		return nil, nil, err
	}
}

func Start(r *core.Runtime, l net.Listener) error {
	if len(r.Config.SSHHostKey) != ed25519.SeedSize {
		return denied
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(r.Config.SSHHostKey))
	if err != nil {
		return denied
	}
	g := &gateway{r: r, host: signer, forwards: make(map[string]bool)}
	v := r.Config.Values
	var chain []map[string]string
	if text := v["jump_hosts"]; text != "" {
		if json.Unmarshal([]byte(text), &chain) != nil || len(chain) == 0 || len(chain) > 4 {
			return denied
		}
	}
	for _, config := range append(chain, v) {
		if err := g.addHop(config); err != nil {
			return err
		}
	}
	if v["forwards"] != "" {
		for raw := range strings.SplitSeq(v["forwards"], ",") {
			addr, ok := catalog.BrokerAddress(strings.TrimSpace(raw))
			if !ok {
				return denied
			}
			g.forwards[addr] = true
		}
	}
	if r.Config.Interceptor != "" {
		policy, err := interceptor.Load("ssh", r.Config.Interceptor)
		if err != nil || policy.SHA256() != r.Config.InterceptorSHA256 {
			return denied
		}
		g.policy = policy.Allow
	}
	core.ServeTCP(l, g.handle)
	return nil
}

func (g *gateway) server(c net.Conn) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{MaxAuthTries: 4, NoClientAuth: g.r.Config.Access == "loopback"}
	cfg.AddHostKey(g.host)
	if cfg.NoClientAuth {
		return cfg
	}
	// Allow interactive login after key exchange. Retries do not extend it.
	cfg.PreAuthConnCallback = func(ssh.ServerPreAuthConn) {
		if err := c.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			c.Close()
		}
	}
	cfg.PasswordCallback = func(m ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if _, ok := g.r.Sessions.AuthorizeLogin(c, m.User(), string(password)); !ok {
			return nil, denied
		}
		return nil, nil
	}
	verifyKey := func(m ssh.ConnMetadata, key ssh.PublicKey) (string, error) {
		secret, ok := g.r.Sessions.TemporarySSHSecret(m.User())
		if !ok {
			return "", denied
		}
		want, _ := ssh.NewPublicKey(session.SSHKey(secret).Public())
		if !bytes.Equal(want.Marshal(), key.Marshal()) {
			return "", denied
		}
		return secret, nil
	}
	cfg.PublicKeyCallback = func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		_, err := verifyKey(m, key)
		return nil, err
	}
	cfg.VerifiedPublicKeyCallback = func(m ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
		secret, err := verifyKey(m, key)
		if err != nil || !g.r.Sessions.BindSSHKey(c, m.User(), secret) {
			return nil, denied
		}
		return nil, nil
	}
	cfg.AuthLogCallback = func(_ ssh.ConnMetadata, method string, err error) {
		if err != nil && method != "none" {
			g.r.AuthFailed(c)
		}
	}
	return cfg
}

func (g *gateway) handle(c net.Conn) {
	trace := g.r.Trace(c)
	local, channels, requests, err := ssh.NewServerConn(c, g.server(c))
	if err != nil {
		trace.TransportError("ssh.local_handshake_failed", err)
		return
	}
	defer local.Close()
	if err = c.SetDeadline(time.Time{}); err != nil {
		trace.TransportError("ssh.local_setup_failed", err)
		return
	}
	trace.Log("ssh.local_authenticated")
	go ssh.DiscardRequests(requests)
	ctx, cancel := context.WithCancel(g.r.Sessions.Context(c))
	defer cancel()
	go func() { local.Wait(); cancel() }()
	// All hops and host key negotiations share a fresh, bounded budget.
	dial := core.UpstreamDialerUntil(time.Now().Add(catalog.HandshakeTimeout))
	var raw net.Conn
	var upstream *ssh.Client
	for _, h := range g.hops {
		link, client, err := g.connect(ctx, h, dial, trace)
		if err != nil {
			// A fast failure may precede the client's first channel request.
			if ctx.Err() == nil && c.SetDeadline(time.Now().Add(time.Second)) == nil {
				if ch, ok := <-channels; ok {
					ch.Reject(ssh.ConnectionFailed, "upstream SSH setup failed")
				}
			}
			return
		}
		if raw == nil {
			raw = link
		}
		upstream = client
		defer upstream.Close()
		dial = client.DialContext
	}
	if err = raw.SetDeadline(time.Time{}); err != nil {
		trace.TransportError("ssh.upstream_setup_failed", err)
		return
	}
	go func() { upstream.Wait(); local.Close() }()
	flow := g.r.Flow(c)
	if flow.OnOperation("ssh.start", nil) != nil {
		trace.Log("ssh.recording_failed")
		return
	}
	defer flow.OnOperation("ssh.end", nil)
	trace.Log("ssh.ready")
	slots := make(chan struct{}, 32)
	var channelID uint64
	for ch := range channels {
		select {
		case slots <- struct{}{}:
			channelID++
			stream := flow.Channel(channelID)
			go func() { defer func() { <-slots }(); g.channel(ctx, stream, upstream, ch, trace) }()
		default:
			ch.Reject(ssh.ResourceShortage, "channel limit")
		}
	}
}
