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

var denied = errors.New("SSH access denied")

type hop struct {
	address string
	config  *ssh.ClientConfig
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
	address := net.JoinHostPort(v["host"], port)
	pin := v["fingerprint"]
	cfg := &ssh.ClientConfig{User: v["username"], HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if pin != "" && ssh.FingerprintSHA256(key) == pin || pin == "" && knownHost(address, key) == nil {
			return nil
		}
		g.r.HostFailed()
		return denied
	}}
	if (v["private_key"] == "") == (v["password"] == "") {
		return denied
	}
	if password := v["password"]; password != "" {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
			if len(questions) != 1 || len(echo) != 1 || echo[0] {
				return nil, denied
			}
			return []string{password}, nil
		})}
	} else {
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
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	g.hops = append(g.hops, hop{address, cfg})
	return nil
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
	local, channels, requests, err := ssh.NewServerConn(c, g.server(c))
	if err != nil {
		return
	}
	defer local.Close()
	go ssh.DiscardRequests(requests)
	ctx, cancel := context.WithCancel(g.r.Sessions.Context(c))
	defer cancel()
	go func() { local.Wait(); cancel() }()
	raw, err := core.UpstreamDialer(c)(ctx, "tcp", g.hops[0].address)
	if err != nil {
		return
	}
	defer raw.Close()
	var upstream *ssh.Client
	for _, h := range g.hops {
		link := raw
		if upstream != nil {
			link, err = upstream.DialContext(ctx, "tcp", h.address)
			if err != nil {
				return
			}
		}
		conn, ch, req, e := ssh.NewClientConn(link, h.address, h.config)
		if e != nil {
			return
		}
		upstream = ssh.NewClient(conn, ch, req)
		defer upstream.Close()
	}
	raw.SetDeadline(time.Time{})
	c.SetDeadline(time.Time{})
	go func() { upstream.Wait(); local.Close() }()
	flow := g.r.Flow(c)
	if flow.OnOperation("ssh.start", nil) != nil {
		return
	}
	defer flow.OnOperation("ssh.end", nil)
	slots := make(chan struct{}, 32)
	var channelID uint64
	for ch := range channels {
		select {
		case slots <- struct{}{}:
			channelID++
			stream := flow.Channel(channelID)
			go func() { defer func() { <-slots }(); g.channel(ctx, stream, upstream, ch) }()
		default:
			ch.Reject(ssh.ResourceShortage, "channel limit")
		}
	}
}
