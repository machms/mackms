// Package core owns loopback listeners, connection limits and TLS policy.
package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/session"
)

type Grant struct {
	Action, ID, Secret, App, Socket, Relay string
	Username                               string
	Expires                                int64
	WorkerPID                              int
}

type Profile struct {
	Capture    *CaptureConfig
	SSHHostKey []byte

	Name, Version     string
	HTTP              json.RawMessage
	Bindings          map[string]string
	Socket, Relay     string
	Router            bool
	Kind              string
	Port              int
	Access            string
	BucketMode        string `json:"bucketMode,omitempty"`
	Interceptor       string `json:"interceptor,omitempty"`
	InterceptorSHA256 string `json:"interceptorSHA256,omitempty"`
	Values            map[string]string
}

// StartFunc prepares all listeners synchronously and starts serving in the
// background. The caller acknowledges readiness only after it returns nil.
type StartFunc func(*Runtime, net.Listener) error

type Runtime struct {
	Config                     Profile
	Sessions                   *session.Manager
	Debug                      DebugLog
	recorder                   *recorder
	authFailures, hostFailures atomic.Uint32

	nextConn        atomic.Uint64
	Roots           *x509.CertPool
	Register        func(Grant) bool
	Revoked         func(string)
	listeners       []net.Listener
	mu              sync.Mutex
	closed          bool
	prompt          *confirmation
	promptSeq       uint32
	promptEpoch     uint64
	approvalsLocked bool
	validUntil      map[string]time.Time
	expiry          map[string]*time.Timer // nil timer for a grant with no expiry
}

func New(cfg Profile) *Runtime {
	return &Runtime{Config: cfg, Sessions: session.New(cfg.Access, catalog.MaxConnections), expiry: make(map[string]*time.Timer), validUntil: make(map[string]time.Time)}
}

func Open(cfg Profile, start StartFunc) (*Runtime, error) {
	spec, ok := catalog.Protocols[cfg.Kind]
	if !ok || start == nil || !spec.Supports(cfg.Access) || cfg.Port < 1024 || cfg.Port > 65535 {
		return nil, errors.New("invalid proxy configuration")
	}
	if cfg.BucketMode != "" {
		if _, ok := spec.Field("bucket"); !ok || (cfg.BucketMode != "original" && cfg.BucketMode != "alias") {
			return nil, errors.New("invalid bucket mode")
		}
	}
	if (cfg.Interceptor == "") != (cfg.InterceptorSHA256 == "") || cfg.Interceptor != "" && cfg.Kind != "trino" && cfg.Kind != "mysql" && cfg.Kind != "ssh" {
		return nil, errors.New("invalid interceptor for protocol")
	}
	if cfg.Kind != "http" && (len(cfg.HTTP) != 0 && string(cfg.HTTP) != "null" || len(cfg.Bindings) != 0 || cfg.Socket != "" || cfg.Relay != "" || cfg.Router) {
		return nil, errors.New("invalid HTTP fields for protocol")
	}
	if err := spec.Validate(cfg.Values); err != nil {
		return nil, err
	}
	r := New(cfg)
	var l net.Listener
	var err error
	if cfg.Capture != nil {
		r.recorder, err = newRecorder(cfg)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Kind == "http" && cfg.Socket != "" && !cfg.Router {
		var socket net.Listener
		socket, err = net.Listen("unix", cfg.Socket)
		if err == nil {
			r.listeners = append(r.listeners, socket)
			err = os.Chmod(cfg.Socket, 0600)
			l = &listener{socket, r}
		}
	} else {
		l, err = r.listen(cfg.Port)
	}
	if err == nil {
		err = start(r, l)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// ListenExtra is used during Start only. All listeners share a connection budget.
func (r *Runtime) ListenExtra() (net.Listener, error) { return r.listen(0) }

func (r *Runtime) listen(port int) (net.Listener, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	r.listeners = append(r.listeners, l)
	return &listener{l, r}, nil
}

// Grant serializes publication with expiry and revocation. The router mapping
// must exist before the session can authenticate a request.
func (r *Runtime) Grant(q Grant) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until := time.Unix(q.Expires, 0)
	_, exists := r.expiry[q.ID]
	if r.closed || exists || q.ID == "" || q.Secret == "" || q.Expires != 0 && !until.After(time.Now()) {
		return false
	}
	if r.Register != nil && !r.Register(q) {
		return false
	}
	if q.Expires != 0 && !until.After(time.Now()) || !r.Sessions.GrantWithUsername(q.ID, q.Secret, q.Username) {
		if r.Register != nil && r.Revoked != nil {
			r.Revoked(q.ID)
		}
		return false
	}
	var timer *time.Timer
	if q.Expires != 0 {
		r.validUntil[q.ID] = until
		id := q.ID
		timer = time.AfterFunc(time.Until(until), func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			// Stop cannot cancel a callback already waiting for this mutex.
			if r.expiry[id] == timer {
				r.revoke(id)
			}
		})
	}
	r.expiry[q.ID] = timer
	return true
}

func (r *Runtime) Revoke(id string) {
	if id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.revoke(id)
	}
}

func (r *Runtime) revoke(id string) {
	if timer := r.expiry[id]; timer != nil {
		timer.Stop()
	}
	delete(r.expiry, id)
	delete(r.validUntil, id)
	r.Sessions.Revoke(id)
	if r.Revoked != nil {
		r.Revoked(id)
	}
}

func (r *Runtime) Closed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *Runtime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	r.setLocked(true)
	r.Debug.stop()
	for _, timer := range r.expiry {
		if timer != nil {
			timer.Stop()
		}
	}
	clear(r.expiry)
	for _, l := range r.listeners {
		l.Close()
	}
	r.Sessions.Close()
	if r.recorder != nil {
		r.recorder.close()
	}
	if r.Revoked != nil {
		r.Revoked("")
	}
}

// Track before dispatch, including HTTP connections and auxiliary listeners.
type listener struct {
	net.Listener
	r *Runtime
}

func (l *listener) Accept() (net.Conn, error) {
	var delay time.Duration
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() && delay < 500*time.Millisecond {
				delay = max(5*time.Millisecond, delay*2)
				time.Sleep(delay)
				continue
			}
			// An unrecoverable accept error means this profile can no longer
			// serve all its endpoints. Fail the next control query as well.
			l.r.Close()
			return nil, err
		}
		delay = 0
		client := &connection{Conn: c, runtime: l.r, id: l.r.nextConn.Add(1), started: time.Now()}
		if l.r.Sessions.Track(client) {
			l.r.OnSessionStart(client)
			return client, nil
		}
		l.r.Debug.Log("connection.rejected")
		c.Close()
	}
}

type connection struct {
	net.Conn
	runtime *Runtime
	id      uint64
	started time.Time
	closed  atomic.Bool
}

func handshakeDeadline(c net.Conn) time.Time {
	if client, ok := c.(*connection); ok {
		return client.started.Add(catalog.HandshakeTimeout)
	}
	return time.Now().Add(catalog.HandshakeTimeout)
}

func (c *connection) Close() error {
	c.runtime.Sessions.Untrack(c)
	if !c.closed.Swap(true) {
		c.runtime.OnSessionEnd(c, time.Since(c.started))
	}
	return c.Conn.Close()
}

func ServeTCP(l net.Listener, handle func(net.Conn)) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(handshakeDeadline(c))
				handle(c)
			}()
		}
	}()
}

func (r *Runtime) TLSConfig(host string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: r.Roots}
}

// UpstreamDialer shares the original handshake budget with the downstream.
func UpstreamDialer(client net.Conn) func(context.Context, string, string) (net.Conn, error) {
	return UpstreamDialerUntil(handshakeDeadline(client))
}

// UpstreamDialerUntil binds dialing and all handshake I/O to one deadline.
// Cancellation closes the raw socket even after the deadline is cleared.
func UpstreamDialerUntil(deadline time.Time) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 8 * time.Second, Deadline: deadline}
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		context.AfterFunc(ctx, func() { conn.Close() })
		if err = conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func (r *Runtime) DialTLS(client net.Conn, address string) (*tls.Conn, error) {
	trace := r.Trace(client)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		trace.Log("upstream.invalid_address")
		return nil, err
	}
	ctx := r.Sessions.Context(client)
	raw, err := UpstreamDialer(client)(ctx, "tcp", address)
	if err != nil {
		trace.TransportError("upstream.dial_failed", err)
		return nil, err
	}
	conn := tls.Client(raw, r.TLSConfig(host))
	if err := conn.HandshakeContext(ctx); err != nil {
		trace.TransportError("upstream.tls_failed", err)
		raw.Close()
		return nil, err
	}
	trace.Log("upstream.tls_connected")
	return conn, nil
}
