package kafka

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"

	"github.com/twmb/franz-go/pkg/kmsg"
)

type brokerOpts struct {
	noSASL      bool
	omitSASLAPI bool
}

// A configurable broker fixture. Its upstream PLAIN credentials must never equal
// the client's SCRAM grant, and its advertised address must be rewritten.
func brokerFixture(l net.Listener, onMetadata func(net.Conn) error) error {
	return brokerFixtureWith(l, brokerOpts{}, onMetadata)
}

func brokerFixtureWith(l net.Listener, opts brokerOpts, onMetadata func(net.Conn) error) error {
	c, err := l.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	keys := []int16{18, 17, 36, 3}
	if opts.noSASL {
		keys = []int16{18, 3}
	}
	for _, key := range keys {
		buf, err := kafkaFrame(c)
		if err != nil {
			return err
		}
		h, err := header(buf)
		if err != nil || h.key != key {
			return kafkaError
		}
		req, err := h.body(buf)
		if err != nil {
			return err
		}
		var resp kmsg.Response
		switch r := req.(type) {
		case *kmsg.ApiVersionsRequest:
			apis := []kmsg.ApiVersionsResponseApiKey{
				{ApiKey: 0, MaxVersion: 12}, {ApiKey: 3, MaxVersion: 13},
				{ApiKey: 18, MaxVersion: 5}, {ApiKey: 19, MaxVersion: 2},
			}
			if !opts.omitSASLAPI {
				apis = []kmsg.ApiVersionsResponseApiKey{
					{ApiKey: 0, MaxVersion: 12}, {ApiKey: 3, MaxVersion: 13}, {ApiKey: 17, MaxVersion: 1},
					{ApiKey: 18, MaxVersion: 5}, {ApiKey: 36, MaxVersion: 2}, {ApiKey: 19, MaxVersion: 2},
				}
			}
			resp = &kmsg.ApiVersionsResponse{ApiKeys: apis}
		case *kmsg.SASLHandshakeRequest:
			if r.Mechanism != "PLAIN" {
				return kafkaError
			}
			resp = &kmsg.SASLHandshakeResponse{SupportedMechanisms: []string{"PLAIN"}}
		case *kmsg.SASLAuthenticateRequest:
			if string(r.SASLAuthBytes) != "\x00remote\x00fixture-only" {
				return kafkaError
			}
			resp = &kmsg.SASLAuthenticateResponse{}
		case *kmsg.MetadataRequest:
			if onMetadata != nil {
				return onMetadata(c)
			}
			resp = &kmsg.MetadataResponse{Brokers: []kmsg.MetadataResponseBroker{{Host: "node.example", Port: 9093, NodeID: 12}}}
		default:
			return kafkaError
		}
		if err := replyKafka(c, h, resp); err != nil {
			return err
		}
	}
	return nil
}

func TestKafkaTLSBridge(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: fixture.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() { done <- brokerFixture(l, nil) }()
	w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{"mechanism": "PLAIN", "username": "remote", "password": "fixture-only"}})
	w.Roots = x509.NewCertPool()
	w.Roots.AddCert(fixture.Certificate())
	w.Sessions.Grant("client", "local-only")
	app, proxy := net.Pipe()
	defer app.Close()
	w.Sessions.Track(proxy)
	defer proxy.Close()
	app.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		defer proxy.Close()
		handle(w, proxy, l.Addr().String(), brokerSet{"node.example:9093": 19094})
	}()

	// Simulate a new client, its fallback, and version filtering.
	if _, err := app.Write(kmsg.NewRequestFormatter().AppendRequest(nil, &kmsg.ApiVersionsRequest{Version: 5, NodeID: -1}, 9)); err != nil {
		t.Fatal(err)
	}
	packet, err := kafkaFrame(app)
	var fallback kmsg.ApiVersionsResponse
	if err != nil || binary.BigEndian.Uint32(packet) != 9 || fallback.ReadFrom(packet[4:]) != nil || fallback.ErrorCode != 35 {
		t.Fatal("expected v0 fallback", err)
	}
	var versions kmsg.ApiVersionsResponse
	if err := exchange(app, &kmsg.ApiVersionsRequest{Version: 4, ClientSoftwareName: "test", ClientSoftwareVersion: "1"}, &versions); err != nil || versions.ErrorCode != 0 {
		t.Fatal("negotiate", err)
	}
	if len(versions.ApiKeys) != 5 || versions.ApiKeys[0].MaxVersion != 9 || versions.ApiKeys[1].MaxVersion != 12 {
		t.Fatal("incorrect version filtering")
	}
	if err := remoteAuth(app, map[string]string{"mechanism": "SCRAM-SHA-256", "username": "client", "password": "local-only"}); err != nil {
		t.Fatal("client SCRAM", err)
	}
	var meta kmsg.MetadataResponse
	if err := exchange(app, &kmsg.MetadataRequest{Version: 8}, &meta); err != nil {
		t.Fatal("metadata", err)
	}
	if len(meta.Brokers) != 1 || meta.Brokers[0].Host != "127.0.0.1" || meta.Brokers[0].Port != 19094 || meta.Brokers[0].NodeID != 12 {
		t.Fatal("broker mapping")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRevokeFullKafkaPipeline(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	broker, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: fixture.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
		"brokers": broker.Addr().String(), "mechanism": "PLAIN", "username": "remote", "password": "fixture-only",
	}})
	defer w.Close()
	w.Roots = x509.NewCertPool()
	w.Roots.AddCert(fixture.Certificate())
	if !w.Grant(core.Grant{ID: "client", Secret: "local-only"}) || !w.Grant(core.Grant{ID: "other", Secret: "remain"}) {
		t.Fatal("grant")
	}
	local, err := w.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if err := Start(w, local); err != nil {
		t.Fatal(err)
	}
	full := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- brokerFixture(broker, func(c net.Conn) error {
			// One response is blocked on the broker, 64 are queued, and
			// the last request has been written but cannot enter the queue.
			for range 65 {
				if _, err := kafkaFrame(c); err != nil {
					return err
				}
			}
			close(full)
			if _, err := c.Read(make([]byte, 1)); err == nil {
				return fmt.Errorf("unexpected command")
			} else if e, ok := err.(net.Error); ok && e.Timeout() {
				return err
			}
			return nil
		})
	}()
	client, err := net.DialTimeout("tcp", local.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := remoteAuth(client, map[string]string{"mechanism": "SCRAM-SHA-256", "username": "client", "password": "local-only"}); err != nil {
		t.Fatal(err)
	}
	formatter := kmsg.NewRequestFormatter()
	for i := range 66 {
		if _, err := client.Write(formatter.AppendRequest(nil, &kmsg.MetadataRequest{Version: 8}, int32(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-full:
	case err := <-done:
		t.Fatal("broker closed early", err)
	case <-time.After(3 * time.Second):
		t.Fatal("pipeline did not fill")
	}
	w.Revoke("client")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream outlived revocation")
	}
	if _, ok := w.Sessions.Lookup("other"); !ok || w.Sessions.Count() != 0 {
		t.Fatal("unexpected session state")
	}
}

func testNamedTLSServer(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

func runKafkaBridgeCase(t *testing.T, w *core.Runtime, addr string) {
	t.Helper()
	w.Sessions.Grant("client", "local-only")
	app, proxy := net.Pipe()
	defer app.Close()
	w.Sessions.Track(proxy)
	defer proxy.Close()
	app.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		defer proxy.Close()
		handle(w, proxy, addr, brokerSet{"node.example:9093": 19094})
	}()
	var versions kmsg.ApiVersionsResponse
	if err := exchange(app, &kmsg.ApiVersionsRequest{Version: 4, ClientSoftwareName: "test", ClientSoftwareVersion: "1"}, &versions); err != nil || versions.ErrorCode != 0 {
		t.Fatal("negotiate", err, versions.ErrorCode)
	}
	if err := remoteAuth(app, map[string]string{"mechanism": "SCRAM-SHA-256", "username": "client", "password": "local-only"}); err != nil {
		t.Fatal("client SCRAM", err)
	}
	var meta kmsg.MetadataResponse
	if err := exchange(app, &kmsg.MetadataRequest{Version: 8}, &meta); err != nil {
		t.Fatal("metadata", err)
	}
	if len(meta.Brokers) != 1 || meta.Brokers[0].Host != "127.0.0.1" || meta.Brokers[0].Port != 19094 || meta.Brokers[0].NodeID != 12 {
		t.Fatal("broker mapping", meta.Brokers)
	}
}

func TestKafkaUpstreamModes(t *testing.T) {
	t.Run("SASL_PLAINTEXT", func(t *testing.T) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan error, 1)
		go func() { done <- brokerFixtureWith(l, brokerOpts{}, nil) }()
		w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
			"upstream_transport": "plaintext",
			"mechanism":          "PLAIN",
			"username":           "remote",
			"password":           "fixture-only",
		}})
		defer w.Close()
		runKafkaBridgeCase(t, w, l.Addr().String())
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("PLAINTEXT_NONE", func(t *testing.T) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan error, 1)
		go func() { done <- brokerFixtureWith(l, brokerOpts{noSASL: true, omitSASLAPI: true}, nil) }()
		w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
			"upstream_transport": "plaintext",
			"mechanism":          "NONE",
		}})
		defer w.Close()
		runKafkaBridgeCase(t, w, l.Addr().String())
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("SSL_NONE_PINNED", func(t *testing.T) {
		fixture := httptest.NewTLSServer(nil)
		defer fixture.Close()
		l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: fixture.TLS.Certificates})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		sum := sha256.Sum256(fixture.Certificate().Raw)
		done := make(chan error, 1)
		go func() { done <- brokerFixtureWith(l, brokerOpts{noSASL: true, omitSASLAPI: true}, nil) }()
		w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
			"upstream_transport": "tls",
			"mechanism":          "NONE",
			"tls_cert_sha256":    hex.EncodeToString(sum[:]),
		}})
		defer w.Close()
		runKafkaBridgeCase(t, w, l.Addr().String())
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("TLS_CUSTOM_SERVER_NAME", func(t *testing.T) {
		cert, pool := testNamedTLSServer(t, "kafka.internal.example")
		l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan error, 1)
		go func() { done <- brokerFixtureWith(l, brokerOpts{}, nil) }()
		w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
			"upstream_transport": "tls",
			"mechanism":          "PLAIN",
			"username":           "remote",
			"password":           "fixture-only",
			"tls_server_name":    "kafka.internal.example",
		}})
		w.Roots = pool
		defer w.Close()
		runKafkaBridgeCase(t, w, l.Addr().String())
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("DEFAULT_TLS_NO_DOWNGRADE", func(t *testing.T) {
		up, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer up.Close()
		w := core.New(core.Profile{Kind: "kafka", Access: "session", Values: map[string]string{
			"mechanism": "PLAIN",
			"username":  "remote",
			"password":  "fixture-only",
		}})
		defer w.Close()
		if _, err := w.Debug.Command("basic", "kafka"); err != nil {
			t.Fatal(err)
		}
		w.Sessions.Grant("client", "local-only")
		app, proxy := net.Pipe()
		defer app.Close()
		w.Sessions.Track(proxy)
		defer proxy.Close()
		app.SetDeadline(time.Now().Add(5 * time.Second))
		go func() {
			defer proxy.Close()
			handle(w, proxy, up.Addr().String(), brokerSet{"node.example:9093": 19094})
		}()

		up.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := up.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		var prefix [1]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil || prefix[0] != 0x16 {
			t.Fatal("missing TLS ClientHello", err)
		}
		io.WriteString(conn, "-ERR plaintext broker\r\n")
		wire, _ := io.ReadAll(conn)
		if bytes.Contains(wire, []byte("fixture-only")) || bytes.Contains(wire, []byte("local-only")) {
			t.Fatal("credentials sent to plaintext broker")
		}
		var versions kmsg.ApiVersionsResponse
		if err := exchange(app, &kmsg.ApiVersionsRequest{Version: 4}, &versions); err == nil {
			t.Fatal("expected proxy to close on TLS handshake failure")
		}
		log, err := w.Debug.Command("read", "kafka")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(log, []byte("upstream.tls_failed")) || !bytes.Contains(log, []byte("tls_record")) {
			t.Fatalf("expected upstream.tls_failed with tls_record in debug log, got: %s", string(log))
		}
	})
}
