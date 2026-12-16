package kafka

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"

	"github.com/twmb/franz-go/pkg/kmsg"
)

// A small TLS broker fixture. Its upstream PLAIN credentials must never equal
// the client's SCRAM grant, and its advertised address must be rewritten.
func brokerFixture(l net.Listener, onMetadata func(net.Conn) error) error {
	c, err := l.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	for _, key := range []int16{18, 17, 36, 3} {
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
			resp = &kmsg.ApiVersionsResponse{ApiKeys: []kmsg.ApiVersionsResponseApiKey{
				{ApiKey: 0, MaxVersion: 12}, {ApiKey: 3, MaxVersion: 13}, {ApiKey: 17, MaxVersion: 1},
				{ApiKey: 18, MaxVersion: 5}, {ApiKey: 36, MaxVersion: 2}, {ApiKey: 19, MaxVersion: 2},
			}}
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
	w := core.New(core.Profile{Access: "session", Values: map[string]string{"mechanism": "PLAIN", "username": "remote", "password": "fixture-only"}})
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
	w := core.New(core.Profile{Access: "session", Values: map[string]string{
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
