package kafka

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"

	"github.com/twmb/franz-go/pkg/kmsg"
)

func TestKafkaDiscovery(t *testing.T) {
	b := brokerSet{"b.example:9093": 19101}
	for _, resp := range []kmsg.Response{
		&kmsg.MetadataResponse{Version: 12, Brokers: []kmsg.MetadataResponseBroker{{Host: "b.example", Port: 9093, NodeID: 7}}},
		&kmsg.FindCoordinatorResponse{Version: 2, Host: "b.example", Port: 9093},
		&kmsg.FindCoordinatorResponse{Version: 4, Coordinators: []kmsg.FindCoordinatorResponseCoordinator{{Host: "b.example", Port: 9093}}},
		&kmsg.DescribeClusterResponse{Version: 0, Brokers: []kmsg.DescribeClusterResponseBroker{{Host: "b.example", Port: 9093, NodeID: 7}}},
	} {
		h := requestHeader{resp.Key(), resp.GetVersion(), 51}
		var raw, out bytes.Buffer
		if err := replyKafka(&raw, h, resp); err != nil {
			t.Fatal(err)
		}
		packet, err := kafkaFrame(&raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.relay(&out, h, packet); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out.Bytes(), []byte("b.example")) || !bytes.Contains(out.Bytes(), []byte("127.0.0.1")) {
			t.Fatal("address leaked")
		}
		if (brokerSet{}).relay(&out, h, packet) == nil {
			t.Fatal("accepted unlisted endpoint")
		}
	}
}

func TestKafkaLocalAuth(t *testing.T) {
	w := core.New(core.Profile{Access: "session"})
	w.Sessions.Grant("session", "local-only")
	c, p := net.Pipe()
	defer c.Close()
	defer p.Close()
	w.Sessions.Track(p)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	p.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- localKafkaAuth(w, p, nil) }()
	if err := remoteAuth(c, map[string]string{"mechanism": "SCRAM-SHA-256", "username": "session", "password": "local-only"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.Sessions.Revoke("session")
	if w.Sessions.Count() != 0 {
		t.Fatal("missing grant")
	}
}

func TestKafkaAcksZero(t *testing.T) {
	req := kmsg.ProduceRequest{Version: 9, Acks: 0}
	packet := kmsg.NewRequestFormatter().AppendRequest(nil, &req, 1)[4:]
	h, err := header(packet)
	if err != nil {
		t.Fatal(err)
	}
	body, err := h.body(packet)
	if err != nil || body.(*kmsg.ProduceRequest).Acks != 0 {
		t.Fatal("invalid produce frame", err)
	}
}

func TestFlexibleHeaderTags(t *testing.T) {
	tags := []byte{2, 1, 2, 'x', 'y', 3, 0}
	h := requestHeader{0, 9, 7}
	req := kmsg.ProduceRequest{Version: 9, Acks: 1}
	packet := append(make([]byte, 10), tags...)
	parsed, err := h.body(req.AppendTo(packet))
	if err != nil || parsed.(*kmsg.ProduceRequest).Acks != 1 {
		t.Fatal("request tags", err)
	}
	h = requestHeader{3, 12, 7}
	response := kmsg.MetadataResponse{Version: 12, Brokers: []kmsg.MetadataResponseBroker{{Host: "node.example", Port: 9093}}}
	head := append([]byte{0, 0, 0, 7}, tags...)
	var out bytes.Buffer
	if err := (brokerSet{"node.example:9093": 19093}).relay(&out, h, response.AppendTo(head)); err != nil {
		t.Fatal(err)
	}
	frame, err := kafkaFrame(&out)
	if err != nil || !bytes.HasPrefix(frame, head) || !bytes.Contains(frame, []byte("127.0.0.1")) {
		t.Fatal("response tags or routing", err)
	}
	for _, bad := range [][]byte{nil, {1}, {1, 0, 2, 1}, {2, 1, 0, 1, 0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0}} {
		if _, err := skipTags(bad); err == nil {
			t.Fatal("accepted malformed tags", bad)
		}
	}
}

func TestCoordinatorErrorWithoutAddress(t *testing.T) {
	b := brokerSet{}
	for _, version := range []int16{2, 4} {
		for _, code := range []int16{0, 15} {
			response := &kmsg.FindCoordinatorResponse{ErrorCode: code, Coordinators: []kmsg.FindCoordinatorResponseCoordinator{{ErrorCode: code}}}
			h := requestHeader{10, version, 2}
			var in, out bytes.Buffer
			if err := replyKafka(&in, h, response); err != nil {
				t.Fatal(err)
			}
			packet, err := kafkaFrame(&in)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.relay(&out, h, packet); (err == nil) != (code != 0) {
				t.Fatal("coordinator address validation", version, code, err)
			}
		}
	}
}

func TestKafkaNegotiationAndEndpoints(t *testing.T) {
	cases := []struct {
		name string
		apis []kmsg.ApiVersionsResponseApiKey
		want []int16
	}{
		{
			name: "without-sasl-apis",
			apis: []kmsg.ApiVersionsResponseApiKey{{ApiKey: 3, MaxVersion: 12}, {ApiKey: 18, MaxVersion: 7}},
			want: []int16{3, 18},
		},
		{
			name: "zero-sasl-handshake-version",
			apis: []kmsg.ApiVersionsResponseApiKey{{ApiKey: 17, MaxVersion: 0}, {ApiKey: 36, MaxVersion: 2}, {ApiKey: 18, MaxVersion: 7}},
			want: []int16{18},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session, allowSession := negotiate(tc.apis, true)
			if _, has17 := allowSession[17]; has17 {
				t.Fatalf("allowSession must not permit API 17: %v", allowSession)
			}
			if _, has36 := allowSession[36]; has36 {
				t.Fatalf("allowSession must not permit API 36: %v", allowSession)
			}
			var got17, got36 *kmsg.ApiVersionsResponseApiKey
			for i := range session {
				switch session[i].ApiKey {
				case 17:
					got17 = &session[i]
				case 36:
					got36 = &session[i]
				}
			}
			if got17 == nil || got17.MinVersion != 1 || got17.MaxVersion != 1 {
				t.Fatalf("expected API 17 (MinVersion=1, MaxVersion=1) in session offer, got %+v", session)
			}
			if got36 == nil || got36.MinVersion != 0 || got36.MaxVersion != 1 {
				t.Fatalf("expected API 36 (MinVersion=0, MaxVersion=1) in session offer, got %+v", session)
			}
			if len(session) != len(tc.want)+2 {
				t.Fatalf("unexpected session offer count: got %+v", session)
			}

			loopback, allowLoopback := negotiate(tc.apis, false)
			if len(loopback) != len(tc.want) {
				t.Fatalf("unexpected loopback offer: got %+v", loopback)
			}
			for _, api := range loopback {
				if api.ApiKey == 17 || api.ApiKey == 36 {
					t.Fatalf("loopback offer must not include API %d: %+v", api.ApiKey, loopback)
				}
			}
			if _, has17 := allowLoopback[17]; has17 {
				t.Fatalf("allowLoopback must not permit API 17: %v", allowLoopback)
			}
			if _, has36 := allowLoopback[36]; has36 {
				t.Fatalf("allowLoopback must not permit API 36: %v", allowLoopback)
			}
		})
	}
	host, port := "2001:db8:0::1", int32(9093)
	if err := (brokerSet{"[2001:db8::1]:9093": 19093}).rewrite(&host, &port); err != nil || port != 19093 {
		t.Fatal(err)
	}
}
