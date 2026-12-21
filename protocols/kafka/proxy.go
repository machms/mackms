package kafka

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/core"

	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/xdg-go/scram"
)

var kafkaError = errors.New("unsupported kafka message")

// Bound the negotiated versions to avoid unhandled endpoint-bearing tags.
// Produce 10+ and Fetch 16+ can contain alternate leader endpoints (KIP-951).
var supported = map[int16]int16{
	0: 9, 1: 12, 2: 7, 3: 12, 8: 8, 9: 8, 10: 4, 11: 9, 12: 4, 13: 5, 14: 5, 15: 5, 16: 4,
	17: 1, 18: 4, 22: 4, 36: 1, 60: 1,
}

type brokerSet map[string]int32

func Start(w *core.Runtime, bootstrap net.Listener) error {
	endpoints := strings.Split(w.Config.Values["brokers"], ",")
	ports := brokerSet{}
	listeners := map[string]net.Listener{}
	for i, address := range endpoints {
		address, ok := catalog.BrokerAddress(address)
		if !ok || ports[address] != 0 {
			return kafkaError
		}
		l := bootstrap
		if i != 0 {
			var err error
			l, err = w.ListenExtra()
			if err != nil {
				return err
			}
		}
		ports[address] = int32(l.Addr().(*net.TCPAddr).Port)
		listeners[address] = l
	}
	for address, l := range listeners {
		core.ServeTCP(l, func(c net.Conn) { handle(w, c, address, ports) })
	}
	return nil
}

func (b brokerSet) rewrite(host *string, port *int32) error {
	addr, ok := catalog.BrokerAddress(net.JoinHostPort(*host, strconv.Itoa(int(*port))))
	if !ok {
		return kafkaError
	}
	local, ok := b[addr]
	if !ok {
		return kafkaError
	}
	*host, *port = "127.0.0.1", local
	return nil
}

func (b brokerSet) coordinator(code int16, host *string, port *int32) error {
	if code != 0 && *host == "" && *port <= 0 {
		return nil
	}
	return b.rewrite(host, port)
}

type requestHeader struct {
	key, version int16
	id           uint32
}

func kafkaFrame(r io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n < 4 || n > 32<<20 {
		return nil, kafkaError
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func writeFrame(w io.Writer, b []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}
func header(b []byte) (requestHeader, error) {
	if len(b) < 10 {
		return requestHeader{}, kafkaError
	}
	h := requestHeader{int16(binary.BigEndian.Uint16(b)), int16(binary.BigEndian.Uint16(b[2:])), binary.BigEndian.Uint32(b[4:])}
	if max, ok := supported[h.key]; !ok || h.version < 0 || (h.key != 18 && h.version > max) {
		return h, kafkaError
	}
	return h, nil
}

// Client libraries probe with their newest ApiVersions version. Signal
// UNSUPPORTED_VERSION in v0 format so they can negotiate a safe fallback.
func replyVersions(w io.Writer, h requestHeader, versions []kmsg.ApiVersionsResponseApiKey) error {
	resp := kmsg.NewApiVersionsResponse()
	resp.ApiKeys = versions
	for _, v := range versions {
		if v.ApiKey == 18 && h.version >= v.MinVersion && h.version <= v.MaxVersion {
			return replyKafka(w, h, &resp)
		}
	}
	h.version = 0
	resp.ErrorCode = 35
	return replyKafka(w, h, &resp)
}

// Flexible headers contain an ordered set of unsigned-varint tag/length
// pairs. Skip values in place. Never allocate from an untrusted count.
func skipTags(data []byte) ([]byte, error) {
	next := func() (uint64, bool) {
		v, n := binary.Uvarint(data)
		if n <= 0 || n > 5 || v > math.MaxUint32 {
			return 0, false
		}
		data = data[n:]
		return v, true
	}
	count, ok := next()
	if !ok || count > uint64(len(data)/2) {
		return nil, kafkaError
	}
	var previous uint64
	for i := range count {
		tag, valid := next()
		if !valid || i != 0 && tag <= previous {
			return nil, kafkaError
		}
		previous = tag
		size, valid := next()
		if !valid || size > uint64(len(data)) {
			return nil, kafkaError
		}
		data = data[size:]
	}
	return data, nil
}

func (h requestHeader) body(b []byte) (kmsg.Request, error) {
	req := kmsg.RequestForKey(h.key)
	req.SetVersion(h.version)
	n := int(int16(binary.BigEndian.Uint16(b[8:])))
	if n < -1 || n > len(b)-10 {
		return nil, kafkaError
	}
	body := b[10+max(n, 0):]
	if req.IsFlexible() {
		var err error
		body, err = skipTags(body)
		if err != nil {
			return nil, err
		}
	}
	return req, req.ReadFrom(body)
}
func replyKafka(w io.Writer, h requestHeader, r kmsg.Response) error {
	r.SetVersion(h.version)
	b := binary.BigEndian.AppendUint32(nil, h.id)
	if h.key != 18 && r.IsFlexible() {
		b = append(b, 0)
	}
	return writeFrame(w, r.AppendTo(b))
}
func (b brokerSet) relay(w io.Writer, h requestHeader, packet []byte) error {
	if binary.BigEndian.Uint32(packet) != h.id {
		return kafkaError
	}
	if h.key != 3 && h.key != 10 && h.key != 60 {
		return writeFrame(w, packet)
	}
	resp := kmsg.ResponseForKey(h.key)
	resp.SetVersion(h.version)
	body := packet[4:]
	if resp.IsFlexible() {
		var err error
		body, err = skipTags(body)
		if err != nil {
			return err
		}
	}
	if err := resp.ReadFrom(body); err != nil {
		return err
	}
	switch msg := resp.(type) {
	case *kmsg.MetadataResponse:
		for i := range msg.Brokers {
			broker := &msg.Brokers[i]
			if err := b.rewrite(&broker.Host, &broker.Port); err != nil {
				return err
			}
		}
	case *kmsg.DescribeClusterResponse:
		for i := range msg.Brokers {
			broker := &msg.Brokers[i]
			if err := b.rewrite(&broker.Host, &broker.Port); err != nil {
				return err
			}
		}
	case *kmsg.FindCoordinatorResponse:
		if h.version < 4 {
			if err := b.coordinator(msg.ErrorCode, &msg.Host, &msg.Port); err != nil {
				return err
			}
		} else {
			for i := range msg.Coordinators {
				broker := &msg.Coordinators[i]
				if err := b.coordinator(broker.ErrorCode, &broker.Host, &broker.Port); err != nil {
					return err
				}
			}
		}
	}
	// Relay the original correlation ID and all header tags unchanged.
	prefix := packet[:len(packet)-len(body)]
	return writeFrame(w, resp.AppendTo(prefix[:len(prefix):len(prefix)]))
}

// Only used during bootstrap with non-flexible response headers.
func exchange(c net.Conn, req kmsg.Request, resp kmsg.Response) error {
	buf := kmsg.NewRequestFormatter().AppendRequest(nil, req, 1)
	if _, err := c.Write(buf); err != nil {
		return err
	}
	b, err := kafkaFrame(c)
	if err != nil || binary.BigEndian.Uint32(b) != 1 {
		return kafkaError
	}
	resp.SetVersion(req.GetVersion())
	return resp.ReadFrom(b[4:])
}

func remoteAuth(c net.Conn, v map[string]string) error {
	mech := v["mechanism"]
	var handshake kmsg.SASLHandshakeResponse
	if exchange(c, &kmsg.SASLHandshakeRequest{Version: 1, Mechanism: mech}, &handshake) != nil || handshake.ErrorCode != 0 {
		return kafkaError
	}
	send := func(data string) (string, error) {
		var r kmsg.SASLAuthenticateResponse
		req := &kmsg.SASLAuthenticateRequest{Version: 1, SASLAuthBytes: []byte(data)}
		if exchange(c, req, &r) != nil || r.ErrorCode != 0 {
			return "", kafkaError
		}
		return string(r.SASLAuthBytes), nil
	}
	if mech == "PLAIN" {
		_, err := send("\x00" + v["username"] + "\x00" + v["password"])
		return err
	}
	hash := scram.SHA256
	if mech == "SCRAM-SHA-512" {
		hash = scram.SHA512
	} else if mech != "SCRAM-SHA-256" {
		return kafkaError
	}
	cl, err := hash.NewClient(v["username"], v["password"], "")
	if err != nil {
		return err
	}
	conv := cl.NewConversation()
	input := ""
	for !conv.Done() {
		next, err := conv.Step(input)
		if err != nil {
			return err
		}
		if conv.Done() {
			break
		}
		input, err = send(next)
		if err != nil {
			return err
		}
	}
	if !conv.Valid() {
		return kafkaError
	}
	return nil
}

func localKafkaAuth(w *core.Runtime, c net.Conn, versions []kmsg.ApiVersionsResponseApiKey) error {
	var password string
	server, err := scram.SHA256.NewServer(func(user string) (scram.StoredCredentials, error) {
		password, _ = w.Sessions.Lookup(user)
		if password == "" {
			return scram.StoredCredentials{}, kafkaError
		}
		cl, err := scram.SHA256.NewClient(user, password, "")
		if err != nil {
			return scram.StoredCredentials{}, err
		}
		return cl.GetStoredCredentialsWithError(scram.KeyFactors{Salt: rand.Text(), Iters: 4096})
	})
	if err != nil {
		return err
	}
	conv := server.NewConversation()
	started := false
	probes := 0
	for !conv.Done() {
		b, err := kafkaFrame(c)
		if err != nil {
			return err
		}
		h, err := header(b)
		if err != nil || (h.key != 17 && h.key != 18 && h.key != 36) {
			return kafkaError
		}
		if h.key == 18 {
			probes++
			if probes > 8 {
				return kafkaError
			}
			if err := replyVersions(c, h, versions); err != nil {
				return err
			}
			continue
		}
		req, err := h.body(b)
		if err != nil {
			return err
		}
		switch m := req.(type) {
		case *kmsg.SASLHandshakeRequest:
			if m.Version != 1 || m.Mechanism != "SCRAM-SHA-256" || started {
				return kafkaError
			}
			started = true
			err = replyKafka(c, h, &kmsg.SASLHandshakeResponse{SupportedMechanisms: []string{"SCRAM-SHA-256"}})
		case *kmsg.SASLAuthenticateRequest:
			if !started {
				return kafkaError
			}
			msg, e := conv.Step(string(m.SASLAuthBytes))
			if e != nil {
				return e
			}
			if conv.Done() && (!conv.Valid() || !w.Sessions.Authorize(c, conv.Username(), password)) {
				return kafkaError
			}
			err = replyKafka(c, h, &kmsg.SASLAuthenticateResponse{SASLAuthBytes: []byte(msg)})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func negotiate(versions []kmsg.ApiVersionsResponseApiKey, session bool) ([]kmsg.ApiVersionsResponseApiKey, map[int16]kmsg.ApiVersionsResponseApiKey) {
	var offered []kmsg.ApiVersionsResponseApiKey
	allow := map[int16]kmsg.ApiVersionsResponseApiKey{}
	for _, api := range versions {
		high, ok := supported[api.ApiKey]
		if !ok || api.ApiKey == 17 || api.ApiKey == 36 {
			continue
		}
		api.MaxVersion = min(high, api.MaxVersion)
		if api.MinVersion < 0 || api.MinVersion > api.MaxVersion {
			continue
		}
		offered = append(offered, api)
		allow[api.ApiKey] = api
	}
	if session {
		// Local SCRAM-SHA-256 terminates on the proxy even when upstream is PLAINTEXT without SASL.
		offered = append(offered,
			kmsg.ApiVersionsResponseApiKey{ApiKey: 17, MinVersion: 1, MaxVersion: 1},
			kmsg.ApiVersionsResponseApiKey{ApiKey: 36, MinVersion: 0, MaxVersion: 1},
		)
	}
	return offered, allow
}

func handle(w *core.Runtime, c net.Conn, address string, ports brokerSet) {
	var up net.Conn
	var err error
	if w.PlaintextUpstream() {
		up, err = core.UpstreamDialer(c)(w.Sessions.Context(c), "tcp", address)
		if err != nil {
			w.Trace(c).TransportError("upstream.dial_failed", err)
		} else {
			w.Trace(c).Log("upstream.plaintext_connected")
		}
	} else {
		up, err = w.DialTLS(c, address)
	}
	if err != nil {
		return
	}
	defer up.Close()
	var versions kmsg.ApiVersionsResponse
	if exchange(up, &kmsg.ApiVersionsRequest{}, &versions) != nil || versions.ErrorCode != 0 {
		w.Trace(c).Log("kafka.negotiation_failed")
		return
	}
	offered, allow := negotiate(versions.ApiKeys, w.Config.Access == "session")
	if w.Config.Access == "session" && localKafkaAuth(w, c, offered) != nil {
		w.AuthFailed(c)
		w.Trace(c).Log("kafka.local_auth_failed")
		return
	}
	if w.Config.Values["mechanism"] != "NONE" && remoteAuth(up, w.Config.Values) != nil {
		w.Trace(c).Log("kafka.upstream_auth_failed")
		return
	}
	c.SetDeadline(time.Time{})
	up.SetDeadline(time.Time{})
	w.Trace(c).Log("kafka.ready")
	cancelled := w.Sessions.Context(c).Done()
	// Preserve request order including pipelined requests. Acks=0 has no
	// response, so never enqueue it. Use the response correlation ID as a check.
	pending := make(chan requestHeader, 64)
	done := make(chan struct{})
	defer close(pending)
	go func() {
		defer close(done)
		defer c.Close()
		for h := range pending {
			if h.key == 18 {
				if replyVersions(c, h, offered) != nil {
					return
				}
				continue
			}
			packet, err := kafkaFrame(up)
			if err != nil || ports.relay(c, h, packet) != nil {
				return
			}
		}
	}()
	for {
		b, err := kafkaFrame(c)
		if err != nil {
			return
		}
		h, err := header(b)
		api, ok := allow[h.key]
		if err != nil || !ok || (h.key != 18 && (h.version < api.MinVersion || h.version > api.MaxVersion)) || h.key == 17 || h.key == 36 {
			w.Trace(c).Log("kafka.request_rejected")
			return
		}
		expect := true
		if h.key == 0 {
			req, err := h.body(b)
			if err != nil {
				return
			}
			expect = req.(*kmsg.ProduceRequest).Acks != 0
		}
		if h.key != 18 {
			if writeFrame(up, b) != nil {
				w.Trace(c).Log("kafka.forward_failed")
				return
			}
			if trace := w.Trace(c); trace.Enabled() {
				trace.Log("kafka.forward", "api_key", h.key, "bytes", len(b), "reply", expect)
			}
		}
		if expect {
			select {
			case pending <- h:
			case <-cancelled:
				return
			case <-done:
				return
			}
		}
	}
}
