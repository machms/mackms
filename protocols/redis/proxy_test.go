package redis

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/machms/mackms/internal/core"
)

func TestRedisTLS(t *testing.T) {
	for _, tc := range []redisTransport{
		{name: "process"},
		{name: "fixed", fixed: true},
		{name: "optional TLS with plaintext client", localTLS: true},
		{name: "local TLS and pinned upstream", localTLS: true, clientTLS: true, pin: true},
		{name: "local TLS and plaintext upstream", localTLS: true, clientTLS: true, plaintext: true, fixed: true},
		{name: "explicit plaintext", plaintext: true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkRedisTLS(t, tc) })
	}
}

type redisTransport struct {
	name                                       string
	fixed, localTLS, clientTLS, plaintext, pin bool
}

func checkRedisTLS(t *testing.T, tc redisTransport) {
	// Use an ephemeral test certificate that is valid only for the mock endpoint.
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tc.plaintext {
		l = tls.NewListener(l, &tls.Config{Certificates: fixture.TLS.Certificates})
	}
	defer l.Close()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	w := core.New(core.Profile{Kind: "redis", Access: "session", Values: map[string]string{"host": host, "port": port, "username": "server", "password": "test-only", "db": "2"}})
	w.Roots = x509.NewCertPool()
	if tc.pin {
		w.Config.Values["tls_cert_sha256"] = fmt.Sprintf("%x", sha256.Sum256(fixture.Certificate().Raw))
	} else {
		w.Roots.AddCert(fixture.Certificate())
	}
	if tc.localTLS {
		w.Config.Values["local_tls"] = "enabled"
	}
	if tc.plaintext {
		w.Config.Values["upstream_transport"] = "plaintext"
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		r := bufio.NewReader(c)
		for _, cmd := range []struct {
			args  []string
			reply string
		}{
			{[]string{"AUTH", "server", "test-only"}, "+OK\r\n"},
			{[]string{"SELECT", "2"}, "+OK\r\n"},
			{[]string{"HELLO", "3", "SETNAME", "demo"}, "%0\r\n"},
			{[]string{"PING"}, "+PONG\r\n"},
			{[]string{"GET", "a"}, "$4\r\na\r\nb\r\n"},
		} {
			got, err := readCommand(r)
			if err != nil || !slices.Equal(got, cmd.args) {
				done <- fmt.Errorf("unexpected upstream %q, %v", cmd.args[0], err)
				return
			}
			io.WriteString(c, cmd.reply)
		}
		done <- nil
	}()
	pass := "disposable"
	if tc.fixed {
		pass = "local-test-only"
		if !w.Sessions.GrantWithUsername("opaque-id", pass, "local") {
			t.Fatal("fixed login not registered")
		}
	} else {
		w.Sessions.Grant("local", pass)
	}
	defer w.Close()
	if tc.fixed {
		if _, err := w.Debug.Command("basic", "redis"); err != nil {
			t.Fatal(err)
		}
	}
	local, err := w.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if err := Start(w, local); err != nil {
		t.Fatal(err)
	}
	if tc.fixed {
		for _, args := range [][]string{{"AUTH", pass}, {"AUTH", "default", pass}, {"AUTH", "local", "wrong"}} {
			conn, err := net.DialTimeout("tcp", local.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			sendCommand(conn, args...)
			response, err := line(bufio.NewReader(conn))
			conn.Close()
			if err != nil || !strings.HasPrefix(response, "-NOAUTH") {
				t.Fatal("expected local credential rejection", err)
			}
		}
	}
	app, err := net.DialTimeout("tcp", local.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetDeadline(time.Now().Add(5 * time.Second))
	if tc.clientTLS {
		// Only the local test client accepts this listener's temporary certificate.
		conn := tls.Client(app, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := conn.ConnectionState().PeerCertificates[0].VerifyHostname("127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		app = conn
	}
	sendCommand(app, "HELLO", "3", "AUTH", "local", pass, "SETNAME", "demo")
	r := bufio.NewReader(app)
	if s, err := line(r); s != "%0" || err != nil {
		t.Fatal("HELLO failed", s, err)
	}
	sendCommand(app, "PING")
	sendCommand(app, "GET", "a")
	b := make([]byte, len("+PONG\r\n$4\r\na\r\nb\r\n"))
	if _, err := io.ReadFull(r, b); err != nil || string(b) != "+PONG\r\n$4\r\na\r\nb\r\n" {
		t.Fatal("pipeline", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if tc.fixed {
		log, err := w.Debug.Command("read", "redis")
		connected := "upstream.tls_connected"
		if tc.plaintext {
			connected = "upstream.plaintext_connected"
		}
		if err != nil || !bytes.Contains(log, []byte("redis.local_auth_failed")) ||
			!bytes.Contains(log, []byte(connected)) || !bytes.Contains(log, []byte("redis.forward")) {
			t.Fatal("missing Redis diagnostic events", err)
		}
		for _, hidden := range []string{"opaque-id", "test-only", "wrong", "SETNAME", "demo", "PONG"} {
			if bytes.Contains(log, []byte(hidden)) {
				t.Error("debug log exposed Redis credentials or data")
			}
		}
	}
}

func TestRedisRejectsPlaintextResponseWithoutDowngrade(t *testing.T) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	host, port, _ := net.SplitHostPort(up.Addr().String())
	w := core.New(core.Profile{Kind: "redis", Access: "session", Values: map[string]string{
		"host": host, "port": port, "password": "upstream-only",
	}})
	defer w.Close()
	w.Debug.Command("basic", "redis")
	w.Sessions.Grant("user", "local-only")
	local, err := w.ListenExtra()
	if err != nil {
		t.Fatal(err)
	}
	if err = Start(w, local); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialTimeout("tcp", local.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetDeadline(time.Now().Add(3 * time.Second))
	if err = sendCommand(app, "AUTH", "user", "local-only"); err != nil {
		t.Fatal(err)
	}
	up.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	conn, err := up.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	var prefix [1]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil || prefix[0] != 0x16 {
		t.Fatal("missing ClientHello", err)
	}
	io.WriteString(conn, "-ERR hidden upstream response\r\n")
	wire, _ := io.ReadAll(conn)
	if bytes.Contains(wire, []byte("upstream-only")) || bytes.Contains(wire, []byte("local-only")) {
		t.Fatal("credentials sent to plaintext endpoint")
	}
	msg, err := line(bufio.NewReader(app))
	if err != nil || !strings.Contains(msg, "TLS") || strings.Contains(msg, "hidden") {
		t.Fatal("missing sanitized TLS error", msg, err)
	}
	log, _ := w.Debug.Command("read", "redis")
	if !bytes.Contains(log, []byte("upstream.tls_failed")) || !bytes.Contains(log, []byte("tls_record")) || bytes.Contains(log, []byte("hidden")) {
		t.Fatal("unexpected debug reply", string(log))
	}
	up.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	if retry, err := up.Accept(); err == nil {
		retry.Close()
		t.Fatal("unexpected reconnect")
	}
}

func TestRedirectAndBinary(t *testing.T) {
	text := "-MOVED 1 private:3000\r\n"
	body := fmt.Sprintf("$%d\r\n%s\r\n", len(text), text)
	var out bytes.Buffer
	relayResponses(&out, bufio.NewReader(strings.NewReader(body+text)))
	if out.String() != body+"-ERR cluster redirects not supported\r\n" {
		t.Fatal("body or redirect corrupted")
	}
	for _, bad := range []string{"", "*-1\r\n", "*1\r\n$999999999\r\n", "*1\r\n$1\r\naXX"} {
		if _, err := readCommand(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Fatal("malformed frame accepted")
		}
	}
}

func TestRedisSecondaryAuthNeverForwarded(t *testing.T) {
	if _, _, _, _, ok := firstCommand([]string{"HELLO", "3", "AUTH", "user", "", "AUTH", "user", "other"}); ok {
		t.Fatal("duplicate authentication accepted")
	}
	for _, command := range [][]string{
		{"HELLO", "3", "AUTH", "ignored", ""},
		{"HELLO", "3", "SETNAME", "test", "auth", "ignored", "other"},
		{"AUTH", "ignored"}, {"RESET"}, {"CLUSTER", "SLOTS"}, {"SENTINEL", "MASTERS"},
	} {
		t.Run(strings.Join(command, " "), func(t *testing.T) {
			app, c := net.Pipe()
			up, server := net.Pipe()
			defer app.Close()
			defer server.Close()
			for _, conn := range []net.Conn{app, c, up, server} {
				conn.SetDeadline(time.Now().Add(2 * time.Second))
			}
			w := core.New(core.Profile{Values: map[string]string{"password": "fixture"}})
			go func() {
				defer c.Close()
				defer up.Close()
				forwardRedis(w, c, c, bufio.NewReader(c), up, nil)
			}()
			reader := bufio.NewReader(server)
			if args, err := readCommand(reader); err != nil || !slices.Equal(args, []string{"AUTH", "fixture"}) {
				t.Fatal("upstream auth", err)
			}
			if _, err := io.WriteString(server, "+OK\r\n"); err != nil {
				t.Fatal(err)
			}
			if reply, err := line(bufio.NewReader(app)); err != nil || reply != "+OK" {
				t.Fatal("client auth", err)
			}
			if err := sendCommand(app, "HELLO", "3", "SETNAME", "test"); err != nil {
				t.Fatal(err)
			}
			if args, err := readCommand(reader); err != nil || !slices.Equal(args, []string{"HELLO", "3", "SETNAME", "test"}) {
				t.Fatal("normal HELLO failed", err)
			}
			if err := sendCommand(app, command...); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("command reached upstream or session remained open", err)
			}
		})
	}
}

func TestRedisBlobErrorsAndBulkTail(t *testing.T) {
	for _, text := range []string{"MOVED 12 node.test:6379", "ASK 5 node.test:6379", "ERR other"} {
		wire := fmt.Sprintf("!%d\r\n%s\r\n", len(text), text)
		want := wire
		if !strings.HasPrefix(text, "ERR ") {
			want = "-ERR cluster redirects not supported\r\n"
		}
		var out bytes.Buffer
		relayResponses(&out, bufio.NewReader(strings.NewReader(wire+"+PONG\r\n")))
		if out.String() != want+"+PONG\r\n" {
			t.Fatal("incorrect RESP3 error", out.String())
		}
	}
	var out bytes.Buffer
	relayResponses(&out, bufio.NewReader(strings.NewReader("$3\r\nabcXX+PONG\r\n")))
	if out.String() != "$3\r\nabc" {
		t.Fatal("relayed invalid bulk terminator or following frame")
	}
}

func TestLongReplies(t *testing.T) {
	// Split the terminating CRLF over two reads, then send a long redirect.
	reply := "+" + strings.Repeat("x", (64<<10)-2) + "\r\n"
	frames := reply + "-ASK 5 " + strings.Repeat("x", 70<<10) + "\r\n+PONG\r\n"
	var out bytes.Buffer
	relayResponses(&out, bufio.NewReaderSize(strings.NewReader(frames), 64<<10))
	if out.String() != reply+redirect+"+PONG\r\n" {
		t.Fatal("long inline reply truncated or exposed a redirect")
	}
}

func TestDatabaseReplyOrder(t *testing.T) {
	d := &database{current: "0"}
	command := func(s string, want any) {
		t.Helper()
		args := strings.Fields(s)
		if got := d.command(args[0], args); got != want {
			t.Fatalf("%s: DB %v, want %v", s, got, want)
		}
	}
	reply := func(wire string) {
		t.Helper()
		var out bytes.Buffer
		relayFrames(&out, bufio.NewReader(strings.NewReader(wire)), nil, d)
		if out.String() != wire {
			t.Fatal("RESP relay changed response")
		}
	}
	command("SELECT 99", "0")
	reply("-ERR index out of range\r\n")
	command("PING", "0")
	command("SELECT 4", "0")
	command("GET key", nil)
	reply(">2\r\n+push\r\n+OK\r\n+PONG\r\n|1\r\n+a\r\n+b\r\n+OK\r\n$-1\r\n")
	command("MULTI", "4")
	command("SELECT 6", "4")
	command("DISCARD", nil)
	reply("+OK\r\n+QUEUED\r\n+OK\r\n")
	command("MULTI", "4")
	command("MGET a b", "4")
	command("SELECT 7", "4")
	command("SELECT 99", nil)
	command("EXEC", nil)
	reply("+OK\r\n+QUEUED\r\n+QUEUED\r\n+QUEUED\r\n*3\r\n*2\r\n$1\r\nx\r\n$-1\r\n+OK\r\n-ERR invalid DB\r\n")
	command("PING", "7")
	reply("+PONG\r\n")
	command("MULTI", "7")
	command("SELECT 8", "7")
	command("EXEC", nil)
	reply("+OK\r\n+QUEUED\r\n*-1\r\n")
	command("PING", "7")
}
