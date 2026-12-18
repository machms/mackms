package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/registry"
)

func TestStaticRegistry(t *testing.T) {
	if len(registry.Handlers) != len(catalog.Protocols) {
		t.Fatal("registry size mismatch")
	}
	for id := range catalog.Protocols {
		if registry.Handlers[id] == nil {
			t.Fatalf("missing handler for %q", id)
		}
	}
}

func TestControlPipe(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	input := fmt.Sprintf(`{"kind":"redis","access":"session","port":%d,"values":{"host":"localhost","port":"1","password":"sample-upstream"}}
{"action":"grant","id":"one","secret":"local-only"}
{"action":"grant","id":"two","username":"fixed","secret":"saved-only"}
{"action":"grant","id":"three","username":"fixed","secret":"another"}
{"action":"status"}
{"action":"grant","secret":"missing-id"}
{"action":"revoke","id":""}
{"action":"grant","id":"expired","secret":"unused","expires":1}
{"action":"revoke","id":"one"}
{"action":"unsupported"}
{"action":"lock-approvals"}
{"action":"answer","approval":42,"allow":true}
{"action":"unlock-approvals"}
{"action":"shutdown"}
`, port)
	var out bytes.Buffer
	run(strings.NewReader(input), &out)
	var got []uint32
	for out.Len() > 0 {
		var v uint32
		if err := binary.Read(&out, binary.BigEndian, &v); err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	if !slices.Equal(got, []uint32{0, 0, 0, failure, 0, failure, failure, failure, 0, failure, 0, 0, 0, 0, 0}) {
		t.Fatal("control response", got)
	}
	reopened, err := net.Listen("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal("control EOF left worker listening", err)
	}
	reopened.Close()
}

func TestDebugControlFraming(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	input := fmt.Sprintf(`{"kind":"redis","access":"session","port":%d,"values":{"host":"localhost","port":"1","password":"sample-upstream"}}
{"action":"debug","mode":"read"}
{"action":"debug","mode":"basic"}
{"action":"grant","id":"one","secret":"local-only"}
{"action":"debug","mode":"detail","kind":"trino"}
{"action":"debug","mode":"invalid"}
{"action":"debug","mode":"clear"}
{"action":"debug","mode":"off"}
{"action":"status"}
`, port)
	var out bytes.Buffer
	run(strings.NewReader(input), &out)
	read := func() uint32 {
		t.Helper()
		var n uint32
		if err := binary.Read(&out, binary.BigEndian, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	reply := func(mode string) {
		t.Helper()
		want := `{"mode":"` + mode + `","lines":[]}`
		if int(read()) != len(want) || string(out.Next(len(want))) != want {
			t.Fatal("unexpected debug frame", mode)
		}
	}
	if read() != 0 {
		t.Fatal("startup failed")
	}
	reply("off")
	reply("basic")
	if read() != 0 || read() != failure || read() != failure {
		t.Fatal("grant or invalid debug command response")
	}
	reply("basic")
	reply("off")
	if read() != 0 || out.Len() != 0 {
		t.Fatal("debug affected the following status counter")
	}
}
