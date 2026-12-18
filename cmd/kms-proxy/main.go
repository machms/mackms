// A per-profile worker. The only control channel is its inherited pipes.
package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"os"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/internal/registry"
	"github.com/machms/mackms/protocols/http_proxy"
)

const failure = ^uint32(0)

func main() {
	switch len(os.Args) {
	case 1:
		run(os.Stdin, os.Stdout)
	case 2:
		switch os.Args[1] {
		case "--preview":
			http_proxy.Preview(os.Stdin, os.Stdout)
		case "--preview-interceptor":
			previewInterceptor(os.Stdin, os.Stdout)
		}
	}
}

func run(in io.Reader, out io.Writer) {
	dec := json.NewDecoder(in)
	ack := func(v uint32) error { return binary.Write(out, binary.BigEndian, v) }
	var cfg core.Profile
	if dec.Decode(&cfg) != nil {
		ack(failure)
		return
	}
	r, err := core.Open(cfg, registry.Handlers[cfg.Kind])
	if err != nil {
		ack(failure)
		return
	}
	defer r.Close()
	if ack(0) != nil {
		return
	}
	for {
		var q struct {
			core.Grant
			Mode     string
			Approval uint32
			Allow    bool
		}
		if err := dec.Decode(&q); err != nil {
			if err != io.EOF {
				ack(failure)
			}
			return
		}
		if r.Closed() {
			ack(failure)
			return
		}
		valid := true
		switch q.Action {
		case "grant":
			valid = r.Grant(q.Grant)
		case "revoke":
			valid = q.ID != ""
			if valid {
				r.Revoke(q.ID)
			}
		case "debug":
			// Only debug replies have a payload after the length. All other
			// commands, including failures, keep the four-byte response.
			body, err := r.Debug.Command(q.Mode, cfg.Kind)
			if err != nil {
				valid = false
				break
			}
			if ack(uint32(len(body))) != nil {
				return
			}
			if n, err := out.Write(body); err != nil || n != len(body) {
				return
			}
			continue
		case "approval":
			if ack(r.PendingApproval()) != nil {
				return
			}
			continue
		case "answer":
			if ack(flag(r.AnswerApproval(q.Approval, q.Allow))) != nil {
				return
			}
			continue
		case "lock-approvals", "unlock-approvals":
			if ack(flag(r.LockApprovals(q.Action == "lock-approvals"))) != nil {
				return
			}
			continue
		case "auth-failures":
			if ack(r.AuthFailures()) != nil {
				return
			}
			continue
		case "host-failures":
			if ack(r.HostFailures()) != nil {
				return
			}
			continue
		case "capture-drops":
			if ack(r.Drops()) != nil {
				return
			}
			continue
		case "shutdown":
			// The supervisor only reads these final counters after signalling
			// every worker to stop. EOF remains a valid fallback.
			r.Close()
			if ack(r.AuthFailures()) == nil {
				_ = ack(r.HostFailures())
			}
			return
		case "status":
		default:
			valid = false
		}
		n := r.Sessions.Count()
		if !valid {
			n = failure
		}
		if ack(n) != nil {
			return
		}
	}
}

func flag(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}
