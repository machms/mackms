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
	if len(os.Args) == 2 && os.Args[1] == "--preview" {
		http_proxy.Preview(os.Stdin, os.Stdout)
		return
	}
	run(os.Stdin, os.Stdout)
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
		var q core.Grant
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
			valid = r.Grant(q)
		case "revoke":
			valid = q.ID != ""
			if valid {
				r.Revoke(q.ID)
			}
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
