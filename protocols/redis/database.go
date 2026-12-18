package redis

import (
	"strconv"
	"strings"
	"sync"
)

// Track only the information needed to pair SELECT with its reply. Pipelined
// requests cannot wait for that reply, so their DB is null until it is known.
type database struct {
	sync.Mutex
	current           string
	pending           int
	requests          []request
	multi             bool
	queued, executing []string
	skip              int64
	unknown           bool
}

type request struct {
	action   string
	selectDB string
}

const maxTracked = 4096

func (d *database) command(op string, args []string) any {
	d.Lock()
	defer d.Unlock()
	if d.unknown || len(d.requests) >= maxTracked {
		d.unknown = true
		return nil
	}
	var db any
	if d.pending == 0 {
		db = d.current
	}
	var req request
	switch op {
	case "SELECT":
		if len(args) == 2 {
			if n, err := strconv.ParseInt(args[1], 10, 32); err == nil && n >= 0 {
				req.selectDB = strconv.FormatInt(n, 10)
				d.pending++
			}
		}
	case "MULTI", "DISCARD", "EXEC":
		req.action = op
	case "CLIENT":
		if len(args) > 1 && strings.EqualFold(args[1], "REPLY") {
			d.unknown = true
		}
	case "SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "SUNSUBSCRIBE", "MONITOR":
		// RESP2 multiplexes notifications with normal replies.
		d.unknown = true
	}
	d.requests = append(d.requests, req)
	return db
}

func (d *database) selected(target, reply string) {
	if target == "" {
		return
	}
	d.pending--
	if reply == "+OK" {
		d.current = target
	}
}

// Called before forwarding the frame header. Count nested RESP elements,
// excluding pushes and attributes, without retaining any response payload.
func (d *database) frame(h string) {
	if d == nil {
		return
	}
	d.Lock()
	defer d.Unlock()
	if d.unknown {
		return
	}
	if h == "" || h == "$?" || h == "." {
		d.unknown = true
		return
	}
	var children int64
	switch h[0] {
	case '*', '%', '~', '>', '|':
		n, e := strconv.ParseInt(h[1:], 10, 32)
		if e != nil || n < -1 {
			d.unknown = true
			return
		}
		children = max(n, 0)
		if h[0] == '%' || h[0] == '|' {
			children *= 2
		}
	}
	if h[0] == '>' || h[0] == '|' {
		d.skip += children
		return
	}
	if d.skip > 0 {
		d.skip += children - 1
		return
	}
	d.skip = children
	if len(d.executing) > 0 {
		d.selected(d.executing[0], h)
		d.executing = d.executing[1:]
		return
	}
	if len(d.requests) == 0 {
		d.unknown = true
		return
	}
	req := d.requests[0]
	d.requests = d.requests[1:]
	if d.multi && h == "+QUEUED" {
		if len(d.queued) >= maxTracked {
			d.unknown = true
			return
		}
		d.queued = append(d.queued, req.selectDB)
		return
	}
	d.selected(req.selectDB, h)
	switch req.action {
	case "MULTI":
		if h == "+OK" {
			d.multi = true
		}
	case "EXEC", "DISCARD":
		if !d.multi {
			return
		}
		if req.action == "EXEC" && h[0] == '*' && h != "*-1" {
			if children != int64(len(d.queued)) {
				d.unknown = true
				return
			}
			d.executing = d.queued
			d.skip = 0
		} else if h == "+OK" || h == "*-1" || h == "_" || strings.HasPrefix(h, "-EXECABORT") {
			for _, target := range d.queued {
				d.selected(target, "")
			}
		} else {
			d.unknown = true
		}
		d.queued = nil
		d.multi = false
	}
}
