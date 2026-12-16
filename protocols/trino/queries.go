package trino

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	partialSuffix = "/partial"
	linkLifetime  = 15 * time.Minute
	maxQueries    = 1024
)

// Keep the current link and at most one previous GET per query so a lost
// response can be retried. Never cache SQL or result rows.
type query struct {
	grant             string
	current, previous string
	links             links
	retryTarget       string
	expires           time.Time
}

type queryTable struct {
	mu      sync.Mutex
	active  map[string]*query // random local path -> query
	pending int               // submissions that haven't received their first page yet
}

// A snapshot for one in-flight request. Access the query itself only under mu.
type route struct {
	q            *query
	path, target string
	partial      bool
}

func (t *queryTable) drop(q *query) {
	delete(t.active, q.current)
	delete(t.active, q.previous)
}

func (t *queryTable) revoke(grant string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, q := range t.active {
		if grant == "" || q.grant == grant {
			delete(t.active, key)
		}
	}
}

// Reserve space before posting SQL. A statement may change data even when the
// client never sees its first page, so don't discover overload after submitting.
func (t *queryTable) reserve() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	n := t.pending
	for key, q := range t.active {
		if !now.Before(q.expires) {
			delete(t.active, key)
		} else if key == q.current {
			n++
		}
	}
	if n >= maxQueries {
		return false
	}
	t.pending++
	return true
}

func (t *queryTable) release() {
	t.mu.Lock()
	t.pending--
	t.mu.Unlock()
}

func (t *queryTable) resolve(grant, method, path string) (route, bool) {
	if method == http.MethodPost {
		return route{target: statement}, path == statement
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodDelete {
		return route{}, false
	}
	key, partial := strings.CutSuffix(path, partialSuffix)
	t.mu.Lock()
	defer t.mu.Unlock()
	q := t.active[key]
	if q == nil || q.grant != grant {
		return route{}, false
	}
	now := time.Now()
	if !now.Before(q.expires) {
		t.drop(q)
		return route{}, false
	}
	target := q.links.next
	if partial {
		if key != q.current || method != http.MethodDelete || q.links.partial == "" {
			return route{}, false
		}
		target = q.links.partial
	} else if key == q.previous {
		if method != http.MethodGet {
			return route{}, false
		}
		target = q.retryTarget
	}
	q.expires = now.Add(linkLifetime)
	return route{q, key, target, partial}, true
}

func (t *queryTable) advance(ctx context.Context, grant string, from route, to links) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Revocation cancels the bound connection before it removes its links.
	// Never republish a response received while a grant was being revoked.
	if ctx.Err() != nil {
		return "", false
	}
	now := time.Now()
	q := from.q
	if q != nil {
		if t.active[from.path] != q || q.links.id != to.id {
			return "", false
		}
		if from.path == q.previous {
			// A queued retry can observe dispatch between requests. Keep the
			// same local link, and never roll an executing cursor back to queued.
			if strings.HasPrefix(q.links.next, statement+"/queued/") &&
				strings.HasPrefix(to.next, statement+"/executing/") {
				q.links = to
			}
			return q.current, to == q.links
		}
		if from.target != q.links.next {
			// A concurrent retry already updated this link during dispatch.
			return q.current, to == q.links
		}
		if to.next == "" {
			t.drop(q)
			return "", true
		}
		delete(t.active, q.previous)
		q.previous, q.retryTarget = q.current, q.links.next
	} else {
		if to.next == "" {
			return "", true
		}
		q = &query{grant: grant}
	}
	q.current = statement + "/" + rand.Text()
	q.links = to
	q.expires = now.Add(linkLifetime)
	t.active[q.current] = q
	return q.current, true
}

func (t *queryTable) cancel(r route) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.partial {
		if r.q.current == r.path {
			r.q.links.partial = ""
		}
		return
	}
	// A concurrent GET may have advanced the cursor while DELETE was in flight.
	t.drop(r.q)
}
