package http_proxy

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/machms/mackms/internal/locale"
)

type value struct {
	Text    string
	Expires time.Time
	Version uint64
	Deleted bool
}

func (v value) active() bool {
	return !v.Deleted && (v.Expires.IsZero() || time.Now().Before(v.Expires))
}

type scope struct {
	mu     sync.Mutex
	values map[string]value
}
type transaction struct {
	ctx                context.Context
	match              *Match
	scope              *scope
	app, local         map[string]string
	snapshot, changes  map[string]value
	frozen             map[string]string
	original, rendered []byte
	headers            http.Header
	method             string
	sent               bool
	executor           *pool
	mock               map[string]string
	calls              int
	active             func() bool
	// Capture uses a separate, append-only history. A transaction rollback
	// must not erase the evidence needed to mask the original response.
	masks      map[string]struct{}
	maskBytes  int
	omitSample bool
}

func (t *transaction) remember(text string) {
	if t.masks == nil || text == "" {
		return
	}
	if _, seen := t.masks[text]; seen {
		return
	}
	// The redactor expands each value into several encoded forms.
	if len(t.masks) >= 256 || t.maskBytes+len(text) > 256<<10 {
		t.omitSample = true
		t.masks = nil
		return
	}
	t.masks[text] = struct{}{}
	t.maskBytes += len(text)
}

func (s *scope) begin(ctx context.Context, m *Match, app map[string]string) *transaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &transaction{ctx: ctx, match: m, scope: s, app: app, local: map[string]string{}, changes: map[string]value{}, snapshot: maps.Clone(s.values)}
}
func (t *transaction) get(name string) (string, bool) {
	if v, ok := t.local[name]; ok {
		return v, true
	}
	v, ok := t.changes[name]
	if !ok {
		v, ok = t.snapshot[name]
	}
	if ok && v.active() {
		return v.Text, true
	}
	text, ok := t.app[name]
	return text, ok
}

var errDenied = errors.New(locale.Text("脚本操作超出权限", "The script lacks permission for this operation"))

func (t *transaction) write(s Script, key, layer string, text *string, ttl *int) error {
	if _, ok := t.frozen[key]; ok && !t.sent {
		return errors.New(locale.Text("正文已冻结", "The request body is already frozen"))
	}
	if !ident.MatchString(key) || text != nil && len(*text) > 65536 {
		return errDenied
	}
	switch layer {
	case "request":
		if ttl != nil || !permits(s.RequestWrites, key) {
			return errDenied
		}
		if text == nil {
			delete(t.local, key)
		} else {
			t.local[key] = *text
		}
	case "session":
		if !permits(s.SessionWrites, key) {
			return errDenied
		}
		v := value{Deleted: text == nil}
		if text != nil {
			v.Text = *text
		}
		if ttl != nil {
			if *ttl <= 0 || *ttl > 2147483647 || v.Deleted {
				return errDenied
			}
			v.Expires = time.Now().Add(time.Duration(*ttl) * time.Second)
		}
		t.changes[key] = v
	default:
		return errDenied
	}
	if text != nil {
		t.remember(*text)
	}
	return nil
}
func (t *transaction) commit() error {
	s := t.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := t.ctx.Err(); e != nil {
		return e
	}
	if t.active != nil && !t.active() {
		return errDenied
	}
	for key := range t.changes {
		if t.snapshot[key].Version != s.values[key].Version {
			return errors.New(locale.Text("会话变量已更新", "Session variables have changed"))
		}
	}
	if s.values == nil {
		s.values = map[string]value{}
	}
	for key, v := range t.changes {
		v.Version = s.values[key].Version + 1
		s.values[key] = v
	}
	return nil
}
func (t *transaction) renderBody() ([]byte, error) {
	if t.frozen != nil {
		return t.rendered, nil
	}
	deps := map[string]string{}
	r := render{uses: t.match.r.Uses, lookup: func(k string) (string, bool) { v, ok := t.get(k); deps[k] = v; return v, ok }}
	data, e := r.body(t.headers, t.original)
	if e != nil {
		return nil, e
	}
	if len(data) > limit {
		return nil, errLimit
	}
	t.frozen, t.rendered = deps, data
	return data, nil
}
func (t *transaction) preflight() error {
	r := render{uses: t.match.r.Uses}
	if _, e := r.headers(t.headers); e != nil {
		return e
	}
	if _, e := r.body(t.headers, t.original); e != nil {
		return e
	}
	return nil
}
func (t *transaction) pre() (http.Header, []byte, error) {
	if e := t.preflight(); e != nil {
		return nil, nil, e
	}
	for i, s := range []Script{t.match.d.Pre, t.match.r.Pre} {
		if e := t.execute(s, nil, i == 0); e != nil {
			return nil, nil, e
		}
	}
	raw, e := t.renderBody()
	if e != nil {
		return nil, nil, e
	}
	for k, v := range t.frozen {
		if current, ok := t.get(k); !ok || current != v {
			return nil, nil, errors.New(locale.Text("冻结的依赖已过期", "A variable used in the frozen body has changed or expired"))
		}
	}
	r := render{uses: t.match.r.Uses, lookup: t.get}
	h, e := r.headers(t.headers)
	if e == nil && !bytes.Equal(raw, t.original) {
		h.Del("Content-MD5")
		h.Del("Digest")
		h.Del("Content-Digest")
		h.Del("Repr-Digest")
	}
	return h, raw, e
}

type response struct {
	Status  int
	Headers http.Header
	Body    []byte
}

func (t *transaction) post(resp *response) error {
	t.sent = true
	for i, s := range []Script{t.match.r.Post, t.match.d.Post} {
		if e := t.execute(s, resp, i == 1); e != nil {
			return e
		}
	}
	if resp.Status < 200 || resp.Status >= 300 {
		clear(t.changes)
		if t.match.r.Response == "local_ack" {
			return errors.New(locale.Text("上游处理失败", "The upstream request failed"))
		}
		return nil
	}
	return t.commit()
}
