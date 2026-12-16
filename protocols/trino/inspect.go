package trino

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/machms/mackms/internal/core"
)

var (
	errUnsupportedSQL = errors.New("unsupported SQL")
	errDeniedSQL      = errors.New("SQL denied")
	errPolicy         = errors.New("interceptor unavailable")
)

const sqlPreview = 4096

// Called only after local authentication, before adding coordinator credentials
// or opening an upstream connection. The inspected bytes are the forwarded bytes.
func (g *gateway) inspect(ctx context.Context, out, r *http.Request, trace core.DebugCapture) error {
	limit := sqlPreview + g.credentials(r).lookahead
	if g.policy != nil {
		select {
		case g.checking <- struct{}{}:
			defer func() { <-g.checking }()
		default:
			trace.Log("trino.policy_busy")
			return errPolicy
		}
		limit = maxSQL
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit+1)))
	if err != nil {
		trace.Log("trino.read_failed")
		return err
	}
	if trace.Detail() {
		g.logSample(trace, r, "sql", raw)
	}
	if g.policy == nil {
		// Diagnostics alone must not impose a query-size limit or cause replay.
		out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), r.Body))
		return nil
	}
	if len(raw) > maxSQL || len(out.Header.Values("X-Trino-Catalog")) > 1 ||
		len(out.Header.Values("X-Trino-Schema")) > 1 || out.Header.Values("X-Trino-Prepared-Statement") != nil {
		trace.Log("trino.unsupported_submission")
		return errUnsupportedSQL
	}
	info, ok := analyzeSQL(string(raw), out.Header.Get("X-Trino-Catalog"), out.Header.Get("X-Trino-Schema"))
	if !ok {
		trace.Log("trino.unresolved_sql")
		return errUnsupportedSQL
	}
	allow, err := g.policy(ctx, info)
	if err != nil || ctx.Err() != nil {
		trace.Log("trino.policy_failed", "operation", info.Operation)
		return errPolicy
	}
	trace.Log("trino.policy", "operation", info.Operation, "allow", allow)
	if !allow {
		return errDeniedSQL
	}
	out.Body = io.NopCloser(bytes.NewReader(raw))
	out.ContentLength = int64(len(raw))
	return nil
}

type masks struct {
	values    []string
	lookahead int
}

func (g *gateway) credentials(r *http.Request) masks {
	v := g.r.Config.Values
	_, password, _ := r.BasicAuth()
	secrets := []string{v["password"], r.Header.Get("X-KMS-Session"), password, strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")}
	if v["auth"] == "PASSWORD" {
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(v["username"]+":"+v["password"])))
	}
	var m masks
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(secret)
		escaped, _ := json.Marshal(secret)
		for _, variant := range []string{secret, buf.String()[1 : buf.Len()-2], string(escaped[1 : len(escaped)-1]), strings.ReplaceAll(secret, "'", "''")} {
			if !slices.Contains(m.values, variant) {
				m.values = append(m.values, variant)
				m.lookahead = max(m.lookahead, len(variant))
			}
		}
	}
	slices.SortFunc(m.values, func(a, b string) int { return len(b) - len(a) })
	return m
}

func (g *gateway) logSample(trace core.DebugCapture, r *http.Request, key string, raw []byte) {
	limit := 512
	switch key {
	case "sql":
		limit = sqlPreview
	case "error", "stats":
		// Extract only the user-facing message or state, never failureInfo,
		// stack traces, nodes, query links or the upstream HTML error page.
		var fields struct{ State, Message string }
		if len(raw) > 64<<10 || json.Unmarshal(raw, &fields) != nil {
			trace.LogDetail("trino.sample", "field", key, "omitted", true)
			return
		}
		if key == "stats" {
			raw = []byte(fields.State)
		} else {
			raw = []byte(fields.Message)
		}
	}
	// SQL and rows can themselves contain sensitive business data. Never add
	// authentication headers, and mask exact echoes of known credentials.
	m := g.credentials(r)
	// Identify credentials crossing the cut before masking the visible portion.
	value := string(raw[:min(len(raw), limit+m.lookahead)])
	cut := min(len(value), limit)
	for _, secret := range m.values {
		for offset := 0; offset < cut; {
			at := strings.Index(value[offset:], secret)
			if at < 0 {
				break
			}
			start := offset + at
			offset = start + len(secret)
			if start < cut && offset > cut {
				cut = start
			}
		}
	}
	for cut > 0 && cut < len(value) && !utf8.RuneStart(value[cut]) {
		cut--
	}
	value = value[:cut]
	for _, secret := range m.values {
		value = strings.ReplaceAll(value, secret, "[redacted]")
	}
	length := min(len(value), limit)
	for length > 0 && length < len(value) && !utf8.RuneStart(value[length]) {
		length--
	}
	trace.LogDetail("trino.sample", "field", key, "truncated", len(raw) > cut || length < len(value), "text", value[:length])
}
