package trino

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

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
	limit := sqlPreview + g.credentials(r).Lookahead
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	flow := g.r.Flow(c)
	if flow.Enabled() {
		limit = max(limit, flow.Config().MaxPayloadBytes+flow.Redactor.Lookahead)
	}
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
	if flow.Enabled() {
		if err = flow.OnOperation("QUERY", core.Fields{"sql": string(raw), "catalog": out.Header.Get("X-Trino-Catalog"), "schema": out.Header.Get("X-Trino-Schema")}); err != nil {
			return err
		}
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
	allow, err := flow.CheckPolicy(ctx, info.Operation, info, g.policy)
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

func (g *gateway) credentials(r *http.Request) core.Redactor {
	v := g.r.Config.Values
	_, password, _ := r.BasicAuth()
	secrets := []string{v["password"], r.Header.Get("X-KMS-Session"), password, strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")}
	if v["auth"] == "PASSWORD" {
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(v["username"]+":"+v["password"])))
	}
	return core.NewRedactor(secrets...)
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
	value, cut := m.Trim(string(raw), limit)
	trace.LogDetail("trino.sample", "field", key, "truncated", cut, "text", value)
}
