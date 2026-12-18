package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

type Fields map[string]any
type Flow struct {
	r        *Runtime
	c        net.Conn
	id       uint64
	channel  uint64
	grant    string
	Redactor Redactor
}

func (r *Runtime) OnSessionStart(c net.Conn) { r.Trace(c).Log("connection.open") }
func (r *Runtime) OnSessionEnd(c net.Conn, d time.Duration) {
	r.Trace(c).Log("connection.close", "elapsed_ms", d.Milliseconds())
}
func (r *Runtime) AuthFailed(c net.Conn) {
	r.authFailures.Add(1)
	r.Trace(c).Log("proxy.local_auth_failed")
}
func (r *Runtime) AuthFailures() uint32 { return r.authFailures.Swap(0) }
func (r *Runtime) HostFailed()          { r.hostFailures.Add(1); r.Debug.Log("ssh.host_key_rejected") }
func (r *Runtime) HostFailures() uint32 { return r.hostFailures.Swap(0) }
func (r *Runtime) Drops() uint32 {
	if r.recorder != nil {
		return uint32(min(r.recorder.drops.Load(), 1<<31))
	}
	return 0
}

// Create once after authentication. Revocation may remove a grant while an
// operation is finishing, so keep the mask for the lifetime of this flow.
func (r *Runtime) Flow(c net.Conn) *Flow {
	f := &Flow{r: r, c: c, id: r.Trace(c).conn}
	if r.recorder == nil {
		return f
	}
	id, user, password := r.Sessions.Bound(c)
	f.grant = id
	if user == "" {
		user = id
	}
	v := r.Config.Values
	secrets := []string{password, base64.StdEncoding.EncodeToString(r.Config.SSHHostKey), v["ak"], v["sk"], v["token"], v["password"], v["passphrase"], v["private_key"], v["certificate"], r.Config.Relay}
	addKey := func(key string) {
		if raw, err := base64.StdEncoding.DecodeString(key); err == nil && len(raw) > 0 {
			key = string(raw)
			secrets = append(secrets, key)
		}
		for _, part := range strings.Split(key, "\n") {
			if len(part) > 8 {
				secrets = append(secrets, part)
			}
		}
	}
	addKey(v["private_key"])
	var hops []map[string]string
	if json.Unmarshal([]byte(v["jump_hosts"]), &hops) == nil {
		for _, hop := range hops {
			addKey(hop["private_key"])
			secrets = append(secrets, hop["password"], hop["private_key"], hop["passphrase"], hop["certificate"])
		}
	}
	if password != "" {
		secrets = append(secrets, user+":"+password)
	}
	if v["password"] != "" {
		secrets = append(secrets, v["username"]+":"+v["password"])
	}
	if r.Config.Kind == "s3" || r.Config.Kind == "aliyun-oss" {
		secrets = append(secrets, user)
		sum := sha256.Sum256([]byte(id))
		if id != "" {
			f.grant = hex.EncodeToString(sum[:12])
		}
	}
	for _, value := range r.Config.Bindings {
		secrets = append(secrets, value)
	}
	f.Redactor = NewRedactor(secrets...)
	return f
}

// Channel keeps concurrent SSH channels distinguishable within one transport.
func (f Flow) Channel(id uint64) *Flow {
	f.channel = id
	return &f
}

// Capture may outlive a request. Never mutate the masks already in use by
// a streaming body when a script changes or replaces a session variable.
func (f Flow) WithSecrets(values ...string) *Flow {
	if f.Enabled() && len(values) != 0 {
		m := NewRedactor(values...)
		m.values = append(m.values, f.Redactor.values...)
		m.Lookahead = max(m.Lookahead, f.Redactor.Lookahead)
		f.Redactor = m
	}
	return &f
}

func (f *Flow) Config() *CaptureConfig { return f.r.Config.Capture }
func (f *Flow) Enabled() bool          { return f.r.recorder != nil }
func (f *Flow) OnPolicyDecision(op string, allowed bool) error {
	f.r.Trace(f.c).Log("policy.decision", "operation", op, "allowed", allowed)
	return f.OnOperation("policy", Fields{"action": op, "allowed": allowed})
}

// sanitize all dynamic values before JSON encoding, including binary data.
func (f *Flow) OnOperation(op string, fields Fields) error {
	if !f.Enabled() {
		return nil
	}
	if f.r.Config.Access == "session" && f.grant == "" {
		// A concurrent revoke can remove a grant before the flow snapshots its
		// credentials. Never attempt to record without the local mask.
		f.r.recorder.drops.Add(1)
		if f.Config().Mode == "sync" {
			return errCapture
		}
		return nil
	}
	left := f.Config().MaxPayloadBytes
	truncated := false
	var clean func(any) any
	clean = func(value any) any {
		switch v := value.(type) {
		case string:
			text, cut := f.Redactor.Trim(v, left)
			if !utf8.ValidString(v) {
				text, _ = f.Redactor.maskPrefix(v[:min(len(v), left+f.Redactor.Lookahead)], min(left, len(v)), 0)
				cut = len(v) > left || len(text) > left
				text = text[:min(left, len(text))]
				left -= len(text)
				truncated = truncated || cut
				return Fields{"encoding": "base64", "data": base64.StdEncoding.EncodeToString([]byte(text))}
			}
			left -= len(text)
			truncated = truncated || cut
			return text
		case Fields:
			out := Fields{}
			for k, x := range v {
				out[f.Redactor.Mask(k)] = clean(x)
			}
			return out
		case []any:
			out := []any{}
			for _, x := range v {
				if left <= 0 {
					truncated = true
					break
				}
				out = append(out, clean(x))
			}
			return out
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
			// Compare exactly what the JSON encoder would write. Only the
			// recording copy changes type, never the policy input.
			encoded, err := json.Marshal(v)
			if err != nil || f.Redactor.Mask(string(encoded)) != string(encoded) {
				return "[redacted]"
			}
			return v
		case bool, nil:
			return v
		default:
			truncated = true
			return nil
		}
	}
	event := Fields{"time": time.Now().UTC(), "alias": f.r.Config.Name, "protocol": f.r.Config.Kind, "connection": f.id, "grant": f.grant, "operation": op}
	if f.channel != 0 {
		event["channel"] = f.channel
	}
	for _, k := range []string{"command", "sql", "args", "body"} {
		if value, ok := fields[k]; ok {
			if k == "body" {
				left = f.Config().MaxBodyBytes
			}
			event[k] = clean(value)
		}
	}
	left = f.Config().MaxPayloadBytes
	for k, v := range fields {
		if _, has := event[k]; !has {
			event[k] = clean(v)
		}
	}
	if truncated {
		event["truncated"] = true
	}
	data, err := json.Marshal(event)
	if err != nil {
		return errCapture
	}
	return f.r.recorder.send(record{data: append(data, '\n')})
}
