package http_proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/machms/mackms/internal/locale"
)

const limit = 1 << 20

var (
	errLimit    = errors.New(locale.Text("内容超过缓冲上限", "Content exceeds the buffer limit"))
	errTemplate = errors.New(locale.Text("占位符格式、位置或内容无效", "Invalid placeholder format, position or content"))
	headerName  = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)
)

func businessHeader(s string) bool {
	k := strings.ToLower(s)
	if !headerName.MatchString(s) || strings.HasPrefix(k, "x-kms-") || strings.HasPrefix(k, "x-forwarded-") {
		return false
	}
	switch k {
	case "host", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "expect", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "forwarded", "x-real-ip", "content-encoding", "content-type", "content-md5", "digest", "content-digest", "repr-digest":
		return false
	}
	return true
}

func validHeaderValue(v string) bool {
	return len(v) <= 65536 && strings.IndexFunc(v, unicode.IsControl) < 0
}

func unencoded(h http.Header) bool {
	v := h.Values("Content-Encoding")
	return len(v) == 0 || len(v) == 1 && (v[0] == "" || strings.EqualFold(strings.TrimSpace(v[0]), "identity"))
}

func validateUses(uses []Use) error {
	seen := map[string]bool{}
	for _, u := range uses {
		key, where, _ := strings.Cut(u.Position, ":")
		if !ident.MatchString(u.Name) {
			return errors.New(locale.Text("输出位置缺少有效变量名", "Enter a valid variable name for this position"))
		}
		switch key {
		case "header":
			if !businessHeader(where) {
				return errors.New(locale.Text("Header 名无效或属于保留头", "Invalid or reserved header name"))
			}
			where = strings.ToLower(where)
			if where == "authorization" && u.Format == "" {
				return errors.New(locale.Text("请为 Authorization 指定完整模板", "Specify a full template for Authorization"))
			}
		case "json":
			if !strings.HasPrefix(where, "/") {
				return errors.New(locale.Text("JSON 位置需要以 / 开头", "JSON paths must start with /"))
			}
		case "form":
			if where == "" {
				return errTemplate
			}
		case "text":
			if u.Position != "text" || u.Format == "" {
				return errors.New(locale.Text("纯文本需要完整模板", "Plain text requires a full template"))
			}
		default:
			return errors.New(locale.Text("输出位置应为 header:头名、json:/路径、form:字段或 text", "Use header:name, json:/path, form:field or text"))
		}
		if u.Format != "" {
			// Use the runtime parser so literal escapes don't count as reads,
			// and every variable at this position agrees on the same template.
			referenced := false
			probe := render{uses: uses, lookup: func(name string) (string, bool) {
				referenced = referenced || name == u.Name
				return "", true
			}}
			if _, err := probe.text(u.Position, u.Format); err != nil {
				return err
			}
			if !referenced {
				return errors.New(locale.Text("完整模板需要包含对应的变量占位符", "Include this variable’s placeholder in the full template"))
			}
			if key == "header" && !validHeaderValue(u.Format) {
				return errTemplate
			}
		}
		id := key + ":" + where + ":" + u.Name
		if seen[id] {
			return errors.New(locale.Text("变量输出位置重复", "Duplicate substitution for this variable"))
		}
		seen[id] = true
	}
	return nil
}

func readLimited(r io.Reader, n int64) ([]byte, error) {
	data, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil || int64(len(data)) > n {
		return nil, errLimit
	}
	return data, nil
}

type render struct {
	uses []Use
	// nil means validate template syntax and permissions before invoking any script.
	lookup func(string) (string, bool)
	size   int
}

func (r *render) text(where, s string) (string, error) {
	permitted := map[string]bool{}
	for _, u := range r.uses {
		if u.Position == where || strings.HasPrefix(where, "header:") && strings.EqualFold(u.Position, where) {
			if u.Format != "" && u.Format != s {
				return "", errors.New(locale.Text("请求字段与授权模板不一致", "The request field does not match the allowed template"))
			}
			permitted[u.Name] = true
		}
	}
	var b strings.Builder
	for {
		i := strings.Index(s, "[[kms:")
		if i < 0 {
			b.WriteString(s)
			break
		}
		prefix, rest := s[:i], s[i+6:]
		name, tail, found := strings.Cut(rest, "]]")
		if !found || !ident.MatchString(name) {
			return "", errTemplate
		}
		if strings.HasSuffix(prefix, "[") && strings.HasPrefix(tail, "]") {
			b.WriteString(prefix[:len(prefix)-1] + "[[kms:" + name + "]]")
			s = tail[1:]
			continue
		}
		if !permitted[name] {
			return "", errors.New(locale.Text("变量未获准用于该位置", "This variable is not allowed at this position"))
		}
		b.WriteString(prefix)
		if r.lookup != nil {
			v, ok := r.lookup(name)
			if !ok {
				return "", fmt.Errorf(locale.Text("缺少变量 %s", "Missing variable %s"), name)
			}
			r.size += len(v)
			if r.size > limit {
				return "", errLimit
			}
			b.WriteString(v)
		}
		s = tail
	}
	return b.String(), nil
}
func (r *render) headers(h http.Header) (http.Header, error) {
	out := h.Clone()
	for k, values := range h {
		if strings.Contains(k, "[[") || len(values) > 1 && strings.EqualFold(k, "Authorization") {
			return nil, errTemplate
		}
		for i, s := range values {
			if !businessHeader(k) && strings.Contains(s, "[[kms:") {
				return nil, errTemplate
			}
			v, e := r.text("header:"+k, s)
			if e != nil {
				return nil, e
			}
			if !validHeaderValue(v) {
				return nil, errTemplate
			}
			out[k][i] = v
		}
	}
	for _, u := range r.uses {
		if k, ok := strings.CutPrefix(u.Position, "header:"); ok && len(h.Values(k)) > 1 {
			return nil, errTemplate
		}
	}
	return out, nil
}
func (r *render) body(header http.Header, raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	contentType := header.Get("Content-Type")
	typ, _, err := mime.ParseMediaType(contentType)
	if err != nil && contentType != "" || len(header.Values("Content-Type")) > 1 || !utf8.Valid(raw) || !unencoded(header) {
		return nil, errTemplate
	}
	switch {
	case typ == "application/json" || strings.HasSuffix(typ, "+json"):
		return r.json(raw)
	case typ == "application/x-www-form-urlencoded":
		parts := strings.Split(string(raw), "&")
		seen := map[string]bool{}
		for i, p := range parts {
			k, v, _ := strings.Cut(p, "=")
			key, e := url.QueryUnescape(k)
			value, e2 := url.QueryUnescape(v)
			if e != nil || e2 != nil || strings.Contains(key, "[[kms:") {
				return nil, errTemplate
			}
			if seen[key] {
				for _, u := range r.uses {
					if u.Position == "form:"+key {
						return nil, errTemplate
					}
				}
			}
			seen[key] = true
			s, err := r.text("form:"+key, value)
			if err != nil {
				return nil, err
			}
			if s != value {
				parts[i] = k + "=" + url.QueryEscape(s)
			}
		}
		return []byte(strings.Join(parts, "&")), nil
	case typ == "text/plain" || typ == "":
		s, e := r.text("text", string(raw))
		return []byte(s), e
	default:
		return nil, errors.New(locale.Text("正文格式不支持模板替换", "This body format does not support templates"))
	}
}

// Keep whitespace, key order and number spellings, replacing only string tokens.
func (r *render) json(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var b bytes.Buffer
	last := 0
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if depth > 64 {
			return errLimit
		}
		start := int(d.InputOffset())
		token, e := d.Token()
		if e != nil {
			return errTemplate
		}
		switch v := token.(type) {
		case json.Delim:
			keys := map[string]bool{}
			for i := 0; d.More(); i++ {
				part := strconv.Itoa(i)
				if v == '{' {
					k, e := d.Token()
					name, ok := k.(string)
					if e != nil || !ok || keys[name] || strings.Contains(name, "[[kms:") {
						return errTemplate
					}
					keys[name] = true
					part = strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
				}
				if e := walk(path+"/"+part, depth+1); e != nil {
					return e
				}
			}
			if _, e := d.Token(); e != nil {
				return errTemplate
			}
		case string:
			out, e := r.text("json:"+path, v)
			if e != nil {
				return e
			}
			if out != v {
				end := int(d.InputOffset())
				pos := bytes.IndexByte(raw[start:end], '"')
				if pos < 0 {
					return errTemplate
				}
				b.Write(raw[last : start+pos])
				q, _ := json.Marshal(out)
				b.Write(q)
				last = end
				if b.Len() > limit {
					return errLimit
				}
			}
		}
		return nil
	}
	if e := walk("", 0); e != nil {
		return nil, e
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, errTemplate
	}
	b.Write(raw[last:])
	return b.Bytes(), nil
}
