package trino

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var errPage = errors.New("invalid Trino page")

// Only a validated statement path and its original query string are kept.
// The outbound authority always comes from the profile, never the response.
var nextPath = regexp.MustCompile(`^/v1/statement/(?:queued|executing)/([a-zA-Z0-9_-]+)/[a-zA-Z0-9_-]+/[0-9]+$`)
var partialPathPattern = regexp.MustCompile(`^/v1/statement/executing/partialCancel/([a-zA-Z0-9_-]+)/[0-9]+/[a-zA-Z0-9_-]+/[0-9]+$`)

func statementPath(raw, scheme, authority, id string, pattern *regexp.Regexp) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 8192 || strings.ContainsAny(raw, "#\\ \t\r\n") {
		return "", errPage
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || u.User != nil || u.Opaque != "" || u.RawPath != "" {
		return "", errPage
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if scheme == "http" {
			host += ":80"
		} else {
			host += ":443"
		}
	}
	if !strings.EqualFold(host, authority) {
		return "", errPage
	}
	m := pattern.FindStringSubmatch(u.Path)
	if m == nil || m[1] != id {
		return "", errPage
	}
	return u.RequestURI(), nil
}

type links struct {
	id, next, partial string
}

type replacement struct {
	start, end int64
	suffix     string
}

type page struct {
	links        links
	replacements []replacement
	// A slice of the already buffered page. Never sample the whole response,
	// which also contains upstream continuation URLs and internal diagnostics.
	previewKey string
	preview    []byte
}

// Decode only the outer object. Keep byte offsets so data, big integers,
// strings and nested fields named nextUri stay byte-for-byte intact.
func parsePage(raw []byte, scheme, authority string) (page, error) {
	var p page
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') || !utf8.Valid(raw) {
		return p, errPage
	}
	seen := map[string]bool{}
	var value json.RawMessage
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] || len(seen) >= 128 || d.Decode(&value) != nil {
			return p, errPage
		}
		seen[name] = true
		switch name {
		case "id":
			if json.Unmarshal(value, &p.links.id) != nil || p.links.id == "" || len(p.links.id) > 256 {
				return p, errPage
			}
		case "data":
			// Direct protocol uses rows or null. A spooled object can direct
			// the client to download segments from third-party hosts.
			if value[0] != '[' && !bytes.Equal(value, []byte("null")) {
				return p, errPage
			}
			if value[0] == '[' && p.previewKey != "error" {
				p.previewKey = name
				p.preview = raw[d.InputOffset()-int64(len(value)) : d.InputOffset()]
			}
		case "stats", "error", "updateCount":
			if value[0] != 'n' && (p.preview == nil || name == "error" || name == "updateCount" && p.previewKey == "stats") {
				p.previewKey = name
				p.preview = raw[d.InputOffset()-int64(len(value)) : d.InputOffset()]
			}
		case "nextUri", "partialCancelUri":
			if bytes.Equal(value, []byte("null")) {
				continue
			}
			end := d.InputOffset()
			change := replacement{start: end - int64(len(value)), end: end}
			dst := &p.links.next
			if name == "partialCancelUri" {
				dst = &p.links.partial
				change.suffix = partialSuffix
			}
			if json.Unmarshal(value, dst) != nil || *dst == "" {
				return p, errPage
			}
			p.replacements = append(p.replacements, change)
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || len(bytes.TrimSpace(raw[d.InputOffset():])) != 0 ||
		p.links.id == "" || p.links.partial != "" && p.links.next == "" {
		return p, errPage
	}
	var err error
	p.links.next, err = statementPath(p.links.next, scheme, authority, p.links.id, nextPath)
	if err != nil {
		return p, err
	}
	p.links.partial, err = statementPath(p.links.partial, scheme, authority, p.links.id, partialPathPattern)
	return p, err
}

func (p page) write(w io.Writer, raw []byte, local string) {
	var pos int64
	for _, r := range p.replacements {
		w.Write(raw[pos:r.start])
		v, _ := json.Marshal(local + r.suffix)
		w.Write(v)
		pos = r.end
	}
	w.Write(raw[pos:])
}
