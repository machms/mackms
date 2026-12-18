package core

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Redactor is immutable. Match before truncating, including overlapping
// credentials and variants that begin inside the visible prefix.
type Redactor struct {
	values    []string
	Lookahead int
}

func NewRedactor(secrets ...string) Redactor {
	var m Redactor
	seen := make(map[string]bool)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(s)
		escaped, _ := json.Marshal(s)
		variants := []string{s, b.String()[1 : b.Len()-2], string(escaped[1 : len(escaped)-1]), strings.ReplaceAll(s, "'", "''"), url.QueryEscape(s), url.PathEscape(s)}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			variants = append(variants, enc.EncodeToString([]byte(s)))
		}
		for _, v := range variants {
			if !seen[v] {
				seen[v] = true
				m.values = append(m.values, v)
				m.Lookahead = max(m.Lookahead, len(v))
			}
		}
	}
	slices.SortFunc(m.values, func(a, b string) int { return len(b) - len(a) })
	return m
}

func TrimToMaxSize(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	n = max(n, 0)
	// Only retreat for a valid rune crossing this boundary. Arbitrary
	// continuation bytes in a binary payload are not a single rune.
	for i := n; i >= max(0, n-utf8.UTFMax+1); i-- {
		if utf8.RuneStart(s[i]) {
			if _, size := utf8.DecodeRuneInString(s[i:]); i+size > n && i < n {
				n = i
			}
			break
		}
	}
	return s[:n], true
}

// Render only the original prefix. A replacement can be shorter than a
// secret: never pull bytes from the lookahead back into the output.
func (m Redactor) maskPrefix(s string, cut, protected int) (string, int) {
	var marked []bool
	end := protected
	if protected > 0 {
		marked = make([]bool, cut)
		for i := range min(cut, protected) {
			marked[i] = true
		}
	}
	for _, v := range m.values {
		previous := 0
		for offset := 0; offset < cut; {
			at := strings.Index(s[offset:], v)
			if at < 0 {
				break
			}
			at += offset
			if at >= cut {
				break
			}
			if marked == nil {
				marked = make([]bool, cut)
			}
			next := at + len(v)
			for j := max(at, previous); j < min(cut, next); j++ {
				marked[j] = true
			}
			end = max(end, next)
			previous = next
			offset = at + 1
		}
	}
	if marked == nil {
		return s[:cut], 0
	}
	var b strings.Builder
	for i := range cut {
		if !marked[i] {
			b.WriteByte(s[i])
		} else if i == 0 || !marked[i-1] {
			b.WriteString("[redacted]")
		}
	}
	return b.String(), max(0, end-cut)
}

func (m Redactor) Mask(s string) string {
	text, _ := m.maskPrefix(s, len(s), 0)
	return text
}

func (m Redactor) Trim(s string, limit int) (string, bool) {
	prefix := s[:min(len(s), limit+m.Lookahead)]
	visible, _ := TrimToMaxSize(s, limit)
	text, _ := m.maskPrefix(prefix, len(visible), 0)
	text, cut := TrimToMaxSize(text, limit)
	return text, cut || len(s) > limit
}
