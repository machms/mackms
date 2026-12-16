// Package http_proxy implements the fixed-origin gateway and its offline inspector.
package http_proxy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/machms/mackms/internal/locale"
)

type Config struct {
	Group string
	Hosts []Domain
}
type Domain struct {
	ID, Input, Origin string
	Variables         []Variable
	Helpers           []Helper
	Pre, Post         Script
	Routes            []Route
}
type Variable struct{ Name, Path, Field string }
type Helper struct{ Name, Method, URL string }
type Route struct {
	ID, Name, Method, Path, Output, Response string
	Regex                                    bool
	Uses                                     []Use
	Pre, Post                                Script
}
type Use struct{ Name, Position, Format string }
type Script struct {
	Name, Source, Mode, Read, RequestWrites, SessionWrites, Helpers, Headers string
	Body                                                                     bool
	Version                                                                  int
}

func names(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' || unicode.IsSpace(r) })
}
func permits(s, name string) bool { return slices.Contains(names(s), name) }

var (
	ident       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	alias       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(/[A-Za-z0-9_-]+)*$`)
	group       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`)
	label       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	numericHost = regexp.MustCompile(`(?i)^(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+)){0,3}$`)
	sub         = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*|[1-9][0-9]*)\}`)
	errPath     = errors.New(locale.Text("路径或查询串无效", "Invalid path or query string"))
)

func authority(raw string) (string, error) {
	invalid := errors.New(locale.Text("请填写有效的 Host，可带端口", "Enter a valid host with an optional port"))
	if raw == "" || strings.ContainsAny(raw, "/\\?#@% \t\r\n") || strings.HasSuffix(raw, ":") {
		return "", invalid
	}
	u, e := url.Parse("http://" + raw)
	if e != nil || u.Host != raw {
		return "", invalid
	}
	h := strings.ToLower(u.Hostname())
	if h == "" || len(h) > 253 {
		return "", invalid
	}
	if ip := net.ParseIP(h); ip != nil {
		if strings.Contains(h, ":") && !strings.HasPrefix(raw, "[") {
			return "", invalid
		}
		h = ip.String()
	} else {
		for _, part := range strings.Split(h, ".") {
			if !label.MatchString(part) {
				return "", invalid
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
		if n != 80 {
			return net.JoinHostPort(h, strconv.Itoa(int(n))), nil
		}
	}
	return h, nil
}
func parseOrigin(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	invalid := errors.New(locale.Text("输出 Host 需要 http:// 或 https://，可带端口，不含路径", "Use http:// or https:// and a host with an optional port. Omit the path."))
	if e != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || strings.ContainsAny(s, "?#%") || u.Path != "" && u.Path != "/" {
		return nil, invalid
	}
	if _, e = authority(u.Host); e != nil {
		return nil, e
	}
	if strings.HasPrefix(u.Port(), "0") {
		return nil, invalid
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil && numericHost.MatchString(u.Hostname()) {
		return nil, invalid
	}
	if ip != nil && !allowedIP(ip) {
		return nil, errors.New(locale.Text("输出 Host 指向受限地址", "The output host points to a restricted address"))
	}
	u.Path = ""
	return u, nil
}

type table map[string]*domain
type domain struct {
	Domain
	target *url.URL
	rules  []*rule
}
type rule struct {
	Route
	pattern *regexp.Regexp
	refs    map[string]int
}
type Match struct {
	Host, URL, Path, Query, Rule, ID         string
	Captures, Candidates, Scripts, Variables []string
	d                                        *domain
	r                                        *rule
}

func (s Script) readsBody() bool { return s.Source != "" && s.Body }

// Without a body binding the gateway must leave the request stream opaque,
// even if the Content-Type normally supports templates.
func (m *Match) needsBody() bool {
	return m.r != nil && (m.r.Pre.readsBody() || m.d.Pre.readsBody() ||
		slices.ContainsFunc(m.r.Uses, func(u Use) bool { return !strings.HasPrefix(u.Position, "header:") }))
}

func compile(c Config) (table, error) {
	if len(c.Hosts) == 0 {
		return nil, errors.New(locale.Text("请添加输入域名", "Add an input domain"))
	}
	if c.Group != "" && !group.MatchString(c.Group) {
		return nil, errors.New(locale.Text("共享组名称无效", "Invalid shared group name"))
	}
	t := table{}
	ids := map[string]bool{}
	for _, h := range c.Hosts {
		host, e := authority(h.Input)
		if e != nil {
			return nil, e
		}
		if t[host] != nil || h.ID == "" || ids[h.ID] {
			return nil, errors.New(locale.Text("输入 Host 或标识重复", "Duplicate input host or ID"))
		}
		ids[h.ID] = true
		origin, e := parseOrigin(h.Origin)
		if e != nil {
			return nil, e
		}
		d := &domain{Domain: h, target: origin}
		t[host] = d
		vars := map[string]bool{}
		for _, v := range h.Variables {
			if !ident.MatchString(v.Name) || vars[v.Name] || !alias.MatchString(v.Path) || !ident.MatchString(v.Field) {
				return nil, errors.New(locale.Text("请检查变量名、条目和字段是否完整且名称唯一", "Check the variable name, entry and field. Variable names must be unique."))
			}
			vars[v.Name] = true
		}
		helpers := map[string]bool{}
		for _, a := range h.Helpers {
			u, err := url.Parse(a.URL)
			if err != nil || !ident.MatchString(a.Name) || helpers[a.Name] || a.Method != "GET" && a.Method != "POST" || u.Scheme != "https" || u.User != nil || strings.ContainsAny(a.URL, "?#") {
				return nil, errors.New(locale.Text("辅助接口需要唯一名称和固定 HTTPS 地址", "Each helper needs a unique name and a fixed HTTPS URL"))
			}
			if _, err = parseOrigin("https://" + u.Host); err != nil {
				return nil, err
			}
			if _, err = safePath(u.EscapedPath()); err != nil && u.Path != "" {
				return nil, err
			}
			helpers[a.Name] = true
		}
		check := func(s Script) error {
			if s.Source == "" {
				return nil
			}
			if !ident.MatchString(s.Name) || s.Mode != "oneshot" && s.Mode != "pooled" || len(s.Source) > 32768 {
				return errors.New(locale.Text("脚本名称、执行方式或长度无效", "Invalid script name, execution mode or length"))
			}
			for _, name := range names(s.Read + " " + s.RequestWrites + " " + s.SessionWrites) {
				if !ident.MatchString(name) {
					return errors.New(locale.Text("脚本权限包含无效变量名", "Script permissions contain an invalid variable name"))
				}
			}
			for _, name := range names(s.Helpers) {
				if !helpers[name] {
					return errors.New(locale.Text("未登记的辅助接口", "Unknown helper"))
				}
			}
			for _, name := range names(s.Headers) {
				if !businessHeader(name) {
					return errors.New(locale.Text("脚本不能读取控制头", "Scripts cannot read control headers"))
				}
			}
			return nil
		}
		if e = check(h.Pre); e != nil {
			return nil, e
		}
		if e = check(h.Post); e != nil {
			return nil, e
		}
		seen := map[string]bool{}
		for i, r := range h.Routes {
			index := fmt.Sprintf("%s/%t/%s", r.Method, r.Regex, r.Path)
			if r.ID == "" || ids[r.ID] || seen[index] || r.Name == "" || r.Method != "GET" && r.Method != "POST" || r.Path == "" {
				return nil, fmt.Errorf(locale.Text("第 %d 条规则重复或缺少名称、方法和路径", "Rule %d is a duplicate or lacks a valid name, method or path"), i+1)
			}
			ids[r.ID] = true
			seen[index] = true
			if !slices.Contains([]string{"stream", "buffer", "local_ack"}, r.Response) || r.Response == "stream" && (r.Post.readsBody() || h.Post.readsBody()) {
				return nil, errors.New(locale.Text("Post 读取响应正文需要缓冲模式", "To read the response body in Post, choose Buffer & Forward or Result Only"))
			}
			if e = check(r.Pre); e != nil {
				return nil, e
			}
			if e = check(r.Post); e != nil {
				return nil, e
			}
			if e = validateUses(r.Uses); e != nil {
				return nil, e
			}
			compiled, err := compileRule(r)
			if err != nil {
				return nil, fmt.Errorf(locale.Text("第 %d 条规则 · %w", "Rule %d · %w"), i+1, err)
			}
			d.rules = append(d.rules, compiled)
		}
		slices.SortStableFunc(d.rules, func(a, b *rule) int {
			if a.Regex == b.Regex {
				return 0
			}
			if a.Regex {
				return 1
			}
			return -1
		})
	}
	return t, nil
}
func compileRule(r Route) (*rule, error) {
	rr := &rule{Route: r, refs: map[string]int{}}
	if r.Regex {
		pattern, e := regexp.Compile(`\A(?:` + r.Path + `)\z`)
		if e != nil {
			return nil, errors.New(locale.Text("路径正则无效", "Invalid path regex"))
		}
		rr.pattern = pattern
		for i, n := range pattern.SubexpNames() {
			if i == 0 {
				continue
			}
			rr.refs[strconv.Itoa(i)] = i
			if n != "" {
				if rr.refs[n] != 0 || !ident.MatchString(n) {
					return nil, errors.New(locale.Text("重复或无效的分组名", "Duplicate or invalid capture group name"))
				}
				rr.refs[n] = i
			}
		}
	} else if !validDecoded(r.Path) {
		return nil, errPath
	}
	if r.Output != "" {
		for _, g := range sub.FindAllStringSubmatch(r.Output, -1) {
			if rr.refs[g[1]] == 0 {
				return nil, fmt.Errorf(locale.Text("找不到分组 %s", "Capture group %s not found"), g[1])
			}
		}
		skeleton := sub.ReplaceAllString(r.Output, "x")
		if !validDecoded(skeleton) || strings.Contains(skeleton, "$") {
			return nil, errors.New(locale.Text("输出 Path 模板无效，请使用 / 开头和 ${名称} 或 ${编号}", "Start the output path with / and use ${name} or ${number} for captures"))
		}
	}
	return rr, nil
}
func validDecoded(p string) bool {
	if !utf8.ValidString(p) || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\%?#") || strings.Contains(p, "[[kms:") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}
func safePath(raw string) (string, error) {
	if strings.Contains(strings.ToLower(raw), "%2f") || strings.ContainsAny(raw, " \r\n\t#") {
		return "", errPath
	}
	p, e := url.PathUnescape(raw)
	if e != nil || !validDecoded(p) {
		return "", errPath
	}
	return p, nil
}
func (t table) match(host, method, raw string) (*Match, error) {
	h, e := authority(host)
	d := t[h]
	if e != nil || d == nil {
		return nil, errors.New(locale.Text("请求 Host 未配置，请检查本地地址和 Host 头", "Unknown input host. Check the local URL and Host header."))
	}
	if method != "GET" && method != "POST" {
		return nil, errors.New(locale.Text("仅支持 GET 和 POST", "Only GET and POST are supported"))
	}
	path, q, has := strings.Cut(raw, "?")
	decoded, e := safePath(path)
	query, qe := url.QueryUnescape(q)
	if e != nil || qe != nil || strings.ContainsAny(q, " #\r\n\t") || strings.Contains(query, "[[kms:") || strings.IndexFunc(query, unicode.IsControl) >= 0 {
		return nil, errPath
	}
	m := &Match{d: d, Host: d.target.Host, Path: path, Query: q}
	for _, r := range d.rules {
		if r.Method != method {
			continue
		}
		var groups []string
		var index []int
		if r.Regex {
			index = r.pattern.FindStringSubmatchIndex(decoded)
			if index == nil {
				continue
			}
			for i, n := range r.pattern.SubexpNames() {
				if i == 0 {
					continue
				}
				if n == "" {
					n = strconv.Itoa(i)
				}
				value := locale.Text("未参与匹配", "Not matched")
				if index[2*i] >= 0 {
					value = decoded[index[2*i]:index[2*i+1]]
				}
				groups = append(groups, n+"="+value)
			}
		} else if decoded != r.Path {
			continue
		}
		m.Candidates = append(m.Candidates, r.Name)
		if m.r != nil {
			continue
		}
		m.r, m.ID, m.Rule, m.Captures = r, r.ID, r.Name, groups
		if r.Output != "" {
			missing := false
			output := sub.ReplaceAllStringFunc(r.Output, func(s string) string {
				i := 2 * r.refs[s[2:len(s)-1]]
				if index[i] < 0 {
					missing = true
					return ""
				}
				return decoded[index[i]:index[i+1]]
			})
			if missing || !validDecoded(output) {
				return nil, errors.New(locale.Text("路径展开失败，检查可选分组和路径片段", "Could not expand the path. Check optional groups and path segments."))
			}
			parts := strings.Split(output, "/")
			for i, s := range parts {
				parts[i] = url.PathEscape(s)
			}
			m.Path = strings.Join(parts, "/")
		}
		for _, s := range []Script{d.Pre, r.Pre, r.Post, d.Post} {
			if s.Source != "" {
				m.Scripts = append(m.Scripts, s.Name+" · "+s.Mode)
			}
		}
		for _, use := range r.Uses {
			m.Variables = append(m.Variables, use.Name+" → "+use.Position)
		}
	}
	m.URL = d.target.String() + m.Path
	if has {
		m.URL += "?" + q
	}
	return m, nil
}
