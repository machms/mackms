package http_proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/machms/mackms/internal/locale"
)

type previewInput struct {
	Action, Host, Method, Path, Headers, Body, Variables, Session, Mock string
	Status                                                              int
	Config                                                              Config
}
type report struct {
	Match         *Match
	Error, Output string
	Changes       []string
}

func Preview(in io.Reader, out io.Writer) {
	var input previewInput
	var answer report
	buf, e := readLimited(in, 2*limit)
	if e != nil || json.Unmarshal(buf, &input) != nil {
		answer.Error = locale.Text("预览输入无效", "Invalid preview input")
	} else if e = answer.preview(input); e != nil {
		answer.Error = e.Error()
	}
	json.NewEncoder(out).Encode(answer)
}

func pairs(text string) (map[string]string, error) {
	result := map[string]string{}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || !ident.MatchString(name) {
			return nil, errors.New(locale.Text("模拟参数请每行填写 名称=值", "Enter one NAME=value per line"))
		}
		if _, dup := result[name]; dup {
			return nil, errors.New(locale.Text("模拟参数重复", "Duplicate simulation parameter"))
		}
		result[name] = strings.TrimSuffix(value, "\r")
	}
	return result, nil
}
func formatMessage(first string, h http.Header, body []byte) string {
	var b bytes.Buffer
	b.WriteString(first + "\n")
	h.Write(&b)
	b.WriteString("\n")
	b.Write(body)
	return b.String()
}
func (r *report) preview(q previewInput) error {
	t, e := compile(q.Config)
	if e != nil {
		return e
	}
	p := newPool()
	defer p.close()
	if q.Action == "validate" {
		for _, d := range t {
			scripts := []Script{d.Pre, d.Post}
			for _, route := range d.rules {
				scripts = append(scripts, route.Pre, route.Post)
			}
			for i, s := range scripts {
				if s.Source == "" {
					continue
				}
				phase := "pre"
				if i%2 == 1 {
					phase = "post"
				}
				if e := p.check(s, phase); e != nil {
					return e
				}
			}
		}
		return nil
	}
	m, e := t.match(q.Host, q.Method, q.Path)
	if e != nil {
		return e
	}
	r.Match = m
	if q.Action == "match" {
		return nil
	}
	if q.Action != "pre" && q.Action != "post" {
		return errDenied
	}
	app, e := pairs(q.Variables)
	if e != nil {
		return e
	}
	existing, e := pairs(q.Session)
	if e != nil {
		return e
	}
	mocks, e := pairs(q.Mock)
	if e != nil {
		return e
	}
	h := http.Header{}
	for line := range strings.SplitSeq(q.Headers, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || !headerName.MatchString(k) || !validHeaderValue(v) || strings.HasPrefix(strings.ToLower(k), "x-kms-") {
			return errors.New(locale.Text("请逐行填写业务请求头或响应头", "Enter one request or response header per line"))
		}
		h.Add(k, v)
	}
	session := &scope{values: map[string]value{}}
	for k, v := range existing {
		session.values[k] = value{Text: v}
	}
	tx := session.begin(context.Background(), m, app)
	tx.mock = mocks
	tx.executor = p
	tx.method = q.Method
	strip(h)
	tx.headers = http.Header{}
	data := []byte(q.Body)
	if q.Action == "pre" {
		if !validRequestHeaders(h) {
			return errors.New(locale.Text("请求头重复或包含不支持的连接选项", "Duplicate request header or unsupported connection option"))
		}
		if m.r != nil {
			tx.headers = h
			if m.needsBody() {
				if !unencoded(h) {
					return errTemplate
				}
				if len(data) > limit {
					return errLimit
				}
				tx.original = data
			}
			var rendered []byte
			h, rendered, e = tx.pre()
			if e != nil {
				return e
			}
			if tx.original != nil {
				data = rendered
			}
		}
		if m.r != nil && m.r.Response != "stream" {
			h.Set("Accept-Encoding", "identity")
		}
		for _, name := range []string{"Content-Length", "Proxy-Authorization", "Connection", "Transfer-Encoding", "Host"} {
			h.Del(name)
		}
		h.Set("Host", m.Host)
		r.Output = formatMessage(q.Method+" "+m.URL, h, data)
	} else {
		if q.Status < 200 || q.Status > 599 {
			return errors.New(locale.Text("请填写有效的响应状态码", "Enter a valid HTTP status code"))
		}
		if m.r != nil {
			if m.r.Response != "stream" {
				if !unencoded(h) {
					return errors.New(locale.Text("缓冲响应不支持压缩编码", "Buffered responses cannot use compression"))
				}
				if len(data) > limit {
					return errLimit
				}
			}
			if e = tx.post(&response{q.Status, h, data}); e != nil {
				return e
			}
			if m.r.Response == "local_ack" {
				q.Status = 200
				data, _ = json.Marshal(envelope(0, "success"))
				h = http.Header{"Content-Type": {"application/json"}}
			}
		}
		r.Output = formatMessage(fmt.Sprintf("HTTP %d", q.Status), h, data)
	}
	for k, v := range tx.changes {
		before, ok := existing[k]
		if v.Deleted && !ok || !v.Deleted && before == v.Text && ok {
			continue
		}
		if !ok {
			before = locale.Text("未设置", "Not set")
		}
		if v.Deleted {
			v.Text = locale.Text("已删除", "Deleted")
		}
		r.Changes = append(r.Changes, "session."+k+" · "+before+" → "+v.Text)
	}
	for k, v := range tx.local {
		old, ok := existing[k]
		if !ok {
			old, ok = app[k]
		}
		if !ok || old != v {
			r.Changes = append(r.Changes, "request."+k+" → "+v)
		}
	}
	slices.Sort(r.Changes)
	return nil
}
func (p *pool) check(s Script, phase string) error {
	key := [32]byte{}
	child, e := p.borrow(key)
	if e != nil {
		return e
	}
	timer := time.AfterFunc(3*time.Second, func() { child.cmd.Process.Kill() })
	job := map[string]any{"run": "check", "check": true, "phase": phase, "source": s.Source}
	var msg rpc
	ok := sendFrame(child.in, job) == nil && readFrame(child.out, &msg) == nil && msg.Run == "check"
	if !timer.Stop() || !ok {
		child.stop()
		return errors.New(locale.Text("脚本执行器未响应或校验超时", "The script runner did not respond or validation timed out"))
	}
	if msg.Op != "done" {
		child.stop()
		if msg.Line <= 0 {
			return fmt.Errorf(locale.Text("请检查脚本 %s 的 %s(ctx) 和语法", "Check script %s for a valid %s(ctx) function and correct syntax"), s.Name, phase)
		}
		return fmt.Errorf(locale.Text("请检查脚本 %s 的 %s(ctx) 和语法（第 %d 行）", "Check script %s for a valid %s(ctx) function and correct syntax (line %d)"), s.Name, phase, msg.Line)
	}
	if msg.Retire {
		child.stop()
	} else {
		p.put(key, child)
	}
	return nil
}
