package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Cast struct {
	mu        sync.Mutex
	flow      *Flow
	start     time.Time
	id        string
	header    []byte
	pending   map[string]string
	protected map[string]int
	closed    bool
}

func (f *Flow) StartCast(width, height uint32) (*Cast, error) {
	if !f.Enabled() {
		return nil, nil
	}
	if f.r.Config.Access == "session" && f.grant == "" {
		return nil, f.OnOperation("ssh.pty", nil)
	}
	var id [16]byte
	rand.Read(id[:])
	c := &Cast{flow: f, start: time.Now(), id: hex.EncodeToString(id[:]), pending: make(map[string]string), protected: make(map[string]int)}
	h, err := json.Marshal(Fields{"version": 2, "width": width, "height": height, "timestamp": c.start.Unix(), "title": f.r.Config.Name, "id": c.id})
	if err != nil {
		return nil, err
	}
	c.header = append(h, '\n')
	if err = f.OnOperation("ssh.pty", Fields{"cast": c.id, "width": width, "height": height}); err != nil {
		return nil, err
	}
	return c, f.r.recorder.send(record{header: c.header, stream: c.id})
}

func (c *Cast) Resize(width, height uint32) error {
	return c.Write("r", []byte(fmt.Sprintf("%dx%d", width, height)))
}

// Hold only a suffix that could become a credential or a UTF-8 rune in
// the next SSH packet. Input and output have independent boundaries.
func (c *Cast) Write(kind string, p []byte) error {
	if c == nil || kind == "i" && !c.flow.Config().Input {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errCapture
	}
	text := string(p)
	if kind != "r" {
		text = c.pending[kind] + text
		cut := len(text)
		for _, v := range c.flow.Redactor.values {
			first := max(0, len(text)-len(v)+1)
			for i := first; i < cut; i++ {
				if text[i] == v[0] && strings.HasPrefix(v, text[i:]) {
					cut = i
					break
				}
			}
		}
		for i := max(0, cut-3); i < cut; i++ {
			if utf8.RuneStart(text[i]) && !utf8.FullRuneInString(text[i:cut]) {
				cut = i
				break
			}
		}
		c.pending[kind] = strings.Clone(text[cut:])
		text, c.protected[kind] = c.flow.Redactor.maskPrefix(text, cut, c.protected[kind])
	}
	return c.emit(kind, text)
}
func (c *Cast) emit(kind, text string) error {
	for len(text) > 0 {
		part, _ := TrimToMaxSize(text, c.flow.Config().MaxPayloadBytes)
		data, err := json.Marshal([]any{time.Since(c.start).Seconds(), kind, part})
		if err != nil {
			return err
		}
		if err = c.flow.r.recorder.send(record{data: append(data, '\n'), stream: c.id, header: c.header}); err != nil {
			return err
		}
		text = text[len(part):]
	}
	return nil
}
func (c *Cast) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	for k, s := range c.pending {
		text, _ := c.flow.Redactor.maskPrefix(s, len(s), c.protected[k])
		_ = c.emit(k, text)
	}
	_ = c.flow.r.recorder.send(record{stream: c.id, end: true})
}
