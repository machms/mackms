package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errCapture
	}
	strict := c.flow.Config().Mode == "sync"
	if strict && c.flow.r.recorder.failed.Load() {
		return errCapture
	}
	if kind == "i" && !c.flow.Config().Input {
		return nil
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
		possibleSecret := cut < len(text)
		for i := max(0, cut-3); i < cut; i++ {
			if utf8.RuneStart(text[i]) && !utf8.FullRuneInString(text[i:cut]) {
				cut = i
				break
			}
		}
		tail := strings.Clone(text[cut:])
		covered := c.protected[kind]
		text, c.protected[kind] = c.flow.Redactor.maskPrefix(text, cut, covered)
		c.pending[kind] = tail
		if strict && tail != "" {
			if possibleSecret {
				// Keep the raw suffix only for matching the next packet. Its
				// redacted representation must be acknowledged now.
				c.protected[kind] = len(tail)
				text += "[redacted]"
			} else {
				// A split UTF-8 character cannot be rendered until completed.
				if err := c.flow.OnOperation("ssh.pty.pending", Fields{"cast": c.id, "bytes": len(tail)}); err != nil {
					return err
				}
			}
		}
	}
	return c.emit(kind, text)
}
func (c *Cast) emit(kind, text string) error {
	text = strings.ToValidUTF8(text, "\uFFFD")
	for len(text) > 0 {
		part, _ := TrimToMaxSize(text, c.flow.Config().MaxPayloadBytes)
		if len(part) == 0 {
			return errCapture
		}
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
func (c *Cast) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	var err error
	for k, s := range c.pending {
		if c.flow.Config().Mode == "sync" && c.protected[k] >= len(s) {
			continue
		}
		text, _ := c.flow.Redactor.maskPrefix(s, len(s), c.protected[k])
		err = errors.Join(err, c.emit(k, text))
	}
	return errors.Join(err, c.flow.r.recorder.send(record{stream: c.id, end: true}))
}
