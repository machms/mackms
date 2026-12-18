package sshproxy

import (
	"encoding/binary"
	"sync"

	"github.com/machms/mackms/internal/core"
)

// Only a bounded frame prefix is retained. The remainder, including DATA
// and WRITE content, passes through the SSH copy loop without buffering.
type packet struct {
	prefix []byte
	left   uint32
}
type operation struct {
	name, path, to, handle string
	kind                   byte
	bytes                  uint32
}
type fileInfo struct {
	path          string
	read, written uint64
}
type sftpAudit struct {
	mu            sync.Mutex
	flow          *core.Flow
	input, output packet
	pending       map[uint32]operation
	handles       map[string]*fileInfo
}

func newSFTP(f *core.Flow) *sftpAudit {
	if !f.Enabled() {
		return nil
	}
	return &sftpAudit{flow: f, pending: map[uint32]operation{}, handles: map[string]*fileInfo{}}
}

func (s *sftpAudit) feed(input bool, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &s.output
	if input {
		p = &s.input
	}
	for len(data) > 0 {
		if len(p.prefix) < 4 {
			n := min(len(data), 4-len(p.prefix))
			p.prefix = append(p.prefix, data[:n]...)
			data = data[n:]
			if len(p.prefix) < 4 {
				break
			}
			p.left = binary.BigEndian.Uint32(p.prefix)
			if p.left < 5 || p.left > 16<<20 {
				return denied
			}
		}
		n := min(len(data), int(p.left))
		p.prefix = append(p.prefix, data[:min(n, 8208-len(p.prefix))]...)
		p.left -= uint32(n)
		data = data[n:]
		if p.left == 0 {
			if err := s.frame(input, p.prefix[4:]); err != nil {
				return err
			}
			p.prefix = p.prefix[:0]
		}
	}
	return nil
}

var sftpNames = map[byte]string{
	3: "OPEN", 4: "CLOSE", 5: "READ", 6: "WRITE", 7: "LSTAT", 8: "FSTAT",
	9: "SETSTAT", 10: "FSETSTAT", 11: "OPENDIR", 12: "READDIR", 13: "REMOVE",
	14: "MKDIR", 15: "RMDIR", 16: "REALPATH", 17: "STAT", 18: "RENAME",
	19: "READLINK", 20: "SYMLINK", 200: "EXTENDED",
}

func (s *sftpAudit) frame(input bool, b []byte) error {
	kind, id := b[0], binary.BigEndian.Uint32(b[1:])
	if kind == 1 || kind == 2 {
		return nil
	} // INIT and VERSION contain no request ID.
	b = b[5:]
	str := func() string {
		if len(b) < 4 {
			return ""
		}
		n := int(binary.BigEndian.Uint32(b))
		b = b[4:]
		if n > len(b) {
			b = nil
			return "[truncated]"
		}
		v := string(b[:n])
		b = b[n:]
		return v
	}
	if input {
		op := operation{name: sftpNames[kind], kind: kind}
		if op.name == "" {
			op.name = "UNKNOWN"
		}
		if kind == 200 {
			switch str() {
			case "posix-rename@openssh.com":
				op.name = "RENAME"
			case "hardlink@openssh.com":
				op.name = "HARDLINK"
			}
		}
		switch kind {
		case 4, 5, 6, 8, 10, 12:
			op.handle = str()
			if h := s.handles[op.handle]; h != nil {
				op.path = h.path
			}
			if (kind == 5 || kind == 6) && len(b) >= 12 {
				op.bytes = binary.BigEndian.Uint32(b[8:])
			}
		default:
			if op.name != "UNKNOWN" && op.name != "EXTENDED" {
				op.path = str()
			}
			if op.name == "RENAME" || op.name == "SYMLINK" || op.name == "HARDLINK" {
				op.to = str()
			}
		}
		if _, duplicate := s.pending[id]; duplicate || len(s.pending) >= 2048 {
			return denied
		}
		s.pending[id] = op
		return s.flow.OnOperation("sftp.request", core.Fields{"id": id, "type": kind, "action": op.name, "path": op.path, "to": op.to, "bytes": op.bytes})
	}
	op, ok := s.pending[id]
	if !ok {
		return nil
	}
	delete(s.pending, id)
	var status, bytes uint32
	switch kind {
	case 101:
		if len(b) < 4 {
			return denied
		}
		status = binary.BigEndian.Uint32(b)
		if status == 0 && op.name == "WRITE" {
			bytes = op.bytes
		}
	case 102:
		if len(s.handles) >= 1024 {
			return denied
		}
		s.handles[str()] = &fileInfo{path: op.path}
	case 103:
		if len(b) < 4 {
			return denied
		}
		bytes = binary.BigEndian.Uint32(b)
	}
	fields := core.Fields{"id": id, "type": op.kind, "reply_type": kind, "action": op.name, "path": op.path, "to": op.to, "bytes": bytes, "status": status}
	if h := s.handles[op.handle]; h != nil {
		if op.name == "READ" {
			h.read += uint64(bytes)
		}
		if op.name == "WRITE" {
			h.written += uint64(bytes)
		}
		fields["read"], fields["written"] = h.read, h.written
		if op.name == "CLOSE" {
			delete(s.handles, op.handle)
		}
	}
	return s.flow.OnOperation("sftp.result", fields)
}
