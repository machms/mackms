package mysql

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/interceptor"
)

type preparedStmt struct {
	database string
	unknown  bool
	sql      string
	count    int
	types    []byte
	long     map[int]uint64
}

func length(data []byte) (uint64, int) {
	if len(data) == 0 {
		return 0, 0
	}
	switch data[0] {
	case 251, 255:
		return 0, 0
	case 252:
		if len(data) < 3 {
			return 0, 0
		}
	case 253:
		if len(data) < 4 {
			return 0, 0
		}
	case 254:
		if len(data) < 9 {
			return 0, 0
		}
	}
	n, _, used := mysql.LengthEncodedInt(data)
	return n, used
}

func parameter(kind byte, unsigned bool, data []byte) (any, int) {
	size := 0
	switch kind {
	case mysql.MYSQL_TYPE_NULL:
		return nil, 0
	case mysql.MYSQL_TYPE_TINY:
		size = 1
	case mysql.MYSQL_TYPE_SHORT, mysql.MYSQL_TYPE_YEAR:
		size = 2
	case mysql.MYSQL_TYPE_INT24, mysql.MYSQL_TYPE_LONG, mysql.MYSQL_TYPE_FLOAT:
		size = 4
	case mysql.MYSQL_TYPE_LONGLONG, mysql.MYSQL_TYPE_DOUBLE:
		size = 8
	default:
		n, prefix := length(data)
		if prefix == 0 || n > uint64(len(data)-prefix) {
			return nil, -1
		}
		used := prefix + int(n)
		b := data[prefix:used]
		switch kind {
		case mysql.MYSQL_TYPE_DATETIME, mysql.MYSQL_TYPE_DATE, mysql.MYSQL_TYPE_TIMESTAMP:
			if n == 0 {
				return "0000-00-00", used
			}
			if n != 4 && n != 7 && n != 11 {
				return nil, -1
			}
			date := fmt.Sprintf("%04d-%02d-%02d", binary.LittleEndian.Uint16(b), b[2], b[3])
			if n >= 7 {
				date += fmt.Sprintf(" %02d:%02d:%02d", b[4], b[5], b[6])
			}
			if n == 11 {
				date += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(b[7:]))
			}
			return date, used
		case mysql.MYSQL_TYPE_TIME:
			if n == 0 {
				return "00:00:00", used
			}
			if n != 8 && n != 12 {
				return nil, -1
			}
			value := fmt.Sprintf("%02d:%02d:%02d", uint64(binary.LittleEndian.Uint32(b[1:]))*24+uint64(b[5]), b[6], b[7])
			if b[0] != 0 {
				value = "-" + value
			}
			if n == 12 {
				value += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(b[8:]))
			}
			return value, used
		}
		return string(b), used
	}
	if len(data) < size {
		return nil, -1
	}
	n := mysql.FixedLengthInt(data[:size])
	if kind == mysql.MYSQL_TYPE_FLOAT {
		return strconv.FormatFloat(float64(math.Float32frombits(uint32(n))), 'g', -1, 32), size
	}
	if kind == mysql.MYSQL_TYPE_DOUBLE {
		return strconv.FormatFloat(math.Float64frombits(n), 'g', -1, 64), size
	}
	if unsigned {
		return n, size
	}
	shift := 64 - size*8
	return int64(n<<shift) >> shift, size
}

// The client may reuse types across EXECUTEs. Long data already went to
// the server; retain only its byte count and no fragment payloads.
func (p *preparedStmt) bind(data []byte) ([]any, bool) {
	defer clear(p.long)
	if len(data) < 9 {
		return nil, false
	}
	if p.count == 0 {
		return nil, len(data) == 9
	}
	data = data[9:]
	n := (p.count + 7) / 8
	if len(data) < n+1 {
		return nil, false
	}
	bitmap, fresh := data[:n], data[n]
	data = data[n+1:]
	if fresh == 1 {
		if len(data) < 2*p.count {
			return nil, false
		}
		p.types = append(p.types[:0], data[:2*p.count]...)
		data = data[2*p.count:]
	} else if fresh != 0 || len(p.types) != 2*p.count {
		return nil, false
	}
	args := make([]any, p.count)
	for i := range p.count {
		if bitmap[i/8]&(1<<(i%8)) != 0 {
			continue
		}
		if n, ok := p.long[i]; ok {
			args[i] = core.Fields{"long_data_bytes": n}
			continue
		}
		v, used := parameter(p.types[2*i], p.types[2*i+1]&128 != 0, data)
		if used < 0 {
			return nil, false
		}
		args[i] = v
		data = data[used:]
	}
	return args, len(data) == 0
}

type command struct {
	database string
	unknown  bool
	code     byte
	start    time.Time
	sql      string
	id       uint32
}
type statements struct {
	sync.Mutex
	owner    *mysqlSession
	flow     *core.Flow
	policy   *interceptor.Plugin
	pending  *command
	unknown  bool
	prepared map[uint32]*preparedStmt
	used     int
}

func (s *statements) before(data []byte) bool {
	return s.inspect(data, s.flow.BeginOperation(s.owner.owner.Sessions.Context(s.owner.local)))
}

func (s *statements) inspect(data []byte, operation *core.Operation) bool {
	s.Lock()
	defer s.Unlock()
	code, b := data[0], data[1:]
	if s.pending != nil {
		return false
	}
	cmd := &command{code: code, start: time.Now(), database: s.owner.db, unknown: s.unknown}
	var op string
	var args []any
	switch code {
	case mysql.COM_QUERY:
		op = "QUERY"
		cmd.sql = string(b)
	case mysql.COM_STMT_PREPARE:
		op = "PREPARE"
		cmd.sql = string(b)
		if len(s.prepared) >= 256 || len(b)+s.used > 4<<20 {
			return false
		}
	case mysql.COM_INIT_DB:
		cmd.sql = string(b)
	case mysql.COM_STMT_EXECUTE, mysql.COM_STMT_CLOSE, mysql.COM_STMT_RESET, mysql.COM_STMT_SEND_LONG_DATA:
		if len(b) < 4 {
			return false
		}
		cmd.id = binary.LittleEndian.Uint32(b)
		p := s.prepared[cmd.id]
		if p == nil {
			return code == mysql.COM_STMT_CLOSE
		}
		switch code {
		case mysql.COM_STMT_CLOSE:
			delete(s.prepared, cmd.id)
			s.used -= len(p.sql) + p.count*32
			return true
		case mysql.COM_STMT_RESET:
			clear(p.long)
		case mysql.COM_STMT_SEND_LONG_DATA:
			if len(b) < 6 {
				return false
			}
			index := int(binary.LittleEndian.Uint16(b[4:]))
			if index >= p.count {
				return false
			}
			p.long[index] += uint64(len(b) - 6)
			return true
		case mysql.COM_STMT_EXECUTE:
			op = "EXECUTE"
			cmd.sql = p.sql
			cmd.database, cmd.unknown = p.database, p.unknown
			var ok bool
			args, ok = p.bind(b)
			if !ok {
				return false
			}
		}
	case mysql.COM_QUIT:
		return true
	}
	if op != "" {
		fields := core.Fields{"sql": cmd.sql, "database": cmd.database, "statement_id": cmd.id, "args": args}
		if cmd.unknown {
			fields["database"] = nil
		}
		if s.flow.OnOperation(op, fields) != nil {
			return false
		}
		if s.policy != nil {
			if cmd.unknown {
				_ = s.flow.OnPolicyDecision(op, false)
				return false
			}
			fields["operation"] = op
			allow, e := operation.CheckPolicy(op, fields, s.policy.Allow)
			if e != nil || !allow {
				return false
			}
		}
	}
	s.pending = cmd
	return true
}

func (s *statements) response(b []byte) bool {
	s.Lock()
	defer s.Unlock()
	cmd := s.pending
	if cmd == nil || len(b) == 0 {
		return true
	}
	s.pending = nil
	fields := core.Fields{"statement_id": cmd.id, "elapsed_ms": time.Since(cmd.start).Milliseconds(), "status": "result"}
	switch b[0] {
	case 0:
		fields["status"] = "ok"
		if cmd.code != mysql.COM_STMT_PREPARE {
			s.databaseAfterOK(cmd, b)
		}
		switch cmd.code {
		case mysql.COM_STMT_PREPARE:
			if len(b) < 12 {
				return false
			}
			id := binary.LittleEndian.Uint32(b[1:])
			n := int(binary.LittleEndian.Uint16(b[7:]))
			if s.prepared[id] != nil || n > 4096 || s.used+len(cmd.sql)+32*n > 4<<20 {
				return false
			}
			s.used += len(cmd.sql) + 32*n
			s.prepared[id] = &preparedStmt{sql: cmd.sql, database: cmd.database, unknown: cmd.unknown, count: n, long: map[int]uint64{}}
			fields["statement_id"], fields["parameters"] = id, n
		case mysql.COM_RESET_CONNECTION:
			clear(s.prepared)
			s.used = 0
		default:
			n, _ := length(b[1:])
			fields["affected"] = n
		}
	case 0xff:
		fields["status"] = "error"
		if len(b) >= 3 {
			fields["code"] = binary.LittleEndian.Uint16(b[1:])
		}
		if len(b) > 9 && s.flow.Enabled() && s.flow.Config().Responses {
			fields["error"] = string(b[9:])
		}
	}
	return s.flow.OnOperation("mysql.result", fields) == nil
}

// The client cannot send a dependent EXECUTE until PREPARE_OK reaches
// it. Commit metadata before forwarding that packet. Stream all row data.
func (s *statements) relay(dst io.Writer, src io.Reader) {
	var head [4]byte
	var buf [32 << 10]byte
	for {
		if _, err := io.ReadFull(src, head[:]); err != nil {
			return
		}
		size := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
		prefix := buf[:min(size, len(buf))]
		if _, err := io.ReadFull(src, prefix); err != nil || !s.response(prefix) {
			return
		}
		if _, err := dst.Write(head[:]); err != nil {
			return
		}
		if _, err := dst.Write(prefix); err != nil {
			return
		}
		if size > len(prefix) {
			if _, err := io.CopyN(dst, src, int64(size-len(prefix))); err != nil {
				return
			}
		}
	}
}
