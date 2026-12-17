package mysql

import (
	"encoding/binary"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/machms/mackms/internal/core"
)

func TestBinaryStatementContext(t *testing.T) {
	r := core.New(core.Profile{})
	s := &statements{owner: &mysqlSession{owner: r}, flow: r.Flow(nil), prepared: map[uint32]*preparedStmt{}}
	sql := "SELECT ?, ?, ?"
	if !s.before(append([]byte{mysql.COM_STMT_PREPARE}, sql...)) || !s.response([]byte{0, 42, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0}) {
		t.Fatal("prepare")
	}
	p := s.prepared[42]
	if p == nil || p.sql != sql || p.count != 3 {
		t.Fatal("missing prepare context")
	}
	for range 2 {
		if !s.before([]byte{mysql.COM_STMT_SEND_LONG_DATA, 42, 0, 0, 0, 2, 0, 'x', 'y'}) {
			t.Fatal("long data")
		}
	}
	frame := []byte{42, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, mysql.MYSQL_TYPE_LONG, 0, mysql.MYSQL_TYPE_VAR_STRING, 0, mysql.MYSQL_TYPE_BLOB, 0}
	frame = binary.LittleEndian.AppendUint32(frame, 123)
	frame = append(frame, 3, 'f', 'o', 'o')
	args, ok := p.bind(frame)
	if !ok || args[0] != int64(123) || args[1] != "foo" || args[2].(core.Fields)["long_data_bytes"] != uint64(4) {
		t.Fatal("bad parameter values", args)
	}
	reuse := []byte{42, 0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 12, 0, 0, 0, 1, 'x'}
	if !s.before(append([]byte{mysql.COM_STMT_EXECUTE}, reuse...)) || s.pending.sql != sql || !s.response([]byte{0, 1}) {
		t.Fatal("type reuse")
	}
	for i := 0; i < len(reuse); i++ {
		if _, ok := p.bind(reuse[:i]); ok {
			t.Fatal("accepted truncated parameters")
		}
	}
	if !s.before([]byte{mysql.COM_STMT_CLOSE, 42, 0, 0, 0}) || len(s.prepared) != 0 || s.used != 0 {
		t.Fatal("close")
	}
	if !s.before([]byte{mysql.COM_RESET_CONNECTION}) || !s.response([]byte{0}) {
		t.Fatal("reset")
	}
	if s.before(append([]byte{mysql.COM_STMT_EXECUTE}, reuse...)) {
		t.Fatal("stale ID allowed")
	}
}
