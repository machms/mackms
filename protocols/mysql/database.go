package mysql

import (
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/go-mysql-org/go-mysql/mysql"
)

// The server's session-state block is authoritative when supplied. Parse
// length-encoded fields within the bounded OK prefix and reject partial data.
func trackedSchema(packet []byte) (name string, changed, valid bool) {
	b := packet[1:]
	for range 2 {
		_, n := length(b)
		if n == 0 {
			return "", false, true
		} // no session state in a short OK
		b = b[n:]
	}
	if len(b) < 4 || binary.LittleEndian.Uint16(b)&mysql.SERVER_SESSION_STATE_CHANGED == 0 {
		return "", false, true
	}
	take := func(p *[]byte) ([]byte, bool) {
		size, n := length(*p)
		if n == 0 || size > uint64(len(*p)-n) {
			return nil, false
		}
		out := (*p)[n : n+int(size)]
		*p = (*p)[n+int(size):]
		return out, true
	}
	b = b[4:]
	if _, ok := take(&b); !ok {
		return "", false, false
	}
	state, ok := take(&b)
	if !ok {
		return "", false, false
	}
	for len(state) > 0 {
		kind := state[0]
		state = state[1:]
		payload, ok := take(&state)
		if !ok {
			return "", false, false
		}
		if kind == mysql.SESSION_TRACK_SCHEMA {
			db, ok := take(&payload)
			if !ok || len(payload) != 0 || !utf8.Valid(db) {
				return "", false, false
			}
			name, changed = string(db), true
		}
	}
	return name, changed, true
}

// Clients need not negotiate CLIENT_SESSION_TRACK. Only recognize an
// unambiguous single USE in that case. Never infer a name from a substring
// in a SQL literal, an executable comment, or an unsupported quoting mode.
var dbIdentifier = regexp.MustCompile("^(?:`((?:[^`]|``)+)`|([[:alnum:]_$]+))")
var useWord = regexp.MustCompile("(?i)^use\\b")
var dropDB = regexp.MustCompile("(?i)^drop[[:space:]]+(?:database|schema)\\b")

func skipTrivia(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\n\r\v\f")
		switch {
		case strings.HasPrefix(s, "#") || strings.HasPrefix(s, "--") && len(s) > 2 && s[2] <= ' ':
			_, s, _ = strings.Cut(s, "\n")
		case strings.HasPrefix(s, "/*") && !strings.HasPrefix(s, "/*!") && !strings.HasPrefix(s, "/*M!"):
			_, rest, ok := strings.Cut(s[2:], "*/")
			if !ok {
				return s
			}
			s = rest
		default:
			return s
		}
	}
}

func (s *statements) databaseAfterOK(cmd *command, packet []byte) {
	db, changed, valid := trackedSchema(packet)
	if !valid || changed {
		s.owner.db, s.unknown = db, !valid
		return
	}
	switch cmd.code {
	case mysql.COM_INIT_DB:
		s.owner.db, s.unknown = cmd.sql, false
	case mysql.COM_RESET_CONNECTION:
		// A reset may retain the default database on the upstream.
		s.owner.db, s.unknown = "", true
	case mysql.COM_QUERY, mysql.COM_STMT_EXECUTE:
		sql := skipTrivia(cmd.sql)
		if strings.HasPrefix(sql, "/*!") || strings.HasPrefix(sql, "/*M!") {
			s.owner.db, s.unknown = "", true
			return
		}
		if dropDB.MatchString(sql) {
			s.owner.db, s.unknown = "", true
			return
		}
		if !useWord.MatchString(sql) {
			return
		}
		rest := skipTrivia(sql[3:])
		match := dbIdentifier.FindStringSubmatch(rest)
		if match != nil {
			tail := skipTrivia(rest[len(match[0]):])
			if tail == "" || strings.HasPrefix(tail, ";") && skipTrivia(tail[1:]) == "" {
				name := strings.ReplaceAll(match[1], "``", "`") + match[2]
				if utf8.ValidString(name) {
					s.owner.db, s.unknown = name, false
					return
				}
			}
		}
		s.owner.db, s.unknown = "", true
	}
}
