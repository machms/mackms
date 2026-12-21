package mysql

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/interceptor"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
	"github.com/pingcap/tidb/pkg/parser/charset"
)

type queryPolicy interface {
	Allow(context.Context, any) (bool, error)
}

// One authentication handler and one upstream per downstream connection.
type mysqlSession struct {
	server.EmptyHandler
	owner    *core.Runtime
	local    net.Conn
	remote   *client.Conn
	db       string
	password string
}

func (s *mysqlSession) UseDB(name string) error {
	s.db = name
	return nil
}

func (s *mysqlSession) GetCredential(name string) (server.Credential, bool, error) {
	w := s.owner
	value, found := w.Sessions.Lookup(name)
	if w.Config.Access == "loopback" {
		value, found = "", name == "kms"
	}
	s.password = value
	return server.Credential{Passwords: []string{value}, AuthPluginName: mysql.AUTH_NATIVE_PASSWORD}, found, nil
}
func (s *mysqlSession) OnAuthFailure(*server.Conn, error) {
	s.owner.AuthFailed(s.local)
	s.owner.Trace(s.local).Log("mysql.local_auth_failed")
}

func (s *mysqlSession) connectUpstream(local *server.Conn) (remote *client.Conn, err error) {
	v := s.owner.Config.Values
	addr := net.JoinHostPort(v["host"], v["port"])
	ctx := s.owner.Sessions.Context(s.local)
	// go-mysql can panic if a non-TLS server refuses a requested RSA key.
	// Reject this handshake only. Closing the local session cancels the dialer.
	defer func() {
		if recover() != nil {
			err = errors.New("invalid upstream handshake")
		}
	}()
	return client.ConnectWithDialer(ctx, "tcp", addr, v["username"], v["password"], s.db, core.UpstreamDialer(s.local), func(c *client.Conn) error {
		if !s.owner.PlaintextUpstream() {
			c.SetTLSConfig(s.owner.TLSConfig(v["host"]))
		}
		c.UnsetCapability(mysql.CLIENT_QUERY_ATTRIBUTES | mysql.CLIENT_LOCAL_FILES | mysql.CLIENT_MULTI_STATEMENTS)
		if !local.HasCapability(mysql.CLIENT_DEPRECATE_EOF) {
			c.UnsetCapability(mysql.CLIENT_DEPRECATE_EOF)
		}
		for _, flag := range []uint32{mysql.CLIENT_MULTI_RESULTS, mysql.CLIENT_PS_MULTI_RESULTS, mysql.CLIENT_SESSION_TRACK, mysql.CLIENT_FOUND_ROWS} {
			if local.HasCapability(flag) {
				if err := c.SetCapability(flag); err != nil {
					return err
				}
			}
		}
		id := int(local.CollationID())
		if id == 0 {
			id = int(mysql.DEFAULT_COLLATION_ID)
		}
		collation, err := charset.GetCollationByID(id)
		if err != nil {
			return err
		}
		return c.SetCollation(collation.Name)
	})
}

func (s *mysqlSession) OnAuthSuccess(local *server.Conn) error {
	if !s.owner.Sessions.Authorize(s.local, local.GetUser(), s.password) {
		return errors.New("session expired")
	}
	s.password = ""
	if s.db == "" {
		s.db = s.owner.Config.Values["database"]
	}
	remote, err := s.connectUpstream(local)
	if err != nil {
		s.owner.Trace(s.local).TransportError("mysql.upstream_handshake_failed", err)
		if message := core.TLSFailureMessage(err); message != "" {
			return errors.New(message)
		}
		var failure *mysql.MyError
		if errors.As(err, &failure) {
			return errors.New("upstream authentication failed")
		}
		if !s.owner.PlaintextUpstream() {
			return errors.New("upstream handshake failed (check TLS support and port)")
		}
		return errors.New("upstream handshake failed (check upstream transport and port)")
	}
	// HasCapability on the go-mysql client reports requested optional bits.
	// CapabilityString reports the negotiated intersection with the server.
	eof := slices.Contains(strings.Split(remote.CapabilityString(), "|"), mysql.CapNames[mysql.CLIENT_DEPRECATE_EOF])
	if eof != local.HasCapability(mysql.CLIENT_DEPRECATE_EOF) {
		s.owner.Trace(s.local).Log("mysql.incompatible_upstream")
		remote.Close()
		return errors.New("incompatible upstream result format")
	}
	s.remote = remote
	s.owner.Trace(s.local).Log("mysql.ready")
	return nil
}

func Start(w *core.Runtime, l net.Listener) error {
	var policy queryPolicy
	localTLS, err := w.LoopbackTLS()
	if err != nil {
		return err
	}
	if w.Config.Interceptor != "" {
		plugin, err := interceptor.Load("mysql", w.Config.Interceptor)
		if err != nil || plugin.SHA256() != w.Config.InterceptorSHA256 {
			return errors.New("invalid MySQL interceptor")
		}
		policy = plugin
	}
	core.ServeTCP(l, func(c net.Conn) { handle(w, c, localTLS, policy) })
	return nil
}

func handle(w *core.Runtime, c net.Conn, localTLS *tls.Config, policy queryPolicy) {
	localServer := server.NewServer("8.0.36-kms", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, localTLS)
	localServer.SetInitialStatus(mysql.SERVER_STATUS_AUTOCOMMIT)
	localServer.SetCapability(mysql.CLIENT_FOUND_ROWS)
	localServer.MaxAllowedPacket = 16 << 20
	session := &mysqlSession{owner: w, local: c}
	local, err := localServer.NewCustomizedConn(c, session, session)
	if session.remote != nil {
		defer session.remote.Close()
	}
	if err != nil {
		return
	}
	remote := session.remote.Conn.Conn
	remote.SetDeadline(time.Time{})
	c.SetDeadline(time.Time{})
	state := &statements{owner: session, flow: w.Flow(c), policy: policy, prepared: map[uint32]*preparedStmt{}}
	go func() { state.relay(local.Conn.Conn, remote); c.Close() }()
	up := session.remote.Conn
	ctx, cancel := context.WithCancel(w.Sessions.Context(c))
	defer cancel()
	for incoming := range readCommands(ctx, cancel, local) {
		msg := incoming.packet
		command := msg[4]
		switch command {
		case mysql.COM_QUERY, mysql.COM_PING, mysql.COM_INIT_DB, mysql.COM_FIELD_LIST,
			mysql.COM_STMT_PREPARE, mysql.COM_STMT_EXECUTE, mysql.COM_STMT_FETCH, mysql.COM_STMT_CLOSE,
			mysql.COM_STMT_RESET, mysql.COM_STMT_SEND_LONG_DATA, mysql.COM_RESET_CONNECTION:
		default:
			w.Trace(c).Log("mysql.command_rejected")
			return // includes COM_CHANGE_USER and replication commands
		}
		operation := state.flow.BeginOperation(ctx)
		if !state.inspect(msg[4:], operation) {
			w.Trace(c).Log("mysql.command_rejected")
			return
		}
		up.ResetSequence()
		if !operation.Commit() {
			return
		}
		if incoming.admitted != nil {
			close(incoming.admitted)
		}
		if up.WritePacket(msg) != nil {
			w.Trace(c).Log("mysql.forward_failed")
			return
		}
		if trace := w.Trace(c); trace.Enabled() {
			trace.Log("mysql.forward", "command", command, "bytes", len(msg)-4)
		}
	}
}

type incomingCommand struct {
	packet   []byte
	admitted chan struct{}
}

// QUIT and EOF cancel a suspended approval. A second command arriving
// before admission of a query cannot wait behind that same query: the
// reader would be unable to observe the client's subsequent disconnect.
// Reject such pipelining. No-reply commands like SEND_LONG_DATA can stream.
func readCommands(ctx context.Context, cancel context.CancelFunc, local *server.Conn) <-chan incomingCommand {
	commands := make(chan incomingCommand)
	go func() {
		defer close(commands)
		defer cancel()
		var previous <-chan struct{}
		for {
			local.ResetSequence()
			var msg bytes.Buffer
			msg.Write([]byte{0, 0, 0, 0}) // Reserve the upstream packet header.
			if err := local.ReadPacketTo(&msg); err != nil || msg.Len() <= 4 {
				return
			}
			incoming := incomingCommand{packet: msg.Bytes()}
			if incoming.packet[4] == mysql.COM_QUIT {
				return
			}
			if previous != nil {
				select {
				case <-previous:
				default:
					return
				}
			}
			switch incoming.packet[4] {
			case mysql.COM_QUERY, mysql.COM_STMT_EXECUTE, mysql.COM_STMT_PREPARE:
				incoming.admitted = make(chan struct{})
			}
			previous = incoming.admitted
			select {
			case commands <- incoming:
			case <-ctx.Done():
				return
			}
		}
	}()
	return commands
}
