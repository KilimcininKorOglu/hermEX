package ldapserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

const (
	defaultIdleTimeout = 60 * time.Second
	defaultTLSDeadline = 15 * time.Second
)

// Dir is the directory contract required by the read-only LDAPv3 server.
type Dir interface {
	GetLDAPServerSettings() (directory.LDAPServerSettings, bool, error)
	AuthenticateLDAPServiceBind(bindDN, password string) (directory.LDAPServiceBind, bool, error)
	LDAPUserBindScope(email string) (directory.LDAPServiceBind, bool, error)
	ListLDAPNamingContexts(scope directory.LDAPServiceBind) ([]string, error)
	ListLDAPExportEntries(scope directory.LDAPServiceBind, maxEntries int) ([]directory.LDAPDirectoryEntry, error)
}

// Server serves read-only RFC 4511 LDAPv3 and LDAPS connections.
type Server struct {
	Dir             Dir
	Auth            directory.Authenticator
	Hostname        string
	TLSConfig       *tls.Config
	Logger          *logging.Logger
	Limiter         *authlimit.Limiter
	MaxMessageBytes int

	conns lifecycle.ConnGroup
}

// SetConnLimiter attaches a live-polled concurrency limiter to incoming sockets.
func (s *Server) SetConnLimiter(l *connlimit.Limiter) {
	gate, refuse := connlimit.Gate(l, "",
		func(remote string, why connlimit.Reason) {
			s.emit(logging.LevelWarn, "conn.limit", remote, "", nil, string(why))
		},
		func(remote string, err error) {
			s.emit(logging.LevelWarn, "conn.limit.refuse_fail", remote, "", err, "")
		})
	s.conns.SetGate(gate, refuse)
}

// AddListener registers a plaintext LDAP (StartTLS-capable) TCP listener.
func (s *Server) AddListener(l net.Listener) { s.conns.AddListener(l) }

// Start runs all registered listeners until Shutdown.
func (s *Server) Start() error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("ldap"))
	return s.conns.Start(s.handle)
}

// Serve accepts connections on l until closed (used directly by unit tests).
func (s *Server) Serve(l net.Listener) error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("ldap"))
	return s.conns.Serve(l, s.handle)
}

// Shutdown drains in-flight LDAP connections gracefully.
func (s *Server) Shutdown(ctx context.Context) error { return s.conns.Shutdown(ctx) }

func (s *Server) logConnPanic(remote string, v any, stack []byte) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.LDAP,
		Name:       "conn.panic",
		RemoteAddr: remote,
		Fields:     logging.Fields{"panic": v, "stack": string(stack)},
	})
}

func (s *Server) emit(level logging.Level, name, remote, user string, err error, detail string) {
	if s.Logger == nil {
		return
	}
	ev := logging.Event{
		Level:      level,
		Subsystem:  logging.LDAP,
		Name:       name,
		RemoteAddr: remote,
		User:       user,
	}
	if err != nil {
		ev.Err = err.Error()
	}
	if detail != "" {
		ev.Fields = logging.Fields{"detail": detail}
	}
	s.Logger.Emit(ev)
}

func (s *Server) effectiveSettings() (directory.LDAPServerSettings, error) {
	if s.Dir == nil {
		return directory.DefaultLDAPServerSettings(), errors.New("ldapserver: directory not configured")
	}
	cfg, _, err := s.Dir.GetLDAPServerSettings()
	if err != nil {
		return directory.DefaultLDAPServerSettings(), err
	}
	if cfg.MaxResults < 1 {
		cfg.MaxResults = 500
	}
	if cfg.MaxSearchSeconds < 1 {
		cfg.MaxSearchSeconds = 15
	}
	return cfg, nil
}

type session struct {
	srv    *Server
	nc     net.Conn
	r      *bufio.Reader
	isTLS  bool
	bound  bool
	bindDN string
	scope  directory.LDAPServiceBind
	paged  map[string]*pagedSearchState
}

func (s *Server) handle(nc net.Conn) {
	remote := remoteAddrStr(nc)
	if _, blocked := ipdefense.CheckBlocked("ldap", remote); blocked {
		s.emit(logging.LevelWarn, "conn.blocked", remote, "", nil, "ipdefense")
		if err := nc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.emit(logging.LevelWarn, "conn.close_fail", remote, "", err, "")
		}
		return
	}
	_, isTLS := nc.(*tls.Conn)
	sess := &session{
		srv:   s,
		nc:    nc,
		r:     bufio.NewReaderSize(nc, 16*1024),
		isTLS: isTLS,
	}
	defer sess.close()
	sess.loop()
}

func (sess *session) close() {
	if err := sess.nc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		sess.srv.emit(logging.LevelWarn, "conn.close_fail", remoteAddrStr(sess.nc), sess.bindDN, err, "")
	}
}

func (sess *session) loop() {
	maxBytes := sess.srv.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxMessageBytes
	}
	for {
		if err := sess.nc.SetReadDeadline(time.Now().Add(defaultIdleTimeout)); err != nil {
			return
		}
		msg, err := readBERPacket(sess.r, maxBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				sess.srv.emit(logging.LevelDebug, "conn.read_end", remoteAddrStr(sess.nc), sess.bindDN, err, "")
			}
			return
		}
		if stop := sess.dispatchMessage(msg); stop {
			return
		}
	}
}

func (sess *session) writeBytes(data []byte) error {
	if err := sess.nc.SetWriteDeadline(time.Now().Add(defaultTLSDeadline)); err != nil {
		return err
	}
	_, err := sess.nc.Write(data)
	return err
}

func (sess *session) sendResult(msgID int64, respTag byte, code int, matchedDN, diag string, extra ...[]byte) error {
	return sess.sendResultWithControls(msgID, respTag, code, matchedDN, diag, nil, extra...)
}

func (sess *session) sendResultWithControls(msgID int64, respTag byte, code int, matchedDN, diag string, controls []byte, extra ...[]byte) error {
	body := encodeLDAPResultBody(respTag, code, matchedDN, diag, extra...)
	return sess.writeBytes(encodeLDAPMessageWithControls(msgID, body, controls))
}

func (sess *session) authAllowed(user string) bool {
	if sess.srv.Limiter == nil {
		return true
	}
	return sess.srv.Limiter.Allowed(remoteAddrStr(sess.nc), user)
}

func (sess *session) recordAuthFailure(user string) {
	addr := remoteAddrStr(sess.nc)
	if sess.srv.Limiter != nil {
		sess.srv.Limiter.Fail(addr, user)
	} else {
		ipdefense.RecordFailure(directory.IPDefenseKindAuthFail, "ldap", addr, user)
	}
	ipdefense.Tarpit("ldap", directory.IPDefenseKindAuthFail, addr)
}

func (sess *session) recordAuthSuccess(user string) {
	if sess.srv.Limiter != nil {
		sess.srv.Limiter.Succeed(remoteAddrStr(sess.nc), user)
	}
}

func remoteAddrStr(nc net.Conn) string {
	if nc == nil || nc.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(nc.RemoteAddr().String())
	if err != nil {
		return strings.TrimSpace(nc.RemoteAddr().String())
	}
	return strings.TrimSpace(host)
}
