// Package managesieve serves RFC 5804 ManageSieve over TCP (port 4190) with
// STARTTLS, SASL PLAIN/LOGIN, live directory quotas, and RFC 5228 script storage.
package managesieve

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

// SieveSettingsDir provides live-polled ManageSieve quota and redirect limits.
type SieveSettingsDir interface {
	GetSieveSettings() (directory.SieveSettings, bool, error)
}

// Server accepts ManageSieve connections and enforces directory auth and quotas.
type Server struct {
	Auth              directory.Authenticator
	Dir               SieveSettingsDir
	Hostname          string
	TLSConfig         *tls.Config
	Logger            *logging.Logger
	Limiter           *authlimit.Limiter
	AllowInsecureAuth bool
	MaxLineBytes      int
	Cluster           *cluster.Router
	InternalSecret    []byte

	conns lifecycle.ConnGroup
}

// SetConnLimiter installs a concurrency limiter on incoming ManageSieve sockets.
func (s *Server) SetConnLimiter(l *connlimit.Limiter) {
	gate, refuse := connlimit.Gate(l, "BYE \"Too many connections\"\r\n",
		func(remote string, why connlimit.Reason) {
			s.Logger.Emit(logging.Event{
				Level:      logging.LevelWarn,
				Subsystem:  logging.Sieve,
				Name:       "conn.limit",
				RemoteAddr: remote,
				Fields:     logging.Fields{"reason": string(why)},
			})
		},
		func(remote string, err error) {
			s.Logger.Emit(logging.Event{
				Level:      logging.LevelWarn,
				Subsystem:  logging.Sieve,
				Name:       "conn.limit.refuse_fail",
				RemoteAddr: remote,
				Err:        err.Error(),
			})
		})
	s.conns.SetGate(gate, refuse)
}

// AddListener registers a TCP listener prior to Start.
func (s *Server) AddListener(l net.Listener) { s.conns.AddListener(l) }

// Start serves all registered listeners until Shutdown.
func (s *Server) Start() error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("sieve"))
	return s.conns.Start(s.handle)
}

// Serve accepts connections on l until closed; used directly by unit tests.
func (s *Server) Serve(l net.Listener) error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("sieve"))
	return s.conns.Serve(l, s.handle)
}

// Shutdown drains in-flight ManageSieve connections gracefully.
func (s *Server) Shutdown(ctx context.Context) error { return s.conns.Shutdown(ctx) }

func (s *Server) logConnPanic(remote string, v any, stack []byte) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.Sieve,
		Name:       "conn.panic",
		RemoteAddr: remote,
		Err:        fmt.Sprintf("%v", v),
		Fields:     logging.Fields{"stack": string(stack)},
	})
}

func (s *Server) liveSettings() directory.SieveSettings {
	def := directory.SieveSettings{
		RuleMode:       directory.DefaultSieveRuleMode,
		MaxScriptBytes: directory.DefaultSieveMaxScriptBytes,
		MaxScripts:     directory.DefaultSieveMaxScripts,
		MaxActions:     directory.DefaultSieveMaxActions,
		MaxRedirects:   directory.DefaultSieveMaxRedirects,
	}
	if s.Dir == nil {
		return def
	}
	cur, ok, err := s.Dir.GetSieveSettings()
	if err != nil || !ok {
		return def
	}
	if cur.MaxScriptBytes <= 0 {
		cur.MaxScriptBytes = def.MaxScriptBytes
	}
	if cur.MaxScripts <= 0 {
		cur.MaxScripts = def.MaxScripts
	}
	if cur.MaxRedirects <= 0 {
		cur.MaxRedirects = def.MaxRedirects
	}
	return cur
}
