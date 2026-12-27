package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/observability"
)

// LMTPBackend is optionally implemented by a Backend that creates dedicated
// RFC 2033 LMTP sessions (local and cluster delivery only, no external relay).
type LMTPBackend interface {
	NewLMTPSession(remoteAddr string) (Session, error)
}

// LMTPSession is optionally implemented by a Session to report one delivery
// outcome per accepted RCPT command in exact RCPT order (RFC 2033 section 4.3).
type LMTPSession interface {
	DataLMTP(r io.Reader, emit func(err error))
}

// LMTPPolicy configures dynamic runtime enforcement on LMTP listeners.
type LMTPPolicy struct {
	Enabled      bool
	AuthRequired bool
	RequireTLS   bool
	AllowedCIDRs []string
}

type compiledLMTPPolicy struct {
	enabled      bool
	authRequired bool
	requireTLS   bool
	nets         []*net.IPNet
}

// ValidateLMTPListenAddr rejects TCP port 25 per RFC 2033 section 5.
func ValidateLMTPListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("smtp: invalid LMTP listen address %q: %w", addr, err)
	}
	if port == "25" {
		return errors.New("smtp: LMTP must not listen on TCP port 25 (RFC 2033 section 5)")
	}
	return nil
}

// SetLMTPPolicy updates the dynamic LMTP runtime policy atomically. Invalid CIDR
// entries are rejected and leave the previous policy unchanged.
func (s *Server) SetLMTPPolicy(p LMTPPolicy) error {
	nets := make([]*net.IPNet, 0, len(p.AllowedCIDRs))
	for _, raw := range p.AllowedCIDRs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("smtp: invalid LMTP allowed CIDR %q: %w", c, err)
		}
		nets = append(nets, ipNet)
	}
	s.lmtpPolicy.Store(&compiledLMTPPolicy{
		enabled:      p.Enabled,
		authRequired: p.AuthRequired,
		requireTLS:   p.RequireTLS,
		nets:         nets,
	})
	return nil
}

func (s *Server) currentLMTPPolicy() compiledLMTPPolicy {
	if p := s.lmtpPolicy.Load(); p != nil {
		return *p
	}
	return compiledLMTPPolicy{
		enabled:      false,
		authRequired: true,
		requireTLS:   true,
	}
}

// AddLMTPListener serves l using RFC 2033 LMTP semantics (LHLO greeting and
// per-recipient DATA/BDAT responses).
func (s *Server) AddLMTPListener(l net.Listener) {
	s.conns.AddListener(lmtpListener{l})
}

type lmtpListener struct{ net.Listener }

func (l lmtpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return lmtpConn{c}, nil
}

type lmtpConn struct{ net.Conn }

func unwrapListenerConn(conn net.Conn) (inner net.Conn, isSubmission, isLMTP bool) {
	switch wrapped := conn.(type) {
	case lmtpConn:
		return wrapped.Conn, false, true
	case submissionConn:
		return wrapped.Conn, true, false
	default:
		return conn, false, false
	}
}

func (s *Server) checkLMTPConn(conn net.Conn, remote string) bool {
	pol := s.currentLMTPPolicy()
	if !pol.enabled {
		s.rejectLMTPConn(conn, remote, 421, "4.3.2 LMTP service disabled")
		return false
	}
	if len(pol.nets) > 0 && !remoteMatchesNets(remote, pol.nets) {
		s.rejectLMTPConn(conn, remote, 421, "4.7.1 client not allowed")
		return false
	}
	return true
}

func remoteMatchesNets(remote string, nets []*net.IPNet) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) rejectLMTPConn(conn net.Conn, remote string, code int, msg string) {
	w := &ew{out: bufio.NewWriter(conn)}
	reply(w, code, msg)
	if w.err != nil {
		s.logRefusalFailed(remote, w.err)
	}
	if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		s.logRefusalFailed(remote, cerr)
	}
}

func (s *Server) newBackendSession(remote string, isLMTP bool) (Session, error) {
	if isLMTP {
		if lb, ok := s.Backend.(LMTPBackend); ok {
			return lb.NewLMTPSession(remote)
		}
	}
	return s.Backend.NewSession(remote)
}

func (c *smtpConn) cmdLHLO(arg string) bool {
	if !c.lmtp {
		c.reply(500, "command not recognized")
		return true
	}
	c.resetTxn()
	c.greeted, c.helo = true, arg
	c.srv.greetEHLO(c.w, arg, c.remote, c.tls, c.canAuth && c.tls, c.oauthAvailable(), false, true)
	return true
}

func (c *smtpConn) oauthAvailable() bool {
	oa, ok := c.sess.(OAuthAuthenticator)
	return ok && oa.OAuthAvailable()
}

func (c *smtpConn) admitLMTPMail() (allowed, keepOpen bool) {
	pol := c.srv.currentLMTPPolicy()
	if !pol.enabled {
		c.reply(421, "4.3.2 LMTP service disabled")
		return false, false
	}
	if pol.requireTLS && !c.tls {
		c.reply(530, "5.7.0 Must issue STARTTLS first")
		return false, true
	}
	if pol.authRequired && !c.authed {
		c.reply(530, "5.7.0 Authentication required")
		return false, true
	}
	return true, true
}

func (c *smtpConn) consumeLMTPData() bool {
	c.reply(354, "end data with <CR><LF>.<CR><LF>")
	body, readErr, drained := readDotBody(c.tp, c.srv.maxSize.Load())
	if !drained {
		c.event(logging.LevelWarn, "message.read.fail", logging.Fields{"error": errBodyUnreadable.Error()})
		return false
	}
	if readErr != nil {
		c.emitAllLMTP(readErr)
		c.resetTxn()
		return true
	}
	if hdr, _, hErr := peekHeaderBlock(bytes.NewReader(body)); hErr == nil {
		if polErr := c.checkHeaderPolicies(hdr); polErr != nil {
			c.emitAllLMTP(polErr)
			c.resetTxn()
			return true
		}
	}
	msg := io.MultiReader(strings.NewReader(c.trace()), bytes.NewReader(body))
	c.dispatchLMTPBody(msg)
	c.resetTxn()
	return true
}

func readDotBody(tp *textproto.Reader, maxSize int64) (body []byte, readErr error, drained bool) {
	dot := newDotReader(tp.R)
	var src io.Reader = dot
	if maxSize > 0 {
		src = &limitedReader{r: dot, remaining: maxSize}
	}
	body, readErr = io.ReadAll(src)
	if _, derr := io.Copy(io.Discard, dot); derr != nil {
		return nil, derr, false
	}
	return body, readErr, true
}

func (c *smtpConn) dispatchLMTPBody(body io.Reader) {
	emitted := 0
	emit := func(err error) {
		emitted++
		c.reportOneLMTPRecipient(err)
	}
	if ls, ok := c.sess.(LMTPSession); ok {
		ls.DataLMTP(body, emit)
	} else {
		err := c.sess.Data(body)
		for range c.rcptCount {
			emit(err)
		}
	}
	for emitted < c.rcptCount {
		emit(errors.New("recipient delivery outcome missing"))
	}
}

func (c *smtpConn) emitAllLMTP(err error) {
	mapped := err
	if !errors.Is(err, errTooLarge) {
		if _, isPerm := errors.AsType[*PermError](err); !isPerm {
			if _, isTemp := errors.AsType[*TempError](err); !isTemp {
				mapped = &TempError{Message: "4.3.0 could not read the message, please retry later"}
			}
		}
	}
	for range c.rcptCount {
		c.reportOneLMTPRecipient(mapped)
	}
}

func (c *smtpConn) reportOneLMTPRecipient(err error) {
	if err != nil {
		observability.RecordSMTPMessage("rejected", "")
		c.event(logging.LevelWarn, "message.reject", logging.Fields{"lmtp": true, "reason": err.Error()})
		replyDataErr(c.w, err)
		return
	}
	observability.RecordSMTPMessage("accepted", "")
	c.event(logging.LevelInfo, "message.accept", logging.Fields{"lmtp": true})
	c.reply(250, "2.1.5 OK")
}
