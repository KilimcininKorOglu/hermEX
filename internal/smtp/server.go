// Package smtp implements a minimal RFC 5321 receiving server. It handles the
// SMTP protocol only; what happens to an accepted message is decided by a
// Backend supplied by the caller (e.g. cmd/mta wiring it to the store), so the
// protocol layer stays independent of delivery and account resolution.
package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/netline"
	"hermex/internal/observability"
)

// Backend creates a Session for each accepted connection.
type Backend interface {
	NewSession(remoteAddr string) (Session, error)
}

// MailParams carries the validated ESMTP MAIL FROM parameters the backend acts
// on. RET and ENVID are the RFC 3461 DSN parameters (RET is "FULL" or "HDRS"
// upper-cased, or empty; ENVID is the sender's envelope identifier as received,
// still xtext-encoded). Empty means the sender supplied none.
type MailParams struct {
	RET                  string
	ENVID                string
	RequireTLS           bool
	MTPriority           int
	MTPrioritySet        bool
	FutureReleaseRequest string
	ReleaseAt            time.Time
	DeliverByAt          time.Time
	DeliverByMode        string
	DeliverByTrace       bool
	SolicitKeywords      []string
}

// RcptParams carries the validated ESMTP RCPT TO parameters the backend acts on.
// Notify and ORCPT are the RFC 3461 per-recipient DSN parameters (Notify as
// received, e.g. "NEVER" or "SUCCESS,FAILURE"; ORCPT as the "addr-type;xtext"
// original-recipient value). Empty means the sender supplied none.
type RcptParams struct {
	Notify string
	ORCPT  string
}

// Session carries one connection's state through its mail transactions. Mail
// begins a transaction, Rcpt adds a recipient, Data consumes the message body,
// Reset abandons the current transaction, and Logout is called once as the
// connection closes. Mail and Rcpt receive the validated ESMTP parameters for
// that command.
type Session interface {
	Mail(from string, params MailParams) error
	Rcpt(to string, params RcptParams) error
	Data(r io.Reader) error
	Reset()
	Logout() error
}

// TLSObserver is optionally implemented by a Session that wants to observe the
// negotiated TLS version and cipher suite on implicit TLS or STARTTLS links.
type TLSObserver interface {
	SetTLSState(state tls.ConnectionState)
}

// Server accepts SMTP connections and drives them against its Backend.
type Server struct {
	Backend   Backend
	Hostname  string          // announced in the greeting and EHLO; defaults to "localhost"
	TLSConfig *tls.Config     // when non-nil, advertise (EHLO) and accept STARTTLS
	Logger    *logging.Logger // central activity log; nil disables logging

	// maxSize is the advertised/enforced max message size in bytes (0 = no limit),
	// held atomically so the MTA's poll can apply an operator's edit while sessions
	// run, with no restart. Set it via SetMaxSize.
	maxSize atomic.Int64
	// maxCommandLine is the cap on ONE line read from the client in bytes (0 = the
	// built-in DefaultMaxCommandLine), held atomically like maxSize so the MTA's
	// poll can apply an operator's edit while sessions run.
	maxCommandLine atomic.Int64

	// Now overrides the clock in tests; nil uses time.Now.
	Now func() time.Time

	futureReleaseCfg atomic.Pointer[FutureReleaseConfig]
	deliverByCfg     atomic.Pointer[DeliverByConfig]
	limitsCfg        atomic.Pointer[LimitsConfig]
	lmtpPolicy       atomic.Pointer[compiledLMTPPolicy]
	rrvsCfg          atomic.Pointer[RRVSConfig]
	noSolicitCfg     atomic.Pointer[NoSolicitingConfig]
	xclientCfg       atomic.Pointer[compiledXClientConfig]
	greetPauseCfg    atomic.Pointer[compiledGreetPauseConfig]

	conns lifecycle.ConnGroup
}

// SetMaxSize sets the advertised/enforced maximum message size in bytes (0 disables
// the limit). It is safe to call concurrently with active sessions, so an operator's
// edit applies without a restart.
func (s *Server) SetMaxSize(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxSize.Store(n)
}

// AddListener registers a listener (the plaintext and any implicit-TLS one) for
// Start to serve. Call it before Start.
func (s *Server) AddListener(l net.Listener) { s.conns.AddListener(l) }

// AddSubmissionListener serves l as a message submission port (RFC 6409, port
// 587): plaintext with STARTTLS like port 25, but a MAIL before a successful
// AUTH is refused.
func (s *Server) AddSubmissionListener(l net.Listener) {
	s.conns.AddListener(submissionListener{l})
}

// submissionListener tags each accepted connection as a submission one.
type submissionListener struct{ net.Listener }

func (l submissionListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return submissionConn{c}, nil
}

// submissionConn is a connection accepted on the submission port.
type submissionConn struct{ net.Conn }

// Start serves every registered listener until Shutdown, satisfying
// lifecycle.Component.
func (s *Server) Start() error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("smtp"))
	return s.conns.Start(s.handle)
}

// Serve accepts connections on l until it is closed; tests drive it directly.
func (s *Server) Serve(l net.Listener) error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("smtp"))
	return s.conns.Serve(l, s.handle)
}

// logConnPanic records a panic one connection's handler raised. The connection is
// already closed by the time this runs; recording it is what keeps the fault from
// being invisible, because the process no longer dies to announce it.
func (s *Server) logConnPanic(remote string, v any, stack []byte) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.SMTP,
		Name:       "conn.panic",
		RemoteAddr: remote,
		Err:        fmt.Sprintf("%v", v),
		Fields:     logging.Fields{"stack": string(stack)},
	})
}

// Shutdown stops accepting and drains in-flight sessions within ctx's deadline.
func (s *Server) Shutdown(ctx context.Context) error { return s.conns.Shutdown(ctx) }

// SetConnLimiter caps how many connections this daemon serves at once, in total
// and per client address. A refused connection is told with a 421 greeting, the
// reply RFC 5321 gives when the service is not available and the channel is
// closing, so a sending MTA retries later instead of bouncing the mail. A nil
// limiter leaves the server uncapped.
func (s *Server) SetConnLimiter(l *connlimit.Limiter) {
	if l == nil {
		return
	}
	line := fmt.Sprintf("421 %s Service not available, too many connections\r\n", s.hostname())
	gate, refuse := connlimit.Gate(l, line, s.logConnRefused, s.logRefusalFailed)
	s.conns.SetGate(gate, refuse)
}

// logRefusalFailed records a refusal line that did not reach the client or a
// refused connection that did not close.
func (s *Server) logRefusalFailed(remote string, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelWarn,
		Subsystem:  logging.SMTP,
		Name:       "conn.refuse_failed",
		RemoteAddr: remote,
		Fields:     logging.Fields{"error": err.Error()},
	})
}

// logConnRefused records a connection the cap refused, naming which cap it was so
// an operator can tell a full daemon from one busy client.
func (s *Server) logConnRefused(remote string, why connlimit.Reason) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelWarn,
		Subsystem:  logging.SMTP,
		Name:       "conn.refused",
		RemoteAddr: remote,
		Fields:     logging.Fields{"cap": string(why)},
	})
}

func (s *Server) hostname() string {
	if s.Hostname != "" {
		return s.Hostname
	}
	return "localhost"
}

// smtpConn is one connection's state: everything a command handler reads or
// writes. STARTTLS replaces conn, w and tp and flips tls, so every handler takes
// a pointer receiver and every write goes through c.w rather than a captured
// writer.
type smtpConn struct {
	srv     *Server
	conn    net.Conn
	w       *ew
	tp      *textproto.Reader
	tls     bool
	remote  string
	sess    Session
	canAuth bool
	// submission marks a connection on the message submission port (RFC 6409),
	// where MAIL requires a prior successful AUTH; lmtp marks RFC 2033 LMTP.
	submission bool
	lmtp       bool
	authed     bool

	// greeted records that the client has sent HELO/EHLO. RFC 5321 §4.1.4: a
	// session carrying mail transactions MUST first be initialized by EHLO, so
	// MAIL before a greeting is a 503. Non-mail commands (VRFY/EXPN/HELP) are
	// accepted without it. STARTTLS clears it (the client re-issues EHLO).
	greeted bool
	// helo is trace context for the Received: header stamped at DATA time: the
	// HELO/EHLO argument names the connecting client. It is cleared by STARTTLS,
	// which discards all prior session state (RFC 3207).
	helo             string
	hasFrom          bool
	rcptCount        int
	rcptAttemptCount int
	mailCmdCount     int
	rcptDomains      map[string]struct{}
	// binaryMIME records a BODY=BINARYMIME MAIL parameter (RFC 3030), which
	// mandates BDAT rather than DATA for the body.
	binaryMIME bool
	// smtputf8 records that this transaction's MAIL carried the SMTPUTF8 keyword
	// (RFC 6531). It is what permits a non-ASCII address on this transaction's
	// RCPT commands, since SMTPUTF8 is negotiated once on MAIL and has no RCPT
	// counterpart.
	smtputf8 bool
	// mtPriority holds the validated RFC 6710 MT-PRIORITY value (-9..9) supplied
	// on MAIL FROM; mtPrioritySet distinguishes an explicit 0 from absence.
	mtPriority      int
	mtPrioritySet   bool
	solicitKeywords []string
	rrvsUsed        map[string]struct{}
	rcptAddrs       map[string]struct{}
	xclientAddrSet  bool
	xclientProto    string
	remoteName      string
	destAddr        string
	destPort        string
	// bdatBuf accumulates the BDAT chunks of the current transaction (nil until
	// the first chunk); bdatErr marks a chunk that failed (size exceeded), so
	// further chunks are drained and dropped until RSET clears the transaction.
	bdatBuf *bytes.Buffer
	bdatErr bool
}

// commandTable maps an upper-cased SMTP verb to its handler. A handler returns
// false to abandon the connection; true continues the loop. It is the single
// source of dispatch: adding a verb here is the whole wiring, and a verb absent
// from it falls through to the 500 an unknown command gets.
//
// The HELP reply lists the supported verbs by hand rather than from this table,
// because a handler reading the table Go initializes from that handler is an
// initialization cycle the compiler refuses.
var commandTable = map[string]func(*smtpConn, string) bool{
	"HELO":     (*smtpConn).cmdHELO,
	"EHLO":     (*smtpConn).cmdEHLO,
	"LHLO":     (*smtpConn).cmdLHLO,
	"AUTH":     (*smtpConn).cmdAUTH,
	"STARTTLS": (*smtpConn).cmdSTARTTLS,
	"MAIL":     (*smtpConn).cmdMAIL,
	"RCPT":     (*smtpConn).cmdRCPT,
	"DATA":     (*smtpConn).cmdDATA,
	"BDAT":     (*smtpConn).cmdBDAT,
	"RSET":     (*smtpConn).cmdRSET,
	"NOOP":     (*smtpConn).cmdNOOP,
	"QUIT":     (*smtpConn).cmdQUIT,
	"VRFY":     (*smtpConn).cmdVRFY,
	"EXPN":     (*smtpConn).cmdEXPN,
	"HELP":     (*smtpConn).cmdHELP,
	"XCLIENT":  (*smtpConn).cmdXCLIENT,
}

func (s *Server) handle(conn net.Conn) {
	remote := conn.RemoteAddr().String()
	conn, submission, isLMTP := unwrapListenerConn(conn)
	if _, blocked := ipdefense.CheckBlocked("smtp", remote); blocked {
		s.rejectBlockedConn(conn, remote)
		return
	}
	if isLMTP && !s.checkLMTPConn(conn, remote) {
		return
	}
	_, isTLS := conn.(*tls.Conn)
	if !s.checkGreetPause(conn, remote, submission, isLMTP, isTLS) {
		return
	}
	sess, err := s.newBackendSession(remote, isLMTP)
	if err != nil {
		s.rejectUnavailableConn(conn, remote, err)
		return
	}
	s.serveSession(conn, remote, sess, submission, isLMTP)
}

func (s *Server) rejectUnavailableConn(conn net.Conn, remote string, err error) {
	s.Logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.SMTP, Name: "conn.reject",
		RemoteAddr: remote, Fields: logging.Fields{"reason": err.Error()},
	})
	w := &ew{out: bufio.NewWriter(conn)}
	reply(w, 421, s.hostname()+" service not available")
	if w.err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.SMTP, Name: "conn.reject_reply.fail",
			RemoteAddr: remote, Fields: logging.Fields{"error": w.err.Error()},
		})
	}
	if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.SMTP, Name: "conn.close.fail",
			RemoteAddr: remote, Fields: logging.Fields{"error": cerr.Error()},
		})
	}
}

func (s *Server) serveSession(conn net.Conn, remote string, sess Session, submission, isLMTP bool) {
	_, canAuth := sess.(Authenticator)
	tc, isTLS := conn.(*tls.Conn)
	if isTLS {
		notifyTLSObserver(sess, tc)
	}
	c := &smtpConn{
		srv:        s,
		conn:       conn,
		w:          &ew{out: bufio.NewWriter(conn)},
		tp:         textproto.NewReader(bufio.NewReader(conn)),
		tls:        isTLS,
		remote:     remote,
		sess:       sess,
		canAuth:    canAuth,
		submission: submission,
		lmtp:       isLMTP,
	}
	defer func() { c.closeErr("conn.close.fail", c.conn.Close()) }() // closes the upgraded conn after a STARTTLS swap
	defer func() { c.closeErr("session.logout.fail", sess.Logout()) }()

	greeting := " ESMTP hermEX"
	if isLMTP {
		greeting = " LMTP hermEX"
	}
	c.reply(220, s.hostname()+greeting)
	c.event(logging.LevelInfo, "conn.accept", logging.Fields{"tls": isTLS, "lmtp": isLMTP})
	c.loop()
}

// loop reads and dispatches commands until the client quits, the link fails, or
// a handler abandons the connection.
func (c *smtpConn) loop() {
	for {
		line, err := c.readSMTPCommandLine()
		if errors.Is(err, errLineTooLong) {
			c.reply(500, "5.5.2 line too long")
			continue
		}
		if err != nil {
			return
		}
		if c.w.err != nil {
			return // a prior reply failed to reach the client; the link is gone
		}
		cmd, arg, _ := strings.Cut(line, " ")
		verb := strings.ToUpper(cmd)
		c.event(logging.LevelDebug, "command", logging.Fields{"cmd": verb})
		run, known := commandTable[verb]
		if !known {
			c.reply(500, "command not recognized")
			continue
		}
		if !run(c, arg) {
			return
		}
	}
}

// reply writes one SMTP reply through the connection's current writer, which
// STARTTLS replaces.
func (c *smtpConn) reply(code int, msg string) { reply(c.w, code, msg) }

// event logs through the server's logger, tagged with the client address. SMTP
// intake has no authenticated user, so the envelope sender goes in Fields, not
// the User column. A nil logger is a no-op.
func (c *smtpConn) event(level logging.Level, name string, f logging.Fields) {
	c.srv.Logger.Emit(logging.Event{
		Level: level, Subsystem: logging.SMTP, Name: name, RemoteAddr: c.remote, Fields: f,
	})
}

// logInternal records an error the wire reply deliberately withholds, so a
// sanitized rejection is diagnosable rather than silent.
func (c *smtpConn) logInternal(err error) {
	c.event(logging.LevelError, "session.error", logging.Fields{"reason": err.Error()})
}

// resetTxn clears all envelope and body state at a transaction boundary (a new
// MAIL, RSET, a completed DATA/BDAT, or a re-greeting), leaving the greeting
// (greeted/helo) untouched.
//
// It resets the backend session as well, because the envelope the backend
// accumulated (the sender, the routed local recipients, the queued relay
// recipients, the DSN parameters) belongs to the transaction that is ending. A
// boundary that clears only this connection's own counters leaves the previous
// transaction's recipients in the backend, and the next message on the same
// connection is then delivered and relayed to them too. A sending client reuses
// one connection for several messages, so that is the ordinary case, not an edge
// case.
func (c *smtpConn) resetTxn() {
	c.hasFrom, c.rcptCount, c.rcptAttemptCount, c.binaryMIME, c.smtputf8 = false, 0, 0, false, false
	c.mtPriority, c.mtPrioritySet = 0, false
	c.solicitKeywords, c.rrvsUsed, c.rcptAddrs = nil, nil, nil
	c.bdatBuf, c.bdatErr = nil, false
	c.sess.Reset()
}

func (c *smtpConn) cmdHELO(arg string) bool {
	if c.lmtp {
		c.reply(500, "5.5.1 command not allowed in LMTP; use LHLO")
		return true
	}
	c.resetTxn()
	c.greeted, c.helo = true, arg
	c.reply(250, c.srv.hostname())
	return true
}

func (c *smtpConn) cmdEHLO(arg string) bool {
	if c.lmtp {
		c.reply(500, "5.5.1 command not allowed in LMTP; use LHLO")
		return true
	}
	c.resetTxn()
	c.greeted, c.helo = true, arg
	c.srv.greetEHLO(c.w, arg, c.remote, c.tls, c.canAuth && c.tls, c.oauthAvailable(), c.submission, false)
	return true
}

func (s *Server) rejectBlockedConn(conn net.Conn, remote string) {
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		s.logRefusalFailed(remote, err)
	}
	w := &ew{out: bufio.NewWriter(conn)}
	reply(w, 421, s.hostname()+" access temporarily blocked")
	if w.err != nil {
		s.logRefusalFailed(remote, w.err)
	}
	if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		s.logRefusalFailed(remote, cerr)
	}
}

func (c *smtpConn) cmdAUTH(arg string) bool {
	if c.srv.handleAuth(c.w, c.tp, arg, c.sess, c.tls, c.canAuth) {
		c.authed = true
		return true
	}
	ipdefense.Tarpit("smtp", directory.IPDefenseKindAuthFail, c.remote)
	return true
}

func (c *smtpConn) cmdSTARTTLS(string) bool {
	if c.srv.TLSConfig == nil || c.tls {
		c.reply(502, "STARTTLS not available")
		return true
	}
	if c.tp.R.Buffered() > 0 {
		c.event(logging.LevelWarn, "starttls.injection", nil)
		return false // pipelined plaintext behind STARTTLS; abort the connection
	}
	c.reply(220, "ready to start TLS")
	proto := "smtp"
	if c.lmtp {
		proto = "lmtp"
	} else if c.submission {
		proto = "submission"
	}
	tc := tls.Server(c.conn, c.srv.TLSConfig)
	if err := tc.Handshake(); err != nil {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction: "inbound", Protocol: proto, Outcome: "failure",
		})
		return false // handshake failed; the deferred close fires
	}
	cs := tc.ConnectionState()
	observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
		Direction:  "inbound",
		Protocol:   proto,
		TLSVersion: observability.FormatTLSVersion(cs.Version),
		TLSCurve:   observability.FormatTLSCurve(cs.CurveID),
		Outcome:    "success",
	})
	c.conn = tc
	c.w = &ew{out: bufio.NewWriter(tc)}
	c.tp = textproto.NewReader(bufio.NewReader(tc))
	c.tls = true
	// RFC 3207: discard all state negotiated before TLS; the client re-issues
	// EHLO over the secured link.
	c.resetTxn()
	c.greeted, c.helo = false, ""
	c.mailCmdCount, c.rcptDomains = 0, nil
	if obs, ok := c.sess.(TLSObserver); ok {
		obs.SetTLSState(cs)
	}
	c.event(logging.LevelInfo, "starttls", nil)
	return true
}

func notifyTLSObserver(sess Session, tc *tls.Conn) {
	obs, ok := sess.(TLSObserver)
	if !ok {
		return
	}
	st := tc.ConnectionState()
	if !st.HandshakeComplete {
		if err := tc.Handshake(); err != nil {
			return
		}
		st = tc.ConnectionState()
	}
	obs.SetTLSState(st)
}

func (c *smtpConn) cmdMAIL(arg string) bool {
	allowed, keepOpen := c.admitMailCommand()
	if !allowed {
		return keepOpen
	}
	addr, ok := extractPath(arg, "FROM:")
	if !ok {
		c.reply(501, "syntax: MAIL FROM:<address>")
		return true
	}
	params := esmtpParams(arg)
	// RFC 6531 §3.5: a non-ASCII address is only permitted once the client has
	// asked for the extension on this MAIL.
	_, wantsUTF8 := params["SMTPUTF8"]
	if needsUTF8Keyword(addr, wantsUTF8) {
		c.reply(550, "5.6.7 non-ASCII address requires the SMTPUTF8 extension")
		return true
	}
	if badPath(addr) {
		c.reply(501, "5.1.7 sender path is too long or not UTF-8")
		return true
	}
	mailDSN, code, msg, ok := c.checkMailParams(arg, params)
	if !ok {
		c.reply(code, msg)
		return true
	}
	c.finishMailCommand(addr, params, mailDSN, wantsUTF8)
	return true
}

func (c *smtpConn) admitMailCommand() (allowed, keepOpen bool) {
	if !c.greeted {
		if c.lmtp {
			c.reply(503, "5.5.1 send LHLO first")
			return false, true
		}
		c.reply(503, "5.5.1 send HELO/EHLO first")
		return false, true
	}
	if c.lmtp {
		if ok, open := c.admitLMTPMail(); !ok {
			return false, open
		}
	}
	// RFC 6409 §4.3 and RFC 4954 §6: the submission port takes mail only from an
	// authenticated client, so it cannot serve as a second, unauthenticated MX.
	if c.submission && !c.authed {
		c.reply(530, "5.7.0 Authentication required")
		return false, true
	}
	// RFC 9422 §4.1: MAILMAX counts every MAIL FROM command in the session.
	c.mailCmdCount++
	if lim := c.srv.limitsConfig(); lim.MailMax > 0 && c.mailCmdCount > lim.MailMax {
		c.reply(452, "4.5.3 too many mail transactions")
		return false, true
	}
	return true, true
}

func (c *smtpConn) finishMailCommand(addr string, params map[string]string, mailDSN MailParams, wantsUTF8 bool) {
	c.resetTxn()
	if err := c.sess.Mail(addr, mailDSN); err != nil {
		replySessionErr(c.w, err, c.logInternal)
		return
	}
	c.hasFrom = true
	// RFC 3030: BODY=BINARYMIME commits the sender to delivering the body over BDAT.
	c.binaryMIME = strings.EqualFold(params["BODY"], "BINARYMIME")
	c.smtputf8 = wantsUTF8
	c.mtPriority, c.mtPrioritySet = mailDSN.MTPriority, mailDSN.MTPrioritySet
	c.solicitKeywords = mailDSN.SolicitKeywords
	fields := logging.Fields{"from": addr}
	if mailDSN.MTPrioritySet {
		fields["mt_priority"] = mailDSN.MTPriority
	}
	c.event(logging.LevelInfo, "mail.from", fields)
	c.reply(250, "OK")
}

// checkMailParams validates the ESMTP parameters that can refuse a MAIL before
// the backend is consulted. It returns the DSN parameters to hand the session,
// or ok=false with the reply the refusal earns.
func (c *smtpConn) checkMailParams(arg string, params map[string]string) (MailParams, int, string, bool) {
	// RFC 1870: when the client declares SIZE and it exceeds the advertised
	// maximum, refuse the whole transaction now with 552 rather than accepting
	// MAIL/RCPT and streaming the body only to reject it after the bytes have
	// crossed the wire.
	if limit := c.srv.maxSize.Load(); limit > 0 {
		if sz, ok := declaredSize(params); ok && sz > limit {
			return MailParams{}, 552, "5.3.4 message size exceeds limit", false
		}
	}
	// RFC 6710 §4.1: a present-but-invalid MT-PRIORITY (malformed, out of the
	// -9..9 range, or duplicated) MUST be refused. Valid values are forwarded to
	// the session backend, which enforces authorization and lane policy.
	mtPrio, mtPresent, mtOK := parseMTPriority(arg)
	if mtPresent && !mtOK {
		return MailParams{}, 501, "5.5.2 syntax error in MT-PRIORITY parameter", false
	}
	// RFC 3461 §5.1(a): a malformed or duplicated RET/ENVID MUST be refused with
	// 501; a valid one never changes the reply this MAIL would otherwise get.
	mailDSN, ok := dsnMailParams(arg)
	if !ok {
		return MailParams{}, 501, "5.5.4 syntax error in DSN parameter", false
	}
	reqTLS, code, msg, ok := parseRequireTLSParam(arg, c.tls)
	if !ok {
		return MailParams{}, code, msg, false
	}
	mailDSN.RequireTLS = reqTLS
	mailDSN.MTPriority = mtPrio
	mailDSN.MTPrioritySet = mtPresent
	solKws, solPresent, solOK := parseSolicitParam(arg)
	if solPresent && !solOK {
		return MailParams{}, 501, "5.5.4 syntax error in SOLICIT parameter", false
	}
	mailDSN.SolicitKeywords = solKws
	return c.applyScheduleParams(arg, mailDSN)
}

func (c *smtpConn) applyScheduleParams(arg string, mailDSN MailParams) (MailParams, int, string, bool) {
	now := c.srv.serverNow()
	frReq, relAt, code, msg, ok := parseFutureReleaseParam(arg, c.submission, c.srv.futureReleaseConfig(), now)
	if !ok {
		return MailParams{}, code, msg, false
	}
	byAt, byMode, byTrace, code, msg, ok := parseDeliverByParam(arg, c.srv.deliverByConfig(), now)
	if !ok {
		return MailParams{}, code, msg, false
	}
	// RFC 4865 §5.2.2: reject when future release time is later than deliver-by time.
	if !relAt.IsZero() && !byAt.IsZero() && relAt.After(byAt) {
		return MailParams{}, 501, "5.5.4 future release time exceeds deliver-by time", false
	}
	mailDSN.FutureReleaseRequest = frReq
	mailDSN.ReleaseAt = relAt
	mailDSN.DeliverByAt = byAt
	mailDSN.DeliverByMode = byMode
	mailDSN.DeliverByTrace = byTrace
	return mailDSN, 0, "", true
}

func (c *smtpConn) cmdRCPT(arg string) bool {
	addr, ok := c.admitRcptCommand(arg)
	if !ok {
		return true
	}
	// RFC 6531 §3.5: SMTPUTF8 is negotiated on MAIL, so a non-ASCII recipient
	// belongs to a transaction that asked for it. 553 is the recipient-side code
	// (550 is the sender's).
	if needsUTF8Keyword(addr, c.smtputf8) {
		c.reply(553, "5.6.7 non-ASCII address requires the SMTPUTF8 extension")
		return true
	}
	if badPath(addr) {
		c.reply(501, "5.1.3 recipient path is too long or not UTF-8")
		return true
	}
	// RFC 3461 §5.1(b): a malformed or duplicated NOTIFY/ORCPT MUST be refused
	// with 501; a valid one never changes the reply this RCPT would otherwise get.
	rcptDSN, ok := dsnRcptParams(arg)
	if !ok {
		c.reply(501, "5.5.4 syntax error in DSN parameter")
		return true
	}
	if !c.checkRcptExtensions(arg, addr) {
		return true
	}
	if err := c.sess.Rcpt(addr, rcptDSN); err != nil {
		c.noteRcptRejection(addr, err)
		replySessionErr(c.w, err, c.logInternal)
		return true
	}
	c.recordAcceptedRcpt(addr)
	return true
}

func (c *smtpConn) admitRcptCommand(arg string) (string, bool) {
	if !c.hasFrom {
		c.reply(503, "need MAIL before RCPT")
		return "", false
	}
	// RFC 9422 §4.2: RCPTMAX counts every RCPT TO command in the transaction.
	c.rcptAttemptCount++
	lim := c.srv.limitsConfig()
	rcptMax := lim.RcptMax
	if rcptMax <= 0 {
		rcptMax = MaxRecipients
	}
	if c.rcptAttemptCount > rcptMax {
		c.reply(452, "4.5.3 too many recipients")
		return "", false
	}
	addr, ok := extractPath(arg, "TO:")
	if !ok {
		c.reply(501, "syntax: RCPT TO:<address>")
		return "", false
	}
	if !c.admitRcptDomain(addr, lim.RcptDomainMax) {
		c.reply(452, "4.5.3 too many recipient domains")
		return "", false
	}
	return addr, true
}

func (c *smtpConn) recordAcceptedRcpt(addr string) {
	if c.rcptAddrs == nil {
		c.rcptAddrs = make(map[string]struct{})
	}
	c.rcptAddrs[strings.ToLower(strings.TrimSpace(addr))] = struct{}{}
	c.rcptCount++
	c.event(logging.LevelInfo, "rcpt.to", logging.Fields{"to": addr})
	c.reply(250, "OK")
}

func (c *smtpConn) admitRcptDomain(addr string, maxDomains int) bool {
	dom := rcptDomainLower(addr)
	if dom == "" || maxDomains <= 0 {
		return true
	}
	if c.rcptDomains == nil {
		c.rcptDomains = make(map[string]struct{})
	}
	if _, seen := c.rcptDomains[dom]; seen {
		return true
	}
	if len(c.rcptDomains) >= maxDomains {
		return false
	}
	c.rcptDomains[dom] = struct{}{}
	return true
}

func (c *smtpConn) cmdDATA(string) bool {
	// RFC 3030: DATA and BDAT cannot mix in one transaction, and a BINARYMIME
	// body must arrive via BDAT; both are 503 sequence errors.
	switch {
	case c.bdatBuf != nil:
		c.reply(503, "5.5.1 DATA not allowed after BDAT; send RSET")
		return true
	case c.binaryMIME:
		c.reply(503, "5.5.1 BINARYMIME requires BDAT, not DATA")
		return true
	case c.rcptCount == 0:
		c.reply(503, "need RCPT before DATA")
		return true
	}
	if c.lmtp {
		return c.consumeLMTPData()
	}
	c.reply(354, "end data with <CR><LF>.<CR><LF>")
	err := c.consumeCheckedData()
	if errors.Is(err, errBodyUnreadable) {
		c.event(logging.LevelWarn, "message.read.fail", logging.Fields{"error": err.Error()})
		return false
	}
	c.reportBody(err)
	c.resetTxn()
	return true
}

func (c *smtpConn) consumeCheckedData() error {
	dot := newDotReader(c.tp.R)
	hdr, bodyReader, err := peekHeaderBlock(dot)
	if err != nil {
		if _, derr := io.Copy(io.Discard, dot); derr != nil {
			return fmt.Errorf("%w: %w", errBodyUnreadable, derr)
		}
		return fmt.Errorf("%w: %w", errBodyUnreadable, err)
	}
	if polErr := c.checkHeaderPolicies(hdr); polErr != nil {
		if _, derr := io.Copy(io.Discard, dot); derr != nil {
			return fmt.Errorf("%w: %w", errBodyUnreadable, derr)
		}
		return polErr
	}
	return c.srv.consumeStream(dot, bodyReader, c.sess, c.trace())
}

// closeErr records a failure from closing the connection or ending the session, so
// a teardown error reaches the log instead of vanishing. A connection the peer or a
// STARTTLS swap already closed is not a failure.
func (c *smtpConn) closeErr(name string, err error) {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return
	}
	c.event(logging.LevelWarn, name, logging.Fields{"error": err.Error()})
}

// trace builds the Received: header stamped on the body this transaction is
// about to accept.
func (c *smtpConn) trace() string {
	return buildReceivedWithExtras(c.helo, c.remote, lookupRDNS(c.remote), c.srv.hostname(), c.tls, c.mtPriority, c.mtPrioritySet, c.solicitKeywords, time.Now())
}

// reportBody logs and answers the outcome of a body the session consumed, the
// one place DATA and BDAT agree on.
func (c *smtpConn) reportBody(err error) {
	if err != nil {
		observability.RecordSMTPMessage("rejected", "")
		c.event(logging.LevelWarn, "message.reject", logging.Fields{"recipients": c.rcptCount, "reason": err.Error()})
		replyDataErr(c.w, err)
		return
	}
	observability.RecordSMTPMessage("accepted", "")
	c.event(logging.LevelInfo, "message.accept", logging.Fields{"recipients": c.rcptCount})
	c.reply(250, "OK")
}

// cmdBDAT implements RFC 3030 CHUNKING: "BDAT <chunk-size> [LAST]". The chunk's
// octets follow the command line's CRLF directly, with no dot-stuffing and no
// "." terminator; the receiver reads exactly chunk-size octets.
func (c *smtpConn) cmdBDAT(arg string) bool {
	size, last, ok := parseBDAT(arg)
	if !ok {
		// Without a valid octet count the chunk cannot be framed, so the stream
		// position is unknown; refuse rather than guess.
		c.reply(501, "5.5.4 syntax: BDAT <chunk-size> [LAST]")
		return true
	}
	limit := c.srv.maxSize.Load()
	if !c.readChunk(size, limit) {
		return false
	}
	c.replyBDAT(size, last, limit)
	return true
}

// readChunk takes the chunk off the wire before any reply is sent (RFC 3030: a
// failure "MUST accept and discard the associated message data before sending
// the appropriate 5XX or 4XX code"), or the next command read would parse
// message bytes. It reports false when the chunk was truncated, which leaves the
// stream unframed and the connection unusable.
func (c *smtpConn) readChunk(size, limit int64) bool {
	if !c.chunkViable() {
		_, err := io.CopyN(io.Discard, c.tp.R, size)
		return err == nil
	}
	return c.bufferChunk(size, limit)
}

// chunkViable reports whether the transaction can accept this chunk at all.
func (c *smtpConn) chunkViable() bool {
	return c.greeted && c.rcptCount > 0 && !c.bdatErr
}

// bufferChunk accumulates the chunk, capped at the size limit so an oversized
// declared chunk cannot exhaust memory (OWASP A05); the remainder is drained.
func (c *smtpConn) bufferChunk(size, limit int64) bool {
	if c.bdatBuf == nil {
		c.bdatBuf = new(bytes.Buffer)
	}
	toBuf := size
	if limit > 0 {
		toBuf = min(toBuf, max(limit+1-int64(c.bdatBuf.Len()), 0))
	}
	if _, err := io.CopyN(c.bdatBuf, c.tp.R, toBuf); err != nil {
		return false // truncated chunk; the stream is no longer framed
	}
	_, err := io.CopyN(io.Discard, c.tp.R, size-toBuf)
	return err == nil
}

// replyBDAT answers a chunk that has already been read off the wire.
func (c *smtpConn) replyBDAT(size int64, last bool, limit int64) {
	switch {
	case !c.greeted:
		if c.lmtp {
			c.reply(503, "5.5.1 send LHLO first")
			return
		}
		c.reply(503, "5.5.1 send HELO/EHLO first")
	case c.rcptCount == 0:
		c.reply(503, "5.5.1 need MAIL and RCPT before BDAT")
	case c.bdatErr:
		c.reply(503, "5.5.0 BDAT transaction failed; send RSET")
	case limit > 0 && int64(c.bdatBuf.Len()) > limit:
		c.bdatErr = true // poison the transaction; later chunks drain until RSET
		c.reply(552, "5.3.4 message size exceeds limit")
	case !last:
		c.reply(250, fmt.Sprintf("2.0.0 %d octets received", size))
	default:
		c.finishBDATMessage()
	}
}

func (c *smtpConn) finishBDATMessage() {
	hdr, bodyReader, err := peekHeaderBlock(bytes.NewReader(c.bdatBuf.Bytes()))
	if err != nil {
		c.reportBody(err)
		c.resetTxn()
		return
	}
	if polErr := c.checkHeaderPolicies(hdr); polErr != nil {
		c.reportBody(polErr)
		c.resetTxn()
		return
	}
	body := io.MultiReader(strings.NewReader(c.trace()), bodyReader)
	if c.lmtp {
		c.dispatchLMTPBody(body)
	} else {
		c.reportBody(c.sess.Data(body))
	}
	c.resetTxn()
}

func (c *smtpConn) cmdRSET(string) bool {
	c.resetTxn()
	c.reply(250, "OK")
	return true
}

func (c *smtpConn) cmdNOOP(string) bool {
	c.reply(250, "OK")
	return true
}

func (c *smtpConn) cmdQUIT(string) bool {
	c.reply(221, c.srv.hostname()+" closing connection")
	return false
}

// cmdVRFY answers RFC 5321 §3.5.1/§7.3: never confirm or deny a specific address
// (that is user enumeration). The privacy-preserving 252 promises only to accept
// and attempt delivery; a 250 or 550 would leak whether the mailbox exists.
func (c *smtpConn) noteRcptRejection(addr string, err error) {
	pe, ok := errors.AsType[*PermError](err)
	if !ok {
		return
	}
	low := strings.ToLower(pe.Message)
	if strings.Contains(low, "no such user") || strings.Contains(low, "relay denied") {
		ipdefense.RecordFailure(directory.IPDefenseKindSMTPRcptEnum, "smtp", c.remote, addr)
		ipdefense.Tarpit("smtp", directory.IPDefenseKindSMTPRcptEnum, c.remote)
	}
}

func (c *smtpConn) cmdVRFY(arg string) bool {
	ipdefense.RecordFailure(directory.IPDefenseKindSMTPEnum, "smtp", c.remote, strings.TrimSpace(arg))
	ipdefense.Tarpit("smtp", directory.IPDefenseKindSMTPEnum, c.remote)
	c.reply(252, "2.1.5 Cannot VRFY user, but will accept message and attempt delivery")
	return true
}

// cmdEXPN answers RFC 5321 §3.5.2/§7.3: mailing-list expansion is disabled (an
// address-harvesting vector); 502 marks it recognized but not implemented
// (§4.2.4), not the 500 of an unknown command.
func (c *smtpConn) cmdEXPN(arg string) bool {
	ipdefense.RecordFailure(directory.IPDefenseKindSMTPEnum, "smtp", c.remote, strings.TrimSpace(arg))
	ipdefense.Tarpit("smtp", directory.IPDefenseKindSMTPEnum, c.remote)
	c.reply(502, "5.5.1 EXPN not available")
	return true
}

// cmdHELP answers RFC 5321 §4.1.1.8 with a 214, recognized rather than 500.
func (c *smtpConn) cmdHELP(string) bool {
	if c.lmtp {
		c.reply(214, "2.0.0 hermEX LMTP; supported: LHLO MAIL RCPT DATA BDAT RSET NOOP QUIT (RFC 2033)")
		return true
	}
	c.reply(214, "2.0.0 hermEX ESMTP; supported: HELO EHLO MAIL RCPT DATA BDAT RSET NOOP QUIT (RFC 5321)")
	return true
}

var errTooLarge = errors.New("message too large")

// TempError is a Session error the server reports as a temporary failure (a 4xx),
// so the sending MTA retries later, rather than a permanent rejection (a 5xx).
// Greylisting returns it from Rcpt to defer a first-contact triplet. Code defaults
// to 451 when unset or outside 400..499.
type TempError struct {
	Code    int
	Message string
}

func (e *TempError) Error() string { return e.Message }

func tempErrorCode(te *TempError) int {
	if te.Code >= 400 && te.Code < 500 {
		return te.Code
	}
	return 451
}

// PermError is the permanent counterpart of TempError: a Session error the server
// reports as a 5xx, and whose Message is written to the wire. Only these two types
// put text on the wire. Everything else is answered with a fixed string, because
// port 25 takes mail from unauthenticated peers and the errors reaching these
// helpers are not all hand-written: a store or driver failure carries the mailbox
// path on disk or names database internals. Wrapping a business rejection in a
// PermError is what marks its message as safe to disclose.
type PermError struct {
	Code    int
	Message string
}

func (e *PermError) Error() string { return e.Message }

func permErrorCode(pe *PermError, fallback int) int {
	if pe.Code >= 500 && pe.Code < 600 {
		return pe.Code
	}
	return fallback
}

// replySessionErr maps a Session error to its SMTP reply: a TempError becomes a 451
// temporary failure (the sender retries), a PermError a 550 carrying its own message,
// and anything else a 550 with a fixed string, its real error passed to logErr for
// the server-side record.
// ew wraps the response bufio.Writer and records the first write error, so the
// reply helpers stay linear; the command loop checks err once per command and
// abandons the connection when a reply has failed to reach the client.
type ew struct {
	out *bufio.Writer
	err error
}

func (e *ew) printf(format string, a ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.out, format, a...)
	}
}

func (e *ew) flush() {
	if e.err == nil {
		e.err = e.out.Flush()
	}
}

func replySessionErr(w *ew, err error, logErr func(error)) {
	if te, ok := errors.AsType[*TempError](err); ok {
		reply(w, tempErrorCode(te), te.Message)
		return
	}
	if pe, ok := errors.AsType[*PermError](err); ok {
		reply(w, permErrorCode(pe, 550), pe.Message)
		return
	}
	logErr(err)
	reply(w, 550, "5.3.0 recipient rejected")
}

// replyDataErr maps a Session.Data error to the SMTP reply shared by the DATA and
// BDAT body paths: a TempError defers (451 or te.Code so the sender retries), an
// over-size body is 552, a PermError is a 554 carrying its own message, and any
// other failure is a 554 with a fixed string. The DATA path already records the
// error, so this one takes no logErr.
func replyDataErr(w *ew, err error) {
	if te, ok := errors.AsType[*TempError](err); ok {
		reply(w, tempErrorCode(te), te.Message)
		return
	}
	if errors.Is(err, errTooLarge) {
		reply(w, 552, "message exceeds size limit")
		return
	}
	if pe, ok := errors.AsType[*PermError](err); ok {
		reply(w, permErrorCode(pe, 554), pe.Message)
		return
	}
	reply(w, 554, "5.3.0 transaction failed")
}

// parseBDAT parses a "BDAT <chunk-size> [LAST]" argument into the decimal octet
// count of the chunk that follows and whether this is the final chunk. ok is false
// when the count is missing, malformed, or a trailing token other than LAST is
// present, so the caller refuses rather than misframe the chunk.
func parseBDAT(arg string) (size int64, last, ok bool) {
	fields := strings.Fields(arg)
	if len(fields) == 0 || len(fields) > 2 {
		return 0, false, false
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || n < 0 {
		return 0, false, false
	}
	if len(fields) == 2 {
		if !strings.EqualFold(fields[1], "LAST") {
			return 0, false, false
		}
		last = true
	}
	return n, last, true
}

// consumeData reads the dot-terminated message body and hands it to the
// session, enforcing MaxSize when set. The body is always drained so the
// protocol stays in sync even when delivery is rejected.
func (s *Server) consumeData(tp *textproto.Reader, sess Session, trace string) error {
	dot := newDotReader(tp.R)
	return s.consumeStream(dot, dot, sess, trace)
}

func (s *Server) consumeStream(dot, stream io.Reader, sess Session, trace string) error {
	body := stream
	if max := s.maxSize.Load(); max > 0 {
		body = &limitedReader{r: stream, remaining: max}
	}
	r := io.MultiReader(strings.NewReader(trace), body)
	err := sess.Data(r)
	if _, derr := io.Copy(io.Discard, dot); derr != nil {
		return fmt.Errorf("%w: %w", errBodyUnreadable, derr)
	}
	return err
}

// errBodyUnreadable marks a message body that could not be read to its end, after
// which the connection is out of step with the protocol and must be closed.
var errBodyUnreadable = errors.New("smtp: message body could not be read to its end")

// dotReader decodes an SMTP dot-encoded message body: it removes dot-stuffing
// and stops at the "." terminator line. Unlike textproto.DotReader it preserves
// CRLF line endings, so the stored message stays byte-faithful to the wire. It
// reads at most one bufio buffer at a time, so a line with no line feed cannot
// grow memory: the dot rules (RFC 5321 4.1.1.4 and 4.5.2) apply only to a chunk
// that starts a line.
type dotReader struct {
	r       *bufio.Reader
	buf     []byte
	done    bool
	midLine bool  // the next chunk continues a line, so the dot rules do not apply
	err     error // the stream failed before the terminator; returned once buf drains
}

func newDotReader(r *bufio.Reader) *dotReader { return &dotReader{r: r} }

func (d *dotReader) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		if err := d.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

func (d *dotReader) fill() error {
	chunk, err := d.r.ReadSlice('\n')
	if len(chunk) == 0 {
		// RFC 5321 4.1.1.4: a body is complete only at its "." line, so a stream
		// that ends first carries a truncated message, never a whole one.
		d.err = truncated(err)
		return nil
	}
	startsLine := !d.midLine
	d.midLine = errors.Is(err, bufio.ErrBufferFull)
	if startsLine {
		if string(bytes.TrimRight(chunk, "\r\n")) == "." && !d.midLine {
			// Terminator line: end of body, with no contribution to it.
			d.done = true
			return nil
		}
		chunk = bytes.TrimPrefix(chunk, []byte(".")) // un-stuff a leading dot
	}
	d.buf = append(d.buf[:0], chunk...) // ReadSlice's bytes are valid only until the next read
	if err != nil && !d.midLine {
		// Stream ended without a terminator: hand over what arrived, then report
		// the body truncated so it is never accepted as a whole message.
		d.err = truncated(err)
	}
	return nil
}

// truncated names a stream that ended before the body's terminator: a clean EOF
// becomes io.ErrUnexpectedEOF, any other read error is kept as it is.
func truncated(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (s *Server) greetEHLO(w *ew, arg, remote string, isTLS, authAvailable, oauthAvailable, submission, lmtp bool) {
	lines := s.ehloLines(arg, remote, isTLS, authAvailable, oauthAvailable, submission && !lmtp, lmtp)
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		w.printf("250%s%s\r\n", sep, l)
	}
	w.flush()
}

func (s *Server) ehloLines(arg, remote string, isTLS, authAvailable, oauthAvailable, submission, lmtp bool) []string {
	lines := []string{
		fmt.Sprintf("%s Hello %s", s.hostname(), strings.TrimSpace(arg)),
		"PIPELINING",
		"8BITMIME",
		"ENHANCEDSTATUSCODES",
		"SMTPUTF8",
		"CHUNKING",
		"BINARYMIME",
		"MT-PRIORITY",
		"DSN",
	}
	lines = s.appendExtensionEHLOLines(lines, remote, submission, lmtp)
	if maxSize := s.maxSize.Load(); maxSize > 0 {
		lines = append(lines, fmt.Sprintf("SIZE %d", maxSize))
	}
	if s.TLSConfig != nil && !isTLS {
		lines = append(lines, "STARTTLS")
	}
	if isTLS {
		lines = append(lines, "REQUIRETLS")
	}
	if authAvailable {
		authLine := "AUTH PLAIN LOGIN"
		if oauthAvailable {
			authLine += " OAUTHBEARER XOAUTH2"
		}
		lines = append(lines, authLine)
	}
	return lines
}

func (s *Server) appendExtensionEHLOLines(lines []string, remote string, submission, lmtp bool) []string {
	if s.rrvsConfig().Enabled {
		lines = append(lines, "RRVS")
	}
	if ns := formatNoSolicitingEHLO(s.noSolicitingConfig()); ns != "" {
		lines = append(lines, ns)
	}
	if xc := s.xclientEHLO(remote, lmtp); xc != "" {
		lines = append(lines, xc)
	}
	if db := s.deliverByConfig(); db.Enabled {
		lines = append(lines, formatDeliverByEHLO(db))
	}
	// RFC 4865 §4.2(2): advertise FUTURERELEASE only on submission listeners.
	if submission {
		if fr := s.futureReleaseConfig(); fr.Enabled {
			if line := formatFutureReleaseEHLO(fr, s.serverNow()); line != "" {
				lines = append(lines, line)
			}
		}
	}
	if lim := formatLimitsEHLO(s.limitsConfig()); lim != "" {
		lines = append(lines, lim)
	}
	return lines
}

// MaxRecipients bounds the recipients one transaction may name. Each accepted
// recipient becomes a delivery target, so without a bound one message sent by an
// unauthenticated peer fans out to every mailbox it can name. RFC 5321 4.5.3.1.8
// requires at least 100, and 4.5.3.1.10 answers the excess with 452 so the client
// sends the rest in a later transaction; 1000 is the Postfix default.
const MaxRecipients = 1000

// DefaultMaxCommandLine is the RFC 5321 4.5.3.1.4 limit on a command line including
// the trailing CRLF, and the fallback when no operator limit has been set. Commands
// are tiny, so anything approaching this is malformed or a memory-exhaustion probe;
// the reader caps the read rather than buffering without bound. The DATA body's
// per-line limit (4.5.3.1.6) is deliberately not enforced as a hard reject: major
// senders routinely exceed 1000 octets and total-size abuse is already bounded by
// SIZE, so a strict line cap would only break interop.
const DefaultMaxCommandLine = 512

// SetMaxCommandLine sets the maximum accepted command line in bytes (0 restores the
// built-in default). It is safe to call concurrently with active sessions, so an
// operator's edit applies without a restart.
func (s *Server) SetMaxCommandLine(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxCommandLine.Store(n)
}

func (s *Server) commandLineLimit() int {
	if n := s.maxCommandLine.Load(); n > 0 {
		return int(n)
	}
	return DefaultMaxCommandLine
}

func (c *smtpConn) readSMTPCommandLine() (string, error) {
	lim := c.srv.commandLineLimit()
	if c.srv.noSolicitingConfig().Enabled && lim < maxSolicitLineBuf {
		lim = maxSolicitLineBuf
	}
	if c.srv.xclientTrusted(c.remote, c.lmtp) && lim < maxSolicitLineBuf {
		lim = maxSolicitLineBuf
	}
	if !c.tls {
		return netline.ReadLine(c.tp.R, lim)
	}
	oa, ok := c.sess.(OAuthAuthenticator)
	if !ok || !oa.OAuthAvailable() {
		return netline.ReadLine(c.tp.R, lim)
	}
	return c.readTLSAuthOrCommandLine()
}

func (c *smtpConn) readTLSAuthOrCommandLine() (string, error) {
	line, err := netline.ReadLine(c.tp.R, c.srv.saslLineLimit())
	if err != nil {
		return "", err
	}
	if !hasAuthOAuthPrefix(line) {
		if lim := c.srv.commandLineLimit(); lim > 0 && len(line) > lim {
			return "", errLineTooLong
		}
	}
	return line, nil
}

func hasAuthOAuthPrefix(p string) bool {
	up := strings.ToUpper(p)
	return strings.HasPrefix(up, "AUTH XOAUTH2") || strings.HasPrefix(up, "AUTH OAUTHBEARER")
}

// errLineTooLong is returned when a command line exceeds the cap; the caller
// answers 500 and stays in protocol sync.
var errLineTooLong = netline.ErrTooLong

// reply writes a single-line SMTP response and flushes it. The server advertises
// ENHANCEDSTATUSCODES (RFC 2034), so every 2xx/4xx/5xx reply must lead with an
// RFC 3463 status code; a bare message gets the class default (2.0.0/4.0.0/5.0.0)
// while a message that already carries a specific code (e.g. "5.7.1") is left as
// is. The connection/STARTTLS 220 banner and the 354 intermediate stay bare:
// 3xx has no enhanced class and a code in the banner would shadow the domain.
func reply(w *ew, code int, msg string) {
	if enh := defaultEnhanced(code); enh != "" && !startsWithEnhanced(msg) {
		msg = enh + " " + msg
	}
	w.printf("%d %s\r\n", code, msg)
	w.flush()
}

// defaultEnhanced returns the class-default RFC 3463 status code for an SMTP
// reply code, or "" when none applies (3xx has no class, and the 220 banner is
// kept bare so its first token stays the domain).
func defaultEnhanced(code int) string {
	if code == 220 {
		return ""
	}
	switch code / 100 {
	case 2:
		return "2.0.0"
	case 4:
		return "4.0.0"
	case 5:
		return "5.0.0"
	}
	return ""
}

// startsWithEnhanced reports whether msg already begins with an RFC 3463 status
// code token (class.subject.detail with class 2, 4, or 5), so reply does not
// prepend a second one.
func startsWithEnhanced(msg string) bool {
	tok, _, _ := strings.Cut(msg, " ")
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return parts[0] == "2" || parts[0] == "4" || parts[0] == "5"
}

// extractPath pulls the <addr> out of a "FROM:<addr>" / "TO:<addr>" argument,
// tolerating optional whitespace and trailing ESMTP parameters.
func extractPath(arg, prefix string) (string, bool) {
	arg = strings.TrimSpace(arg)
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", false
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	openIdx := strings.IndexByte(rest, '<')
	closeIdx := strings.IndexByte(rest, '>')
	if openIdx != 0 || closeIdx < 0 {
		return "", false
	}
	return rest[1:closeIdx], true
}

// needsUTF8Keyword reports whether an envelope address must be refused: it
// carries a byte outside ASCII, which only the SMTPUTF8 extension permits
// (RFC 6531 §3.2), and the transaction did not ask for it. An empty
// reverse-path (the null sender) is ASCII and always passes.
// maxPathOctets is the RFC 5321 section 4.5.3.1.3 limit on a reverse-path or
// forward-path, counted with its angle brackets.
const maxPathOctets = 256

// badPath reports whether an envelope path must be refused: longer than RFC 5321
// allows, or not UTF-8, which RFC 6531 section 3.3 requires of an SMTPUTF8
// address. Downstream stores refuse such bytes, and a refused store write must
// never be how a check is skipped.
func badPath(addr string) bool {
	return len(addr)+2 > maxPathOctets || !utf8.ValidString(addr)
}

func needsUTF8Keyword(addr string, negotiated bool) bool {
	if negotiated {
		return false
	}
	for i := range len(addr) {
		if addr[i] > 0x7f {
			return true
		}
	}
	return false
}

// esmtpParams parses the space-separated ESMTP parameters that follow the
// <reverse-path>/<forward-path> in a MAIL FROM / RCPT TO argument, e.g.
// "SIZE=1234 BODY=8BITMIME SMTPUTF8". Keys are upper-cased; a bare keyword maps
// to an empty value. It returns nil when there are no trailing parameters.
func esmtpParams(arg string) map[string]string {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return nil
	}
	fields := strings.Fields(after)
	if len(fields) == 0 {
		return nil
	}
	params := make(map[string]string, len(fields))
	for _, f := range fields {
		k, v, _ := strings.Cut(f, "=")
		params[strings.ToUpper(k)] = v
	}
	return params
}

// declaredSize returns the SIZE= value (RFC 1870) from a MAIL FROM parameter set,
// and whether it was present and well-formed.
func declaredSize(params map[string]string) (int64, bool) {
	v, ok := params["SIZE"]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// parseMTPriority parses and validates the MT-PRIORITY parameter (RFC 6710 §4.1)
// in a MAIL FROM argument. present reports whether any MT-PRIORITY parameter
// appears; ok reports whether it is a single integer in [-9, 9].
func parseMTPriority(arg string) (val int, present, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return 0, false, true
	}
	count := 0
	var raw string
	for f := range strings.FieldsSeq(after) {
		k, v, _ := strings.Cut(f, "=")
		if strings.EqualFold(k, "MT-PRIORITY") {
			count++
			raw = v
		}
	}
	if count == 0 {
		return 0, false, true
	}
	if count > 1 {
		return 0, true, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < -9 || n > 9 {
		return 0, true, false
	}
	return n, true, true
}

// mtPriorityValid inspects the MT-PRIORITY parameter (RFC 6710) in a MAIL FROM
// argument. present reports whether any MT-PRIORITY parameter appears; ok reports
// whether it is well-formed: a single occurrence whose value is a decimal integer
// in [-9, 9]. A duplicate, a non-integer, or an out-of-range value is present but
// not ok, which §4.1 requires the caller to refuse with 501.
func mtPriorityValid(arg string) (present, ok bool) {
	_, present, ok = parseMTPriority(arg)
	return present, ok
}

// dsnMailParams parses and validates the RFC 3461 RET and ENVID parameters of a
// MAIL FROM argument. ok is false when a value is malformed or either parameter
// appears more than once, which §5.1(a) requires the caller to refuse with 501.
// An absent parameter yields an empty field and ok=true.
func dsnMailParams(arg string) (p MailParams, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return MailParams{}, true
	}
	var retN, envidN int
	for f := range strings.FieldsSeq(after) {
		k, v, _ := strings.Cut(f, "=")
		switch strings.ToUpper(k) {
		case "RET":
			retN++
			up := strings.ToUpper(v)
			if !validRET(up) {
				return MailParams{}, false
			}
			p.RET = up
		case "ENVID":
			envidN++
			if !validEnvID(v) {
				return MailParams{}, false
			}
			p.ENVID = v
		}
	}
	if retN > 1 || envidN > 1 {
		return MailParams{}, false
	}
	return p, true
}

// validRET reports whether a RET value is one of the two RFC 3461 §4.3 keywords.
func validRET(up string) bool { return up == "FULL" || up == "HDRS" }

// validEnvID reports whether an ENVID value is a well-formed envelope id
// (RFC 3461 §4.4: xtext, at most 100 characters).
func validEnvID(v string) bool { return len(v) <= 100 && validXtext(v) }

// parseRequireTLSParam enforces RFC 8689 §3 on MAIL FROM: REQUIRETLS takes no
// value and is only accepted on a TLS-encrypted session.
func parseRequireTLSParam(arg string, isTLS bool) (bool, int, string, bool) {
	before, after, found := strings.Cut(arg, ">")
	if !found || before == "" {
		return false, 0, "", true
	}
	seen := 0
	for f := range strings.FieldsSeq(after) {
		k, val, hasEq := strings.Cut(f, "=")
		if !strings.EqualFold(k, "REQUIRETLS") {
			continue
		}
		if hasEq || val != "" {
			return false, 555, "5.5.4 REQUIRETLS takes no value", false
		}
		seen++
	}
	if seen == 0 {
		return false, 0, "", true
	}
	if seen > 1 {
		return false, 501, "5.5.4 duplicate REQUIRETLS parameter", false
	}
	if !isTLS {
		return false, 530, "5.7.0 Must issue a STARTTLS command first", false
	}
	return true, 0, "", true
}

// dsnRcptParams parses and validates the RFC 3461 NOTIFY and ORCPT parameters of a
// RCPT TO argument. ok is false when a value is malformed or either parameter
// appears more than once, which §5.1(b) requires the caller to refuse with 501.
// An absent parameter yields an empty field and ok=true.
func dsnRcptParams(arg string) (p RcptParams, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return RcptParams{}, true
	}
	var notifyN, orcptN int
	for f := range strings.FieldsSeq(after) {
		k, v, _ := strings.Cut(f, "=")
		switch strings.ToUpper(k) {
		case "NOTIFY":
			notifyN++
			if !validNotify(v) {
				return RcptParams{}, false
			}
			p.Notify = v
		case "ORCPT":
			orcptN++
			if len(v) > 500 || !validORCPT(v) {
				return RcptParams{}, false
			}
			p.ORCPT = v
		}
	}
	if notifyN > 1 || orcptN > 1 {
		return RcptParams{}, false
	}
	return p, true
}

// validNotify reports whether v is a valid RFC 3461 NOTIFY value: either "NEVER"
// by itself, or a comma-separated list of one or more of SUCCESS, FAILURE, and
// DELAY. NEVER MUST NOT be combined with any other keyword, and an empty value is
// invalid. Matching is case-insensitive.
func validNotify(v string) bool {
	if v == "" {
		return false
	}
	if strings.EqualFold(v, "NEVER") {
		return true
	}
	for elem := range strings.SplitSeq(v, ",") {
		switch strings.ToUpper(elem) {
		case "SUCCESS", "FAILURE", "DELAY":
		default:
			return false
		}
	}
	return true
}

// validORCPT reports whether v is a valid RFC 3461 ORCPT value of the form
// "addr-type;xtext", where addr-type is a non-empty RFC 822 atom and the
// remainder is xtext-encoded.
func validORCPT(v string) bool {
	atype, xt, found := strings.Cut(v, ";")
	if !found || !isAtom(atype) {
		return false
	}
	return validXtext(xt)
}

// validXtext reports whether s conforms to the RFC 3461 §4 xtext grammar: each
// unit is either a printable US-ASCII character in [33,126] other than "+" and
// "=", or a "+" followed by two upper-case hexadecimal digits.
func validXtext(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			if i+2 >= len(s) || !isHexUpper(s[i+1]) || !isHexUpper(s[i+2]) {
				return false
			}
			i += 2
		case c >= '!' && c <= '~' && c != '=':
			// a bare xchar
		default:
			return false
		}
	}
	return true
}

// isHexUpper reports whether c is a digit or an upper-case hexadecimal letter
// (A-F), the only forms RFC 3461 §4 permits after a "+" in xtext.
func isHexUpper(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')
}

// isAtom reports whether s is a non-empty RFC 822 atom: one or more characters,
// none of them a space, a control, or an RFC 822 "special".
func isAtom(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=':
			return false
		}
	}
	return true
}

// errTooLarge surfaces through this reader when the message exceeds MaxSize.
type limitedReader struct {
	r         io.Reader
	remaining int64
}

func (lr *limitedReader) Read(p []byte) (int, error) {
	if lr.remaining <= 0 {
		var one [1]byte
		n, err := lr.r.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > lr.remaining {
		p = p[:lr.remaining]
	}
	n, err := lr.r.Read(p)
	lr.remaining -= int64(n)
	return n, err
}
