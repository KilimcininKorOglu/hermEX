// Package pop3 implements an RFC 1939 POP3 retrieval server backed by the mailbox
// store, with the CAPA extension mechanism (RFC 2449), STLS (RFC 2595), SASL AUTH
// PLAIN/LOGIN (RFC 5034), and UTF8 + LANG (RFC 6856). It authenticates with
// USER/PASS or AUTH through a directory.Authenticator and serves a login-time
// snapshot of the INBOX.
package pop3

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/irm"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/netline"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/sasl"
)

// Server accepts POP3 connections and serves mailboxes resolved via Auth.
type Server struct {
	Auth           directory.Authenticator
	Hostname       string
	TLSConfig      *tls.Config        // when non-nil, advertise (CAPA) and accept STLS
	Logger         *logging.Logger    // central activity log; nil disables logging
	Limiter        *authlimit.Limiter // failed-login throttle keyed by client IP; nil disables it
	Cluster        *cluster.Router    // optional cluster router for transparent inter-pod TCP proxying
	InternalSecret []byte             // HMAC secret authenticating X-HERMEX-PROXY upstream handshakes
	IRM            irm.Provider       // optional IRM settings/templates provider for classic-protocol enforcement

	// maxCommandLine is the cap on ONE line read from the client in bytes (0 = the
	// built-in DefaultMaxCommandLine), held atomically so the daemon's poll can
	// apply an operator's edit while connections run, with no restart.
	maxCommandLine atomic.Int64

	conns lifecycle.ConnGroup
}

// DefaultMaxCommandLine caps one line read from the client. A POP3 command is short
// (RFC 1939), but a SASL continuation carries a base64 token, so the default leaves
// room for one. Without a cap a client that never sends a line terminator grows the
// daemon's memory without limit, and it reaches this reader before it authenticates.
const DefaultMaxCommandLine = 8 << 10 // 8 KiB

// SetMaxCommandLine sets the maximum accepted line in bytes (0 restores the
// built-in default). It is safe to call concurrently with active connections, so an
// operator's edit applies without a restart.
func (s *Server) SetMaxCommandLine(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxCommandLine.Store(n)
}

// commandLineLimit is the line cap in force right now.
func (s *Server) commandLineLimit() int {
	if n := s.maxCommandLine.Load(); n > 0 {
		return int(n)
	}
	return DefaultMaxCommandLine
}

func (c *pop3Session) saslLineLimit() int {
	lim := c.s.commandLineLimit()
	if lim < sasl.MaxSASLLineBytes {
		return sasl.MaxSASLLineBytes
	}
	return lim
}

func (s *Server) loopLineLimit(isTLS bool) int {
	lim := s.commandLineLimit()
	if isTLS && directory.OAuthAvailable(s.Auth) && lim < sasl.MaxSASLLineBytes {
		return sasl.MaxSASLLineBytes
	}
	return lim
}

// AddListener registers a listener (the plaintext and any implicit-TLS one) for
// Start to serve. Call it before Start.
func (s *Server) AddListener(l net.Listener) { s.conns.AddListener(l) }

// Start serves every registered listener until Shutdown, satisfying
// lifecycle.Component.
func (s *Server) Start() error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("pop3"))
	return s.conns.Start(s.handle)
}

// Serve accepts connections on l until it is closed; tests drive it directly.
func (s *Server) Serve(l net.Listener) error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("pop3"))
	return s.conns.Serve(l, s.handle)
}

// logConnPanic records a panic one connection's handler raised. The connection is
// already closed by the time this runs; recording it is what keeps the fault from
// being invisible, because the process no longer dies to announce it.
func (s *Server) logConnPanic(remote string, v any, stack []byte) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.POP3,
		Name:       "conn.panic",
		RemoteAddr: remote,
		Err:        fmt.Sprintf("%v", v),
		Fields:     logging.Fields{"stack": string(stack)},
	})
}

// Shutdown stops accepting and drains in-flight sessions within ctx's deadline.
func (s *Server) Shutdown(ctx context.Context) error { return s.conns.Shutdown(ctx) }

// SetConnLimiter caps how many connections this daemon serves at once, in total
// and per client address. A refused connection is told with an -ERR greeting, the
// refusal RFC 1939 gives a server that will not serve the connection, and then
// closed. A nil limiter leaves the server uncapped.
func (s *Server) SetConnLimiter(l *connlimit.Limiter) {
	if l == nil {
		return
	}
	gate, refuse := connlimit.Gate(l, "-ERR too many connections\r\n", s.logConnRefused, s.logRefusalFailed)
	s.conns.SetGate(gate, refuse)
}

// logRefusalFailed records a refusal line that did not reach the client or a
// refused connection that did not close.
func (s *Server) logRefusalFailed(remote string, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelWarn,
		Subsystem:  logging.POP3,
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
		Subsystem:  logging.POP3,
		Name:       "conn.refused",
		RemoteAddr: remote,
		Fields:     logging.Fields{"cap": string(why)},
	})
}

// ew wraps the response bufio.Writer and records the first write error. The POP3
// response helpers stay linear (no error return threaded through every line), and
// handle checks err once per command: a failed write to the client means the
// connection is gone, so the session is abandoned.
type ew struct {
	out *bufio.Writer
	err error
}

func (e *ew) str(s string) {
	if e.err == nil {
		_, e.err = e.out.WriteString(s)
	}
}

func (e *ew) wbyte(b byte) {
	if e.err == nil {
		e.err = e.out.WriteByte(b)
	}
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

func (s *Server) handle(conn net.Conn) {
	if _, blocked := ipdefense.CheckBlocked("pop3", conn.RemoteAddr().String()); blocked {
		s.writeBlockedAndClose(conn)
		return
	}
	_, isTLS := conn.(*tls.Conn)
	c := &pop3Session{
		s:     s,
		conn:  conn,
		w:     &ew{out: bufio.NewWriter(conn)},
		tp:    textproto.NewReader(bufio.NewReader(conn)),
		isTLS: isTLS,
	}
	// Closes the accepted conn, which also ends an STLS-upgraded session. A conn
	// the peer or the upgrade already closed is not a failure.
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.event(logging.LevelWarn, "conn.close.fail", logging.Fields{"error": err.Error()})
		}
	}()
	defer c.closeMailbox()

	ok(c.w, "hermEX POP3 ready")
	c.event(logging.LevelInfo, "conn.accept", logging.Fields{"tls": isTLS})
	c.serve()
}

// pop3Session is one connection's state. The writer, reader and TLS flag change
// mid-session on an STLS upgrade, and the user changes on login.
type pop3Session struct {
	s     *Server
	conn  net.Conn
	w     *ew
	tp    *textproto.Reader
	isTLS bool
	utf8  bool
	user  string
	mb    *mailbox // nil until authenticated: the AUTHORIZATION/TRANSACTION split
}

// event logs through the server's logger, reading the session's live user and
// connection. A nil logger is a no-op.
func (c *pop3Session) event(level logging.Level, name string, f logging.Fields) {
	c.s.Logger.Emit(logging.Event{
		Level:      level,
		Subsystem:  logging.POP3,
		Name:       name,
		User:       c.user,
		RemoteAddr: c.conn.RemoteAddr().String(),
		Fields:     f,
	})
}

// closeMailbox releases the snapshot the session opened, if any.
func (c *pop3Session) closeMailbox() {
	if c.mb == nil {
		return
	}
	if err := c.mb.st.Close(); err != nil {
		c.event(logging.LevelError, "mailbox.close.fail", logging.Fields{"error": err.Error()})
	}
}

// serve reads and runs commands until the client quits or the link fails.
func (c *pop3Session) serve() {
	for {
		line, err := netline.ReadLine(c.tp.R, c.s.loopLineLimit(c.isTLS))
		if errors.Is(err, netline.ErrTooLong) {
			// The rest of the line is already discarded, so the connection is at a
			// line boundary: tell the client and keep serving.
			c.event(logging.LevelWarn, "command.too-long", logging.Fields{"limit": c.s.commandLineLimit()})
			errLine(c.w, "command line too long")
			if c.w.err != nil {
				return
			}
			continue
		}
		if err != nil {
			return // client gone; per RFC no deletions are committed
		}
		if c.w.err != nil {
			return // a prior response failed to reach the client; the link is gone
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)

		// Per-command audit at debug level, the verb only, never the argument
		// (PASS's argument is the password).
		c.event(logging.LevelDebug, "command", logging.Fields{"cmd": cmd})
		if c.command(cmd, arg) {
			return
		}
	}
}

// command runs one command, reporting whether the session ends here.
func (c *pop3Session) command(cmd, arg string) (done bool) {
	// CAPA (RFC 2449) and LANG (RFC 6856) are valid in both the AUTHORIZATION
	// and TRANSACTION states, so they are answered before the state split.
	switch cmd {
	case "CAPA":
		c.s.writeCapa(c.w, c.isTLS)
		return false
	case "LANG":
		writeLang(c.w, arg)
		return false
	}
	if c.mb == nil {
		return c.authCommand(cmd, arg)
	}
	return c.transactionCommand(cmd, arg)
}

// authCommand runs an AUTHORIZATION-state command.
func (c *pop3Session) authCommand(cmd, arg string) (done bool) {
	if c.loginNeedsTLS(cmd) {
		// RFC 2595 §4: no plaintext password before the link is encrypted,
		// refused before any credential is read.
		errLine(c.w, "run STLS before logging in")
		return false
	}
	switch cmd {
	case "USER":
		c.user = arg
		ok(c.w, "")
	case "PASS":
		return c.finishPass(arg)
	case "AUTH":
		return c.finishSASL(arg)
	case "UTF8":
		// RFC 6856: enter UTF-8 mode (valid only in AUTHORIZATION). hermEX
		// serves the stored message bytes verbatim and never downgrades, so
		// this is an acknowledgment with no behavior change.
		c.utf8 = true
		ok(c.w, "UTF-8 mode enabled")
		c.event(logging.LevelInfo, "utf8", nil)
	case "STLS":
		return c.startTLS()
	case "QUIT":
		ok(c.w, "bye")
		return true
	default:
		errLine(c.w, "command not allowed before authentication")
	}
	return false
}

// loginNeedsTLS reports whether cmd carries a password that must wait for STLS:
// the server can encrypt the link and this one is not encrypted yet.
func (c *pop3Session) loginNeedsTLS(cmd string) bool {
	switch cmd {
	case "USER", "PASS", "AUTH":
		return c.s.TLSConfig != nil && !c.isTLS
	}
	return false
}

// finishPass completes a USER/PASS login, returning true when proxied session ended.
func (c *pop3Session) finishPass(pass string) bool {
	m, proxied, done := c.authenticateOrProxy(c.user, pass)
	if proxied {
		c.user = ""
		return done
	}
	if m == nil {
		c.user = ""
		return false
	}
	c.mb = m
	return false
}

func splitSASLArg(arg string) (string, string) {
	mech, initial, found := strings.Cut(strings.TrimSpace(arg), " ")
	if !found {
		return mech, ""
	}
	return mech, initial
}

// finishSASL completes an AUTH login (RFC 5034).
func (c *pop3Session) finishSASL(arg string) bool {
	mech, initial := splitSASLArg(arg)
	switch strings.ToUpper(mech) {
	case "":
		c.writeSASLList()
		return false
	case "PLAIN":
		return c.authSessionPlain(initial)
	case "LOGIN":
		return c.authSessionLogin(initial)
	case "OAUTHBEARER":
		return c.authSessionOAuth(initial, false)
	case "XOAUTH2":
		return c.authSessionOAuth(initial, true)
	case cluster.ProxySASLMech:
		c.finishProxySASL(initial)
		return false
	default:
		errLine(c.w, "[AUTH] unsupported authentication mechanism")
		return false
	}
}

// startTLS upgrades the connection in place (RFC 2595), reporting whether the
// session must end.
func (c *pop3Session) startTLS() (done bool) {
	if c.s.TLSConfig == nil || c.isTLS {
		errLine(c.w, "STLS not available")
		return false
	}
	if c.tp.R.Buffered() > 0 {
		c.event(logging.LevelWarn, "stls.injection", nil)
		return true // pipelined plaintext behind STLS; abort the connection
	}
	ok(c.w, "begin TLS negotiation")
	tc := tls.Server(c.conn, c.s.TLSConfig)
	if err := tc.Handshake(); err != nil {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction: "client", Protocol: "pop3", Outcome: "failure",
		})
		return true // handshake failed; deferred close fires
	}
	cs := tc.ConnectionState()
	observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
		Direction:  "client",
		Protocol:   "pop3",
		TLSVersion: observability.FormatTLSVersion(cs.Version),
		TLSCurve:   observability.FormatTLSCurve(cs.CurveID),
		Outcome:    "success",
	})
	c.conn = tc
	c.w = &ew{out: bufio.NewWriter(tc)}
	c.tp = textproto.NewReader(bufio.NewReader(tc))
	c.isTLS = true
	c.user = "" // discard any USER given before TLS
	c.event(logging.LevelInfo, "stls", nil)
	return false
}

// transactionCommands are the TRANSACTION-state commands that act on the mailbox
// snapshot and leave the session open.
var transactionCommands = map[string]func(c *pop3Session, arg string){
	"STAT": func(c *pop3Session, _ string) { ok(c.w, fmt.Sprintf("%d %d", c.mb.count(), c.mb.totalSize())) },
	"LIST": func(c *pop3Session, arg string) { c.mb.list(c.w, arg, false) },
	"UIDL": func(c *pop3Session, arg string) { c.mb.list(c.w, arg, true) },
	"TOP":  func(c *pop3Session, arg string) { c.mb.top(c.w, arg) },
	"RETR": func(c *pop3Session, arg string) { c.mb.retr(c.w, arg) },
	"DELE": func(c *pop3Session, arg string) { c.mb.dele(c.w, arg) },
	"RSET": func(c *pop3Session, _ string) { c.mb.reset(); ok(c.w, "") },
	"NOOP": func(c *pop3Session, _ string) { ok(c.w, "") },
}

// transactionCommand runs a TRANSACTION-state command, reporting whether the
// session ends here (QUIT, which is also where deletions are committed).
func (c *pop3Session) transactionCommand(cmd, arg string) (done bool) {
	if cmd == "QUIT" {
		c.quit()
		return true
	}
	run, known := transactionCommands[cmd]
	if !known {
		errLine(c.w, "unknown command")
		return false
	}
	run(c, arg)
	return false
}

// quit commits the session's deletions and says goodbye. A deletion the store
// refused is recorded and answered with the -ERR RFC 1939 section 6 gives QUIT
// for it, so the client does not believe the message is gone.
func (c *pop3Session) quit() {
	if failed := c.mb.commit(); len(failed) > 0 {
		c.event(logging.LevelError, "quit.commit.fail", logging.Fields{
			"folder": c.mb.folder,
			"uids":   failed,
		})
		errLine(c.w, "some deleted messages not removed")
		return
	}
	ok(c.w, "bye")
}

// mailbox is a login-time snapshot of a folder's messages plus per-message
// deletion marks committed on QUIT.
type mailbox struct {
	st      *objectstore.Store
	folder  int64
	msgs    []objectstore.MessageInfo
	deleted []bool
	irm     irm.Provider
	user    string
}

func (mb *mailbox) maybeProtectIRM(msgID int64, raw []byte) []byte {
	if mb.irm == nil || mb.st == nil {
		return raw
	}
	if lic, protect := irm.ShouldProtectClassicProtocol(mb.irm, mb.st, msgID, raw, mb.user, time.Now()); protect {
		return irm.BuildProtectedPlaceholderMIME(raw, lic)
	}
	return raw
}

func openMailbox(path string) (*mailbox, error) {
	// The mailbox is made when the account is created; a missing one is an error,
	// never one to replace with an empty maildrop.
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		return nil, err
	}
	// The inbox is a built-in folder provisioned at mailbox creation, addressed
	// directly by its fixed id.
	mb := &mailbox{st: st, folder: int64(mapi.PrivateFIDInbox)}
	if mb.msgs, err = st.ListMessages(mb.folder); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	mb.deleted = make([]bool, len(mb.msgs))
	return mb, nil
}

// reset clears every deletion mark (RSET, RFC 1939 §5).
func (mb *mailbox) reset() {
	for i := range mb.deleted {
		mb.deleted[i] = false
	}
}

func (mb *mailbox) count() int {
	n := 0
	for i := range mb.msgs {
		if !mb.deleted[i] {
			n++
		}
	}
	return n
}

func (mb *mailbox) totalSize() int64 {
	var total int64
	for i, m := range mb.msgs {
		if !mb.deleted[i] {
			total += m.Size
		}
	}
	return total
}

// index parses a 1-based message number and validates it is live.
func (mb *mailbox) index(arg string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(arg))
	if err != nil || n < 1 || n > len(mb.msgs) || mb.deleted[n-1] {
		return 0, false
	}
	return n, true
}

func (mb *mailbox) list(w *ew, arg string, uidl bool) {
	if strings.TrimSpace(arg) != "" {
		n, valid := mb.index(arg)
		if !valid {
			errLine(w, "no such message")
			return
		}
		if uidl {
			ok(w, fmt.Sprintf("%d %d", n, mb.msgs[n-1].UID))
		} else {
			ok(w, fmt.Sprintf("%d %d", n, mb.msgs[n-1].Size))
		}
		return
	}
	ok(w, fmt.Sprintf("%d messages", mb.count()))
	for i, m := range mb.msgs {
		if mb.deleted[i] {
			continue
		}
		if uidl {
			w.printf("%d %d\r\n", i+1, m.UID)
		} else {
			w.printf("%d %d\r\n", i+1, m.Size)
		}
	}
	w.str(".\r\n")
	w.flush()
}

func (mb *mailbox) retr(w *ew, arg string) {
	n, valid := mb.index(arg)
	if !valid {
		errLine(w, "no such message")
		return
	}
	raw, err := mb.st.GetMessageRaw(mb.folder, mb.msgs[n-1].UID)
	if err != nil {
		errLine(w, "[SYS/TEMP] retrieval failed")
		return
	}
	raw = mb.maybeProtectIRM(mb.msgs[n-1].ID, raw)
	w.printf("+OK %d octets\r\n", len(raw))
	writeDotStuffed(w, raw)
	w.flush()
}

// top implements RFC 1939 TOP: it writes a message's full headers plus the first
// n lines of its body (n >= 0), dot-stuffed and terminated like RETR. It does not
// mark the message and is valid only in the TRANSACTION state.
func (mb *mailbox) top(w *ew, arg string) {
	fields := strings.Fields(arg)
	if len(fields) != 2 {
		errLine(w, "TOP requires a message number and a line count")
		return
	}
	n, valid := mb.index(fields[0])
	if !valid {
		errLine(w, "no such message")
		return
	}
	lines, err := strconv.Atoi(fields[1])
	if err != nil || lines < 0 {
		errLine(w, "invalid line count")
		return
	}
	raw, err := mb.st.GetMessageRaw(mb.folder, mb.msgs[n-1].UID)
	if err != nil {
		errLine(w, "[SYS/TEMP] retrieval failed")
		return
	}
	raw = mb.maybeProtectIRM(mb.msgs[n-1].ID, raw)
	ok(w, "")
	writeDotStuffed(w, topBytes(raw, lines))
	w.flush()
}

// topBytes returns a message's header block (up to and including the blank line
// that separates headers from body) plus the first n lines of the body. A message
// with no header/body separator is returned whole as headers.
func topBytes(data []byte, n int) []byte {
	sep := []byte("\r\n\r\n")
	idx := bytes.Index(data, sep)
	if idx < 0 {
		return data // no body separator: all headers
	}
	head := data[:idx+len(sep)]
	body := data[idx+len(sep):]
	out := make([]byte, 0, len(head)+len(body))
	out = append(out, head...)
	count, start := 0, 0
	for i := 0; i < len(body) && count < n; i++ {
		if body[i] == '\n' {
			out = append(out, body[start:i+1]...)
			start = i + 1
			count++
		}
	}
	// A trailing partial line (no final newline) counts toward the line budget.
	if count < n && start < len(body) {
		out = append(out, body[start:]...)
	}
	return out
}

func (mb *mailbox) dele(w *ew, arg string) {
	n, valid := mb.index(arg)
	if !valid {
		errLine(w, "no such message")
		return
	}
	mb.deleted[n-1] = true
	ok(w, fmt.Sprintf("message %d deleted", n))
}

// commit applies the session's deletions to the store on QUIT (the POP3 UPDATE
// state). Each deletion soft-deletes into the Recoverable Items dumpster rather
// than purging, so a POP3-deleted message stays recoverable until retention.
// It returns the UIDs it could not delete, which the caller records and reports.
func (mb *mailbox) commit() []uint32 {
	var failed []uint32
	for i, del := range mb.deleted {
		if !del {
			continue
		}
		if err := mb.st.SoftDeleteMessage(mb.folder, mb.msgs[i].UID); err != nil {
			failed = append(failed, mb.msgs[i].UID)
		}
	}
	return failed
}

// writeDotStuffed writes a message body byte-stuffed (lines starting with '.'
// get an extra '.'), terminated by a CRLF and a lone "." line.
func writeDotStuffed(w *ew, data []byte) {
	atLineStart := true
	for _, b := range data {
		if atLineStart && b == '.' {
			w.wbyte('.')
		}
		w.wbyte(b)
		atLineStart = b == '\n'
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		w.str("\r\n")
	}
	w.str(".\r\n")
}

func (s *Server) writeBlockedAndClose(conn net.Conn) {
	remote := conn.RemoteAddr().String()
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		s.logRefusalFailed(remote, err)
	}
	if _, err := conn.Write([]byte("-ERR access temporarily blocked\r\n")); err != nil {
		s.logRefusalFailed(remote, err)
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.logRefusalFailed(remote, err)
	}
}

func (s *Server) verifyCredentials(w *ew, conn net.Conn, user, pass string) (string, bool) {
	emit := func(level logging.Level, name string, f logging.Fields) {
		s.Logger.Emit(logging.Event{Level: level, Subsystem: logging.POP3, Name: name, User: user, RemoteAddr: conn.RemoteAddr().String(), Fields: f})
	}
	addr := conn.RemoteAddr().String()
	if s.Limiter != nil && !s.Limiter.Allowed(addr, user) {
		emit(logging.LevelWarn, "auth.throttled", nil)
		errLine(w, "[AUTH] too many failed attempts, try again later")
		return "", false
	}
	path, authed := directory.AuthenticateClientContext(s.Auth, user, pass, "pop3", addr)
	if user == "" || !authed {
		directory.RecordProtocolLogin(s.Auth, directory.LoginEventInput{Email: user, Protocol: "pop3", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: addr})
		if s.Limiter != nil {
			s.Limiter.Fail(addr, user)
		} else {
			ipdefense.RecordFailure(directory.IPDefenseKindAuthFail, "pop3", addr, user)
		}
		ipdefense.Tarpit("pop3", directory.IPDefenseKindAuthFail, addr)
		emit(logging.LevelWarn, "auth.fail", nil)
		errLine(w, "[AUTH] authentication failed")
		return "", false
	}
	directory.RecordProtocolLogin(s.Auth, directory.LoginEventInput{Email: user, Protocol: "pop3", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr})
	if s.Limiter != nil {
		s.Limiter.Succeed(addr, user)
	}
	if privs, known := s.Auth.Privileges(user); !known || !privs.POP3IMAP {
		emit(logging.LevelWarn, "auth.denied", logging.Fields{"service": "pop3imap"})
		errLine(w, "[AUTH] POP3/IMAP access is disabled for this account")
		return "", false
	}
	return path, true
}

func (s *Server) openLocalMaildrop(w *ew, conn net.Conn, user, path, eventName string, fields logging.Fields) (*mailbox, bool) {
	m, err := openMailbox(path)
	if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.POP3, Name: "auth.fail", User: user, RemoteAddr: conn.RemoteAddr().String(), Err: err.Error()})
		errLine(w, "[SYS/TEMP] mailbox unavailable")
		return nil, false
	}
	m.irm = s.IRM
	m.user = user
	s.Logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.POP3, Name: eventName, User: user, RemoteAddr: conn.RemoteAddr().String(), Fields: fields})
	ok(w, fmt.Sprintf("%d messages", m.count()))
	return m, true
}

// saslResponse returns the client's SASL token: the inline value when present (a
// lone "=" is a zero-length initial response, RFC 5034), otherwise a "+ <challenge>"
// continuation is sent and the base64 line read. A lone "*" aborts the exchange.
func saslResponse(w *ew, tp *textproto.Reader, max int, inline, challenge string) (string, bool) {
	resp := inline
	switch resp {
	case "=":
		return "", true
	case "":
		w.printf("+ %s\r\n", challenge)
		w.flush()
		// The same cap as a command line: this reader is reached before the client
		// has authenticated.
		line, err := netline.ReadLine(tp.R, max)
		if err != nil {
			return "", false
		}
		resp = line
	}
	if resp == "*" {
		return "", false
	}
	return resp, true
}

// writeCapa emits the RFC 2449 CAPA list. It advertises every optional command and
// extension hermEX supports: TOP (RFC 1939), UIDL, RESP-CODES + LOGIN-DELAY + EXPIRE
// + PIPELINING + IMPLEMENTATION (RFC 2449), UTF8 + LANG (RFC 6856), and STLS (RFC
// 2595) only when a TLS config is present and the link is not already encrypted.
func (s *Server) writeCapa(w *ew, isTLS bool) {
	w.str("+OK Capability list follows\r\n")
	w.str("TOP\r\n")
	// The login methods are offered only where they are accepted: on an
	// encrypted link, or on a server that has no TLS to offer.
	plaintext := s.TLSConfig != nil && !isTLS
	if !plaintext {
		w.str("USER\r\n")
	}
	w.str("UIDL\r\n")
	if !plaintext {
		if directory.OAuthAvailable(s.Auth) {
			w.str("SASL PLAIN LOGIN OAUTHBEARER XOAUTH2\r\n")
		} else {
			w.str("SASL PLAIN LOGIN\r\n")
		}
	}
	w.str("PIPELINING\r\n")
	w.str("RESP-CODES\r\n")
	w.str("LOGIN-DELAY 0\r\n")
	w.str("EXPIRE NEVER\r\n")
	w.str("UTF8\r\n")
	w.str("LANG\r\n")
	if s.TLSConfig != nil && !isTLS {
		w.str("STLS\r\n")
	}
	w.str("IMPLEMENTATION hermEX\r\n")
	w.str(".\r\n")
	w.flush()
}

// writeLang answers the RFC 6856 LANG command. With no argument it lists the
// supported languages; with a basic language range matching "en" (or "*" for the
// default) it selects English. hermEX only emits English response text, so any
// other range is refused.
func writeLang(w *ew, arg string) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		w.str("+OK Language listing follows:\r\n")
		w.str("en English\r\n")
		w.str(".\r\n")
		w.flush()
		return
	}
	low := strings.ToLower(arg)
	if arg == "*" || low == "en" || strings.HasPrefix(low, "en-") {
		ok(w, "en Responses will be in English")
		return
	}
	errLine(w, "invalid language, only en is available")
}

func ok(w *ew, msg string) {
	if msg == "" {
		w.str("+OK\r\n")
	} else {
		w.printf("+OK %s\r\n", msg)
	}
	w.flush()
}

func errLine(w *ew, msg string) {
	w.printf("-ERR %s\r\n", msg)
	w.flush()
}
