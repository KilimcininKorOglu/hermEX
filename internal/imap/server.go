package imap

import (
	"bufio"
	"compress/flate"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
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
	"hermex/internal/notify"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/sasl"
)

// capabilities is the untagged CAPABILITY list. Either LITERAL- (default) or
// LITERAL+ is appended dynamically in caps() because RFC 7888 section 5 forbids
// advertising both simultaneously. AUTH=PLAIN advertises SASL PLAIN; IDLE
// (RFC 2177) advertises real-time mailbox updates while a client idles.
const capabilities = "IMAP4rev1 IMAP4rev2 SASL-IR NAMESPACE AUTH=PLAIN AUTH=LOGIN IDLE CHILDREN ID UNSELECT UIDPLUS MOVE SPECIAL-USE QUOTA ESEARCH SEARCHRES MULTIAPPEND SORT THREAD=ORDEREDSUBJECT THREAD=REFERENCES BINARY ENABLE CONDSTORE QRESYNC ACL RIGHTS=texk UTF8=ACCEPT OBJECTID SAVEDATE PREVIEW STATUS=SIZE LIST-EXTENDED LIST-STATUS LIST-MYRIGHTS PARTIAL METADATA NOTIFY MULTISEARCH REPLACE UIDONLY INPROGRESS CONVERT LANGUAGE I18NLEVEL=2"

// idlePollCadence is the fallback poll interval during IDLE when the push relay is
// absent or a wake is missed, the degradation floor that keeps IDLE emitting
// updates on time even with no push.
const idlePollCadence = 30 * time.Second

// connState is the IMAP connection state (RFC 3501 §3).
type connState int

const (
	stateNotAuth connState = iota
	stateAuth
	stateSelected
	stateLogout
)

// Server accepts IMAP connections and serves mailboxes resolved via Auth.
type Server struct {
	Auth      directory.Authenticator
	Hostname  string
	TLSConfig *tls.Config           // when non-nil, advertise and accept STARTTLS
	Logger    *logging.Logger       // central activity log; nil disables logging
	Pub       *publicfolder.Service // per-domain public folders; nil disables them
	Limiter   *authlimit.Limiter    // failed-login throttle keyed by client IP; nil disables it
	// Accounts resolves local addresses to mailboxes. It is used to deliver the
	// notice when an APPEND is refused for a virus; nil leaves the refusal
	// unannounced but still refuses.
	Accounts       directory.Accounts
	Cluster        *cluster.Router   // optional cluster router for transparent inter-pod TCP proxying
	Bridge         *podbridge.Client // optional cross-pod RPC client for remote public folders
	InternalSecret []byte            // HMAC secret authenticating X-HERMEX-PROXY upstream handshakes
	Spool          *relay.Spool      // optional outbound relay spool for IMAPSieve redirect (RFC 6785)
	SieveDir       any               // optional global Sieve settings/scripts and server metadata directory
	MobilePush     MobilePushStore   // optional mobile push bridge store for XAPPLEPUSHSERVICE and APPEND wakes
	IRM            irm.Provider      // optional IRM settings/templates provider for classic-protocol enforcement

	// maxLiteral is the cap on a single IMAP literal in bytes (0 = the built-in
	// DefaultMaxLiteralSize), held atomically so the IMAP daemon's poll can apply an
	// operator's edit while connections run, with no restart. Set it via
	// SetMaxLiteralSize; readLiteral reads it live.
	maxLiteral atomic.Int64
	// maxCommandLine is the cap on ONE command line in bytes (0 = the built-in
	// DefaultMaxCommandLine), held atomically like maxLiteral. A literal's payload is
	// not counted against it, because a literal carries its own cap.
	maxCommandLine atomic.Int64
	// literalPlus switches RFC 7888 between LITERAL- (false, default) and
	// LITERAL+ (true). Applied live without restarting active connections.
	literalPlus atomic.Bool
	// inprogressInterval overrides the RFC 9585 notification cadence (0 = 10s).
	inprogressInterval atomic.Int64
	// messageLimit caps messages processed per command under RFC 9738 (0 = off).
	messageLimit atomic.Int64

	waker             notify.Registrar // push wake source for IDLE/NOTIFY; nil keeps poll cadence only
	notifyPollCadence time.Duration    // optional override for NOTIFY fallback cadence (0 = 30s)

	serverMetaMu      sync.Mutex
	serverMetaWaiters map[chan struct{}]struct{}

	conns lifecycle.ConnGroup
}

// SetBridge configures the cross-pod RPC client for remote public-folder access.
func (s *Server) SetBridge(b *podbridge.Client) { s.Bridge = b }

// SetNotify wires the push wake source so an IDLE-ing client receives untagged
// updates the instant its mailbox changes rather than on the IDLE poll cadence. A
// nil consumer (push disabled) leaves IDLE on its cadence, the degradation floor.
// The daemon calls this once at startup, before serving.
func (s *Server) SetNotify(c *notify.Consumer) {
	if c == nil {
		return
	}
	s.waker = c
}

// EffectiveLiteralLimit returns the live maximum literal size in bytes.
func (s *Server) EffectiveLiteralLimit() int64 {
	if s != nil {
		if n := s.maxLiteral.Load(); n > 0 {
			return n
		}
	}
	return DefaultMaxLiteralSize
}

// SetMaxLiteralSize sets the maximum accepted IMAP literal in bytes (0 restores the
// built-in default). It is safe to call concurrently with active connections, so an
// operator's edit applies without a restart.
func (s *Server) SetMaxLiteralSize(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxLiteral.Store(n)
}

// SetMaxCommandLine sets the maximum accepted command line in bytes (0 restores the
// built-in default). It is safe to call concurrently with active connections, so an
// operator's edit applies without a restart.
func (s *Server) SetMaxCommandLine(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxCommandLine.Store(n)
}

// SetLiteralPlus toggles RFC 7888 LITERAL+ (true) vs LITERAL- (false, default).
func (s *Server) SetLiteralPlus(enabled bool) {
	s.literalPlus.Store(enabled)
}

// SetInProgressInterval overrides the RFC 9585 INPROGRESS notification interval.
// A non-positive duration restores defaultInProgressInterval (10 seconds).
func (s *Server) SetInProgressInterval(d time.Duration) {
	if d <= 0 {
		s.inprogressInterval.Store(0)
		return
	}
	s.inprogressInterval.Store(int64(d))
}

func (s *Server) effectiveInProgressInterval() time.Duration {
	if n := s.inprogressInterval.Load(); n > 0 {
		return time.Duration(n)
	}
	return defaultInProgressInterval
}

// SetConnLimiter caps how many connections this daemon serves at once, in total
// and per client address. A refused connection is told with an untagged BYE, the
// greeting RFC 3501 gives a server that will not serve the connection, and then
// closed. A nil limiter leaves the server uncapped.
func (s *Server) SetConnLimiter(l *connlimit.Limiter) {
	if l == nil {
		return
	}
	gate, refuse := connlimit.Gate(l, "* BYE hermEX: too many connections\r\n", s.logConnRefused, s.logRefusalFailed)
	s.conns.SetGate(gate, refuse)
}

// logRefusalFailed records a refusal line that did not reach the client or a
// refused connection that did not close.
func (s *Server) logRefusalFailed(remote string, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelWarn,
		Subsystem:  logging.IMAP,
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
		Subsystem:  logging.IMAP,
		Name:       "conn.refused",
		RemoteAddr: remote,
		Fields:     logging.Fields{"cap": string(why)},
	})
}

// event emits a log event for this connection through the server's logger, tagged
// with the connection's current user and remote address. A nil logger is a no-op,
// so call sites need no guard.
func (c *conn) event(level logging.Level, name string, f logging.Fields) {
	c.srv.Logger.Emit(logging.Event{
		Level:      level,
		Subsystem:  logging.IMAP,
		Name:       name,
		User:       c.user,
		RemoteAddr: remoteHost(c.nc),
		Fields:     f,
	})
}

// remoteHost returns nc's remote address, or "" when unavailable.
func remoteHost(nc net.Conn) string {
	if nc == nil {
		return ""
	}
	return nc.RemoteAddr().String()
}

// AddListener registers a listener (the plaintext and any implicit-TLS one) for
// Start to serve. Call it before Start.
func (s *Server) AddListener(l net.Listener) { s.conns.AddListener(l) }

// Start serves every registered listener until Shutdown, satisfying
// lifecycle.Component.
func (s *Server) Start() error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("imap"))
	return s.conns.Start(s.handle)
}

// Serve accepts connections on l until it is closed; tests drive it directly.
func (s *Server) Serve(l net.Listener) error {
	s.conns.SetPanicHandler(s.logConnPanic)
	s.conns.SetObserver(observability.NewTCPObserver("imap"))
	return s.conns.Serve(l, s.handle)
}

// logConnPanic records a panic one connection's handler raised. The connection is
// already closed by the time this runs; recording it is what keeps the fault from
// being invisible, because the process no longer dies to announce it.
func (s *Server) logConnPanic(remote string, v any, stack []byte) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.IMAP,
		Name:       "conn.panic",
		RemoteAddr: remote,
		Err:        fmt.Sprintf("%v", v),
		Fields:     logging.Fields{"stack": string(stack)},
	})
}

// Shutdown stops accepting and drains in-flight sessions within ctx's deadline.
func (s *Server) Shutdown(ctx context.Context) error { return s.conns.Shutdown(ctx) }

// recordCloseErr records an unexpected close error, ignoring net.ErrClosed.
func (c *conn) recordCloseErr(level logging.Level, event string, err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		c.event(level, event, logging.Fields{"error": err.Error()})
	}
}

// closeStore closes st if non-nil and records any close error.
func (c *conn) closeStore(event string, st *objectstore.Store) {
	if st == nil {
		return
	}
	c.recordCloseErr(logging.LevelError, event, st.Close())
}

func (s *Server) handle(nc net.Conn) {
	if s.rejectIfIPBlocked(nc) {
		return
	}
	c := &conn{srv: s, bw: bufio.NewWriter(nc), state: stateNotAuth, nc: nc}
	c.resetReader(nc)
	if _, ok := nc.(*tls.Conn); ok {
		c.isTLS = true
	}
	defer func() { c.recordCloseErr(logging.LevelWarn, "conn.close.fail", c.nc.Close()) }() // closes the upgraded conn after a STARTTLS swap
	defer func() {
		c.closeStore("mailbox.close.fail", c.st)
		c.closeStore("publicfolder.close.fail", c.pubStore)
		c.closeStore("archive.close.fail", c.archStore)
		c.closeSharedStores()
	}()

	c.event(logging.LevelInfo, "conn.accept", logging.Fields{"tls": c.isTLS})
	c.untagged("OK [CAPABILITY %s] hermEX IMAP4rev1 ready", c.caps())
	c.flush()
	c.serveLoop()
}

func (c *conn) serveLoop() {
	for c.state != stateLogout {
		if c.notify != nil && c.rd.br.Buffered() == 0 {
			if !c.waitForCommandOrNotify() {
				return
			}
		}
		toks, err := c.rd.readCommand()
		if handled := c.handleReadError(err); handled {
			if c.werr != nil {
				return
			}
			continue
		}
		if err != nil {
			c.refuseMalformed(err)
			return // connection closed, unreadable, or out of step with the client
		}
		c.dispatch(toks)
		if c.werr != nil {
			return // a response failed to reach the client; the connection is gone
		}
	}
}

func (c *conn) handleReadError(err error) bool {
	if errors.Is(err, errLineTooLong) {
		c.event(logging.LevelWarn, "command.too-long", logging.Fields{"limit": c.rd.lineLimit()})
		c.untagged("BAD Command line too long")
		c.flush()
		return true
	}
	if tooBig, ok := errors.AsType[syncLiteralTooBigError](err); ok {
		c.event(logging.LevelWarn, "command.appendlimit", logging.Fields{"limit": c.srv.EffectiveLiteralLimit()})
		c.no(tooBig.tag, "[TOOBIG] Message exceeds APPENDLIMIT")
		return true
	}
	if tooBig, ok := errors.AsType[nonSyncLiteralTooBigError](err); ok {
		c.event(logging.LevelWarn, "command.literal.too-big", logging.Fields{"limit": maxNonSyncLiteral})
		c.bad(tooBig.tag, "[TOOBIG] Non-synchronizing literal exceeds 4096 bytes")
		return true
	}
	return false
}

// conn is one IMAP client connection.
type conn struct {
	srv                  *Server
	nc                   net.Conn // underlying connection, swapped for the TLS conn on STARTTLS
	rd                   *commandReader
	bw                   *bufio.Writer
	werr                 error // first response-write error; a set value ends the session
	state                connState
	user                 string
	st                   *objectstore.Store
	pubStore             *objectstore.Store // caller's own-domain public store, opened lazily; nil until first public access
	archStore            *objectstore.Store // caller's Online Archive store, opened lazily; nil until first archive access
	archQuotaKB          int64
	sel                  *selectedMailbox
	selPublic            bool // the current selection lives in pubStore, not st
	selArchive           bool // the current selection lives in archStore, not st
	selRemotePub         bool // the current selection lives on a remote domain public-folder pod
	selPubRights         uint32
	remotePubNode        int
	remotePubDom         string
	readOnly             bool
	isTLS                bool
	compressed           bool          // COMPRESS DEFLATE is active on the link
	fw                   *flate.Writer // DEFLATE writer wrapping nc when compressed; nil otherwise
	condstore            bool          // CONDSTORE/QRESYNC enabled: FETCH/STORE carry MODSEQ
	qresync              bool          // QRESYNC enabled: EXPUNGE is reported as VANISHED
	uidOnly              bool          // RFC 9586 UIDONLY enabled: UIDFETCH/VANISHED only, no seqnums
	utf8Accept           bool          // RFC 6855 UTF8=ACCEPT (or rev2) enabled
	imap4rev2            bool          // RFC 9051 IMAP4rev2 enabled
	metadataEnabled      bool          // RFC 5464 ENABLE METADATA unsolicited updates
	lang                 string        // RFC 5255 active language ("i-default", "EN", "TR")
	comparator           string        // RFC 5255 active comparator ("i;unicode-casemap", etc.)
	inIMAPSieve          bool          // re-entrancy guard preventing RFC 6785 loops
	savedSearch          []uint32      // RFC 5182 SEARCHRES saved sequence numbers or UIDs
	savedSearchValid     bool
	notify               *notifyState // RFC 5465 NOTIFY subscription state; nil disables multi-mailbox push
	sharedStores         map[string]*objectstore.Store
	selShared            bool
	selSharedOwner       string
	selSharedStore       *objectstore.Store
	selSharedHidePrivate bool

	// qr* hold a pending SELECT (QRESYNC ...) request, consumed by emitSelected to
	// emit VANISHED (EARLIER) and the changed-message FETCH before the tagged OK.
	qrActive      bool
	qrUIDValidity uint32
	qrModSeq      uint64
}

// caps returns the CAPABILITY list for this connection's current state. STARTTLS
// is advertised only when the server has a TLS config and the link is not
// already encrypted (RFC 3501 §6.2.1).
func (c *conn) caps() string {
	caps := capabilities
	if c.srv != nil && c.srv.literalPlus.Load() {
		caps += " LITERAL+"
	} else {
		caps += " LITERAL-"
	}
	if directory.OAuthAvailable(c.srv.Auth) {
		caps = strings.Replace(caps, "AUTH=PLAIN AUTH=LOGIN", "AUTH=PLAIN AUTH=LOGIN AUTH=OAUTHBEARER AUTH=XOAUTH2", 1)
	}
	if c.loginNeedsTLS() {
		// RFC 3501 §6.2.3 & RFC 7628 §3: no credentials before TLS is active.
		caps = strings.Replace(caps, " AUTH=PLAIN AUTH=LOGIN AUTH=OAUTHBEARER AUTH=XOAUTH2", "", 1)
		caps = strings.Replace(caps, " AUTH=PLAIN AUTH=LOGIN", "", 1)
		caps += " STARTTLS LOGINDISABLED"
	}
	// COMPRESS=DEFLATE is advertised only until it is turned on (RFC 4978).
	if !c.compressed {
		caps += " COMPRESS=DEFLATE"
	}
	caps += fmt.Sprintf(" APPENDLIMIT=%d IMAPSIEVE=sieve://%s", c.srv.EffectiveLiteralLimit(), c.srv.sieveAuthority())
	if ml := c.srv.EffectiveMessageLimit(); ml > 0 {
		caps += fmt.Sprintf(" MESSAGELIMIT=%d", ml)
	}
	if c.xapplePushEnabled() {
		caps += " XAPPLEPUSHSERVICE"
	}
	return caps
}

func (s *Server) sieveAuthority() string {
	host := strings.TrimSpace(s.Hostname)
	if host == "" {
		host = "localhost"
	}
	return host + ":4190"
}

// cmdID handles ID (RFC 2971): the server identifies itself. Any client parameter
// list is accepted and ignored (it was already lexed off the wire); ID is valid in
// every state.
func (c *conn) cmdID(tag string) {
	c.untagged(`ID ("name" "hermEX")`)
	c.ok(tag, "ID completed")
}

// cmdCompress handles COMPRESS DEFLATE (RFC 4978): after a tagged OK (sent
// uncompressed), both directions of the link are wrapped in raw DEFLATE. The
// reader wraps the existing buffered reader so bytes already read past the
// command survive; the writer compresses into the current connection (the TLS
// conn after STARTTLS, so compression never bypasses encryption).
func (c *conn) cmdCompress(tag string, args []token) {
	if len(args) < 1 || !args[0].isAtom("DEFLATE") {
		c.bad(tag, "unsupported compression mechanism")
		return
	}
	if c.compressed {
		c.no(tag, "[COMPRESSIONACTIVE] compression already active")
		return
	}
	c.ok(tag, "DEFLATE active")
	c.flush() // the OK must reach the client before the stream turns compressed

	fw, err := flate.NewWriter(c.nc, flate.DefaultCompression)
	if err != nil {
		c.state = stateLogout // unreachable for a valid level; fail the session loudly
		return
	}
	c.fw = fw
	c.bw = bufio.NewWriter(fw)
	c.resetReader(flate.NewReader(c.rd.br))
	c.compressed = true
}

// refuseMalformed tells the client why the session ends when its command could
// not be read: a literal past the cap, a bad literal header, a CR without LF. The
// stream is no longer at a command boundary (a non-synchronizing literal's bytes
// may follow), so the server closes it, with the untagged BYE RFC 3501 7.1.5
// allows rather than in silence. An I/O error has no client left to tell.
func (c *conn) refuseMalformed(err error) {
	if !errors.Is(err, errProtocol) {
		return
	}
	if errors.Is(err, errLiteralTooBig) {
		c.event(logging.LevelWarn, "command.literal.too-big", logging.Fields{"reason": err.Error()})
		c.untagged("BYE [TOOBIG] Literal exceeds APPENDLIMIT")
		c.flush()
		return
	}
	c.event(logging.LevelWarn, "command.malformed", logging.Fields{"reason": err.Error()})
	c.untagged("BYE Malformed command")
	c.flush()
}

// resetReader builds the command reader over src, the connection's current
// inbound stream, carrying the server's live literal and line caps. STARTTLS and
// COMPRESS replace the stream mid-session, and a reader built without the caps
// would fall back to the built-in defaults and ignore the operator's settings.
func (c *conn) resetReader(src io.Reader) {
	c.rd = &commandReader{
		br: bufio.NewReader(src), bw: c.bw,
		maxLiteral: &c.srv.maxLiteral, maxLine: &c.srv.maxCommandLine,
		literalPlus: &c.srv.literalPlus,
		authed:      func() bool { return c.state != stateNotAuth },
	}
}

// uidOnlyForbidden lists commands that accept message sequence numbers and are
// prohibited under RFC 9586 sections 3.2 and 3.8 once ENABLE UIDONLY succeeds.
var uidOnlyForbidden = map[string]bool{
	"FETCH":   true,
	"STORE":   true,
	"SEARCH":  true,
	"SORT":    true,
	"THREAD":  true,
	"COPY":    true,
	"MOVE":    true,
	"REPLACE": true,
	"CONVERT": true,
}

// dispatch routes one lexed command to its handler.
func (c *conn) dispatch(toks []token) {
	if len(toks) == 0 {
		return // empty line; ignore
	}
	tag, ok := toks[0].str()
	if !ok {
		c.bad("*", "missing tag")
		return
	}
	if len(toks) < 2 {
		c.bad(tag, "missing command")
		return
	}
	name, ok := toks[1].str()
	if !ok {
		c.bad(tag, "invalid command")
		return
	}
	upper := strings.ToUpper(name)
	c.event(logging.LevelDebug, "command", logging.Fields{"cmd": upper})
	if c.uidOnly && uidOnlyForbidden[upper] {
		c.bad(tag, "[UIDREQUIRED] Message numbers are not allowed once UIDONLY is enabled")
		return
	}
	handler, ok := imapCommands[upper]
	if !ok {
		c.bad(tag, "unknown or unimplemented command")
		return
	}
	handler(c, tag, toks[2:])
}

// imapCommands is the single routing source from a command name to its handler.
// A name absent here is a command this server does not implement. The commands
// that come in pairs (SELECT/EXAMINE, LIST/LSUB, SUBSCRIBE/UNSUBSCRIBE) share one
// handler and differ only in the flag the table passes it.
var imapCommands = map[string]func(c *conn, tag string, args []token){
	"CAPABILITY":        func(c *conn, tag string, _ []token) { c.cmdCapability(tag) },
	"ID":                func(c *conn, tag string, _ []token) { c.cmdID(tag) },
	"COMPRESS":          (*conn).cmdCompress,
	"ENABLE":            (*conn).cmdEnable,
	"STARTTLS":          func(c *conn, tag string, _ []token) { c.cmdStartTLS(tag) },
	"NOOP":              func(c *conn, tag string, _ []token) { c.cmdNoop(tag) },
	"IDLE":              func(c *conn, tag string, _ []token) { c.cmdIdle(tag) },
	"LOGOUT":            func(c *conn, tag string, _ []token) { c.cmdLogout(tag) },
	"LOGIN":             (*conn).cmdLogin,
	"AUTHENTICATE":      (*conn).cmdAuthenticate,
	"SELECT":            func(c *conn, tag string, args []token) { c.cmdSelect(tag, args, false) },
	"EXAMINE":           func(c *conn, tag string, args []token) { c.cmdSelect(tag, args, true) },
	"LIST":              func(c *conn, tag string, args []token) { c.cmdList(tag, args, false) },
	"LSUB":              func(c *conn, tag string, args []token) { c.cmdList(tag, args, true) },
	"NAMESPACE":         func(c *conn, tag string, _ []token) { c.cmdNamespace(tag) },
	"STATUS":            (*conn).cmdStatus,
	"MYRIGHTS":          (*conn).cmdMyRights,
	"GETACL":            (*conn).cmdGetACL,
	"SETACL":            (*conn).cmdSetACL,
	"DELETEACL":         (*conn).cmdDeleteACL,
	"LISTRIGHTS":        (*conn).cmdListRights,
	"GETQUOTA":          (*conn).cmdGetQuota,
	"GETQUOTAROOT":      (*conn).cmdGetQuotaRoot,
	"SETQUOTA":          func(c *conn, tag string, _ []token) { c.cmdSetQuota(tag) },
	"GETMETADATA":       (*conn).cmdGetMetadata,
	"SETMETADATA":       (*conn).cmdSetMetadata,
	"CREATE":            (*conn).cmdCreate,
	"DELETE":            (*conn).cmdDelete,
	"RENAME":            (*conn).cmdRename,
	"SUBSCRIBE":         func(c *conn, tag string, args []token) { c.cmdSubscribe(tag, args, true) },
	"UNSUBSCRIBE":       func(c *conn, tag string, args []token) { c.cmdSubscribe(tag, args, false) },
	"CHECK":             func(c *conn, tag string, _ []token) { c.cmdCheck(tag) },
	"FETCH":             func(c *conn, tag string, args []token) { c.cmdFetch(tag, args, false) },
	"STORE":             func(c *conn, tag string, args []token) { c.cmdStore(tag, args, false) },
	"SEARCH":            func(c *conn, tag string, args []token) { c.cmdSearch(tag, args, false) },
	"ESEARCH":           (*conn).cmdESearch,
	"SORT":              func(c *conn, tag string, args []token) { c.cmdSort(tag, args, false) },
	"THREAD":            func(c *conn, tag string, args []token) { c.cmdThread(tag, args, false) },
	"COPY":              func(c *conn, tag string, args []token) { c.cmdCopy(tag, args, false) },
	"MOVE":              func(c *conn, tag string, args []token) { c.cmdMove(tag, args, false) },
	"REPLACE":           func(c *conn, tag string, args []token) { c.cmdReplace(tag, args, false) },
	"APPEND":            (*conn).cmdAppend,
	"EXPUNGE":           func(c *conn, tag string, _ []token) { c.cmdExpunge(tag) },
	"CLOSE":             func(c *conn, tag string, _ []token) { c.cmdClose(tag) },
	"UNSELECT":          func(c *conn, tag string, _ []token) { c.cmdUnselect(tag) },
	"NOTIFY":            (*conn).cmdNotify,
	"XAPPLEPUSHSERVICE": (*conn).cmdXApplePushService,
	"LANGUAGE":          (*conn).cmdLanguage,
	"COMPARATOR":        (*conn).cmdComparator,
	"CONVERSIONS":       (*conn).cmdConversions,
	"CONVERT":           func(c *conn, tag string, args []token) { c.cmdConvert(tag, args, false) },
	"UID":               (*conn).cmdUID,
}

// cmdCapability answers CAPABILITY with the capabilities this connection offers
// in its current state.
func (c *conn) cmdCapability(tag string) {
	c.untagged("CAPABILITY %s", c.caps())
	c.ok(tag, "CAPABILITY completed")
}

// cmdNoop answers NOOP, which is also the client's cue to receive any pending
// mailbox updates.
func (c *conn) cmdNoop(tag string) {
	c.pollOrNotify()
	c.ok(tag, "NOOP completed")
}

// cmdLogout answers LOGOUT and moves the connection to its final state.
func (c *conn) cmdLogout(tag string) {
	c.untagged("BYE hermEX IMAP logging out")
	c.state = stateLogout
	c.ok(tag, "LOGOUT completed")
}

// cmdCheck answers CHECK, which for this server is a NOOP that requires a
// selected mailbox.
func (c *conn) cmdCheck(tag string) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	c.pollOrNotify()
	c.ok(tag, "CHECK completed")
}

func (c *conn) pollOrNotify() {
	if c.notify != nil {
		c.pollNotify(true)
		return
	}
	c.poll()
}

// --- authentication ---

// loginNeedsTLS reports whether a password must wait for STARTTLS: the server
// can encrypt the link and this one is not encrypted yet.
func (c *conn) loginNeedsTLS() bool {
	return c.srv.TLSConfig != nil && !c.isTLS
}

// refusePlaintextLogin refuses a password command on a link STARTTLS could still
// protect, before any credential is read, the way the SMTP submission port does.
func (c *conn) refusePlaintextLogin(tag string) bool {
	if !c.loginNeedsTLS() {
		return false
	}
	c.no(tag, "[PRIVACYREQUIRED] run STARTTLS before logging in")
	return true
}

func (c *conn) cmdLogin(tag string, args []token) {
	if c.state != stateNotAuth {
		c.no(tag, "already authenticated")
		return
	}
	if c.refusePlaintextLogin(tag) {
		return
	}
	if len(args) < 2 {
		c.bad(tag, "LOGIN requires a username and password")
		return
	}
	user, ok1 := args[0].str()
	pass, ok2 := args[1].str()
	if !ok1 || !ok2 {
		c.bad(tag, "LOGIN requires a username and password")
		return
	}
	c.finishAuth(tag, user, pass)
}

func (c *conn) cmdAuthenticate(tag string, args []token) {
	if c.state != stateNotAuth {
		c.no(tag, "already authenticated")
		return
	}
	if c.refusePlaintextLogin(tag) {
		return
	}
	mech, ok := arg0(args)
	if !ok {
		c.bad(tag, "AUTHENTICATE requires a mechanism")
		return
	}
	switch strings.ToUpper(mech) {
	case "PLAIN":
		c.authPlain(tag, args)
	case "LOGIN":
		c.authLogin(tag, args)
	case "OAUTHBEARER":
		c.authOAuth(tag, args, false)
	case "XOAUTH2":
		c.authOAuth(tag, args, true)
	case cluster.ProxySASLMech:
		c.authProxy(tag, args)
	default:
		c.no(tag, "unsupported authentication mechanism")
	}
}

// authPlain handles AUTHENTICATE PLAIN (RFC 4616): a base64 authzid NUL authcid
// NUL passwd token, supplied inline as a SASL-IR or after a "+ " continuation.
func (c *conn) authPlain(tag string, args []token) {
	var resp string
	if len(args) >= 2 {
		r, ok := args[1].str() // initial response (SASL-IR)
		if !ok {
			c.bad(tag, "invalid SASL response")
			return
		}
		resp = r
	} else {
		r, ok := c.saslChallenge("")
		if !ok {
			c.bad(tag, "authentication cancelled")
			return
		}
		resp = r
	}
	user, pass, ok := decodeSASLPlain(resp)
	if !ok {
		c.bad(tag, "invalid SASL response")
		return
	}
	c.finishAuth(tag, user, pass)
}

// authLogin handles AUTHENTICATE LOGIN: the server prompts (base64) for the
// username then the password; the username may arrive inline as the SASL-IR.
func (c *conn) authLogin(tag string, args []token) {
	var u string
	if len(args) >= 2 {
		r, ok := args[1].str()
		if !ok {
			c.bad(tag, "invalid base64")
			return
		}
		u = r
	} else {
		r, ok := c.saslChallenge("VXNlcm5hbWU6") // base64("Username:")
		if !ok {
			c.bad(tag, "authentication cancelled")
			return
		}
		u = r
	}
	userBytes, err := base64.StdEncoding.DecodeString(u)
	if err != nil {
		c.bad(tag, "invalid base64")
		return
	}
	p, ok := c.saslChallenge("UGFzc3dvcmQ6") // base64("Password:")
	if !ok {
		c.bad(tag, "authentication cancelled")
		return
	}
	passBytes, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		c.bad(tag, "invalid base64")
		return
	}
	c.finishAuth(tag, string(userBytes), string(passBytes))
}

// saslChallenge sends a "+ <challenge>" continuation and reads the client's base64
// response line. A lone "*" cancels the exchange (ok=false).
func (c *conn) saslChallenge(challenge string) (string, bool) {
	c.wf("+ %s\r\n", challenge)
	c.flush()
	line, err := c.rd.readLine()
	if err != nil || line == "*" {
		return "", false
	}
	return line, true
}

// decodeSASLPlain decodes a SASL PLAIN response: base64 of
// authzid NUL authcid NUL passwd. The authcid (login name) and passwd are
// returned; an absent authzid is allowed.
func decodeSASLPlain(b64 string) (user, pass string, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", "", false
	}
	return sasl.ParsePlain(string(raw))
}

// finishAuth validates credentials and, on success, opens the user's store and
// enters the authenticated state.
func (s *Server) rejectIfIPBlocked(nc net.Conn) bool {
	if _, blocked := ipdefense.CheckBlocked("imap", remoteHost(nc)); !blocked {
		return false
	}
	s.writeBlockedAndClose(nc)
	return true
}

func (s *Server) writeBlockedAndClose(nc net.Conn) {
	if err := nc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		s.logRefusalFailed(remoteHost(nc), err)
	}
	if _, err := nc.Write([]byte("* BYE hermEX: access temporarily blocked\r\n")); err != nil {
		s.logRefusalFailed(remoteHost(nc), err)
	}
	if err := nc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.logRefusalFailed(remoteHost(nc), err)
	}
}

func (c *conn) finishAuth(tag, user, pass string) {
	// Throttle online guessing: a client that has piled up failed logins, or an
	// account that has, is refused before the password is even checked, until the
	// lockout elapses. Both axes count, so neither one host guessing at many
	// accounts nor many hosts guessing at one account slips through.
	host := remoteHost(c.nc)
	if c.srv.Limiter != nil && !c.srv.Limiter.Allowed(host, user) {
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.throttled", User: user, RemoteAddr: host})
		c.no(tag, "[AUTHENTICATIONFAILED] too many failed attempts, try again later")
		return
	}
	path, ok := directory.AuthenticateClientContext(c.srv.Auth, user, pass, "imap", host)
	if !ok {
		directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: user, Protocol: "imap", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: host})
		if c.srv.Limiter != nil {
			c.srv.Limiter.Fail(host, user)
		} else {
			ipdefense.RecordFailure(directory.IPDefenseKindAuthFail, "imap", host, user)
		}
		ipdefense.Tarpit("imap", directory.IPDefenseKindAuthFail, host)
		// Log the attempted login (an identifier, useful for spotting brute force);
		// never the password.
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.fail", User: user, RemoteAddr: host})
		c.no(tag, "[AUTHENTICATIONFAILED] invalid credentials")
		return
	}
	directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: user, Protocol: "imap", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: host})
	if c.srv.Limiter != nil {
		c.srv.Limiter.Succeed(host, user)
	}
	if privs, ok := c.srv.Auth.Privileges(user); !ok || !privs.POP3IMAP {
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.denied", User: user, RemoteAddr: remoteHost(c.nc), Fields: logging.Fields{"service": "pop3imap"}})
		c.no(tag, "[AUTHORIZATIONFAILED] IMAP access is disabled for this account")
		return
	}
	c.routeOrOpenMailbox(tag, user, path)
}

func (c *conn) routeOrOpenMailbox(tag, user, path string) {
	if c.rejectIfMoving(tag, user) {
		return
	}
	if proxied, err := c.maybeProxyIMAP(tag, user); proxied {
		if err != nil {
			c.event(logging.LevelWarn, "proxy.fail", logging.Fields{"error": err.Error()})
			c.no(tag, "[UNAVAILABLE] mailbox server temporarily unavailable")
		}
		return
	}
	c.openLocalMailboxAndCompleteAuth(tag, user, path, "auth.ok", nil)
}

func (c *conn) openLocalMailboxAndCompleteAuth(tag, user, path, eventName string, fields logging.Fields) {
	// The account's mailbox is made when the account is created; a missing one is
	// an error to report, never one to replace with an empty mailbox.
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.IMAP, Name: "auth.fail", User: user, RemoteAddr: remoteHost(c.nc), Err: err.Error()})
		c.no(tag, "mailbox unavailable")
		return
	}
	c.st = st
	c.user = user
	c.state = stateAuth
	c.event(logging.LevelInfo, eventName, fields)
	c.ok(tag, "[CAPABILITY "+c.caps()+"] LOGIN completed")
}

// cmdStartTLS upgrades the connection to TLS in place (RFC 3501 §6.2.1). It is
// valid only before login and only once. Before replying it verifies the
// command reader holds no buffered data: any bytes pipelined behind STARTTLS
// would be plaintext smuggled across the TLS boundary (the CVE-2011-0411
// plaintext-injection class), so their presence tears the connection down. The
// TLS handshake runs over the raw connection and a fresh reader/writer is built
// over the TLS conn, so no pre-TLS buffered byte can survive into the secure
// session.
func (c *conn) cmdStartTLS(tag string) {
	if c.srv.TLSConfig == nil {
		c.no(tag, "STARTTLS not available")
		return
	}
	if c.isTLS {
		c.bad(tag, "TLS already active")
		return
	}
	if c.state != stateNotAuth {
		c.bad(tag, "STARTTLS only allowed before login")
		return
	}
	if c.rd.br.Buffered() > 0 {
		// Pipelined plaintext behind STARTTLS (injection attempt): end the
		// session without replying so the smuggled command never runs. Setting
		// stateLogout breaks the dispatch loop, a bare return here would only
		// leave cmdStartTLS and let handle read the injected command next.
		c.event(logging.LevelWarn, "starttls.injection", nil)
		c.state = stateLogout
		return
	}
	c.ok(tag, "Begin TLS negotiation now")

	tc := tls.Server(c.nc, c.srv.TLSConfig)
	if err := tc.Handshake(); err != nil {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction: "client", Protocol: "imap", Outcome: "failure",
		})
		c.state = stateLogout // handshake failed; end the session
		return
	}
	cs := tc.ConnectionState()
	observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
		Direction:  "client",
		Protocol:   "imap",
		TLSVersion: observability.FormatTLSVersion(cs.Version),
		TLSCurve:   observability.FormatTLSCurve(cs.CurveID),
		Outcome:    "success",
	})
	c.nc = tc
	c.bw = bufio.NewWriter(tc)
	c.resetReader(tc)
	c.isTLS = true
	c.event(logging.LevelInfo, "starttls", nil)
}

// --- mailbox selection ---

func (c *conn) resetSelection() {
	c.sel = nil
	c.selPublic = false
	c.selArchive = false
	c.selRemotePub = false
	c.selShared = false
	c.selSharedOwner = ""
	c.selSharedStore = nil
	c.selSharedHidePrivate = false
	c.selPubRights = 0
	c.savedSearch = nil
	c.savedSearchValid = false
	c.syncNotifySelected()
}

func (c *conn) emitClosedIfRev2() {
	if c.state == stateSelected && c.imap4rev2 {
		c.untagged("OK [CLOSED] Previous mailbox closed")
	}
}

func (c *conn) cmdSelect(tag string, args []token, examine bool) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	name, ok := c.parseSelectTarget(tag, args)
	if !ok {
		return
	}
	if c.dispatchSelectSpecial(tag, name, examine) {
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.failSelect(tag, "cannot read mailbox list")
		return
	}
	node, found := tree.resolve(name)
	if !found {
		c.failSelect(tag, "no such mailbox")
		return
	}
	sel, err := loadMailbox(c.st, node.info.ID, node.path)
	if err != nil {
		c.failSelect(tag, "cannot open mailbox")
		return
	}
	c.emitClosedIfRev2()
	c.resetSelection()
	c.sel = sel
	c.state = stateSelected
	c.readOnly = examine
	c.emitSelected(tag, sel, examine)
}

func (c *conn) parseSelectTarget(tag string, args []token) (string, bool) {
	rawName, ok := arg0(args)
	if !ok {
		c.bad(tag, "SELECT requires a mailbox name")
		return "", false
	}
	name, decOK := c.decodeMailboxName(rawName)
	if !decOK {
		c.failSelect(tag, "invalid mailbox name")
		return "", false
	}
	if selectEnablesCondstore(args) {
		c.condstore = true
	}
	if uv, ms, hasSeqMatch, ok := parseQResyncWithSeqMatch(args); ok {
		if c.uidOnly && hasSeqMatch {
			c.bad(tag, "[UIDREQUIRED] QRESYNC sequence match data is not allowed once UIDONLY is enabled")
			return "", false
		}
		c.qresync = true
		c.qrActive, c.qrUIDValidity, c.qrModSeq = true, uv, ms
	}
	return name, true
}

func (c *conn) dispatchSelectSpecial(tag, name string, examine bool) bool {
	if sub, isPub := isPublicName(name); isPub {
		c.selectPublic(tag, name, sub, examine)
		return true
	}
	if sub, isArch := isArchiveName(name); isArch {
		c.selectArchive(tag, name, sub, examine)
		return true
	}
	if owner, sub, isOther := parseOtherUsersName(name); isOther {
		c.selectOtherUser(tag, name, owner, sub, examine)
		return true
	}
	return false
}

// --- listing ---

func (c *conn) cmdList(tag string, args []token, lsub bool) {
	c.handleListCommand(tag, args, lsub)
}

// specialUse returns the RFC 6154 SPECIAL-USE attribute for a well-known folder,
// or "" for an ordinary one, delegated to objectstore.FolderSpecialUse so IMAP,
// Sieve, and JMAP share the exact same mapping including \Archive.
func specialUse(folderID int64) string {
	return objectstore.FolderSpecialUse(folderID)
}

// --- status ---

func (c *conn) dispatchStatusSpecial(tag, name string, items []string) bool {
	if sub, isPub := isPublicName(name); isPub {
		c.statusPublic(tag, name, sub, items)
		return true
	}
	if sub, isArch := isArchiveName(name); isArch {
		c.statusArchive(tag, name, sub, items)
		return true
	}
	if owner, sub, isOther := parseOtherUsersName(name); isOther {
		c.statusOtherUser(tag, name, owner, sub, items)
		return true
	}
	return false
}

func (c *conn) cmdStatus(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	name, items, ok := c.parseStatusArgs(tag, args)
	if !ok {
		return
	}
	if c.dispatchStatusSpecial(tag, name, items) {
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	node, found := tree.resolve(name)
	if !found {
		c.no(tag, "no such mailbox")
		return
	}
	c.emitLocalStatus(tag, node, items)
}

func (c *conn) parseStatusArgs(tag string, args []token) (string, []string, bool) {
	rawName, ok := arg0(args)
	if !ok || len(args) < 2 || args[1].kind != tLParen {
		c.bad(tag, "STATUS requires a mailbox and item list")
		return "", nil, false
	}
	name, decOK := c.decodeMailboxName(rawName)
	if !decOK {
		c.no(tag, "invalid mailbox name")
		return "", nil, false
	}
	return name, parenAtoms(args[1:]), true
}

func (c *conn) emitLocalStatus(tag string, node *folderNode, items []string) {
	msgs, err := c.st.ListMessages(node.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	meta, err := c.readStatusMeta(c.st, node.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	d := statusData{
		msgs: msgs, uidValidity: meta.uidValidity, uidNext: meta.uidNext,
		highModSeq: meta.highModSeq, mailboxID: storeMailboxID(c.st, node.info.ID),
		appendLimit: c.srv.EffectiveLiteralLimit(),
	}
	c.untagged("STATUS %s (%s)", c.wireMailbox(node.path), statusParts(items, d))
	c.ok(tag, "STATUS completed")
}

type statusData struct {
	msgs        []objectstore.MessageInfo
	uidValidity uint32
	uidNext     uint32
	highModSeq  uint64
	mailboxID   string
	appendLimit int64
}

func statusCounts(msgs []objectstore.MessageInfo) (unseen, deleted int, totalSize int64) {
	for i := range msgs {
		totalSize += msgs[i].Size
		if msgs[i].Flags&objectstore.FlagSeen == 0 {
			unseen++
		}
		if msgs[i].Flags&objectstore.FlagDeleted != 0 {
			deleted++
		}
	}
	return unseen, deleted, totalSize
}

var statusItemHandlers = map[string]func(statusData, int, int, int64) string{
	"MESSAGES":      func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("MESSAGES %d", len(d.msgs)) },
	"RECENT":        func(_ statusData, _ int, _ int, _ int64) string { return "RECENT 0" },
	"UIDNEXT":       func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("UIDNEXT %d", d.uidNext) },
	"UIDVALIDITY":   func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("UIDVALIDITY %d", d.uidValidity) },
	"UNSEEN":        func(_ statusData, unseen int, _ int, _ int64) string { return fmt.Sprintf("UNSEEN %d", unseen) },
	"HIGHESTMODSEQ": func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("HIGHESTMODSEQ %d", d.highModSeq) },
	"SIZE":          func(_ statusData, _ int, _ int, size int64) string { return fmt.Sprintf("SIZE %d", size) },
	"DELETED":       func(_ statusData, _ int, del int, _ int64) string { return fmt.Sprintf("DELETED %d", del) },
	"MAILBOXID":     func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("MAILBOXID (%s)", d.mailboxID) },
	"APPENDLIMIT":   func(d statusData, _ int, _ int, _ int64) string { return fmt.Sprintf("APPENDLIMIT %d", d.appendLimit) },
}

func isValidStatusItem(name string) bool {
	_, ok := statusItemHandlers[strings.ToUpper(name)]
	return ok
}

// statusParts builds the parenthesized STATUS item list for the requested items.
func statusParts(items []string, d statusData) string {
	unseen, deleted, totalSize := statusCounts(d.msgs)
	var parts []string
	for _, it := range items {
		fn, ok := statusItemHandlers[strings.ToUpper(it)]
		if ok {
			parts = append(parts, fn(d, unseen, deleted, totalSize))
		}
	}
	return strings.Join(parts, " ")
}

// --- folder management ---

func (c *conn) dispatchCreateSpecial(tag, name string) bool {
	if sub, isPub := isPublicName(name); isPub {
		c.cmdCreatePublic(tag, sub)
		return true
	}
	if sub, isArch := isArchiveName(name); isArch {
		c.cmdCreateArchive(tag, sub)
		return true
	}
	if owner, sub, isOther := parseOtherUsersName(name); isOther {
		c.cmdCreateOtherUser(tag, owner, sub)
		return true
	}
	return false
}

func (c *conn) cmdCreate(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	name, ok := c.parseCreateName(tag, args)
	if !ok {
		return
	}
	if c.dispatchCreateSpecial(tag, name) {
		return
	}
	if strings.EqualFold(name, inboxName) {
		c.no(tag, "INBOX already exists")
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	if tree.has(name) {
		c.no(tag, "mailbox already exists")
		return
	}
	fid, err := c.createMailboxInStore(c.st, tree, name)
	if err != nil {
		c.no(tag, "cannot create mailbox")
		return
	}
	c.syncNotifyAfterSelfMutation()
	c.ok(tag, fmt.Sprintf("[MAILBOXID (%s)] CREATE completed", storeMailboxID(c.st, fid)))
}

func (c *conn) parseCreateName(tag string, args []token) (string, bool) {
	rawName, ok := arg0(args)
	if !ok || rawName == "" {
		c.bad(tag, "CREATE requires a mailbox name")
		return "", false
	}
	name, decOK := c.decodeMailboxName(rawName)
	if !decOK || name == "" {
		c.no(tag, "mailbox name contains an illegal character")
		return "", false
	}
	return strings.TrimSuffix(name, hierarchySep), true
}

func (c *conn) createMailboxInStore(st *objectstore.Store, tree *folderTree, path string) (int64, error) {
	id, err := c.createPathInStore(st, tree, path)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, fmt.Errorf("imap: created folder has zero id")
	}
	return id, nil
}

func (c *conn) createPathInStore(st *objectstore.Store, tree *folderTree, path string) (int64, error) {
	parts := strings.Split(path, hierarchySep)
	var parent *int64
	prefix := ""
	for i, part := range parts {
		if i == 0 {
			prefix = part
		} else {
			prefix += hierarchySep + part
		}
		if n, ok := tree.resolve(prefix); ok {
			id := n.info.ID
			parent = &id
			continue
		}
		id, err := st.CreateFolder(parent, part)
		if err != nil {
			return 0, err
		}
		if tree, err = loadFolderTree(st); err != nil {
			return 0, err
		}
		parent = &id
	}
	if parent == nil {
		return 0, fmt.Errorf("imap: empty mailbox path")
	}
	return *parent, nil
}

func (c *conn) cmdDelete(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	rawName, ok := arg0(args)
	if !ok {
		c.bad(tag, "DELETE requires a mailbox name")
		return
	}
	name, decOK := c.decodeMailboxName(rawName)
	if !decOK {
		c.no(tag, "invalid mailbox name")
		return
	}
	if c.dispatchDeleteSpecial(tag, name) {
		return
	}
	if strings.EqualFold(name, inboxName) {
		c.no(tag, "cannot delete INBOX")
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	node, found := tree.resolve(name)
	if !found {
		c.no(tag, "no such mailbox")
		return
	}
	if err := c.st.DeleteFolder(node.info.ID); err != nil {
		c.no(tag, "cannot delete mailbox")
		return
	}
	c.syncNotifyAfterSelfMutation()
	c.ok(tag, "DELETE completed")
}

func (c *conn) dispatchDeleteSpecial(tag, name string) bool {
	trimmed := strings.TrimSuffix(name, hierarchySep)
	if sub, isPub := isPublicName(trimmed); isPub {
		c.cmdDeletePublic(tag, sub)
		return true
	}
	if sub, isArch := isArchiveName(trimmed); isArch {
		c.cmdDeleteArchive(tag, sub)
		return true
	}
	if owner, sub, isOther := parseOtherUsersName(trimmed); isOther {
		c.cmdDeleteOtherUser(tag, owner, sub)
		return true
	}
	return false
}

func (c *conn) dispatchRenameSpecial(tag, from, to string) bool {
	tf := strings.TrimSuffix(from, hierarchySep)
	tt := strings.TrimSuffix(to, hierarchySep)
	if _, fromPub := isPublicName(tf); fromPub || isPublicRenameTarget(to) {
		c.cmdRenamePublic(tag, tf, tt)
		return true
	}
	if _, fromArch := isArchiveName(tf); fromArch || isArchiveRenameTarget(to) {
		c.cmdRenameArchive(tag, tf, tt)
		return true
	}
	if _, _, fromOther := parseOtherUsersName(tf); fromOther || isOtherUserRenameTarget(to) {
		c.cmdRenameOtherUser(tag, tf, tt)
		return true
	}
	return false
}

func (c *conn) cmdRename(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	from, to, ok := c.parseRenameTargets(tag, args)
	if !ok {
		return
	}
	if refusal := renameRefusal(from, to); refusal != "" {
		c.no(tag, refusal)
		return
	}
	if c.dispatchRenameSpecial(tag, from, to) {
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	if refusal := c.renameFolderInStore(c.st, tree, from, strings.TrimSuffix(to, hierarchySep)); refusal != "" {
		c.no(tag, refusal)
		return
	}
	c.syncNotifyAfterSelfMutation()
	c.ok(tag, "RENAME completed")
}

func (c *conn) parseRenameTargets(tag string, args []token) (string, string, bool) {
	rawFrom, ok1 := arg0(args)
	rawTo, ok2 := argN(args, 1)
	if !ok1 || !ok2 || rawTo == "" {
		c.bad(tag, "RENAME requires source and destination names")
		return "", "", false
	}
	from, okFrom := c.decodeMailboxName(rawFrom)
	to, okTo := c.decodeMailboxName(rawTo)
	if !okFrom || !okTo || to == "" {
		c.no(tag, "mailbox name contains an illegal character")
		return "", "", false
	}
	return from, to, true
}

func (c *conn) renameFolderInStore(st *objectstore.Store, tree *folderTree, from, to string) string {
	node, found := tree.resolve(from)
	if !found {
		return "no such mailbox"
	}
	if tree.has(to) {
		return "destination already exists"
	}
	parent, leaf, err := c.resolveParentInStore(st, tree, to)
	if err != nil {
		return "cannot create destination parent"
	}
	if err := st.RenameFolder(node.info.ID, parent, leaf); err != nil {
		return "cannot rename mailbox"
	}
	return ""
}

func (c *conn) resolveParentInStore(st *objectstore.Store, tree *folderTree, path string) (parent *int64, leaf string, err error) {
	idx := strings.LastIndex(path, hierarchySep)
	if idx < 0 {
		return nil, path, nil
	}
	parentPath := path[:idx]
	leaf = path[idx+len(hierarchySep):]
	id, err := c.createPathInStore(st, tree, parentPath)
	if err != nil {
		return nil, "", err
	}
	return &id, leaf, nil
}

// renameRefusal reports why a RENAME cannot be attempted, before the mailbox list
// is even read. An empty string means it may proceed.
func renameRefusal(from, to string) string {
	if !mailboxSafe(to) {
		return "mailbox name contains an illegal character"
	}
	if strings.EqualFold(from, inboxName) {
		return "renaming INBOX is not supported"
	}
	return ""
}

func (c *conn) cmdSubscribe(tag string, args []token, subscribe bool) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	rawName, ok := arg0(args)
	if !ok {
		c.bad(tag, "SUBSCRIBE requires a mailbox name")
		return
	}
	name, decOK := c.decodeMailboxName(rawName)
	if !decOK {
		c.no(tag, "invalid mailbox name")
		return
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	node, found := tree.resolve(name)
	if !found {
		c.no(tag, "no such mailbox")
		return
	}
	if err := c.st.SetSubscribed(node.info.ID, subscribe); err != nil {
		c.no(tag, "cannot update subscription")
		return
	}
	c.syncNotifyAfterSelfMutation()
	c.ok(tag, "completed")
}

// --- mailbox polling (untagged updates) ---

// poll re-reads the selected folder and emits untagged EXPUNGE responses for
// vanished messages and an EXISTS response when new messages have arrived. It
// is a no-op outside the selected state.
func (c *conn) poll() {
	if c.state != stateSelected || c.sel == nil {
		return
	}
	fresh, err := c.reloadSelected()
	if err != nil {
		return
	}
	live := make(map[uint32]bool, len(fresh.msgs))
	for i := range fresh.msgs {
		live[fresh.msgs[i].UID] = true
	}
	view := c.emitPolledExpunges(live)
	if len(fresh.msgs) != len(view) {
		c.untagged("%d EXISTS", fresh.maxSeq())
		if !c.imap4rev2 {
			c.untagged("0 RECENT")
		}
	}
	c.sel = fresh
}

func (c *conn) emitPolledExpunges(live map[uint32]bool) []objectstore.MessageInfo {
	// Emit EXPUNGE (or VANISHED under QRESYNC/UIDONLY) for each vanished UID.
	// Sequence numbers are reported against the shrinking view, so removing index i
	// renumbers everything after it.
	view := make([]objectstore.MessageInfo, len(c.sel.msgs))
	copy(view, c.sel.msgs)
	var vanished []uint32
	for i := 0; i < len(view); {
		if live[view[i].UID] {
			i++
			continue
		}
		vanished = append(vanished, view[i].UID)
		if !c.useVanished() {
			c.untagged("%d EXPUNGE", i+1)
		}
		view = append(view[:i], view[i+1:]...)
	}
	if c.useVanished() && len(vanished) > 0 {
		c.untagged("VANISHED %s", esearchSet(vanished))
	}
	return view
}

// cmdIdle implements IMAP IDLE (RFC 2177): it acknowledges with a continuation,
// then pushes untagged mailbox updates (EXISTS/EXPUNGE/RECENT, via poll) to the
// client until the client ends the command with DONE. A push wake surfaces a change
// at once; a fallback cadence covers a missing relay. The client MUST NOT send
// anything but DONE while idling (RFC 2177), so a single goroutine does the one
// blocking read for the terminating line, a raw line read off the same buffered
// reader, which writes nothing, so it cannot race the main loop's untagged writes.
// No SetReadDeadline is used: a deadline firing mid-line would leave the reader in
// an unresumable partial state, and the command loop must keep reading on it after
// IDLE ends.
func (c *conn) cmdIdle(tag string) {
	if c.state == stateNotAuth || (c.notify == nil && (c.state != stateSelected || c.sel == nil)) {
		c.bad(tag, "IDLE requires a selected mailbox")
		return
	}
	// Continuation request: tell the client we are idling (RFC 2177 §3).
	c.wstr("+ idling\r\n")
	c.flush()

	wake, cancelWake := c.registerIdleWake()
	defer cancelWake()
	metaWake, cancelMeta := c.srv.registerServerMetaWake()
	defer cancelMeta()

	c.pollOrNotify()
	c.flush()

	// One goroutine blocks on the terminating line; any line (or a read error/EOF on
	// disconnect) ends the command. endErr is written before done closes, so the
	// main loop reads it only after the close.
	done := make(chan struct{})
	var endErr error
	go func() {
		endErr = c.readIdleEnd()
		close(done)
	}()

	for {
		select {
		case <-done:
			// Flush any pending untagged, then the tagged response. The command loop
			// resumes reading on the same reader.
			c.pollOrNotify()
			c.flush()
			c.endIdle(tag, endErr)
			return
		case <-wake:
			c.pollOrNotify()
			c.flush()
		case <-metaWake:
			c.pollOrNotify()
			c.flush()
		case <-time.After(idlePollCadence):
			c.pollOrNotify()
			c.flush()
		}
	}
}

func (c *conn) registerIdleWake() (<-chan struct{}, func()) {
	if c.srv.waker == nil {
		return nil, func() {}
	}
	if c.notify != nil {
		return notify.RegisterMany(c.srv.waker, c.notifyWatchDirs())
	}
	if c.selRemotePub {
		return nil, func() {}
	}
	return c.srv.waker.Register(c.curStore().Dir())
}

// readIdleEnd reads the line that ends an IDLE. It carries the command-line cap,
// so a client that never sends a line terminator cannot grow the server's memory,
// and it accepts only DONE (RFC 2177 section 3).
func (c *conn) readIdleEnd() error {
	line, err := c.rd.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(line, "DONE") {
		return fmt.Errorf("%w: expected DONE to end IDLE", errProtocol)
	}
	return nil
}

// endIdle answers the IDLE command once its terminating line has been read. A
// line other than DONE, or one past the cap, is answered BAD; the reader stands at
// the next line either way. An I/O error leaves no client to answer, and the
// command loop sees the same error on its next read.
func (c *conn) endIdle(tag string, err error) {
	if errors.Is(err, errProtocol) {
		c.bad(tag, "IDLE must end with DONE")
		return
	}
	c.ok(tag, "IDLE terminated")
}

// --- argument helpers ---

// arg0 returns the textual value of the first argument.
func arg0(args []token) (string, bool) {
	return argN(args, 0)
}

// argN returns the textual value of the n-th argument (atom or string).
func argN(args []token, n int) (string, bool) {
	if n >= len(args) {
		return "", false
	}
	return args[n].str()
}

// parenAtoms returns the atom values inside a parenthesized list starting at
// args[0] == '('. It stops at the matching ')'.
func parenAtoms(args []token) []string {
	if len(args) == 0 || args[0].kind != tLParen {
		return nil
	}
	var out []string
	for _, t := range args[1:] {
		if t.kind == tRParen {
			break
		}
		if s, ok := t.str(); ok {
			out = append(out, s)
		}
	}
	return out
}

// quoteString renders s as an IMAP quoted string, escaping the quote and
// backslash characters.
func quoteString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// --- response writers ---

func (c *conn) untagged(format string, a ...any) {
	c.wstr("* ")
	c.wf(format, a...)
	c.wstr("\r\n")
}

func (c *conn) respond(tag, status, format string, a ...any) {
	c.wf("%s %s ", tag, status)
	c.wf(format, a...)
	c.wstr("\r\n")
	c.flush()
}

func (c *conn) ok(tag, text string)  { c.respond(tag, "OK", "%s", c.localizeResp(text)) }
func (c *conn) no(tag, text string)  { c.respond(tag, "NO", "%s", c.localizeResp(text)) }
func (c *conn) bad(tag, text string) { c.respond(tag, "BAD", "%s", c.localizeResp(text)) }

func (c *conn) flush() {
	if c.werr == nil {
		c.werr = c.bw.Flush()
	}
	if c.fw != nil && c.werr == nil {
		// The bufio writer drained into the DEFLATE writer; push its compressed
		// output through to the connection so the client sees this response now.
		c.werr = c.fw.Flush()
	}
}

// wstr and wf write a response fragment to the client, recording the first write
// error in werr so the response helpers stay linear and the session loop can end
// the connection once a write has failed.
func (c *conn) wstr(s string) {
	if c.werr == nil {
		_, c.werr = c.bw.WriteString(s)
	}
}

func (c *conn) wf(format string, a ...any) {
	if c.werr == nil {
		_, c.werr = fmt.Fprintf(c.bw, format, a...)
	}
}
