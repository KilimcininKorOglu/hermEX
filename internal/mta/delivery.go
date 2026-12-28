// Package mta delivers accepted SMTP messages into recipient mailboxes. It
// adapts the protocol-only smtp.Backend to the store, resolving recipients
// through a directory.Accounts and appending each message to the recipient's
// INBOX.
package mta

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"maps"
	stdmime "mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antibec"
	"hermex/internal/antispam"
	"hermex/internal/authlimit"
	"hermex/internal/bimi"
	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/journal"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/oxcfg"
	"hermex/internal/relay"
	"hermex/internal/sendas"
	"hermex/internal/sieve"
	"hermex/internal/smtp"
	"hermex/internal/subaddress"
)

// SpamScorer scores an inbound message for spam. *antispam.Scorer satisfies it;
// it is an interface so the MTA can be exercised with a deterministic scorer.
type SpamScorer interface {
	Score(antispam.Input) antispam.Verdict
}

// HistoryRecorder persists one scored message's verdict for the admin Spam
// History view. *directory.SQLDirectory satisfies it; it is an interface so the
// MTA can be exercised without a database. Recording is fail-open.
type HistoryRecorder interface {
	RecordSpamVerdict(directory.SpamVerdict) error
}

// SpamThresholdResolver resolves a recipient mailbox's spam-threshold override (the
// user's, then their domain's), keyed by maildir. *directory.SQLDirectory satisfies
// it; it is an interface so the MTA can be exercised without a database. Resolution
// is fail-open: an error means no override, so the message keeps its global-threshold
// verdict.
type SpamThresholdResolver interface {
	SpamThresholdForMaildir(maildir string) (threshold int, ok bool, err error)
}

// RecipientAccessResolver returns a recipient mailbox's personal allow/block rules as
// a pattern->action map, keyed by maildir. *directory.SQLDirectory satisfies it; it is
// an interface so the MTA can be exercised without a database. Resolution is fail-open:
// an error means no rules, so the message keeps its score-based verdict. The MTA feeds
// the map to antispam.NewAccessList, so a personal rule matches a sender identically to
// an operator rule.
type RecipientAccessResolver interface {
	RecipientRulesForMaildir(maildir string) (map[string]string, error)
}

// Backend is an smtp.Backend that delivers to per-recipient mailbox stores.
type Backend struct {
	Accounts        directory.Accounts
	Spool           *relay.Spool            // outbound relay queue; nil disables external relay
	Logger          *logging.Logger         // central activity log; nil disables logging
	Scorer          SpamScorer              // inbound spam scorer; nil disables scoring
	History         HistoryRecorder         // spam verdict history; nil disables recording
	Greylist        *Greylister             // greylisting; nil (or disabled) accepts every first contact
	RateLimit       *RateLimiter            // inbound per-IP rate limiting; nil (or disabled) admits every message
	Thresholds      SpamThresholdResolver   // per-recipient spam-threshold overrides; nil files every recipient by the global threshold
	RecipientAccess RecipientAccessResolver // per-recipient allow/block rules; nil applies no personal overrides
	Outbound        *OutboundLimiter        // outbound per-account abuse limiting; nil (or disabled) admits every recipient
	Limiter         *authlimit.Limiter      // failed-login throttle keyed by client IP; nil disables it
	Reports         ReportRecorder          // DMARC and TLS reports sent to postmaster; nil stores none
	DMARC           DMARCRecorder           // counts for the DMARC aggregate reports this server sends; nil counts nothing
	AuthServID      string                  // authserv-id of the Authentication-Results this server writes (its mail hostname); empty writes none
	Forwarding      *Forwarding             // ARC and SRS for relayed mail; nil sends it unsealed with the original envelope sender
	BIMIRootCAs     func() []*x509.Certificate
	BIMIResolver    bimi.Resolver
	BIMIHTTPClient  *http.Client
	ConnectorQuota  ConnectorQuotaStore
	LMTPSecret      []byte // optional shared secret accepted on LMTP listeners for hermex-lmtp / lmtp auth
}

// NewSession implements smtp.Backend.
func (b *Backend) NewSession(remoteAddr string) (smtp.Session, error) {
	if rt := clusterHook.Load(); rt != nil && rt.router != nil && rt.router.IsLocalMaintenance() {
		return nil, &smtp.TempError{Message: "4.3.2 server in maintenance mode"}
	}
	return &session{accounts: b.Accounts, spool: b.Spool, logger: b.Logger, remoteAddr: remoteAddr, scorer: b.Scorer, history: b.History, greylist: b.Greylist, rateLimit: b.RateLimit, thresholds: b.Thresholds, recipAccess: b.RecipientAccess, outbound: b.Outbound, limiter: b.Limiter, reports: b.Reports, dmarc: b.DMARC, authservID: b.AuthServID, forwarding: b.Forwarding, bimiRoots: b.BIMIRootCAs, bimiResolver: b.BIMIResolver, bimiClient: b.BIMIHTTPClient, connectorQuota: b.ConnectorQuota}, nil
}

// forwardGroup is the external recipients one local domain forwards a message
// to: the members of its list, or the destinations its users forward to. The
// group leaves under that domain's SRS envelope and ARC seal.
type forwardGroup struct {
	domain   string
	rcpts    []relay.DSNRecipient
	priority *int
}

type session struct {
	accounts             directory.Accounts
	spool                *relay.Spool
	logger               *logging.Logger
	remoteAddr           string
	scorer               SpamScorer
	history              HistoryRecorder
	greylist             *Greylister
	rateLimit            *RateLimiter
	thresholds           SpamThresholdResolver
	recipAccess          RecipientAccessResolver
	outbound             *OutboundLimiter
	limiter              *authlimit.Limiter
	reports              ReportRecorder
	dmarc                DMARCRecorder
	from                 string
	targets              []target             // local recipients, filed into mailboxes
	relayTargets         []relay.DSNRecipient // external recipients (with DSN params), spooled for outbound relay
	ret                  string               // RFC 3461 RET (FULL/HDRS) from MAIL FROM; "" when absent
	envid                string               // RFC 3461 ENVID from MAIL FROM; "" when absent
	requireTLS           bool                 // RFC 8689 REQUIRETLS flag carried into relay spool
	mtPriority           int                  // RFC 6710 MT-PRIORITY (-9..9) supplied on MAIL FROM
	mtPrioritySet        bool                 // distinguishes explicit MT-PRIORITY=0 from absence
	futureReleaseRequest string               // RFC 4865 DSN Future-Release-Request value
	releaseAt            time.Time            // RFC 4865 earliest delivery timestamp
	deliverByAt          time.Time            // RFC 2852 absolute delivery deadline
	deliverByMode        string               // RFC 2852 mode ("N" or "R")
	deliverByTrace       bool                 // RFC 2852 by-trace ("T")
	authUser             string               // set on a successful AUTH; empty for unauthenticated intake
	authMailbox          string               // the authenticated user's mailbox store path
	txKey                *directory.TransactionalKeyAuth
	authservID           string // authserv-id of this server's Authentication-Results
	forwarding           *Forwarding
	forwards             []forwardGroup // external recipients of unauthenticated mail a local domain relays
	journalLineage       map[string]journal.JournalRecipient
	bimiRoots            func() []*x509.Certificate
	bimiResolver         bimi.Resolver
	bimiClient           *http.Client
	tlsVersion           string
	tlsCipher            string
	tlsCurve             string
	tlsActive            bool
	tlsPeerCerts         []*x509.Certificate
	connectorQuota       ConnectorQuotaStore
	directSendConnector  *directory.SMTPConnector
	traceIDs             map[string]string
	traceSpan            traceSpanInfo
	becOverrides         map[string]becDeliveryOverride
	inboundVirtual       []string
	spamTraps            []directory.SpamTrap
	spamTrapForced       bool
	matrixWebhooks       map[string][]int64
	matrixDropped        bool
	matrixRelayPrio      *int
	moderatedLists       []moderatedListHold
	verpSources          map[string]string
	verpEnvelopes        []directory.VERPEnvelope
	lmtp                 bool
	lmtpSecret           []byte
	lmtpAuthed           bool
	lmtpEntries          []lmtpRcptEntry
	milterDeleted        map[string]bool
}

// addForward adds an external recipient a local domain relays this message to.
func (s *session) addForward(domain string, rcpt relay.DSNRecipient) {
	domain = strings.ToLower(domain)
	for i := range s.forwards {
		if s.forwards[i].domain == domain {
			s.forwards[i].rcpts = append(s.forwards[i].rcpts, rcpt)
			return
		}
	}
	s.forwards = append(s.forwards, forwardGroup{domain: domain, rcpts: []relay.DSNRecipient{rcpt}})
}

// Auth implements smtp.Authenticator: it validates submission credentials against
// the directory and records the authenticated identity for send authorization. It
// reports false when the directory cannot authenticate or the credentials fail.
func (s *session) Auth(username, password string) bool {
	if s.lmtp {
		return s.authLMTP(username, password)
	}
	if handled, ok := s.tryAuthTransactionalKey(username, password); handled {
		return ok
	}
	authn, ok := s.accounts.(directory.Authenticator)
	if !ok || (s.limiter != nil && !s.limiter.Allowed(s.remoteAddr, username)) {
		return false
	}
	path, ok := directory.AuthenticateClientContext(authn, username, password, "smtp", s.remoteAddr)
	if !ok {
		return s.failSMTPAuth(authn, username)
	}
	return s.succeedSMTPAuth(authn, username, path)
}

func (s *session) failSMTPAuth(authn directory.Authenticator, username string) bool {
	directory.RecordProtocolLogin(authn, directory.LoginEventInput{Email: username, Protocol: "smtp", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: s.remoteAddr})
	if s.limiter != nil {
		s.limiter.Fail(s.remoteAddr, username)
	}
	s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "auth.fail", User: username, RemoteAddr: s.remoteAddr})
	return false
}

func (s *session) succeedSMTPAuth(authn directory.Authenticator, username, path string) bool {
	directory.RecordProtocolLogin(authn, directory.LoginEventInput{Email: username, Protocol: "smtp", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: s.remoteAddr})
	if s.limiter != nil {
		s.limiter.Succeed(s.remoteAddr, username)
	}
	if privs, known := authn.Privileges(username); !known || !privs.SMTP {
		return false
	}
	s.authUser, s.authMailbox = username, path
	return true
}

// AuthBearer implements smtp.OAuthAuthenticator for SASL OAUTHBEARER / XOAUTH2
// submission logins over TLS.
func (s *session) AuthBearer(user, token string) bool {
	authn, ok := s.accounts.(directory.Authenticator)
	if !ok {
		return false
	}
	if s.limiter != nil && !s.limiter.Allowed(s.remoteAddr, user) {
		return false
	}
	path, canon, authed := directory.AuthenticateClientBearerContext(context.Background(), s.accounts, user, "smtp", token, "smtp", s.remoteAddr)
	if !authed {
		directory.RecordProtocolLogin(s.accounts, directory.LoginEventInput{Email: user, Protocol: "smtp", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeFailure, ClientIP: s.remoteAddr})
		if s.limiter != nil {
			s.limiter.Fail(s.remoteAddr, user)
		}
		s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "auth.oauth.fail", User: user, RemoteAddr: s.remoteAddr})
		return false
	}
	directory.RecordProtocolLogin(s.accounts, directory.LoginEventInput{Email: canon, Protocol: "smtp", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: s.remoteAddr})
	if s.limiter != nil {
		s.limiter.Succeed(s.remoteAddr, canon)
	}
	if privs, known := authn.Privileges(canon); !known || !privs.SMTP {
		return false
	}
	if s.lmtp {
		s.lmtpAuthed = true
		return true
	}
	s.authUser, s.authMailbox = canon, path
	return true
}

// OAuthAvailable reports whether the session's directory supports OAuth2.
func (s *session) OAuthAvailable() bool {
	return directory.OAuthAvailable(s.accounts)
}

// OAuthHostname returns this MTA's authserv/OIDC host name.
func (s *session) OAuthHostname() string {
	return s.authservID
}

// target is one resolved recipient: the address it was accepted for (used as
// defaultLogger is the activity log the post-delivery passes report through.
// Those passes run deep inside delivery, on package functions that carry no
// session, so a failure there had nowhere to go but stderr and never reached the
// operator's log viewer, which is the one place they look.
var defaultLogger atomic.Pointer[logging.Logger]

// SetDefaultLogger installs the activity log the delivery passes report failures
// to. A daemon calls it once at startup; passing nil leaves them unrecorded.
func SetDefaultLogger(l *logging.Logger) { defaultLogger.Store(l) }

// logPassFailure records a post-delivery pass that could not run. Each of these is
// wrapped in a recover so a bug in an optional pass cannot lose the message, which
// means the failure is otherwise invisible: the mail arrives and nothing says the
// rule, the reply or the meeting update never ran.
func logPassFailure(pass, subject string, fields logging.Fields, cause any) {
	f := logging.Fields{"pass": pass}
	maps.Copy(f, fields)
	defaultLogger.Load().Emit(logging.Event{
		Level: logging.LevelError, Subsystem: logging.MTA, Name: "delivery.pass.fail",
		User: subject, Fields: f, Err: fmt.Sprint(cause),
	})
}

// the From of an out-of-office auto-reply) and the mailbox store path it
// delivers to.
type target struct {
	addr       string
	path       string
	homeserver int
	remote     bool
	// catchAll marks a recipient no account owns, filed into its domain's catch-all
	// mailbox. The delivered message records the address, because that address need
	// not appear in any header of the message itself.
	catchAll     bool
	mailboxAddr  string
	targetFolder string
	publicFolder *directory.PublicFolderMailConfig
	extraHeaders map[string]string
	routingRule  string
	notify       string
	orcpt        string
}

// Mail records the envelope sender. On an authenticated submission it first
// enforces send-as authorization: the sender must be an address the logged-in
// user owns, so an authenticated account cannot forge mail from another. Inbound
// intake (no AUTH) keeps an unrestricted sender, a remote MTA legitimately
// relays mail from any origin.
func (s *session) Mail(from string, params smtp.MailParams) error {
	if err := s.validateMailSender(from); err != nil {
		return err
	}
	// Rate-limit unauthenticated intake: a client network that has exhausted its
	// message budget for the window is deferred so a legitimate server retries later.
	// Authenticated submission is never rate limited.
	if s.authUser == "" && s.rateLimit != nil && !s.rateLimit.Allow(clientIP(s.remoteAddr)) {
		return &smtp.TempError{Message: "4.7.1 too many messages, please retry later"}
	}
	s.from = from
	// RFC 3461: RET and ENVID are envelope-wide, carried to the relay spool so a
	// later non-delivery report can shape and correlate itself. They are validated
	// at the protocol layer; here they are recorded verbatim.
	s.ret, s.envid = params.RET, params.ENVID
	s.requireTLS = params.RequireTLS
	s.mtPriority, s.mtPrioritySet = params.MTPriority, params.MTPrioritySet
	if err := s.checkFutureReleaseQuota(from, params.ReleaseAt); err != nil {
		return err
	}
	s.futureReleaseRequest = params.FutureReleaseRequest
	s.releaseAt = params.ReleaseAt
	s.deliverByAt = params.DeliverByAt
	s.deliverByMode = params.DeliverByMode
	s.deliverByTrace = params.DeliverByTrace
	return nil
}

type futureReleaseQuotaConfig struct {
	userQuota   int
	systemQuota int
}

var futureReleaseQuotas atomic.Pointer[futureReleaseQuotaConfig]

// SetFutureReleaseQuotas updates per-user and system RFC 4865 queue caps live.
func SetFutureReleaseQuotas(userQuota, systemQuota int) {
	if userQuota < 1 {
		userQuota = directory.DefaultFutureReleaseUserQuota
	}
	if systemQuota < 1 {
		systemQuota = directory.DefaultFutureReleaseSystemQuota
	}
	futureReleaseQuotas.Store(&futureReleaseQuotaConfig{userQuota: userQuota, systemQuota: systemQuota})
}

func currentFutureReleaseQuotas() futureReleaseQuotaConfig {
	if p := futureReleaseQuotas.Load(); p != nil {
		return *p
	}
	return futureReleaseQuotaConfig{
		userQuota:   directory.DefaultFutureReleaseUserQuota,
		systemQuota: directory.DefaultFutureReleaseSystemQuota,
	}
}

func (s *session) checkFutureReleaseQuota(from string, releaseAt time.Time) error {
	if releaseAt.IsZero() {
		return nil
	}
	if s.spool == nil {
		return &smtp.TempError{Message: "4.3.0 future release queue unavailable"}
	}
	userCount, sysCount, err := s.spool.CountFutureRelease(from)
	if err != nil {
		return &smtp.TempError{Message: "4.3.0 could not check future release quota, retry later"}
	}
	q := currentFutureReleaseQuotas()
	if userCount >= q.userQuota {
		return &smtp.PermError{Code: 552, Message: "5.7.16 future release per-user message quota exceeded"}
	}
	if sysCount >= q.systemQuota {
		return &smtp.PermError{Code: 552, Message: "5.7.17 future release system message quota exceeded"}
	}
	return nil
}

func (s *session) validateMailSender(from string) error {
	if s.lmtp {
		return nil
	}
	if err := s.enforceInboundPartnerConnector(from); err != nil {
		return err
	}
	if s.authUser != "" {
		if !s.authorizedSender(from) {
			return &smtp.PermError{Message: fmt.Sprintf("5.7.1 <%s> is not an address you may send as", from)}
		}
		if s.txKey != nil {
			return nil
		}
		return overSendQuota(s.accounts, from)
	}
	if err := s.checkSpamTrapBlockedIP(); err != nil {
		return err
	}
	if conn, matched, err := s.matchDirectSendConnector(from); matched {
		if err != nil {
			return err
		}
		s.directSendConnector = &conn
		return nil
	}
	return refuseHostedSender(s.accounts, from)
}

// refuseHostedSender refuses an unauthenticated envelope sender in a domain this
// server hosts, as Exchange refuses an anonymous sender of an authoritative
// domain. Such a sender can only be forged: this server's own users submit
// authenticated. Without the refusal a forged hosted sender is trusted as itself
// downstream, for example as the attendee of a meeting reply or the organizer of
// a cancellation. The null sender (a bounce) passes, and so does a split domain,
// whose other mail system sends as the domain without authenticating here. A
// directory that cannot answer defers the message rather than guess.
func refuseHostedSender(accounts directory.Accounts, from string) error {
	at := strings.LastIndex(from, "@")
	if from == "" || at < 0 || at == len(from)-1 {
		return nil
	}
	external, err := isExternalDomain(accounts, from)
	if err != nil {
		return &smtp.TempError{Message: "4.3.0 could not check the sender, please retry later"}
	}
	if external {
		return nil
	}
	if _, ok := accounts.(directory.LocalDomains); !ok {
		return nil
	}
	if sd, ok := accounts.(directory.SplitDomains); ok {
		host, err := sd.SplitRelayHost(from[at+1:])
		if err != nil {
			return &smtp.TempError{Message: "4.3.0 could not check the sender, please retry later"}
		}
		if host != "" {
			return nil
		}
	}
	return &smtp.PermError{Message: fmt.Sprintf("5.7.1 <%s> may send only after authenticating", from)}
}

// authorizedSender reports whether the authenticated user may use from as the
// envelope sender. It is allowed when from is an address the user owns (their own
// primary or alias) or when the mailbox that owns from has granted the user a
// send-as permission. The send-as path fails closed: only a grant that can be
// positively confirmed lets an authenticated user put another mailbox in the From.
func (s *session) authorizedSender(from string) bool {
	if strings.TrimSpace(from) == "" {
		return false
	}
	if s.txKey != nil {
		return s.txKey.AllowsSender(from)
	}
	repr, snd, g := sendas.Resolve(s.accounts, s.authUser, from)
	s.auditMTASendAs(from, g)
	return g != sendas.GrantNone && repr != "" && snd != ""
}

func remoteIPString(remoteAddr string) string {
	if ip := clientIP(remoteAddr); ip != nil {
		return ip.String()
	}
	return strings.TrimSpace(remoteAddr)
}

func (s *session) auditMTASendAs(from string, g sendas.Grant) {
	if g == sendas.GrantOwn || strings.TrimSpace(from) == "" {
		return
	}
	action, outcome := "mailbox.send_as", directory.AuditOutcomeSuccess
	switch g {
	case sendas.GrantOnBehalf:
		action = "mailbox.send_on_behalf"
	case sendas.GrantNone:
		outcome = directory.AuditOutcomeDenied
	}
	ev := directory.AuditEvent{
		Source: directory.AuditSourceMTA, Category: "mailbox", Action: action, Outcome: outcome,
		Actor: s.authUser, ActorType: directory.AuditActorDelegate, AuthMethod: "smtp_auth",
		RemoteIP: remoteIPString(s.remoteAddr), TargetType: "mailbox", Target: from,
		DetailsJSON: `{"from":"` + strings.ReplaceAll(from, `"`, "") + `"}`,
	}
	if recorded, err := directory.RecordScopedAudit(s.accounts, ev, from); err != nil || (recorded && err != nil) {
		s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "audit.fail", User: s.authUser, Err: err.Error()})
	}
}

// authorizeHeaderFrom applies the send-as gate to the From header of an
// authenticated submission, before anything is filed or queued. MAIL FROM is
// checked in Mail, but the relay signer picks the DKIM domain from the header, so
// an own envelope under another user's From would leave signed as that user. A
// message with no From claims no identity and passes; a From list, a second From
// field or one that does not parse is refused, because it can name an address the
// gate never checks. Unauthenticated intake keeps whatever From its sender wrote.
func (s *session) authorizeHeaderFrom(raw []byte) error {
	if s.authUser == "" {
		return nil
	}
	from, claim := sendas.HeaderFrom(raw)
	switch claim {
	case sendas.FromAbsent:
		return nil
	case sendas.FromOne:
		if s.authorizedSender(from) {
			return nil
		}
		return &smtp.PermError{Message: fmt.Sprintf("5.7.1 <%s> is not an address you may send as", from)}
	}
	return &smtp.PermError{Message: "5.7.1 the From header must name exactly one address you may send as"}
}

// Rcpt routes one recipient. A recipient that resolves to a local mailbox is
// filed there. A recipient that does not resolve is refused unless this is an
// authenticated submission relaying to an external domain: only an authenticated
// user may relay (no open relay), and only to a domain this server is not
// authoritative for, an unresolved address in a local domain is a genuine
// user-unknown that must never be relayed (it would loop straight back), unless
// the domain is split and another host serves that address.
func (s *session) Rcpt(to string, params smtp.RcptParams) error {
	tStart := len(s.targets)
	modStart := len(s.moderatedLists)
	trapStart := len(s.spamTraps)
	virtStart := len(s.inboundVirtual)
	verpStart := len(s.verpEnvelopes)
	fwdStart := totalForwardRcpts(s.forwards)
	err := s.rcptInner(to, params)
	if err == nil && s.lmtp {
		s.recordLMTPRcpt(to, tStart, modStart, trapStart, virtStart, verpStart, fwdStart)
	}
	return err
}

func (s *session) rcptInner(to string, params smtp.RcptParams) error {
	// A distribution-list recipient expands to its members. The posting-privilege
	// gate refuses here (a 550, no message accepted, no backscatter, exactly like
	// the receive-quota gate); members are then routed leniently, since a stale
	// member must never fail delivery to the rest of the list.
	if exp, ok := s.accounts.(MListExpander); ok {
		leaves, isList, res, err := expandMailingList(exp, s.from, to)
		if err != nil {
			return s.tempRouteFailure(to, err)
		}
		if isList {
			if res != directory.MListOK {
				return &smtp.PermError{Message: fmt.Sprintf("5.7.1 posting to list <%s> is not permitted", to)}
			}
			if info, hold := lookupActiveListModeration(s.accounts, s.from, to); hold {
				s.moderatedLists = append(s.moderatedLists, moderatedListHold{info: info, members: leaves})
				return nil
			}
			// Expanded members inherit the list recipient's NOTIFY (so NOTIFY=NEVER
			// on a list post suppresses every member's bounce) but not its ORCPT,
			// which named the list address, not the member.
			for _, m := range leaves {
				if mErr := s.routeListMember(m, params.Notify, domainPart(to)); mErr != nil {
					return mErr
				}
			}
			s.recordExpandedLineage(to, leaves)
			s.recordVERPSource(to, leaves)
			return nil
		}
	}
	return s.routeRecipient(to, params.Notify, params.ORCPT)
}

// tempRouteFailure records an infrastructure failure that stopped a recipient from
// being routed and answers the sender with a temporary rejection. The directory is
// the usual source, and a database fault is transient: a permanent rejection would
// make the sending MTA bounce mail this server could accept a minute later. The real
// error stays server-side, since it names database internals and port 25 takes mail
// from unauthenticated peers.
func (s *session) tempRouteFailure(to string, err error) error {
	s.logger.Emit(logging.Event{
		Level: logging.LevelError, Subsystem: logging.MTA, Name: "route.fail",
		User: to, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}, Err: err.Error(),
	})
	return &smtp.TempError{Message: "4.3.0 temporary routing failure, please retry later"}
}

// routeRecipient files a single ordinary recipient: a local mailbox becomes a
// delivery target; an unresolved address is refused unless this is an
// authenticated submission relaying to an external domain.
func (s *session) routeRecipient(to, notify, orcpt string) error {
	if t, ok := resolveDeliveryTarget(s.accounts, to); ok {
		t.notify, t.orcpt = notify, orcpt
		keepOrig, err := s.applyMatrixForExistingTarget(to, notify, orcpt, t)
		if err != nil || !keepOrig {
			return err
		}
		return s.routeResolvedTarget(t, notify)
	}
	if cfg, ok := resolvePublicFolderTarget(s.accounts, to); ok {
		return s.routePublicFolder(to, notify, orcpt, cfg)
	}
	if s.matchSpamTrapRecipient(to) {
		return nil
	}
	return s.routeUnmatchedRecipient(to, notify, orcpt)
}

func (s *session) routeUnmatchedRecipient(to, notify, orcpt string) error {
	if handled, err := s.maskedEmailReject(to); handled {
		return err
	}
	if handled, err := s.routeMatrixFallback(to, notify, orcpt); handled {
		return err
	}
	if handled, err := s.routeVirtualInboundConsume(to); handled {
		return err
	}
	if t, ok := resolveCatchAllTarget(s.accounts, to); ok {
		t.notify, t.orcpt = notify, orcpt
		return s.routeResolvedCatchAll(t)
	}
	if handled, err := s.srsBounce(to); handled {
		return err
	}
	if handled, err := s.verpBounce(to); handled {
		return err
	}
	if s.lmtp {
		return &smtp.PermError{Code: 550, Message: fmt.Sprintf("5.7.1 relay denied for <%s>", to)}
	}
	if handled, err := s.routeDirectSendExternal(to, notify, orcpt); handled {
		return err
	}
	if s.authUser == "" {
		return &smtp.PermError{Message: fmt.Sprintf("relay denied for <%s>", to)}
	}
	return s.routeSubmissionRelay(to, notify, orcpt)
}

// routeSubmissionRelay accepts an external recipient of an authenticated
// submission, under the outbound abuse limit.
func (s *session) routeSubmissionRelay(to, notify, orcpt string) error {
	relayable, err := isRelayable(s.accounts, to)
	if err != nil {
		return s.tempRouteFailure(to, err)
	}
	if !relayable {
		return &smtp.PermError{Message: fmt.Sprintf("no such user <%s>", to)}
	}
	if s.spool == nil {
		return &smtp.PermError{Message: fmt.Sprintf("relay denied for <%s>", to)}
	}
	// Outbound abuse limiting: a local account that has sent to too many external
	// recipients in the window (a compromise signal) has the excess deferred so it
	// cannot blast unchecked; the admin is alerted once per window. Only this
	// authenticated-relay path is limited, inbound intake never reaches it.
	if s.txKey != nil {
		if err := s.checkTransactionalRecipientQuota(); err != nil {
			return err
		}
	} else if s.outbound != nil && !s.outbound.Allow(s.authUser) {
		return &smtp.TempError{Message: "4.7.4 too many recipients in a short time, please retry later"}
	}
	s.relayTargets = append(s.relayTargets, relay.DSNRecipient{Addr: to, Notify: notify, ORCPT: orcpt})
	return nil
}

// routeLocal accepts a recipient that resolves to a local mailbox.
func (s *session) routeLocal(to, path string) error {
	return s.routeTargetQuotaAndGreylist(target{addr: to, path: path})
}

func (s *session) routeTargetQuotaAndGreylist(t target) error {
	if err := s.checkDirectSendLocalScope(t.addr); err != nil {
		return err
	}
	if err := overReceiveQuotaFor(t); err != nil {
		return err
	}
	if err := s.checkTransactionalRecipientQuota(); err != nil {
		return err
	}
	// Greylist a first-contact triplet from unauthenticated intake: defer with a
	// temporary failure so a legitimate MTA retries. Authenticated submission,
	// allowlisted senders, and bounces are exempt; a store error fails open.
	if s.authUser == "" && s.greylist != nil && s.greylist.ShouldDefer(clientIP(s.remoteAddr), s.from, t.addr) {
		return &smtp.TempError{Message: "4.7.1 greylisted, please retry shortly"}
	}
	s.targets = append(s.targets, t)
	return nil
}

// routeCatchAll accepts a recipient no account owns, filing it into its domain's catch-all
// mailbox. It takes the same quota and greylist decisions as an ordinary local recipient,
// and marks the target so the delivered message records the address it was sent to.
func (s *session) routeResolvedCatchAll(t target) error {
	t.catchAll = true
	return s.routeTargetQuotaAndGreylist(t)
}

// routeListMember files one expanded distribution-list member: a local mailbox
// becomes a delivery target (skipped when over its receive quota), an external
// member is relayed when a spool is available. A member that resolves to nothing
// is dropped, a list must not bounce because one member went stale.
func (s *session) routeListMember(m, notify, listDomain string) error {
	if t, ok := resolveDeliveryTarget(s.accounts, m); ok {
		if overReceiveQuotaFor(t) == nil {
			if err := s.checkTransactionalRecipientQuota(); err != nil {
				return err
			}
			t.notify = notify
			s.targets = append(s.targets, t)
		}
		return nil
	}
	if cfg, ok := resolvePublicFolderTarget(s.accounts, m); ok {
		return s.routeListPublicFolderMember(m, notify, cfg)
	}
	if s.spool == nil {
		return nil
	}
	if ext, err := isRelayable(s.accounts, m); err != nil || !ext {
		return nil
	}
	if err := s.checkTransactionalRecipientQuota(); err != nil {
		return err
	}
	rcpt := relay.DSNRecipient{Addr: m, Notify: notify}
	if s.authUser == "" {
		// The list relays mail it did not author, so its domain vouches for it.
		s.addForward(listDomain, rcpt)
		return nil
	}
	s.relayTargets = append(s.relayTargets, rcpt)
	return nil
}

// closeMailbox closes an opened mailbox store; tests swap it to inject a close fault.
var closeMailbox = func(st *objectstore.Store) error { return st.Close() }

func logStoreCloseFailure(op, path string, err error) {
	defaultLogger.Load().Emit(logging.Event{
		Level: logging.LevelError, Subsystem: logging.MTA, Name: "store.close.fail",
		Fields: logging.Fields{"op": op, "mailbox": path}, Err: err.Error(),
	})
}

// overReceiveQuota refuses a local recipient whose mailbox already sits at or
// above its receive quota, so an over-quota mailbox is rejected permanently at
// RCPT (no message accepted, no bounce backscatter). A store open or read error
// does NOT block delivery, quota is a soft administrative limit, never a reason
// to lose mail on an infrastructure hiccup. The limit is in KiB and 0 means
// unlimited; the comparison is done in 64-bit since limit*1024 overflows uint32.
func overReceiveQuota(path string) error {
	st, err := objectstore.Open(path)
	if err != nil {
		return nil
	}
	over, qerr := st.OverReceiveQuota()
	if cerr := closeMailbox(st); cerr != nil {
		logStoreCloseFailure("over-receive-quota", path, cerr)
	}
	if qerr == nil && over {
		return &smtp.PermError{Message: "5.2.2 mailbox is full (over receive quota)"}
	}
	return nil
}

// overSendQuota refuses an outbound submission when the sender's own mailbox is
// at or above its send quota. The sender is resolved to a local mailbox; an
// address with no local mailbox (or a store error) is not blocked, send quota
// governs only local senders, and an infra hiccup must never strand a user's
// mail. The limit is in KiB, 0 means unlimited, and the comparison is 64-bit.
func overSendQuota(accounts directory.Accounts, sender string) error {
	t, ok := resolveDeliveryTarget(accounts, sender)
	if !ok {
		return nil
	}
	if t.remote {
		if checkRemoteQuota(t.homeserver, sender, "send") {
			return &smtp.PermError{Message: "5.2.2 mailbox is full (over send quota)"}
		}
		return nil
	}
	st, err := objectstore.Open(t.path)
	if err != nil {
		return nil
	}
	over := sendQuotaExceeded(st)
	if cerr := closeMailbox(st); cerr != nil {
		logStoreCloseFailure("over-send-quota", t.path, cerr)
	}
	if over {
		return &smtp.PermError{Message: "5.2.2 mailbox is full (over send quota)"}
	}
	return nil
}

func sendQuotaExceeded(st *objectstore.Store) bool {
	q, err := st.GetQuota()
	if err != nil || q.SendKB == 0 {
		return false
	}
	size, err := st.MailboxSize()
	if err != nil {
		return false
	}
	return size > int64(q.SendKB)*1024
}

// isExternalDomain reports whether rcpt's domain lies outside this server's
// authority, so it may be relayed rather than delivered. It fails closed: when
// the directory cannot enumerate local domains, no domain can be confirmed
// external, so the recipient is treated as local (and thus undeliverable here
// rather than relayed), which avoids an accidental open relay or mail loop.
func isExternalDomain(accounts directory.Accounts, rcpt string) (bool, error) {
	ld, ok := accounts.(directory.LocalDomains)
	if !ok {
		return false, nil
	}
	i := strings.LastIndex(rcpt, "@")
	if i < 0 || i == len(rcpt)-1 {
		return false, nil // no domain part: cannot be confirmed external
	}
	local, err := ld.IsLocalDomain(rcpt[i+1:])
	if err != nil {
		return false, err
	}
	return !local, nil
}

// isRelayable reports whether an unresolved recipient may leave through the spool:
// its domain is foreign, or it is a local domain split with another mail system
// that serves the addresses without a mailbox here. postmaster stays local in a
// split domain, since RFC 5321 requires this server to accept it.
func isRelayable(accounts directory.Accounts, rcpt string) (bool, error) {
	external, err := isExternalDomain(accounts, rcpt)
	if err != nil || external {
		return external, err
	}
	sd, ok := accounts.(directory.SplitDomains)
	i := strings.LastIndex(rcpt, "@")
	if !ok || i <= 0 || strings.EqualFold(rcpt[:i], "postmaster") {
		return false, nil
	}
	host, err := sd.SplitRelayHost(rcpt[i+1:])
	return host != "", err
}

func (s *session) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.MTA, Name: "data.read.fail",
			RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}, Err: err.Error(),
		})
		return &smtp.TempError{Message: "4.3.0 could not read the message, please retry later"}
	}
	if err := s.authorizeHeaderFrom(raw); err != nil {
		return err
	}
	received := time.Now()
	var endSpan func()
	raw, endSpan = s.initSessionTraceContext(raw)
	defer endSpan()
	if err := s.checkDirectSendQuota(received); err != nil {
		return err
	}
	s.traceStart(raw, received)
	if handled, trapErr := s.handleSpamTrapData(raw, received); handled {
		return trapErr
	}
	avDec, avInfo := s.avVerdictWithStatus(raw, received)
	switch avDec {
	case avTempFail:
		return &smtp.TempError{Message: "4.7.1 virus scanner temporarily unavailable, retry later"}
	case avHandled:
		return nil // quarantined: 250 to the sender, nothing filed or relayed
	}
	if s.onlyVERPBounces() {
		s.processVERPBounces(raw, received)
		return nil
	}
	sc, raw, rejectErr := s.scoreAndStripInbound(raw, received)
	if rejectErr != nil {
		return rejectErr
	}
	if handled, err := s.applySessionPolicyGates(&sc, &raw, received); handled {
		return err
	}
	return s.deliverAcceptedSession(raw, sc, avInfo, received)
}

func (s *session) scoreAndStripInbound(raw []byte, received time.Time) (scoring, []byte, error) {
	sc := s.scoreInbound(raw, received)
	if s.spamTrapForced {
		forceSpamTrapVerdict(&sc)
	}
	s.traceAntispam(sc, received)
	if sc.verdict.DMARCSMTPReject {
		return sc, raw, &smtp.PermError{Message: "5.7.1 message rejected due to DMARC policy"}
	}
	if s.authUser == "" {
		sc.raw = stripUntrustedSensitivityHeaders(antibec.StripUntrustedHeaders(dlp.StripUntrustedDLPHeaders(journal.StripUntrustedJournalHeaders(sc.raw))))
		sc.original = stripUntrustedSensitivityHeaders(antibec.StripUntrustedHeaders(dlp.StripUntrustedDLPHeaders(journal.StripUntrustedJournalHeaders(sc.original))))
		raw = sc.original
	}
	return sc, raw, nil
}

func (s *session) applySessionAutoLabel(sc *scoring, raw *[]byte, received time.Time) {
	rcpts, rcptMeta := s.collectSessionRecipients()
	if len(rcpts) == 0 || len(rcptMeta) == 0 {
		return
	}
	var next []byte
	if s.authUser == "" {
		next = applyInboundAutoLabel(s.accounts, s.from, rcpts, sc.original, received)
	} else {
		next = applySubmissionAutoLabel(s.accounts, s.from, rcpts, sc.original, received)
	}
	if !bytes.Equal(next, sc.original) {
		*raw = next
		sc.original = next
		sc.raw = next
	}
}

func (s *session) applySessionPolicyGates(sc *scoring, raw *[]byte, received time.Time) (bool, error) {
	if handled, err := s.applySessionMilter(sc, raw, received); handled {
		return true, err
	}
	s.applySessionAutoLabel(sc, raw, received)
	if handled, err := s.applySessionDLP(sc, raw, received); handled {
		return true, err
	}
	if handled, err := s.applySessionAntiBEC(sc, received); handled {
		return true, err
	}
	if handled, err := s.applySessionTransportRules(*sc, received); handled {
		if err == nil {
			s.ingestReports(*raw, received, *sc)
		}
		return true, err
	}
	return false, nil
}

func (s *session) deliverAcceptedSession(raw []byte, sc scoring, avInfo sieve.VirusInfo, received time.Time) error {
	if acmeConsumed := interceptACMEChallenges(s.spool, s.targets, raw, received); len(acmeConsumed) > 0 {
		s.targets = filterConsumedTargets(s.targets, acmeConsumed)
	}
	consumed := s.evaluateInboundRoutes(sc, raw, received)
	s.enqueueMatrixInboundWebhooks(sc, raw, received)
	if len(consumed) > 0 {
		s.targets = filterConsumedTargets(s.targets, consumed)
	}
	relayRaw, sigErr := applySessionCentralSignatures(s.accounts, s.authUser, s.from, &sc, raw, len(s.targets) > 0, len(s.relayTargets) > 0, received)
	if sigErr != nil {
		return &smtp.PermError{Message: "5.7.1 " + sigErr.Error()}
	}
	if err := s.holdSessionModeratedLists(sc.original, received); err != nil {
		return err
	}
	if !s.releaseAt.IsZero() {
		if err := s.queueLocalFutureRelease(relayRaw, received); err != nil {
			return err
		}
	} else {
		if err := s.deliverTargets(sc, avInfo, received); err != nil {
			return err
		}
	}
	if err := s.queueRelay(relayRaw, received); err != nil {
		return err
	}
	if err := s.queueForwards(sc.original, received); err != nil {
		return err
	}
	// Last, so a report is stored and journaled only for a message accepted
	// without deferrals or hard rejections.
	s.ingestReports(raw, received, sc)
	s.journalSession(sc.original, received)
	s.processVERPBounces(raw, received)
	return nil
}

func (s *session) avVerdictWithStatus(raw []byte, received time.Time) (avDecision, sieve.VirusInfo) {
	mode := avSubmission
	if s.authUser == "" {
		mode = avInboundSMTP
	}
	external := relayAddrs(s.relayTargets)
	external = append(external, s.inboundVirtual...)
	for _, g := range s.forwards {
		external = append(external, relayAddrs(g.rcpts)...)
	}
	return scanMessageLabelledWithTrace(s.accounts, mode, s.from, avRecipients(s.targets, external), raw, received, "", s.traceIDs)
}

// scoring is one message's spam verdict plus the message-level filing it implies.
type scoring struct {
	scored   bool
	verdict  antispam.Verdict
	fromDom  string
	raw      []byte // the tagged copy filed locally
	original []byte // the untagged wire form, re-tagged per recipient
	folder   int64
}

// scoreInbound scores inbound (unauthenticated) mail bound for a local mailbox:
// the filed copy is tagged with advisory X-Spam headers (so a client can filter on
// them, preserved through the store by oxcmail), and a message over the threshold
// is filed to Junk instead of the inbox. Scoring is fail-open, it never blocks
// delivery, and the user's own authenticated submissions and the outbound relay
// copy are not scored.
func (s *session) scoreInbound(raw []byte, received time.Time) scoring {
	sc := scoring{raw: raw, original: raw, folder: int64(mapi.PrivateFIDInbox)}
	if s.authUser != "" {
		return sc
	}
	// Results a sender wrote under this server's name are removed from every
	// inbound copy, scored or not (RFC 8601 section 5). The scorer still reads
	// the message as it arrived, so a signature covering such a field verifies.
	stripped := antispam.StripBIMIHeaders(antispam.StripOwnAuthResults(raw, s.authservID))
	sc.raw, sc.original = stripped, stripped
	// A message only relayed onward is scored too: the seal records these results.
	sc.scored = s.scorer != nil && (len(s.targets) > 0 || len(s.forwards) > 0 || len(s.inboundVirtual) > 0)
	if !sc.scored {
		return sc
	}
	ip := clientIP(s.remoteAddr)
	sc.fromDom = fromHeaderDomain(raw)
	sc.verdict = s.scorer.Score(antispam.Input{
		Raw: raw, ClientIP: ip, MailFrom: s.from, FromDomain: sc.fromDom,
	})
	if s.authservID != "" {
		sc.original = s.prependAuthAndBIMI(raw, sc.verdict, sc.fromDom, stripped)
	}
	sc.raw = antispam.Tag(sc.original, sc.verdict)
	if sc.verdict.Spam {
		sc.folder = int64(mapi.PrivateFIDJunk)
	}
	// The reasons aggregate every signal that fired (SPF/DKIM/DMARC, DNSBL zones,
	// Bayesian, SA rules), so an admin can debug a false positive.
	reasons := strings.Join(sc.verdict.Reasons, "; ")
	if s.logger != nil {
		s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "spam.scored", RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "score": sc.verdict.Score, "spam": sc.verdict.Spam, "reasons": reasons}})
	}
	verdictLabel := "ham"
	if sc.verdict.Spam {
		verdictLabel = "spam"
	}
	observability.RecordAntispam(verdictLabel, string(sc.verdict.SPF), string(sc.verdict.DKIM), string(sc.verdict.DMARC))
	s.recordVerdict(sc.verdict, ip, reasons, received)
	s.recordDMARC(sc, ip, received)
	return sc
}

func (s *session) prependAuthAndBIMI(raw []byte, verdict antispam.Verdict, fromDom string, stripped []byte) []byte {
	var bimiAR *antispam.BIMIRecord
	var bimiHdr string
	if verdict.DMARC == antispam.AuthPass && fromDom != "" {
		sel := bimi.ParseSelectorHeader(raw)
		res := s.bimiLookupResolver()
		var roots []*x509.Certificate
		if s.bimiRoots != nil {
			roots = s.bimiRoots()
		}
		br := bimi.EvaluateWithOptions(context.Background(), res, fromDom, true, verdict.DMARCPolicy, bimi.EvaluateOptions{
			Selector:   sel,
			HTTPClient: s.bimiClient,
			ExtraRoots: roots,
		})
		if br.Status != "" && br.Status != "none" {
			bimiAR = &antispam.BIMIRecord{Status: br.Status, Domain: fromDom, Selector: br.Selector}
		} else if br.Status == "none" {
			bimiAR = &antispam.BIMIRecord{Status: "none", Domain: fromDom, Selector: sel}
		}
		bimiHdr = formatBIMIHeaders(br)
	}
	ar := antispam.AuthResultsFieldWithBIMI(s.authservID, verdict, s.from, fromDom, bimiAR)
	return append([]byte(bimiHdr+ar), stripped...)
}

func (s *session) bimiLookupResolver() bimi.Resolver {
	if s.bimiResolver != nil {
		return s.bimiResolver
	}
	return net.DefaultResolver
}

func formatBIMIHeaders(br bimi.Result) string {
	if br.Location == "" {
		return ""
	}
	lines := []string{"BIMI-Location: " + br.Location + "\r\n"}
	if br.Verified {
		lines = append(lines, "BIMI-Verified: true\r\n")
		if len(br.IndicatorSVG) > 0 {
			lines = append(lines, "BIMI-Indicator: "+base64.StdEncoding.EncodeToString(br.IndicatorSVG)+"\r\n")
		}
	} else {
		lines = append(lines, "BIMI-Verified: false\r\n")
	}
	return strings.Join(lines, "")
}

// recordVerdict persists the verdict for the admin Spam History view. It is
// fail-open: a history write must never fail the delivery.
func (s *session) recordVerdict(v antispam.Verdict, ip net.IP, reasons string, received time.Time) {
	if s.history == nil {
		return
	}
	addr := ""
	if ip != nil {
		addr = ip.String()
	}
	rec := directory.SpamVerdict{Time: received.Unix(), MailFrom: s.from, RemoteAddr: addr, Score: v.Score, Spam: v.Spam, Reasons: reasons}
	if err := s.history.RecordSpamVerdict(rec); err != nil && s.logger != nil {
		s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "spam.history.fail", RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}, Err: err.Error()})
	}
}

// deliverTargets files the message into every local and remote recipient's mailbox.
func (s *session) deliverTargets(sc scoring, avInfo sieve.VirusInfo, received time.Time) error {
	batches := map[int][]DeliverItem{}
	for _, t := range s.targets {
		if err := s.deliverOneSessionTarget(batches, t, sc, avInfo, received); err != nil {
			return err
		}
	}
	if err := flushRemoteBatchesWithContext(s.traceSpan.ctx, batches, s.from, received); err != nil {
		traceRemoteBatchOutcome(s.traceIDs, s.traceSpan.rootSpanID, batches, err, received)
		observability.RecordMTADelivery("deferred", "")
		s.logDeliveryFailure(target{addr: "remote-batch", path: ""}, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	traceRemoteBatchOutcome(s.traceIDs, s.traceSpan.rootSpanID, batches, nil, received)
	for _, items := range batches {
		for idx := range items {
			observability.RecordMTADelivery("delivered", addrDomain(items[idx].Address))
			s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "delivery.ok", User: items[idx].Address, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}})
		}
	}
	s.emitLocalSuccessDSNs(received)
	return nil
}

func (s *session) deliverOneSessionTarget(batches map[int][]DeliverItem, t target, sc scoring, avInfo sieve.VirusInfo, received time.Time) error {
	if t.publicFolder != nil {
		return s.deliverSessionPublicFolder(t, sc, received)
	}
	if isMailboxMoveLocked(s.accounts, t.addr) {
		return &smtp.TempError{Message: "4.3.2 mailbox move in progress, please retry later"}
	}
	tRaw, tFolder := s.recipientFiling(t, sc)
	tRaw = markDeliveryHeaders(t, tRaw)
	tRaw, tFolder, becSkip := applyBECOverrideMap(s.becOverrides, t.addr, tRaw, tFolder, s.from)
	if becSkip {
		return nil
	}
	meta := buildSessionDeliveryMeta(s, t, sc, avInfo, tFolder)
	if t.remote {
		appendRemoteBatchWithMeta(batches, t, tRaw, nil, tFolder, meta)
		attachRemoteItemTrace(batches[t.homeserver], s.traceIDs[strings.ToLower(t.addr)], s.traceSpan.traceparent, s.traceSpan.tracestate)
		return nil
	}
	if err := deliverWithMeta(s.accounts, s.from, t.addr, t.path, tRaw, received, tFolder, meta); err != nil {
		traceLocalDeliveryWithSpan(s.traceIDs, t.addr, tFolder, 0, err, received, "", s.traceSpan.rootSpanID)
		observability.RecordMTADelivery("deferred", addrDomain(t.addr))
		s.logDeliveryFailure(t, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	traceLocalDeliveryWithSpan(s.traceIDs, t.addr, tFolder, 0, nil, received, "", s.traceSpan.rootSpanID)
	processInboundAutocrypt(s.accounts, t.addr, t.path, sc.original, received, tFolder == int64(mapi.PrivateFIDJunk), s.logger)
	observability.RecordMTADelivery("delivered", addrDomain(t.addr))
	s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "delivery.ok", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}})
	return nil
}

func (s *session) deliverSessionPublicFolder(t target, sc scoring, received time.Time) error {
	tRaw := withReturnPath(markDeliveryHeaders(t, sc.raw), s.from)
	if err := deliverToPublicFolder(t.addr, *t.publicFolder, tRaw, received, 0); err != nil {
		traceLocalDelivery(s.traceIDs, t.addr, t.publicFolder.FolderID, 0, err, received)
		observability.RecordMTADelivery("deferred", addrDomain(t.addr))
		s.logDeliveryFailure(t, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	traceLocalDelivery(s.traceIDs, t.addr, t.publicFolder.FolderID, 0, nil, received)
	observability.RecordMTADelivery("delivered", addrDomain(t.addr))
	s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "delivery.ok", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "public_folder": t.publicFolder.FolderID}})
	return nil
}

func (s *session) emitLocalSuccessDSNs(when time.Time) {
	s.emitTargetSuccessDSNs(s.targets, when)
}

func (s *session) emitTargetSuccessDSNs(targets []target, when time.Time) {
	if s.from == "" {
		return
	}
	for _, t := range targets {
		if !NotifySuccessWanted(t.notify) {
			continue
		}
		report, err := SuccessDSN(s.authservID, s.from, t.addr, "recipient accepted and delivered locally", s.envid, t.orcpt, when)
		if err != nil {
			logPassFailure("success-dsn", s.from, logging.Fields{"recipient": t.addr}, err)
			continue
		}
		prio := ResolveOutboundPriority(s.from, s.authUser != "", s.mtPriority, s.mtPrioritySet, nil, nil)
		if err := EmitDSNReportWithPriority(s.accounts, s.spool, s.from, report, when, prio); err != nil {
			logPassFailure("success-dsn-deliver", s.from, logging.Fields{"recipient": t.addr}, err)
		} else {
			traceDSNEmitted(s.traceIDs, t.addr, "success", "local success DSN emitted", when)
		}
	}
}

// logDeliveryFailure records a delivery that did not file the message. A
// database that condemns the mailbox is recorded under its own event as well,
// because the reply is a deferral either way: the sender retries for days and
// the operator's only sign is the repeat, which delivery.fail alone does not
// separate from a disk or lock failure that clears on its own. The mailbox needs
// a repair pass before any of that mail can land.
func (s *session) logDeliveryFailure(t target, err error) {
	s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "delivery.fail", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from}, Err: err.Error()})
	if !objectstore.IsPermanentDBFailure(err) {
		return
	}
	observability.RecordMailboxFailure()
	s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "delivery.mailbox_unusable", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "mailbox": t.path}, Err: err.Error()})
}

func addrDomain(addr string) string {
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return ""
	}
	return dom
}

// markDeliveryHeaders prepends delivery headers for catch-all and subaddressed deliveries.
// RFC 5233 subaddresses receive Delivered-To and X-Original-To headers recording the original
// tagged envelope recipient. Catch-all deliveries receive Delivered-To recording the unowned address.
func markDeliveryHeaders(t target, raw []byte) []byte {
	if t.routingRule != "" || len(t.extraHeaders) > 0 {
		return applyRoutingHeaders(t, raw)
	}
	if !printableAddress(t.addr) {
		return raw
	}
	if subaddress.Is(t.addr) {
		hdr := "Delivered-To: " + t.addr + "\r\n" + "X-Original-To: " + t.addr + "\r\n"
		return append([]byte(hdr), raw...)
	}
	if t.catchAll {
		return append([]byte("Delivered-To: "+t.addr+"\r\n"), raw...)
	}
	return raw
}

// markCatchAll is kept for backwards compatibility with catch-all tests.
func markCatchAll(t target, raw []byte) []byte {
	return markDeliveryHeaders(t, raw)
}

// printableAddress reports whether an address is safe to place in a header value.
func printableAddress(addr string) bool {
	if addr == "" {
		return false
	}
	for i := range len(addr) {
		if addr[i] <= ' ' || addr[i] > '~' {
			return false
		}
	}
	return true
}

// recipientFiling applies the per-recipient overrides, which re-decide only this
// recipient's Junk filing and the X-Spam flag, never the score, which is intrinsic
// to the message. Precedence, strongest first: an operator block is absolute; a
// recipient's own block narrows an operator allow (or blocks independently); an
// operator allow files to the inbox; a recipient's own allow rescues the message,
// but never a hard DMARC failure (a spoof a user cannot tell from the real
// sender); finally a per-recipient threshold re-evaluates a purely score-driven
// verdict. Every lookup is fail-open.
func (s *session) recipientFiling(t target, sc scoring) ([]byte, int64) {
	if !sc.scored {
		return sc.raw, sc.folder
	}
	v := sc.verdict
	userAction := s.recipientAction(t, sc)
	switch {
	case v.AccessAction == antispam.AccessBlock:
		// Operator block, absolute; the message-level Junk filing stands.
		return sc.raw, sc.folder
	case userAction == antispam.AccessBlock:
		return retagged(sc, true), int64(mapi.PrivateFIDJunk)
	case v.AccessAction == antispam.AccessAllow:
		// Operator allow, the message-level inbox filing stands (a hard DMARC
		// failure already left it Junk inside the scorer).
		return sc.raw, sc.folder
	case userAction == antispam.AccessAllow && !v.DMARCReject:
		return retagged(sc, false), int64(mapi.PrivateFIDInbox)
	}
	return s.thresholdFiling(t, sc)
}

// recipientAction reads the recipient's own allow/block rules. An operator block
// makes them moot, so the lookup is skipped in that case.
func (s *session) recipientAction(t target, sc scoring) string {
	if s.recipAccess == nil || sc.verdict.AccessAction == antispam.AccessBlock {
		return ""
	}
	rules, err := s.recipAccess.RecipientRulesForMaildir(t.path)
	switch {
	case err != nil:
		// Fail-open, but not silent: without this a DB fault would revert the
		// recipient's personal allow/block to the score default with no operator
		// signal at all.
		if s.logger != nil {
			logging.SettingsReadFailed(s.logger, "mta", "recipient_rules",
				"recipient spam rules skipped, using message-level verdict", err)
		}
		return ""
	case len(rules) > 0:
		return antispam.NewAccessList(rules).Action(s.from, sc.fromDom)
	}
	return ""
}

// thresholdFiling re-evaluates a purely score-driven verdict against the
// recipient's own spam threshold.
func (s *session) thresholdFiling(t target, sc scoring) ([]byte, int64) {
	if s.thresholds == nil {
		return sc.raw, sc.folder
	}
	override, ok, err := s.thresholds.SpamThresholdForMaildir(t.path)
	switch {
	case err != nil:
		if s.logger != nil {
			logging.SettingsReadFailed(s.logger, "mta", "spam_threshold",
				"recipient threshold skipped, using default", err)
		}
	case ok:
		spam := sc.verdict.Score >= override
		folder := int64(mapi.PrivateFIDInbox)
		if spam {
			folder = int64(mapi.PrivateFIDJunk)
		}
		return retagged(sc, spam), folder
	}
	return sc.raw, sc.folder
}

// retagged re-tags the untagged wire form with the message's verdict, overriding
// only its spam flag.
func retagged(sc scoring, spam bool) []byte {
	v := sc.verdict
	v.Spam = spam
	return antispam.Tag(sc.original, v)
}

// queueRelay hands the external recipients to the durable relay spool. Once
// Enqueue commits, the worker owns their delivery (and retry), so returning
// success here lets the server answer 250, the message is no longer at risk of
// loss.
func (s *session) queueRelay(raw []byte, received time.Time) error {
	if len(s.relayTargets) == 0 {
		return nil
	}
	// Only an authenticated submission has had its From checked by sendas, so only
	// it carries the author's DKIM signature. An unauthenticated session relays
	// only a bounce to a rewritten (SRS) sender, whose From is whatever the
	// reporting server wrote.
	enqueue := s.spool.EnqueueDSNWithOptions
	if s.authUser == "" {
		enqueue = s.spool.EnqueueForwardWithOptions
	} else {
		raw = injectOutboundAutocrypt(s.accounts, s.from, raw)
	}
	prio := s.transactionalQueuePriority(raw)
	enqSpan, endEnq := newChildSpanInfo(s.traceSpan.ctx, "relay.enqueue")
	defer endEnq()
	verpRcpts, plainRcpts := splitVERPTargets(s.relayTargets, s.verpSources)
	if len(plainRcpts) > 0 {
		err := enqueueRelayTargetsEncrypted(s.from, plainRcpts, raw, func(batch []relay.DSNRecipient, body []byte) error {
			return enqueue(s.from, s.ret, s.envid, batch, body, received, s.enqueueOptionsWithTrace(prio, false, enqSpan))
		})
		if err != nil {
			return s.handleQueueRelayErrorWithSpan(err, received, enqSpan)
		}
	}
	for _, rcpt := range verpRcpts {
		src := s.verpSources[strings.ToLower(strings.TrimSpace(rcpt.Addr))]
		envFrom := s.from
		if minted, ok := mintVERPAddress(directory.VERPSourceMList, src, rcpt.Addr, domainPart(src), s.from, received); ok {
			envFrom = minted
		}
		err := enqueueRelayTargetsEncrypted(s.from, []relay.DSNRecipient{rcpt}, raw, func(batch []relay.DSNRecipient, body []byte) error {
			return enqueue(envFrom, s.ret, s.envid, batch, body, received, s.enqueueOptionsWithTrace(prio, false, enqSpan))
		})
		if err != nil {
			return s.handleQueueRelayErrorWithSpan(err, received, enqSpan)
		}
	}
	traceRelayQueuedWithSpan(s.traceIDs, relayAddrs(s.relayTargets), s.requireTLS, s.authUser == "", nil, received, enqSpan.rootSpanID, s.traceSpan.rootSpanID)
	s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "relay.queued", User: s.authUser, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "recipients": len(s.relayTargets)}})
	return nil
}

func (s *session) handleQueueRelayErrorWithSpan(err error, received time.Time, sp traceSpanInfo) error {
	traceRelayQueuedWithSpan(s.traceIDs, relayAddrs(s.relayTargets), s.requireTLS, s.authUser == "", err, received, sp.rootSpanID, s.traceSpan.rootSpanID)
	if strings.Contains(err.Error(), "required recipient encryption key") {
		return &smtp.PermError{Message: "5.7.1 " + err.Error()}
	}
	s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "relay.fail", User: s.authUser, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "recipients": len(s.relayTargets)}, Err: err.Error()})
	return &smtp.TempError{Message: "4.3.0 could not queue the message, please retry later"}
}

// queueForwards spools each forward group under its domain: the envelope sender
// rewritten with SRS and the message sealed with ARC, never author-signed. body
// is the inbound copy carrying this server's Authentication-Results, without the
// local X-Spam tags.
func (s *session) queueForwards(body []byte, received time.Time) error {
	for _, g := range s.forwards {
		from := s.forwarding.ReversePath(s.from, g.domain, received)
		sealed := s.forwarding.Seal(body, g.domain, received)
		prio := ResolveOutboundPriority(s.from, s.authUser != "", s.mtPriority, s.mtPrioritySet, g.priority, body)
		enqSpan, endEnq := newChildSpanInfo(s.traceSpan.ctx, "relay.enqueue.forward")
		err := s.enqueueForwardGroupWithTrace(g, from, sealed, prio, received, enqSpan)
		endEnq()
		if err != nil {
			traceRelayQueuedWithSpan(s.traceIDs, relayAddrs(g.rcpts), s.requireTLS, true, err, received, enqSpan.rootSpanID, s.traceSpan.rootSpanID)
			s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "forward.fail", RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "domain": g.domain, "recipients": len(g.rcpts)}, Err: err.Error()})
			return &smtp.TempError{Message: "4.3.0 could not queue the message, please retry later"}
		}
		traceRelayQueuedWithSpan(s.traceIDs, relayAddrs(g.rcpts), s.requireTLS, true, nil, received, enqSpan.rootSpanID, s.traceSpan.rootSpanID)
		s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "forward.queued", RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "domain": g.domain, "recipients": len(g.rcpts)}})
	}
	return nil
}

func (s *session) enqueueOptionsWithTrace(prio int, localRelease bool, sp traceSpanInfo) relay.EnqueueOptions {
	return relay.EnqueueOptions{
		RequireTLS:           s.requireTLS,
		MTPriority:           prio,
		FutureReleaseRequest: s.futureReleaseRequest,
		ReleaseAt:            s.releaseAt,
		DeliverByAt:          s.deliverByAt,
		DeliverByMode:        s.deliverByMode,
		DeliverByTrace:       s.deliverByTrace,
		LocalRelease:         localRelease,
		Traceparent:          sp.traceparent,
		Tracestate:           sp.tracestate,
	}
}

func (s *session) queueLocalFutureRelease(raw []byte, received time.Time) error {
	if len(s.targets) == 0 {
		return nil
	}
	if s.spool == nil {
		return &smtp.TempError{Message: "4.3.0 future release queue unavailable"}
	}
	rcpts := make([]relay.DSNRecipient, 0, len(s.targets))
	for _, t := range s.targets {
		rcpts = append(rcpts, relay.DSNRecipient{Addr: t.addr, Notify: t.notify, ORCPT: t.orcpt})
	}
	prio := s.transactionalQueuePriority(raw)
	enqSpan, endEnq := newChildSpanInfo(s.traceSpan.ctx, "relay.enqueue.future_release")
	defer endEnq()
	if err := s.spool.EnqueueDSNWithOptions(s.from, s.ret, s.envid, rcpts, raw, received, s.enqueueOptionsWithTrace(prio, true, enqSpan)); err != nil {
		s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "future_release.fail", User: s.authUser, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "recipients": len(rcpts)}, Err: err.Error()})
		return &smtp.TempError{Message: "4.3.0 could not queue future release message, please retry later"}
	}
	return nil
}

func (s *session) enqueueForwardGroupWithTrace(g forwardGroup, srsFrom string, sealed []byte, prio int, received time.Time, sp traceSpanInfo) error {
	opts := s.enqueueOptionsWithTrace(prio, false, sp)
	verpRcpts, plainRcpts := splitVERPTargets(g.rcpts, s.verpSources)
	if len(plainRcpts) > 0 {
		if err := s.spool.EnqueueForwardWithOptions(srsFrom, s.ret, s.envid, plainRcpts, sealed, received, opts); err != nil {
			return err
		}
	}
	for _, rcpt := range verpRcpts {
		src := s.verpSources[strings.ToLower(strings.TrimSpace(rcpt.Addr))]
		envFrom := srsFrom
		if minted, ok := mintVERPAddress(directory.VERPSourceMList, src, rcpt.Addr, g.domain, s.from, received); ok {
			envFrom = minted
		}
		if err := s.spool.EnqueueForwardWithOptions(envFrom, s.ret, s.envid, []relay.DSNRecipient{rcpt}, sealed, received, opts); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) Reset() {
	s.from = ""
	s.targets = nil
	s.relayTargets = nil
	s.forwards = nil
	s.ret = ""
	s.envid = ""
	s.requireTLS = false
	s.directSendConnector = nil
	s.mtPriority = 0
	s.mtPrioritySet = false
	s.futureReleaseRequest = ""
	s.releaseAt = time.Time{}
	s.deliverByAt = time.Time{}
	s.deliverByMode = ""
	s.deliverByTrace = false
	s.traceIDs = nil
	s.traceSpan = traceSpanInfo{}
	s.becOverrides = nil
	s.spamTraps = nil
	s.spamTrapForced = false
	s.matrixWebhooks = nil
	s.matrixDropped = false
	s.matrixRelayPrio = nil
	s.moderatedLists = nil
	s.verpSources = nil
	s.verpEnvelopes = nil
	s.lmtpEntries = nil
}
func (s *session) Logout() error { return nil }

// relayAddrs projects the external recipients' addresses for the antivirus
// recipient list, which takes plain addresses without their DSN parameters.
func relayAddrs(rs []relay.DSNRecipient) []string {
	addrs := make([]string, len(rs))
	for i, r := range rs {
		addrs[i] = r.Addr
	}
	return addrs
}

// clientIP extracts the IP from a "host:port" remote address (nil if unparseable),
// for SPF and DNS blocklist checks.
func clientIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}

// fromHeaderDomain parses the From header's domain from a raw message for DMARC
// alignment, or "" when the header is absent or unparseable.
func fromHeaderDomain(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	addr, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return ""
	}
	if at := strings.LastIndex(addr.Address, "@"); at >= 0 {
		return strings.ToLower(addr.Address[at+1:])
	}
	return ""
}

// Deliver resolves each recipient address to its local mailbox and appends the
// raw message to that mailbox's INBOX. from is the envelope sender (the
// return-path), used as the destination of any out-of-office auto-reply.
// Addresses with no local mailbox are returned as unresolved, so callers can
// report partial delivery rather than silently dropping them. Deliver never
// relays; an automated notification that may leave the server (the out-of-office
// reply) hands its unresolved recipients to relayAutomated. User-composed send
// paths that should relay external recipients use DeliverAndRelay.
func Deliver(accounts directory.Accounts, from string, recipients []string, raw []byte, received time.Time) (unresolved []string, err error) {
	return deliverEach(accounts, from, recipients, raw, withReturnPath(raw, from), received)
}

// DeliverDirect delivers authorized system messages (such as phishing awareness
// simulations) directly into local or clustered recipient Inboxes without running
// Antispam, Anti-BEC, or DLP checks.
func DeliverDirect(accounts directory.Accounts, from string, recipients []string, raw []byte, received time.Time) (unresolved []string, err error) {
	if accounts == nil {
		return append([]string(nil), recipients...), nil
	}
	stored := withReturnPath(raw, from)
	batches := map[int][]DeliverItem{}
	for _, rcpt := range recipients {
		resolved, dErr := deliverOneDirectRecipient(accounts, batches, from, rcpt, raw, stored, received)
		if dErr != nil {
			return unresolved, dErr
		}
		if !resolved {
			unresolved = append(unresolved, rcpt)
		}
	}
	if err := flushRemoteBatches(batches, from, received); err != nil {
		return unresolved, err
	}
	return unresolved, nil
}

func deliverOneDirectRecipient(accounts directory.Accounts, batches map[int][]DeliverItem, from, rcpt string, raw, stored []byte, received time.Time) (bool, error) {
	if isMailboxMoveLocked(accounts, rcpt) {
		return true, &smtp.TempError{Message: "4.3.2 mailbox move in progress, please retry later"}
	}
	t, ok := resolveDeliveryTarget(accounts, rcpt)
	if !ok {
		if cfg, pfOK := resolvePublicFolderTarget(accounts, rcpt); pfOK {
			tStored := markDeliveryHeaders(target{addr: rcpt}, stored)
			return true, deliverToPublicFolder(rcpt, cfg, tStored, received, 0)
		}
		return false, nil
	}
	tRaw := markDeliveryHeaders(target{addr: rcpt}, raw)
	tStored := markDeliveryHeaders(target{addr: rcpt}, stored)
	return true, fileOrBatchTarget(accounts, batches, t, from, rcpt, tRaw, tStored, int64(mapi.PrivateFIDInbox), received)
}

// DeliverRetrieved files a message retrieved from a remote mailbox into the local
// mailbox of recipient. The message had its final delivery at the source, which
// wrote its Return-Path, so the header is kept as retrieved. The envelope sender is
// null, so a retrieved message never triggers a local out-of-office reply: the
// source already handled the original arrival, and a bulk pull must not flood the
// original senders.
func DeliverRetrieved(accounts directory.Accounts, recipient string, raw []byte, received time.Time) (unresolved []string, err error) {
	tids := traceSubmissionStart(accounts, "", []string{recipient}, raw, "fetchmail", received)
	unres, dErr := deliverEach(accounts, "", []string{recipient}, raw, raw, received)
	if len(unres) == 0 {
		traceLocalDelivery(tids, recipient, int64(mapi.PrivateFIDInbox), 0, dErr, received)
	}
	return unres, dErr
}

// deliverEach files stored into the INBOX of every recipient that resolves to a
// local mailbox, and returns the ones that do not. raw is the message as it
// arrived, which the passes that answer or forward it read.
func deliverEach(accounts directory.Accounts, from string, recipients []string, raw, stored []byte, received time.Time) (unresolved []string, err error) {
	if accounts == nil {
		return append([]string(nil), recipients...), nil
	}
	batches := map[int][]DeliverItem{}
	rejectedCount := 0
	for _, rcpt := range recipients {
		resolved, rejected, dErr := deliverOneLocalRecipient(accounts, batches, from, rcpt, raw, stored, received)
		if dErr != nil {
			return unresolved, dErr
		}
		if !resolved {
			unresolved = append(unresolved, rcpt)
		}
		if rejected {
			rejectedCount++
		}
	}
	if err := flushRemoteBatches(batches, from, received); err != nil {
		return unresolved, err
	}
	if rejectedCount > 0 && rejectedCount == len(recipients)-len(unresolved) {
		return unresolved, antiBECRejectError()
	}
	return unresolved, nil
}

func deliverOneLocalRecipient(accounts directory.Accounts, batches map[int][]DeliverItem, from, rcpt string, raw, stored []byte, received time.Time) (resolved, rejected bool, err error) {
	if isMailboxMoveLocked(accounts, rcpt) {
		return true, false, &smtp.TempError{Message: "4.3.2 mailbox move in progress, please retry later"}
	}
	t, ok := resolveDeliveryTarget(accounts, rcpt)
	if !ok {
		if cfg, pfOK := resolvePublicFolderTarget(accounts, rcpt); pfOK {
			tStored := markDeliveryHeaders(target{addr: rcpt}, stored)
			return true, false, deliverToPublicFolder(rcpt, cfg, tStored, received, 0)
		}
		return false, false, nil
	}
	tRaw, tStored, tFolder, skip, rej := prepareLocalTargetBEC(from, rcpt, raw, stored, received)
	if skip {
		return true, rej, nil
	}
	return true, false, fileOrBatchTarget(accounts, batches, t, from, rcpt, tRaw, tStored, tFolder, received)
}

func prepareLocalTargetBEC(from, rcpt string, raw, stored []byte, received time.Time) (outRaw, outStored []byte, folder int64, skip, rejected bool) {
	tRaw := markDeliveryHeaders(target{addr: rcpt}, raw)
	tStored := markDeliveryHeaders(target{addr: rcpt}, stored)
	return applyLocalAntiBEC(from, rcpt, tRaw, tStored, int64(mapi.PrivateFIDInbox), received)
}

func fileOrBatchTarget(accounts directory.Accounts, batches map[int][]DeliverItem, t target, from, rcpt string, tRaw, tStored []byte, folder int64, received time.Time) error {
	if t.remote {
		appendRemoteBatch(batches, t, tRaw, tStored, folder)
		return nil
	}
	return fileDelivery(accounts, from, rcpt, t.path, tRaw, tStored, received, folder)
}

type deliverResult struct {
	unresolved []string
	localRaw   []byte
}

type sendResult struct {
	unresolved  []string
	keepOwnCopy bool
}

// DeliverAndRelay is Deliver plus outbound relay: after local delivery, each
// recipient with no local mailbox that belongs to a foreign domain is queued in
// spool for delivery to its mail exchanger, instead of being returned
// unresolved. from is the relay envelope sender. Only authorized, user-composed
// send paths pass a non-nil spool; with a nil spool it is exactly Deliver.
//
// The returned unresolved holds only the genuinely undeliverable, a user-unknown
// in a local domain, or (when spool is nil) every external address.
func DeliverAndRelay(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time) (unresolved []string, err error) {
	res, err := sendAndRelay(accounts, spool, from, recipients, raw, received)
	return res.unresolved, err
}

// SendAndRelay is DeliverAndRelay for a path that files the sender's own Sent copy
// itself. keepOwnCopy is false when the mailbox the message was sent in the name of
// filed the only copy (its SentCopyConfig.Exclusive), and the caller then files none;
// it is true on every other send, and on every failure, so a failure cannot leave the
// message filed nowhere.
func SendAndRelay(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time) (unresolved []string, keepOwnCopy bool, err error) {
	res, err := sendAndRelay(accounts, spool, from, recipients, raw, received)
	return res.unresolved, res.keepOwnCopy, err
}

func sendAndRelay(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time) (sendResult, error) {
	return sendAndRelayDLP(accounts, spool, from, recipients, raw, received, DLPSendOptions{})
}

func sendAndRelayDLP(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time, opts DLPSendOptions) (sendResult, error) {
	res, err := deliverAndRelayWithDLP(accounts, spool, from, from, recipients, raw, received, opts)
	if err != nil {
		return sendResult{unresolved: res.unresolved, keepOwnCopy: true}, err
	}
	// The message is out. A mailbox this was sent in the name of keeps its own record
	// when it asked for one, so everyone with access to it sees what went out. It runs
	// last, and reports rather than returns a failure, because the mail has already
	// left and nothing here can take it back.
	only := fileRepresentedCopy(accounts, from, res.localRaw, received)
	recordSenderAutocomplete(accounts, from, recipients, raw)
	return sendResult{unresolved: res.unresolved, keepOwnCopy: !only}, nil
}

func recordSenderAutocomplete(accounts directory.Accounts, from string, recipients []string, raw []byte) {
	if accounts == nil || len(recipients) == 0 {
		return
	}
	mbox, ok := accounts.Resolve(from)
	if !ok || mbox == "" {
		return
	}
	entries := buildAutocompleteFromSend(recipients, raw)
	if len(entries) == 0 {
		return
	}
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		return
	}
	defer func() {
		if cErr := closeMailbox(st); cErr != nil {
			logSentCopy(from, "autocomplete-close", cErr)
		}
	}()
	if err := st.RecordAutocompleteRecipients(entries); err != nil {
		logSentCopy(from, "autocomplete-record", err)
	}
}

func buildAutocompleteFromSend(recipients []string, raw []byte) []oxcfg.AutocompleteEntry {
	displayByAddr := map[string]string{}
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		hdrs := []string{"To", "Cc"}
		for i := range hdrs {
			if list, lErr := msg.Header.AddressList(hdrs[i]); lErr == nil {
				for j := range list {
					if list[j].Name != "" {
						displayByAddr[strings.ToLower(list[j].Address)] = list[j].Name
					}
				}
			}
		}
	}
	out := make([]oxcfg.AutocompleteEntry, 0, len(recipients))
	for i := range recipients {
		addr := strings.TrimSpace(recipients[i])
		if addr == "" {
			continue
		}
		out = append(out, oxcfg.AutocompleteEntry{
			DisplayName: displayByAddr[strings.ToLower(addr)],
			Email:       addr,
		})
	}
	return out
}

// SendRenderings is SendAndRelay for a message sent in two renderings: plain MIME
// to plainTo and the TNEF form to richTo, the recipients whose PidTagSendRichInfo
// is true. The first group sent files the represented mailbox's record; the other
// group goes as a copy that files none, so the record is filed once. Every check
// and limit applies to both.
// SendRenderings sends plainTo and richTo using optional TNEF rendering with default DLP options.
func SendRenderings(accounts directory.Accounts, spool *relay.Spool, from string, plainTo []string, plain []byte, richTo []string, rich []byte, received time.Time) (keepOwnCopy bool, err error) {
	return SendRenderingsWithDLP(accounts, spool, from, plainTo, plain, richTo, rich, received, DLPSendOptions{})
}

// SendRenderingsWithDLP sends plainTo and richTo using separate MIME renderings
// while applying DLP options, filing the represented mailbox copy at most once.
func SendRenderingsWithDLP(accounts directory.Accounts, spool *relay.Spool, from string, plainTo []string, plain []byte, richTo []string, rich []byte, received time.Time, dlpOpts DLPSendOptions) (keepOwnCopy bool, err error) {
	// The two renderings are one message, so the recipient bound counts both.
	if len(plainTo)+len(richTo) > smtp.MaxRecipients {
		return true, ErrTooManyRecipients
	}
	if len(plainTo) == 0 {
		res, err := sendAndRelayDLP(accounts, spool, from, richTo, rich, received, dlpOpts)
		return res.keepOwnCopy, err
	}
	res, err := sendAndRelayDLP(accounts, spool, from, plainTo, plain, received, dlpOpts)
	if err != nil {
		return res.keepOwnCopy, err
	}
	if len(richTo) > 0 {
		richRes, err := deliverAndRelayWithDLP(accounts, spool, from, from, richTo, rich, received, dlpOpts)
		if err != nil {
			return res.keepOwnCopy, err
		}
		if len(richRes.unresolved) > 0 {
			logPassFailure("send-renderings", from, logging.Fields{"unresolved": strings.Join(richRes.unresolved, ",")}, "unresolved recipients")
		}
	}
	return res.keepOwnCopy, nil
}

// SplitLocalExternal routes hosted recipients to richTo (TNEF) and external
// recipients to plainTo unless allowExternalTNEF is enabled.
func SplitLocalExternal(accounts directory.Accounts, recipients []string, allowExternalTNEF bool) (plainTo, richTo []string) {
	for i := range recipients {
		addr := strings.TrimSpace(recipients[i])
		if addr == "" {
			continue
		}
		if allowExternalTNEF {
			richTo = append(richTo, addr)
			continue
		}
		if accounts != nil {
			if _, ok := accounts.Resolve(addr); ok {
				richTo = append(richTo, addr)
				continue
			}
		}
		plainTo = append(plainTo, addr)
	}
	return plainTo, richTo
}

// SendReport is DeliverAndRelay for a report an account sends, such as a read
// receipt: every check and limit applies to account, while the message travels
// with the null reverse-path its kind requires (RFC 8098 section 3), so a failed
// delivery is never reported back.
func SendReport(accounts directory.Accounts, spool *relay.Spool, account string, recipients []string, raw []byte, received time.Time) (unresolved []string, err error) {
	res, err := deliverAndRelay(accounts, spool, account, "", recipients, raw, received)
	return res.unresolved, err
}

// deliverAndRelay is the body of DeliverAndRelay up to the represented mailbox's
// copy. from is the account the checks and limits apply to and envelope the
// reverse-path the message travels with. localRaw is the copy local recipients
// received, which is what that copy files.
func deliverAndRelay(accounts directory.Accounts, spool *relay.Spool, from, envelope string, recipients []string, raw []byte, received time.Time) (deliverResult, error) {
	return deliverAndRelayWithDLP(accounts, spool, from, envelope, recipients, raw, received, DLPSendOptions{})
}

func deliverAndRelayWithDLP(accounts directory.Accounts, spool *relay.Spool, from, envelope string, recipients []string, raw []byte, received time.Time, dlpOpts DLPSendOptions) (deliverResult, error) {
	return deliverAndRelayWithOptions(accounts, spool, from, envelope, recipients, raw, received, submissionOpts{dlp: dlpOpts})
}

func deliverAndRelayWithOptions(accounts directory.Accounts, spool *relay.Spool, from, envelope string, recipients []string, raw []byte, received time.Time, opts submissionOpts) (deliverResult, error) {
	// Antivirus on the authenticated submission path (webmail, EWS, ROP, ActiveSync,
	// SMTP MSA via the send-later worker, and the local->local leg). A hit is
	// quarantined and the sender plus admins notified, and the send is blocked so no
	// Sent copy of the virus is filed; an unreachable clamd fails open.
	// The operator's inbound size limit. SMTP refuses an oversized message during
	// DATA; every other submission path arrives here instead, so the cap is applied
	// once at the point they all converge on.
	extConsumed, err := checkSubmissionPolicyOpts(accounts, spool, from, recipients, raw, received, opts.skipMailboxChecks)
	if err != nil {
		return deliverResult{unresolved: recipients}, err
	}
	raw, irmErr := applySubmissionIRM(accounts, from, recipients, raw, received)
	if irmErr != nil {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return deliverResult{unresolved: recipients}, irmErr
	}
	subSpan, endSub := newChildSpanInfo(context.Background(), "mta.submit")
	defer endSub()
	raw = observability.StripMessageTraceHeaders(raw)
	traceIDs := traceSubmissionStartWithSpan(accounts, from, recipients, raw, "", received, subSpan)
	if avDec, virusInfo := scanMessageLabelledWithTrace(accounts, avSubmission, from, recipients, raw, received, "", traceIDs); avDec == avHandled && virusInfo.Tested {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return deliverResult{}, ErrVirusBlocked
	}
	// A distribution-list recipient expands to its members before delivery; a list
	// whose posting privilege refuses this sender is reported as undeliverable.
	normalRcpts, done, modErr := holdSubmissionModeratedLists(accounts, spool, from, recipients, raw, received)
	if modErr != nil {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return deliverResult{unresolved: normalRcpts}, modErr
	}
	if done {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return deliverResult{localRaw: raw}, nil
	}
	expandedFrom := map[string]string{}
	forwardedFrom := map[string]string{}
	leaves, refused := expandRecipientListWithLineage(accounts, from, normalRcpts, expandedFrom)
	// A recipient with a mail-forward directive routes a copy to its destination; a
	// Redirect also drops the local copy. Destinations join the delivery set and flow
	// through the same local-then-relay path below, so a destination in a foreign
	// domain is relayed and an undeliverable one surfaces as unresolved for the caller
	// to bounce, never a silent drop.
	leaves, dests := applyForwardsWithLineage(accounts, leaves, forwardedFrom)
	leaves = append(leaves, dests...)
	leaves = applyWorkspaceCopiesWithLineage(accounts, from, leaves, forwardedFrom)
	raw = applySubmissionAutoLabel(accounts, from, leaves, raw, received)
	if err := checkSubmissionRequireLabel(raw); err != nil {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return deliverResult{unresolved: append(leaves, refused...)}, err
	}
	nextRaw, dlpHandled, dlpErr := applySubmissionDLPWithTrace(accounts, spool, from, from, leaves, raw, received, opts.dlp, traceIDs)
	if dlpErr != nil {
		return deliverResult{unresolved: append(leaves, refused...)}, dlpErr
	}
	if dlpHandled {
		return deliverResult{unresolved: refused, localRaw: raw}, nil
	}
	return finishSubmissionDeliveryOpts(accounts, spool, from, envelope, leaves, refused, expandedFrom, forwardedFrom, nextRaw, received, traceIDs, subSpan, opts)
}

func finishSubmissionDeliveryOpts(accounts directory.Accounts, spool *relay.Spool, from, envelope string, leaves, refused []string, expandedFrom, forwardedFrom map[string]string, raw []byte, received time.Time, traceIDs map[string]string, subSpan traceSpanInfo, opts submissionOpts) (deliverResult, error) {
	if handled, trRes, trErr := applySubmissionTransportRulesWithTrace(accounts, spool, from, envelope, leaves, refused, expandedFrom, forwardedFrom, raw, received, traceIDs); handled {
		return trRes, trErr
	}
	mxPlan := applySubmissionRoutingMatrix(accounts, from, leaves, raw, received)
	leaves = mxPlan.kept
	refused = append(refused, mxPlan.refused...)
	for _, rcpt := range leaves {
		upd, sErr := applySensitivityForRuleItem(accounts, from, rcpt, "", false, raw, received)
		if sErr != nil {
			return deliverResult{unresolved: append(leaves, refused...)}, sErr
		}
		raw = upd
	}
	leaves = applySubmissionInboundRoutes(accounts, from, leaves, raw, received)
	localRaw, relayRaw := outgoingCopies(accounts, from, raw)
	localRaw = injectOutboundAutocrypt(accounts, from, localRaw)
	relayRaw = injectOutboundAutocrypt(accounts, from, relayRaw)
	localRaw, relayRaw, sigErr := applySubmissionCentralSignatures(accounts, from, leaves, localRaw, relayRaw, received)
	if sigErr != nil {
		return deliverResult{unresolved: append(leaves, refused...)}, sigErr
	}
	if err := deliverSubmissionMatrixTargets(accounts, envelope, mxPlan.direct, localRaw, received); err != nil {
		return deliverResult{unresolved: append(leaves, refused...)}, err
	}
	prio := mxPlan.relayPrio
	if opts.prioritySet {
		p := relay.ClampPriority(opts.priority)
		prio = &p
	}
	unresolved, err := relayIfUnresolvedWithVERP(accounts, spool, envelope, leaves, localRaw, relayRaw, received, traceIDs, subSpan, prio, expandedFrom, opts)
	if err != nil {
		return deliverResult{unresolved: append(unresolved, refused...)}, err
	}
	journalSubmission(accounts, spool, from, raw, leaves, expandedFrom, forwardedFrom, received)
	return deliverResult{unresolved: append(unresolved, refused...), localRaw: localRaw}, nil
}

func relayIfUnresolvedWithVERP(accounts directory.Accounts, spool *relay.Spool, envelope string, leaves []string, localRaw, relayRaw []byte, received time.Time, traceIDs map[string]string, subSpan traceSpanInfo, rulePrio *int, expandedFrom map[string]string, opts submissionOpts) ([]string, error) {
	unresolved, err := Deliver(accounts, envelope, leaves, localRaw, received)
	traceDeliveredLeavesWithParent(traceIDs, leaves, unresolved, err, received, subSpan.rootSpanID)
	if err != nil {
		return unresolved, err
	}
	if spool != nil && len(unresolved) > 0 {
		return relayUnresolvedWithVERPSpan(accounts, spool, envelope, unresolved, relayRaw, received, traceIDs, subSpan, rulePrio, expandedFrom, opts)
	}
	return unresolved, nil
}

func traceDeliveredLeavesWithParent(traceIDs map[string]string, leaves, unresolved []string, err error, when time.Time, parentSID string) {
	if len(traceIDs) == 0 {
		return
	}
	unres := make(map[string]bool, len(unresolved))
	for i := range unresolved {
		unres[strings.ToLower(strings.TrimSpace(unresolved[i]))] = true
	}
	for i := range leaves {
		if !unres[strings.ToLower(strings.TrimSpace(leaves[i]))] {
			traceLocalDeliveryWithSpan(traceIDs, leaves[i], int64(mapi.PrivateFIDInbox), 0, err, when, "", parentSID)
		}
	}
}

func checkSubmissionPolicyOpts(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, now time.Time, skipMailboxChecks bool) (int, error) {
	if err := overSubmissionBounds(raw, len(recipients)); err != nil {
		return 0, err
	}
	if !skipMailboxChecks {
		if err := overSendQuota(accounts, from); err != nil {
			return 0, err
		}
		if err := checkOrgStorageLimit(accounts, from); err != nil {
			return 0, err
		}
		if spool != nil {
			if err := limitOutbound(accounts, from, recipients); err != nil {
				return 0, err
			}
		}
	}
	if spool != nil {
		return consumeOrgDailySend(accounts, from, recipients, now)
	}
	return 0, nil
}

// outgoingCopies applies the per-tenant outgoing display name: the From display
// name is rewritten separately for the local-delivery copy (the sender domain's
// internal template) and the relayed copy (its external template), when the
// sender's domain customizes it. An empty name for a direction leaves that copy's
// From untouched.
func outgoingCopies(accounts directory.Accounts, from string, raw []byte) (localRaw, relayRaw []byte) {
	r, ok := accounts.(senderNameResolver)
	if !ok {
		return raw, raw
	}
	in, ex, err := r.OutgoingDisplayNames(from)
	if err != nil {
		// The message still goes out with the sender's own From; the operator needs
		// to see why the tenant's display name was not applied.
		logPassFailure("outgoing-display-name", from, nil, err)
		return raw, raw
	}
	return RewriteFromDisplayName(raw, in), RewriteFromDisplayName(raw, ex)
}

func relayUnresolvedWithPriority(accounts directory.Accounts, spool *relay.Spool, from string,
	unresolved []string, relayRaw []byte, received time.Time, traceIDs map[string]string, rulePrio *int) ([]string, error) {
	return relayUnresolvedWithVERPSpan(accounts, spool, from, unresolved, relayRaw, received, traceIDs, traceSpanInfo{}, rulePrio, nil, submissionOpts{})
}

func relayUnresolvedWithVERPSpan(accounts directory.Accounts, spool *relay.Spool, from string,
	unresolved []string, relayRaw []byte, received time.Time, traceIDs map[string]string, subSpan traceSpanInfo, rulePrio *int, expandedFrom map[string]string, opts submissionOpts) ([]string, error) {
	var external, stuck []string
	for _, rcpt := range unresolved {
		if ext, err := isRelayable(accounts, rcpt); err == nil && ext {
			external = append(external, rcpt)
		} else {
			stuck = append(stuck, rcpt)
		}
	}
	if len(external) == 0 {
		return stuck, nil
	}
	prio := ResolveOutboundPriority(from, true, 0, false, rulePrio, relayRaw)
	enqSpan, endEnq := newChildSpanInfo(subSpan.ctx, "relay.enqueue.submission")
	defer endEnq()
	if err := enqueueUnresolvedExternalWithTrace(spool, from, external, relayRaw, received, prio, expandedFrom, opts, enqSpan); err != nil {
		traceRelayQueuedWithSpan(traceIDs, external, false, false, err, received, enqSpan.rootSpanID, subSpan.rootSpanID)
		return stuck, err
	}
	traceRelayQueuedWithSpan(traceIDs, external, false, false, nil, received, enqSpan.rootSpanID, subSpan.rootSpanID)
	return stuck, nil
}

func enqueueUnresolvedExternalWithTrace(spool *relay.Spool, from string, external []string, relayRaw []byte, received time.Time, prio int, expandedFrom map[string]string, opts submissionOpts, sp traceSpanInfo) error {
	verpAddrs, plainAddrs := splitSubmissionVERPAddrs(external, expandedFrom, opts)
	if len(plainAddrs) > 0 {
		err := enqueueExternalEncrypted(from, plainAddrs, relayRaw, func(batch []string, body []byte) error {
			rcpts := make([]relay.DSNRecipient, len(batch))
			for i := range batch {
				rcpts[i] = relay.DSNRecipient{Addr: batch[i]}
			}
			return spool.EnqueueDSNWithOptions(from, "", "", rcpts, body, received, relay.EnqueueOptions{MTPriority: prio, Traceparent: sp.traceparent, Tracestate: sp.tracestate})
		})
		if err != nil {
			return err
		}
	}
	for _, item := range verpAddrs {
		envFrom := from
		if minted, ok := mintVERPAddress(item.sourceType, item.sourceAddr, item.rcpt, domainPart(item.sourceAddr), from, received); ok {
			envFrom = minted
		}
		err := enqueueExternalEncrypted(from, []string{item.rcpt}, relayRaw, func(batch []string, body []byte) error {
			rcpts := []relay.DSNRecipient{{Addr: batch[0]}}
			return spool.EnqueueDSNWithOptions(envFrom, "", "", rcpts, body, received, relay.EnqueueOptions{MTPriority: prio, Traceparent: sp.traceparent, Tracestate: sp.tracestate})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

type verpTargetSpec struct {
	rcpt       string
	sourceType string
	sourceAddr string
}

func splitSubmissionVERPAddrs(external []string, expandedFrom map[string]string, opts submissionOpts) (verpAddrs []verpTargetSpec, plainAddrs []string) {
	for _, rcpt := range external {
		if opts.verpSourceType != "" && opts.verpSourceAddr != "" {
			verpAddrs = append(verpAddrs, verpTargetSpec{rcpt: rcpt, sourceType: opts.verpSourceType, sourceAddr: opts.verpSourceAddr})
			continue
		}
		if src := expandedFrom[strings.ToLower(strings.TrimSpace(rcpt))]; src != "" {
			verpAddrs = append(verpAddrs, verpTargetSpec{rcpt: rcpt, sourceType: directory.VERPSourceMList, sourceAddr: src})
			continue
		}
		plainAddrs = append(plainAddrs, rcpt)
	}
	return verpAddrs, plainAddrs
}

// applyForwards consults each resolved recipient's mail-forward directive and splits
// the set into the addresses delivered to their own mailbox (every recipient without
// a forward, and every CC recipient, which keeps its local copy) and the forward
// destinations to route. A Redirect recipient is dropped from the local set so only
// the destination receives it. Destinations are de-duplicated and a self-forward
// (destination equal to the recipient) is ignored. A directory without a Forwarder
// has no forwarding and the recipients pass through unchanged.
//
// The destinations are routed by the caller through the ordinary local-then-relay
// path, so a forwarded copy is never itself re-forwarded (one hop) and an
// undeliverable destination becomes unresolved rather than vanishing. This is the
// submission path: the envelope sender is the authenticated user, a hosted address,
// so the copy needs no SRS rewrite and keeps the author signature its From earned.
// Mail arriving over SMTP takes its forwards in session.routeResolved instead.
func applyForwardsWithLineage(accounts directory.Accounts, recipients []string, forwardedFrom map[string]string) (locals, dests []string) {
	fwder, ok := accounts.(directory.Forwarder)
	if !ok {
		return recipients, nil
	}
	seen := map[string]bool{}
	for _, rcpt := range recipients {
		keepLocal, dest := resolveSingleForward(fwder, rcpt)
		if keepLocal {
			locals = append(locals, rcpt)
		}
		if dest == "" {
			continue
		}
		recordForwardMap(forwardedFrom, rcpt, dest)
		if !seen[dest] {
			seen[dest] = true
			dests = append(dests, dest)
		}
	}
	return locals, dests
}

func resolveSingleForward(fwder directory.Forwarder, rcpt string) (keepLocal bool, dest string) {
	fi, has, err := fwder.GetForward(rcpt)
	if err != nil || !has || fi.Destination == "" || isSameMailbox(fi.Destination, rcpt) {
		return true, ""
	}
	if fi.ExpiresAt > 0 && time.Now().UTC().Unix() >= fi.ExpiresAt {
		return true, ""
	}
	return fi.Type == directory.ForwardCC, strings.ToLower(strings.TrimSpace(fi.Destination))
}

func recordForwardMap(forwardedFrom map[string]string, owner, dest string) {
	if forwardedFrom == nil {
		return
	}
	lowOwner := strings.ToLower(strings.TrimSpace(owner))
	if forwardedFrom[dest] == "" && lowOwner != "" {
		forwardedFrom[dest] = lowOwner
	}
}

// applyWorkspaceCopiesWithLineage adds single-hop local member copies for any
// active workspace recipient with copy_to_members enabled.
func applyWorkspaceCopiesWithLineage(accounts directory.Accounts, from string, recipients []string, forwardedFrom map[string]string) []string {
	resolver, ok := accounts.(directory.WorkspaceCopyResolver)
	if !ok {
		return recipients
	}
	seen := make(map[string]bool, len(recipients)+1)
	if sender := strings.ToLower(strings.TrimSpace(from)); sender != "" {
		seen[sender] = true
	}
	for _, rcpt := range recipients {
		seen[strings.ToLower(strings.TrimSpace(rcpt))] = true
	}
	out := append([]string(nil), recipients...)
	for _, rcpt := range recipients {
		members, err := resolver.WorkspaceCopyRecipients(rcpt)
		if err != nil {
			defaultLogger.Load().Emit(logging.Event{
				Level: logging.LevelError, Subsystem: logging.MTA, Name: "workspace.copy.lookup.fail",
				User: rcpt, Err: err.Error(),
			})
			continue
		}
		out = appendUniqueWorkspaceCopies(accounts, rcpt, members, seen, out, forwardedFrom)
	}
	return out
}

func appendUniqueWorkspaceCopies(accounts directory.Accounts, owner string, members []string, seen map[string]bool, out []string, forwardedFrom map[string]string) []string {
	for _, raw := range members {
		m := strings.ToLower(strings.TrimSpace(raw))
		if m == "" || seen[m] {
			continue
		}
		if _, local := resolveDeliveryTarget(accounts, m); !local {
			continue
		}
		seen[m] = true
		out = append(out, m)
		recordForwardMap(forwardedFrom, owner, m)
	}
	return out
}

// deliver appends a raw message to the inbox of the mailbox at path. The inbox
// is a built-in folder provisioned when the mailbox is created, so it is
// addressed directly by its fixed id. from is the envelope sender and rcptAddr
// the address this mailbox was reached at; both feed the out-of-office pass. The
// filed copy carries from as its Return-Path.
func deliver(accounts directory.Accounts, from, rcptAddr, path string, raw []byte, received time.Time, folder int64) error {
	return deliverWithMeta(accounts, from, rcptAddr, path, raw, received, folder, deliveryMeta{})
}

func deliverWithMeta(accounts directory.Accounts, from, rcptAddr, path string, raw []byte, received time.Time, folder int64, meta deliveryMeta) error {
	return fileDeliveryWithMeta(accounts, from, rcptAddr, path, raw, withReturnPath(raw, from), received, folder, meta)
}

// fileDelivery is deliver with the filed bytes given apart from the delivered ones:
// the store keeps stored, while the rule and auto-reply passes read raw, so a
// forward never carries a header this server wrote for its own copy.
func fileDelivery(accounts directory.Accounts, from, rcptAddr, path string, raw, stored []byte, received time.Time, folder int64) error {
	return fileDeliveryWithMeta(accounts, from, rcptAddr, path, raw, stored, received, folder, deliveryMeta{})
}

func fileDeliveryWithMeta(accounts directory.Accounts, from, rcptAddr, path string, raw, stored []byte, received time.Time, folder int64, meta deliveryMeta) error {
	st, err := objectstore.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := closeMailbox(st); cerr != nil {
			logStoreCloseFailure("file-delivery", path, cerr)
		}
	}()
	st.SetDefaultZone(directory.UserZone(accounts, rcptAddr))

	folder = resolveSubmissionFolder(st, folder, meta.targetFolder)
	if folder != int64(mapi.PrivateFIDInbox) {
		err = deliverNonInbox(accounts, st, from, rcptAddr, raw, stored, received, folder, meta)
	} else {
		err = deliverToInboxWithMeta(accounts, st, from, rcptAddr, raw, stored, received, folder, meta)
	}
	if err != nil {
		return err
	}
	if !meta.skipSafetyNet {
		CaptureLocalSafetyNet(from, rcptAddr, raw, received)
	}
	emitInboundDeliveryWebhook(accounts, from, rcptAddr, raw, folder, received)
	recordMaskedEmailDelivery(accounts, rcptAddr, received)
	enqueueMobilePushDelivery(accounts, st, from, rcptAddr, raw, folder, received)
	return nil
}

// OnMeetingRequest, when set, applies the recipient mailbox's automatic
// meeting-request processing to a just-delivered message, returning whether it
// handled a meeting request. It is wired by cmd/mta to the meeting package; the
// indirection breaks the meeting→mta import cycle (meeting routes the organizer
// notification back through this package). sender is the envelope sender, so
// the processor can refuse an update that does not come from the meeting's
// organizer.
var OnMeetingRequest func(st *objectstore.Store, accounts directory.Accounts, sender, recipient string, messageID int64) bool

// OnMeetingReply, when set, processes an inbound iTIP REPLY on the organizer's
// side: it updates the matching attendee's response status on the organizer's
// calendar event so the TrackingTab reflects responses. Wired by cmd/mta to the
// meeting package; the indirection breaks the meeting→mta import cycle.
// sender is the delivered message's envelope sender, so the processor can refuse
// a REPLY that claims to speak for an attendee who did not send it; accounts lets
// it read a delegate's grant to answer for one.
var OnMeetingReply func(st *objectstore.Store, accounts directory.Accounts, sender string, messageID int64) (bool, error)

// OnMeetingCancel, when set, applies an inbound iTIP CANCEL on the attendee's side:
// it marks the cancelled meeting, or the one instance the cancellation names, as
// cancelled in the attendee's calendar. sender is the envelope sender, so the
// processor can refuse a cancellation that does not come from the organizer.
// Wired by the meeting package; the indirection breaks the meeting→mta import
// cycle.
var OnMeetingCancel func(st *objectstore.Store, sender string, messageID int64) (bool, error)

// OnMeetingDelegateRoute, when set, forwards inbound meeting requests and
// cancellations to delegates with ReceiveCopiesOfMeetingMessages enabled and
// applies DeliverMeetingRequests routing on the principal's copy.
var OnMeetingDelegateRoute func(st *objectstore.Store, accounts directory.Accounts, sender, recipient string, info objectstore.MessageInfo, raw []byte) error

// autoProcessMeeting runs the registered meeting-request processor (if any) on a
// just-delivered message, swallowing any panic exactly like the other delivery-time
// passes: a misbehaving processor must never fail delivery and make the sender retry.
// It reports whether a meeting request was handled.
func autoProcessMeeting(accounts directory.Accounts, st *objectstore.Store, sender, recipient string, m objectstore.MessageInfo) (handled bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: meeting auto-process panicked for uid %d, skipped: %v", m.UID, r)
			logPassFailure("meeting-auto-process", "", logging.Fields{"uid": m.UID}, r)
			handled = false
		}
	}()
	if OnMeetingRequest == nil {
		return false
	}
	return OnMeetingRequest(st, accounts, sender, recipient, m.ID)
}

// autoProcessReply runs the registered inbound-REPLY processor (if any) on a
// just-delivered message. The reply itself is delivered either way; what can fail
// here is the tracking write on the organizer's event, and that failure is
// invisible to everyone (the organizer just sees an attendee who never answered)
// unless it is logged.
func autoProcessReply(accounts directory.Accounts, st *objectstore.Store, sender string, m objectstore.MessageInfo) {
	var pass func(*objectstore.Store, string, int64) (bool, error)
	if OnMeetingReply != nil {
		pass = func(st *objectstore.Store, sender string, id int64) (bool, error) {
			return OnMeetingReply(st, accounts, sender, id)
		}
	}
	runSenderPass("meeting-reply", pass, st, sender, m)
}

// autoProcessCancel runs the registered inbound-CANCEL processor (if any) on a
// just-delivered message. A failed calendar write leaves the attendee holding a
// meeting that no longer takes place, so it is logged like the REPLY pass.
func autoProcessCancel(st *objectstore.Store, sender string, m objectstore.MessageInfo) {
	runSenderPass("meeting-cancel", OnMeetingCancel, st, sender, m)
}

// runSenderPass runs one delivery-time pass keyed by the envelope sender,
// panic-swallowed like the request pass: a misbehaving processor must never fail
// delivery. A failure it reports is recorded under name.
func runSenderPass(name string, pass func(*objectstore.Store, string, int64) (bool, error), st *objectstore.Store, sender string, m objectstore.MessageInfo) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: %s pass panicked for uid %d, skipped: %v", name, m.UID, r)
			logPassFailure(name, "", logging.Fields{"uid": m.UID}, r)
		}
	}()
	if pass == nil {
		return
	}
	if handled, err := pass(st, sender, m.ID); err != nil {
		logPassFailure(name, "", logging.Fields{"uid": m.UID, "handled": handled}, err)
	}
}

// forwardMarkerHeader is stamped onto a message hermEX forwards via an inbox rule,
// so a redelivery of the same message is recognised and not forwarded again.
const forwardMarkerHeader = "X-HermEX-Forwarded"

// OnRuleForward, when set, sends a forward a delivery-time inbox rule asked for:
// the forwarding mailbox owner, the recipients, and the marker-stamped message
// bytes. It is wired by cmd/mta to the relay spool and gated by the outbound abuse
// limiter; the indirection keeps the store free of any mail-send dependency and
// breaks the store→relay import direction (like OnMeetingRequest).
var OnRuleForward func(owner string, to []string, raw []byte)

// applyConversationAlwaysMove applies any stored ActiveSync MoveAlways rule for
// the delivered message's conversation, returning true when it relocated the
// message out of Inbox so inbox rules do not act on a stale UID.
func applyConversationAlwaysMove(st *objectstore.Store, m objectstore.MessageInfo) (moved bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: conversation move panicked for uid %d, skipped: %v", m.UID, r)
			logPassFailure("conversation-move", "", logging.Fields{"uid": m.UID}, r)
			moved = false
		}
	}()
	ok, err := st.ApplyConversationAlwaysMove(m)
	if err != nil {
		log.Printf("mta: conversation move failed for uid %d, skipped: %v", m.UID, err)
		logPassFailure("conversation-move", "", logging.Fields{"uid": m.UID}, err)
		return false
	}
	return ok
}

// applyInboxRules runs the mailbox's inbox rules against a just-delivered message,
// swallowing any error or panic (see deliver for why a rule must never surface an
// error onto the delivery path), then enqueues any forward the rules asked for.
// Forwarding is guarded against backscatter and loops by REUSING the auto-reply
// suppression test (never forward a bounce, auto-submitted, bulk/list, role-mailbox,
// or self message) plus a marker header to break forward-to-forward loops; the
// per-user send cap lives in the wired hook.
func applyInboxRules(accounts directory.Accounts, st *objectstore.Store, m objectstore.MessageInfo, owner, envelopeFrom string, raw []byte, received time.Time) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: inbox rule pass panicked for uid %d, skipped: %v", m.UID, r)
			logPassFailure("inbox-rules", "", logging.Fields{"uid": m.UID}, r)
		}
	}()
	acts, err := st.ApplyInboxRulesForOwner(m, ownerAddresses(accounts, owner), received.Unix())
	if err != nil {
		log.Printf("mta: inbox rule pass failed for uid %d, skipped: %v", m.UID, err)
		logPassFailure("inbox-rules", "", logging.Fields{"uid": m.UID}, err)
	}
	// The guards inspect the ORIGINAL received message, not the store's re-exported
	// copy, which drops Auto-Submitted and our marker. Never forward, reject, or
	// auto-reply to a bounce, auto-submitted, bulk/list, role-mailbox, or self
	// message (backscatter and loops).
	msg, perr := mail.ReadMessage(bytes.NewReader(raw))
	suppressed := perr != nil || autoReplySuppressed(msg.Header, envelopeFrom, owner)

	if suppressed {
		return
	}
	runRuleForwards(acts.Forwards, msg, owner, raw, received)

	// Reject bounces and vacation auto-replies are sent back to the sender, so they
	// need a real return address. OnRuleSend enqueues them from the owner's mailbox
	// under the outbound abuse cap.
	if OnRuleSend == nil || envelopeFrom == "" {
		return
	}
	runRuleBounces(accounts, acts.Bounces, owner, envelopeFrom, received)
	runRuleAutoReplies(st, acts.AutoReplies, msg, owner, envelopeFrom, received)
}

func ownerAddresses(accounts directory.Accounts, owner string) []string {
	addrs := []string{owner}
	if id, ok := accounts.(directory.Identifier); ok {
		if all, err := id.Identities(owner); err == nil && len(all) > 0 {
			addrs = append(addrs, all...)
		}
	}
	return addrs
}

// runRuleForwards sends either the original bytes or a message/rfc822 attachment wrapper;
// the marker breaks forward-to-forward loops on a redelivery of the same message.
func runRuleForwards(forwards []objectstore.ForwardRequest, msg *mail.Message, owner string, raw []byte, received time.Time) {
	if OnRuleForward == nil || len(forwards) == 0 || msg.Header.Get(forwardMarkerHeader) != "" {
		return
	}
	marked := append([]byte(forwardMarkerHeader+": "+owner+"\r\n"), raw...)
	for _, fwd := range forwards {
		if fwd.Flavor == mapi.ForwardFlavorAttachment {
			wrapped, err := buildAttachmentForward(owner, fwd.To, msg, raw, received)
			if err != nil {
				logPassFailure("rule.forward.attach", owner, nil, err)
				continue
			}
			OnRuleForward(owner, fwd.To, wrapped)
			continue
		}
		OnRuleForward(owner, fwd.To, marked)
	}
}

func buildAttachmentForward(owner string, to []string, orig *mail.Message, raw []byte, received time.Time) ([]byte, error) {
	subj := strings.TrimSpace(stripControl(orig.Header.Get("Subject")))
	if subj != "" {
		subj = "Fwd: " + subj
	} else {
		subj = "Fwd:"
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := writeAttachmentForwardParts(mw, raw); err != nil {
		return nil, err
	}
	var hdr []byte
	hdr = appendReplyField(hdr, "From", owner)
	hdr = appendReplyField(hdr, "To", strings.Join(to, ", "))
	hdr = appendReplyField(hdr, "Subject", stdmime.QEncoding.Encode("utf-8", subj))
	hdr = appendReplyField(hdr, "Date", received.UTC().Format(dateLayout))
	hdr = appendReplyField(hdr, "Message-ID", "<"+newToken()+"@"+domainOf(owner)+">")
	hdr = appendReplyField(hdr, "Auto-Submitted", "auto-forwarded")
	hdr = appendReplyField(hdr, forwardMarkerHeader, owner)
	hdr = appendReplyField(hdr, "MIME-Version", "1.0")
	hdr = appendReplyField(hdr, "Content-Type", "multipart/mixed; boundary=\""+mw.Boundary()+"\"")
	hdr = append(hdr, "\r\n"...)
	return append(hdr, body.Bytes()...), nil
}

func writeAttachmentForwardParts(mw *multipart.Writer, raw []byte) error {
	textHdr := textproto.MIMEHeader{
		"Content-Type": []string{"text/plain; charset=utf-8"},
	}
	tp, err := mw.CreatePart(textHdr)
	if err != nil {
		return err
	}
	if err := writeForwardPart(tp, []byte("Forwarded message attached.\r\n")); err != nil {
		return err
	}
	attHdr := textproto.MIMEHeader{
		"Content-Type":        []string{"message/rfc822"},
		"Content-Disposition": []string{`attachment; filename="forwarded.eml"`},
	}
	ap, err := mw.CreatePart(attHdr)
	if err != nil {
		return err
	}
	if err := writeForwardPart(ap, raw); err != nil {
		return err
	}
	return mw.Close()
}

func writeForwardPart(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

// runRuleBounces sends one reject report per bounce action back to the sender.
func runRuleBounces(accounts directory.Accounts, bounces []objectstore.BounceRequest, owner, envelopeFrom string, received time.Time) {
	for _, b := range bounces {
		report, err := Bounce(domainPart(owner), envelopeFrom, owner, b.Reason, received)
		if err != nil {
			logPassFailure("rule.bounce", owner, nil, err)
			continue
		}
		OnRuleSend(owner, []string{envelopeFrom}, report)
		emitRuleBounceWebhook(accounts, owner, envelopeFrom, b.Reason, received)
	}
}

// runRuleAutoReplies sends one vacation reply per auto-reply action, to a sender
// the rule has not answered yet (RFC 3834 section 2).
func runRuleAutoReplies(st *objectstore.Store, replies []objectstore.AutoReplyRequest, msg *mail.Message, owner, envelopeFrom string, received time.Time) {
	for _, ar := range replies {
		subj := ar.Subject
		if subj == "" {
			subj = ruleVacationSubject
		}
		reply, err := buildAutoReply(owner, envelopeFrom, subj, ar.Message, msg.Header.Get("Message-ID"), received)
		if err != nil {
			logPassFailure("rule.autoreply", owner, nil, err)
			continue
		}
		first, err := st.ClaimAutoReply(objectstore.RuleAutoReplyList(ar.RuleID, ar.Message), bareAddress(envelopeFrom))
		if err != nil {
			logPassFailure("rule.autoreply", owner, nil, err)
			continue
		}
		if first {
			OnRuleSend(owner, []string{envelopeFrom}, reply)
		}
	}
}

// ruleVacationSubject is the Subject of a vacation auto-reply a delivery-time inbox
// rule sends.
const ruleVacationSubject = "Automatic reply"

// OnRuleSend, when set, enqueues an outbound message a delivery-time inbox rule
// generated (a reject bounce or a vacation auto-reply): the owning mailbox (for the
// outbound abuse cap and DKIM domain), the recipients, and the message bytes. It is
// wired by cmd/mta to the relay spool, like OnRuleForward, so the store stays free
// of any mail-send dependency.
var OnRuleSend func(owner string, to []string, raw []byte)

// domainPart returns the domain of an address, or the whole string if it has no "@".
func domainPart(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return addr
}
