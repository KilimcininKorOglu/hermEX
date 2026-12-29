package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/emersion/go-msgauth/dmarc"
	"go.opentelemetry.io/otel/attribute"

	"hermex/internal/config"
	"hermex/internal/dane"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mtasts"
	"hermex/internal/observability"
	"hermex/internal/tlsrpt"
)

// Router resolves a recipient domain to the mail exchangers to try, in priority
// order. The default, LookupMX, uses DNS MX records with an address-record
// fallback; tests inject a stub that points every domain at an in-process
// listener.
type Router func(domain string) ([]string, error)

// Dialer opens a connection to a mail exchanger host (the default implies port
// 25). Injected so tests can redirect every host to a local listener.
type Dialer func(host string) (net.Conn, error)

// TLSReporter records one outbound TLS session outcome for the daily TLS-RPT
// report (RFC 8460). resultType is "" for a successful session, otherwise a
// tlsrpt result-type constant. now stamps the report day; policyDomain is the
// recipient domain, policyType the policy in effect (tlsa/sts/no-policy-found),
// and mxHost the mail exchanger. An error is returned for the caller to log; it
// must not affect delivery.
type TLSReporter interface {
	RecordTLS(now time.Time, policyDomain, policyType, mxHost, resultType string) error
}

// Worker drains the spool: it claims due recipients, delivers each over SMTP to
// its domain's mail exchanger, and settles the attempt, Sent on success, Retry
// after a transient failure, or give up (settle and bounce) on a permanent
// rejection or once attempts are exhausted.
type Worker struct {
	Spool       *Spool
	HeloName    string        // the name announced in EHLO; "localhost" if empty
	Router      Router        // nil uses LookupMX
	Dialer      Dialer        // nil dials the host on port 25
	Backoff     time.Duration // base delay before a retry; doubles each attempt
	MaxAttempts int           // attempts before giving up; <=0 uses a default
	Batch       int           // max recipients claimed per pass; <=0 uses a default
	// OnGiveUp, if set, is called when a recipient is abandoned (permanent
	// rejection or attempts exhausted) just before it is settled, so the caller
	// can notify the sender. cause is the failure that ended delivery.
	//
	// Its error says whether the sender was actually told. A non-nil error keeps
	// the recipient queued instead of settling it: an outbound message must
	// deliver, bounce with a DSN, or stay visibly queued, and dropping the row
	// after a failed bounce is none of the three. Returning nil when no notice was
	// wanted (an RFC 3461 NOTIFY that excludes FAILURE) settles the row normally.
	OnGiveUp func(it Item, cause error) error
	// OnDelivered, if set, is called immediately after an external recipient accepts
	// the message. remoteDSN reports whether the receiving MTA advertised RFC 3461
	// DSN (and therefore received any NOTIFY= parameters onward).
	OnDelivered func(it Item, remoteHost string, remoteDSN bool) error
	// OnDelayed, if set, is called at most once per queued recipient when a transient
	// deferral crosses DSNDelay so the sender can be sent an RFC 3464 delayed DSN.
	OnDelayed func(it Item, cause error) error
	// OnRelayed, if set, emits an RFC 2852 "relayed" DSN when by-trace="T" or when
	// a mode-N message is relayed to a server without DELIVERBY support.
	OnRelayed func(it Item, remoteHost string, hasDeliverBy bool) error
	// OnSafetyNetCapture, if set, retains a post-delivery recovery copy after
	// an outbound SMTP relay succeeds (including null-sender messages).
	OnSafetyNetCapture func(it Item, remoteHost string, now time.Time)
	// DeliverLocal delivers an RFC 4865 future-release message whose target is local.
	DeliverLocal func(it Item, now time.Time) error
	// Guard, if set, is asked for permission before each pass and must report
	// whether this process may drain the spool right now; the returned function
	// releases the permission at the end of the pass. It is how a deployment
	// enforces the one-drainer invariant Run documents. nil means "always
	// permitted", the single-instance behaviour.
	Guard  func() (release func(), ok bool)
	Logger *logging.Logger
	// Policy returns the MTA-STS policy for a recipient domain (nil, nil when the
	// domain publishes none); nil disables MTA-STS, leaving every delivery on
	// opportunistic STARTTLS. An enforce-mode policy makes TLS to a policy-matched
	// mail exchanger mandatory and certificate-validated, and excludes any MX host
	// the policy does not list.
	Policy func(domain string) (*mtasts.Policy, error)

	// DANE, when set, authenticates outbound TLS against a mail exchanger's
	// DNSSEC-validated TLSA records (RFC 7672). nil disables DANE, leaving
	// delivery on opportunistic STARTTLS (plus any MTA-STS policy). When a host
	// publishes usable secure TLSA records, TLS becomes mandatory and the server
	// certificate is authenticated against them.
	DANE *dane.Resolver

	// TLSReporter, when set, records each outbound TLS session outcome for the
	// daily TLS-RPT aggregate report (RFC 8460). nil disables reporting, which is
	// byte-identical to the prior delivery path. Recording is best-effort: a store
	// error is logged, never propagated, so it cannot fail a delivery.
	TLSReporter TLSReporter

	// The fields below wire the reporting half of TLS-RPT: the daily pass assembles
	// the previous UTC day's aggregate report per recipient domain, discovers where
	// that domain wants reports sent (its published rua=), and delivers there. All
	// nil/empty (the default) makes the pass a no-op, byte-identical to a worker that
	// only records counters.
	//
	// TLSResolver discovers a recipient domain's _smtp._tls reporting policy; nil
	// disables report dispatch. TLSHTTPClient delivers to https: rua targets (use an
	// SSRF-guarded client). ReportOrg/ReportContact/ReportDomain populate the report's
	// identifying fields and the submitting domain in the mailto report email.
	TLSResolver   *tlsrpt.Resolver
	TLSHTTPClient *http.Client
	// TLSRPTEnabled reports the operator switch; nil means on. While off, no
	// daily TLS-RPT report is sent, while expired counters are still pruned.
	TLSRPTEnabled func() bool
	ReportOrg     string
	ReportContact string
	ReportDomain  string

	// DMARC aggregate reporting (RFC 7489 §7.2) shares the daily pass and the
	// identifying fields above. DMARCLookup fetches a policy domain's published
	// record when its report is built; nil disables the DMARC pass. DMARCLookupTXT
	// resolves the external destination authorization records (§7.1); nil refuses
	// every destination outside the policy domain's organization. DMARCEnabled
	// reports the operator setting; nil means on, and while it is off no report is
	// sent but old counters are still pruned.
	DMARCLookup    func(domain string) (*dmarc.Record, error)
	DMARCLookupTXT func(name string) ([]string, error)
	DMARCEnabled   func() bool
	// DMARCSignable reports whether the hostname the reports are sent from has an
	// enabled DKIM key. The pass sends either way; when it has none, it records that
	// the reports go out unsigned. nil skips the check.
	DMARCSignable func() (bool, error)
	// lastReportDay is the UTC date (dayFormat) the daily pass last ran for; it is
	// touched only by the single Run goroutine, so it needs no synchronization.
	lastReportDay string

	// backoffOverride (nanoseconds) and maxAttemptsOverride hold an operator's edited
	// retry policy, set via SetRetryPolicy. They are read atomically by the single Run
	// goroutine so the MTA's poll can apply a change while delivery runs, with no
	// restart; 0 means "fall back to the Backoff/MaxAttempts fields, then the default".
	backoffOverride     atomic.Int64
	maxAttemptsOverride atomic.Int64
	dsnDelayOverride    atomic.Int64
	dsnDelaySet         atomic.Bool
	lanePolicyOverride  atomic.Pointer[LanePolicy]

	// GatewayDialer opens a connection to a gateway's "host:port"; nil dials TCP with
	// the worker's dial timeout. Injected so tests can redirect a gateway to a local
	// listener. It is separate from Dialer because that one takes a mail exchanger
	// host and supplies port 25 itself.
	GatewayDialer func(addr string) (net.Conn, error)

	// gateways holds the operator's outbound gateway configuration, installed by
	// SetGateways. It is read atomically by the single Run goroutine, so the MTA's
	// settings poll can change the gateway while delivery runs, with no restart.
	gateways atomic.Pointer[gatewaySet]

	// SplitHost returns the host that serves a split local domain's addresses
	// without a mailbox here, or "" when the domain is not split; nil means no
	// domain is split. It is read on every delivery rather than polled, because the
	// mail exchanger of a split domain is this server, and a delivery that ran on a
	// stale answer would send the message back here.
	SplitHost func(domain string) (string, error)

	// RootCAs optionally provides root certificates for outbound TLS verification;
	// nil uses the host's system cert pool. Injected for offline tests.
	RootCAs *x509.CertPool

	// EgressQuota tracks atomic warmup quotas, delivery outcomes, and auto-pauses.
	EgressQuota EgressQuotaStore

	// DialerWithLocal optionally dials host from a specific local IP in tests.
	DialerWithLocal func(host, localIP string) (net.Conn, error)

	// Now overrides wall-clock time in tests; nil uses time.Now.
	Now func() time.Time

	// OnAttempt, when set, receives a trace snapshot for every outbound relay attempt and outcome.
	OnAttempt func(AttemptTrace)

	egress      atomic.Pointer[egressState]
	connectors  atomic.Pointer[connectorList]
	pqcDisabled atomic.Bool // false = hybrid X25519MLKEM768 enabled (default)
}

// SetPQCEnabled toggles post-quantum hybrid X25519MLKEM768 key exchange on
// outbound relay TLS handshakes.
func (w *Worker) SetPQCEnabled(enabled bool) {
	w.pqcDisabled.Store(!enabled)
}

func (w *Worker) outboundCurvePreferences() []tls.CurveID {
	if w.pqcDisabled.Load() {
		return config.ClassicCurvePreferences()
	}
	return config.DefaultCurvePreferences()
}

// AttemptTrace describes one outbound relay delivery attempt or lifecycle transition.
type AttemptTrace struct {
	Item         Item
	TraceID      string
	SpanID       string
	ParentSpanID string
	Status       string
	Stage        string
	RemoteHost   string
	RemoteIP     string
	EgressIP     string
	TLSVersion   string
	TLSCipher    string
	TLSCurve     string
	TLSPolicy    string
	SMTPCode     int
	Summary      string
	OccurredAt   time.Time
}

// SetEgressConfig installs the polled outbound egress IP pool snapshot on Worker.
func (w *Worker) SetEgressConfig(cfg EgressConfig) {
	w.egress.Store(newEgressState(cfg))
}

func (w *Worker) currentTime() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Gateway is an outbound SMTP gateway (smart-host): the server outgoing mail is handed to
// instead of the recipient domain's own mail exchangers. The transport is expressed as two
// flags rather than a mode name, so this package needs no vocabulary from the settings
// store: ImplicitTLS wraps the connection in TLS from the first byte, RequireSTARTTLS
// demands a validated upgrade on a plain connection, and both false sends in the clear.
// Username empty means no AUTH.
type Gateway struct {
	Host            string
	Port            int
	ImplicitTLS     bool
	RequireSTARTTLS bool
	Username        string
	Password        string
}

// gatewaySet is one installed configuration: the default every sending domain uses and the
// per-domain overrides, keyed by lower-cased sending domain.
type gatewaySet struct {
	global    *Gateway
	perDomain map[string]Gateway
}

// SetGateways installs the outbound gateway configuration: global is the default (nil for
// none) and perDomain overrides it for mail whose envelope sender is in that domain. It is
// safe to call concurrently with Run. Calling it with a nil global and no overrides returns
// every delivery to the direct mail-exchanger path.
func (w *Worker) SetGateways(global *Gateway, perDomain map[string]Gateway) {
	w.gateways.Store(&gatewaySet{global: global, perDomain: perDomain})
}

// gatewayFor returns the gateway a message from senderDomain must be delivered through. A
// domain override wins over the global gateway; an empty sender domain (a bounce carries a
// null sender) uses the global one.
func (w *Worker) gatewayFor(senderDomain string) (Gateway, bool) {
	set := w.gateways.Load()
	if set == nil {
		return Gateway{}, false
	}
	if gw, ok := set.perDomain[strings.ToLower(senderDomain)]; ok {
		return gw, true
	}
	if set.global == nil {
		return Gateway{}, false
	}
	return *set.global, true
}

// SetRetryPolicy installs the operator's retry tuning: the base backoff before the
// first retry (it still doubles per attempt and is capped at maxBackoff) and the
// number of attempts before a recipient is abandoned. It is safe to call concurrently
// with Run, so an edit applies without a restart. A non-positive value for either
// leaves that one falling back to the configured field or the built-in default.
func (w *Worker) SetRetryPolicy(backoff time.Duration, maxAttempts int) {
	if backoff > 0 {
		w.backoffOverride.Store(int64(backoff))
	}
	if maxAttempts > 0 {
		w.maxAttemptsOverride.Store(int64(maxAttempts))
	}
}

// SetLanePolicy updates weighted priority-lane claim quotas and per-lane retry
// backoffs atomically without restarting the worker.
func (w *Worker) SetLanePolicy(pol LanePolicy) {
	norm := NormalizeLanePolicy(pol)
	w.lanePolicyOverride.Store(&norm)
}

func (w *Worker) lanePolicy() LanePolicy {
	if p := w.lanePolicyOverride.Load(); p != nil {
		return *p
	}
	return DefaultLanePolicy()
}

const defaultDSNDelay = 4 * time.Hour

// SetDSNDelay sets how long a transiently deferred recipient waits before
// OnDelayed is triggered (0 disables delayed DSN generation).
func (w *Worker) SetDSNDelay(delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	w.dsnDelayOverride.Store(int64(delay))
	w.dsnDelaySet.Store(true)
}

func (w *Worker) dsnDelay() time.Duration {
	if w.dsnDelaySet.Load() {
		return time.Duration(w.dsnDelayOverride.Load())
	}
	return defaultDSNDelay
}

// RequireTLSError records a permanent failure to satisfy RFC 8689 REQUIRETLS
// on an outbound hop so the relay worker bounces immediately without downgrade.
type RequireTLSError struct {
	Reason string
}

func (e *RequireTLSError) Error() string { return e.Reason }

type deliverOutcome struct {
	host            string
	remoteIP        string
	egressIP        string
	tlsVersion      string
	tlsCipher       string
	tlsCurve        string
	tlsPolicy       string
	smtpCode        int
	remoteDSN       bool
	remoteDeliverBy bool
	traceID         string
	spanID          string
	parentSpanID    string
}

const (
	defaultBatch       = 64
	defaultBackoff     = 5 * time.Minute
	defaultMaxAttempts = 10
	maxBackoff         = 6 * time.Hour
	// bounceRetryBackoff is the wait before re-attempting an undeliverable bounce.
	// It is the longest wait the worker uses anywhere, because each expiry also
	// re-contacts the recipient's mail exchanger, which has already refused the
	// message for good.
	bounceRetryBackoff = maxBackoff
	dialTimeout        = 30 * time.Second
	sessionTimeout     = 5 * time.Minute
	// maxServerTurnBytes bounds what one mail exchanger may send between two of
	// our writes. net/smtp buffers a whole reply, however long, so without it an
	// exchanger the recipient's domain names could stream one endless line until
	// the session timeout. A real reply is under a few kilobytes (RFC 5321
	// 4.5.3.1.5 caps a line at 512 octets) and a TLS server flight fits well
	// inside; the count is taken below TLS, so it bounds both.
	maxServerTurnBytes = 1 << 20
)

// errReplyTooLong reports a mail exchanger that sent more than maxServerTurnBytes
// without waiting for the next command.
var errReplyTooLong = errors.New("relay: mail exchanger reply exceeds the size bound")

// turnCapConn caps the bytes read between two writes, the most one server turn
// of the SMTP dialogue may carry.
type turnCapConn struct {
	net.Conn
	turn int
}

func (c *turnCapConn) Read(p []byte) (int, error) {
	if c.turn >= maxServerTurnBytes {
		return 0, errReplyTooLong
	}
	if left := maxServerTurnBytes - c.turn; len(p) > left {
		p = p[:left]
	}
	n, err := c.Conn.Read(p)
	c.turn += n
	return n, err
}

func (c *turnCapConn) Write(p []byte) (int, error) {
	c.turn = 0
	return c.Conn.Write(p)
}

// mxLookupTimeout bounds one MX or address lookup in the default Router. It is a
// variable, and so is the resolver, so a test can point at a nameserver that
// never answers and prove the deadline holds; nothing else writes either.
var (
	mxLookupTimeout = 10 * time.Second
	mxResolver      = net.DefaultResolver
)

// Run drains the spool on every tick until ctx is cancelled. A scan error is
// logged and the loop continues, so a transient store error does not stop relay.
//
// Exactly one process may drain at a time. Claim does not lease the rows it
// returns, so a second concurrent drainer would deliver the same recipient twice.
// Guard enforces that across instances: a pass runs only while this process holds
// the permission, and a process that is refused simply waits for the next tick.
func (w *Worker) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		w.guardedPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// guardedPass runs one drain pass while holding the guard's permission, and does
// nothing at all when the guard refuses: it must not touch the spool, because
// another instance is draining it right now.
func (w *Worker) guardedPass(ctx context.Context) {
	if w.Guard != nil {
		release, ok := w.Guard()
		if !ok {
			return
		}
		defer release()
	}
	sent, err := w.ProcessDue(ctx, time.Now())
	if err != nil {
		w.Logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "relay.scan.fail", Err: err.Error()})
	}
	if sent > 0 {
		w.Logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "relay.scan.sent", Fields: logging.Fields{"sent": sent}})
	}
	// Dispatch the previous day's TLS-RPT reports at most once per UTC day, while the
	// drain guard is still held so only one instance sends them.
	w.maybeDailyReport(ctx, time.Now())
}

// maybeDailyReport sends the previous UTC day's TLS-RPT and DMARC aggregate
// reports once per calendar day. Each kind is a no-op until its reporting half is
// wired (nil TLSResolver, nil DMARCLookup). On the first tick after start it runs
// for yesterday too; the per-kind reported marks make that idempotent, so a
// frequently-restarted process still dispatches exactly one report per (day,
// domain) rather than skipping or duplicating. It runs under the drain guard (its
// caller holds it), so only one instance dispatches.
func (w *Worker) maybeDailyReport(ctx context.Context, now time.Time) {
	if w.TLSResolver == nil && w.DMARCLookup == nil {
		return
	}
	today := now.UTC().Format(dayFormat)
	if w.lastReportDay == today {
		return
	}
	w.lastReportDay = today
	day, cutoff := now.UTC().AddDate(0, 0, -1), now.UTC().AddDate(0, 0, -7)
	if w.TLSResolver != nil {
		w.dailyTLSReports(ctx, day, cutoff)
	}
	if w.DMARCLookup != nil {
		w.dailyDMARCReports(ctx, day, cutoff)
	}
}

// dailyTLSReports sends the given day's TLS-RPT reports while enabled and
// prunes counters older than cutoff regardless of the switch.
func (w *Worker) dailyTLSReports(ctx context.Context, day, cutoff time.Time) {
	if w.TLSRPTEnabled == nil || w.TLSRPTEnabled() {
		if err := w.sendTLSReports(ctx, day); err != nil {
			w.logPass("tlsrpt.report.fail", err)
		}
	}
	if err := w.Spool.PruneTLSReports(cutoff); err != nil {
		w.logPass("tlsrpt.prune.fail", err)
	}
}

// ProcessDue claims every recipient due at now (up to the batch size) and
// attempts delivery once, settling each. It returns the number delivered. A
// store error settling an item stops the pass and is returned; a delivery
// failure only defers that recipient.
func (w *Worker) ProcessDue(ctx context.Context, now time.Time) (sent int, err error) {
	batch := w.Batch
	if batch <= 0 {
		batch = defaultBatch
	}
	// Rows left mid-attempt by an earlier pass are resolved first, and never by
	// delivering them again.
	if err := w.resolveUnsettled(ctx, now); err != nil {
		return 0, err
	}
	if sum, serr := w.Spool.QueueStats(); serr == nil {
		observability.SetRelayLaneQueueDepth(sum.HighCount, sum.NormalCount, sum.BulkCount)
	}
	items, err := w.Spool.ClaimWithPolicy(now, batch, w.lanePolicy())
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		// A single delivery may hold an SMTP session for minutes, so a pass that only
		// checked cancellation at its end would outlast the shutdown deadline and let
		// the spool close underneath it. Claim does not lease its rows, so the
		// recipients left here are simply picked up by the next pass.
		if ctx.Err() != nil {
			return sent, nil
		}
		delivered, se := w.attempt(it, now)
		if se != nil {
			return sent, se
		}
		if delivered {
			sent++
		}
	}
	return sent, nil
}

// attempt delivers one claimed recipient once and settles it. A store error stops
// the pass and is returned; a delivery failure only defers that recipient.
func (w *Worker) attempt(it Item, now time.Time) (bool, error) {
	// Atomically claim the row before delivering. When another relay worker on
	// a sibling node already claimed, delivered, or held it, skip without sending.
	claimed, me := w.Spool.TryMarkStarted(it.RecipientID, now)
	if me != nil {
		return false, me
	}
	if !claimed {
		return false, nil
	}
	if stop, expErr := w.handleDeliverByExpiry(it, now); stop || expErr != nil {
		return false, expErr
	}
	parentCtx := observability.ExtractTraceContext(context.Background(), it.Traceparent, it.Tracestate)
	spanCtx, span := observability.StartTraceSpan(parentCtx, "relay.deliver",
		attribute.String("recipient.domain", rcptDomain(it.Recipient)),
	)
	// A panic while delivering this recipient is its failed attempt, not the end of
	// the daemon: the row is still queued, so a crash would repeat on every start.
	out, e := w.containDelivery(it, now)
	out.traceID = observability.TraceIDFromContext(spanCtx)
	out.spanID = observability.SpanIDFromContext(spanCtx)
	out.parentSpanID = observability.ParseTraceparentSpanID(it.Traceparent)
	observability.EndSpan(span, e)
	if e == nil {
		w.emitAttempt(it, out, "relay_delivered", "delivered", 250, "accepted by remote server", now)
		if !it.LocalRelease {
			if w.OnSafetyNetCapture != nil {
				w.OnSafetyNetCapture(it, out.host, now)
			}
			w.notifyRelayed(it, out)
			w.notifyDelivered(it, out)
		}
		if se := w.settleDelivered(it); se != nil {
			return false, se
		}
		return true, nil
	}
	// Delivery answered, so the outcome is known and the stamp has nothing left
	// to record. Clearing it returns the row to the ordinary retry path instead
	// of leaving it looking like an interrupted attempt.
	return false, w.finishFailedAttempt(it, out, now, e)
}

func (w *Worker) containDelivery(it Item, now time.Time) (deliverOutcome, error) {
	var out deliverOutcome
	err := lifecycle.Contain(func() error {
		if it.LocalRelease {
			if w.DeliverLocal == nil {
				return errors.New("relay: no local delivery hook configured for future-release item")
			}
			out.host = "local"
			return w.DeliverLocal(it, now)
		}
		var derr error
		out, derr = w.deliverWithOutcome(it)
		return derr
	})
	return out, err
}

func (w *Worker) finishFailedAttempt(it Item, out deliverOutcome, now time.Time, e error) error {
	if ce := w.Spool.ClearStarted(it.RecipientID); ce != nil {
		return ce
	}
	if errors.Is(e, lifecycle.ErrPanicked) {
		w.emitAttempt(it, out, "relay_held", "held", 0, e.Error(), now)
		return w.settleHeld(it, e)
	}
	if defErr, ok := isEgressDefer(e); ok {
		w.emitAttempt(it, out, "relay_deferred", "deferred", 0, defErr.Reason, now)
		return w.settleEgressDefer(it, defErr)
	}
	return w.settleFailure(it, now, e, out)
}

func (w *Worker) emitAttempt(it Item, out deliverOutcome, stage, status string, code int, summary string, when time.Time) {
	if w.OnAttempt == nil {
		return
	}
	if code == 0 {
		code = out.smtpCode
	}
	if when.IsZero() {
		when = w.currentTime()
	}
	w.OnAttempt(AttemptTrace{
		Item:         it,
		TraceID:      out.traceID,
		SpanID:       out.spanID,
		ParentSpanID: out.parentSpanID,
		Stage:        stage,
		Status:       status,
		RemoteHost:   out.host,
		RemoteIP:     out.remoteIP,
		EgressIP:     out.egressIP,
		TLSVersion:   out.tlsVersion,
		TLSCipher:    out.tlsCipher,
		TLSCurve:     out.tlsCurve,
		TLSPolicy:    out.tlsPolicy,
		SMTPCode:     code,
		Summary:      summary,
		OccurredAt:   when,
	})
}

func (w *Worker) settleEgressDefer(it Item, defErr *EgressDeferError) error {
	if de := w.Spool.Defer(it.RecipientID, defErr.Until, defErr.Reason); de != nil {
		return de
	}
	observability.RecordRelayDelivery("deferred", rcptDomain(it.Recipient))
	observability.RecordEgressDelivery("", "", "warmup_deferred")
	w.log(logging.LevelInfo, "relay.egress.deferred", it, defErr)
	return nil
}

// settleHeld parks a recipient whose delivery panicked. The fault is in this
// server, not at the recipient's side, so a retry would hit it again and a bounce
// would blame the sender: the message waits on the mail-queue page, with no
// attempt counted, until an administrator retries or deletes it.
func (w *Worker) settleHeld(it Item, e error) error {
	if he := w.Spool.Hold(it.RecipientID, "held after an internal error: "+e.Error()); he != nil {
		return he
	}
	observability.RecordRelayDelivery("held", rcptDomain(it.Recipient))
	fields := logging.Fields{"from": it.From, "attempts": it.Attempts}
	if pe, ok := errors.AsType[*lifecycle.PanicError](e); ok {
		fields["stack"] = string(pe.Stack)
	}
	w.Logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "relay.held",
		User: it.Recipient, Err: e.Error(), Fields: fields})
	return nil
}

// settleDelivered finishes the bookkeeping for an accepted message. The mail
// exchanger has it, so that is recorded before the row is removed: a failure of
// either write then leaves a state that says "delivered, settle outstanding"
// rather than one that reads as never attempted.
func (w *Worker) settleDelivered(it Item) error {
	if de := w.Spool.MarkDelivered(it.RecipientID); de != nil {
		return de
	}
	if se := w.Spool.Sent(it.RecipientID); se != nil {
		return se
	}
	observability.RecordRelayDelivery("delivered", rcptDomain(it.Recipient))
	observability.RecordRelayLaneDelivery(itemLane(it), "delivered")
	w.log(logging.LevelInfo, "relay.sent", it, nil)
	return nil
}

func itemLane(it Item) string {
	if it.PriorityLane != "" {
		return it.PriorityLane
	}
	return LaneForPriority(it.MTPriority)
}

// settleFailure settles a recipient delivery answered with an error: give up on a
// permanent rejection or once attempts are exhausted, otherwise defer with an
// exponential backoff so a transient outage is retried, not lost.
func (w *Worker) settleFailure(it Item, now time.Time, e error, out deliverOutcome) error {
	code := smtpCodeOf(e)
	if isPermanent(e) || it.Attempts+1 >= w.maxAttempts() {
		w.emitAttempt(it, out, "bounce", "bounced", code, e.Error(), now)
		observability.RecordRelayLaneDelivery(itemLane(it), "bounced")
		return w.settleGiveUp(it, now, e)
	}
	w.emitAttempt(it, out, "relay_deferred", "deferred", code, e.Error(), now)
	if re := w.Spool.Retry(it.RecipientID, now.Add(w.retryDelayForLane(itemLane(it), it.Attempts)), e.Error()); re != nil {
		return re
	}
	w.maybeNotifyDelay(it, now, e)
	observability.RecordRelayDelivery("deferred", rcptDomain(it.Recipient))
	observability.RecordRelayLaneDelivery(itemLane(it), "deferred")
	w.log(logging.LevelWarn, "relay.defer", it, e)
	return nil
}

func smtpCodeOf(err error) int {
	if terr, ok := errors.AsType[*textproto.Error](err); ok && terr != nil {
		return terr.Code
	}
	return 0
}

func (w *Worker) notifyDelivered(it Item, out deliverOutcome) {
	if w.OnDelivered == nil || it.From == "" {
		return
	}
	if err := w.OnDelivered(it, out.host, out.remoteDSN); err != nil {
		w.log(logging.LevelWarn, "relay.delivered_dsn.fail", it, err)
	}
}

func (w *Worker) maybeNotifyDelay(it Item, now time.Time, cause error) {
	delay := w.dsnDelay()
	if delay <= 0 || it.DelayNotified || it.EnqueuedAt.IsZero() || w.OnDelayed == nil || it.From == "" {
		return
	}
	if now.Sub(it.EnqueuedAt) < delay {
		return
	}
	if err := w.OnDelayed(it, cause); err != nil {
		w.log(logging.LevelWarn, "relay.delay_dsn.fail", it, err)
		return
	}
	if err := w.Spool.MarkDelayNotified(it.RecipientID); err != nil {
		w.log(logging.LevelWarn, "relay.delay_dsn.mark_fail", it, err)
	}
}

// settleGiveUp tells the sender (OnGiveUp) and settles the recipient. When the
// notice itself cannot be delivered the row stays queued instead: settling would
// erase the message with nothing left to recover it from, so it keeps its place on
// the administrative mail-queue page, carrying why it is stuck, and the bounce is
// attempted again on each expiry until it lands or an operator drops it.
func (w *Worker) settleGiveUp(it Item, now time.Time, e error) error {
	be := w.giveUp(it, e)
	if be == nil {
		observability.RecordRelayDelivery("bounced", rcptDomain(it.Recipient))
		return w.Spool.Fail(it.RecipientID)
	}
	if re := w.Spool.Retry(it.RecipientID, now.Add(bounceRetryBackoff), "bounce undeliverable: "+be.Error()); re != nil {
		return re
	}
	observability.RecordRelayDelivery("deferred", rcptDomain(it.Recipient))
	w.log(logging.LevelError, "relay.bounce.stuck", it, be)
	return nil
}

func rcptDomain(addr string) string {
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return ""
	}
	return dom
}

// errInterruptedDelivery is the cause reported to the sender for a delivery whose
// outcome cannot be established. It is not a rejection by the recipient's server.
var errInterruptedDelivery = errors.New(
	"delivery was interrupted and its outcome is unknown; it was not sent again, to avoid delivering the message twice")

// resolveUnsettled clears rows an earlier pass left mid-attempt, without ever
// opening a second SMTP session for them. There are two cases and they are not
// alike: a row already accepted by the mail exchanger needs only its bookkeeping
// finished, while a row whose attempt was started and never concluded has an
// outcome nobody can determine from here. Sending that one again risks a
// duplicate and dropping it risks a silent loss, so the sender is told, which is
// the same answer the scheduled-send path gives to the same question.
func (w *Worker) resolveUnsettled(ctx context.Context, now time.Time) error {
	items, err := w.Spool.Unsettled()
	if err != nil {
		return err
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return nil
		}
		if it.Delivered {
			if se := w.Spool.Sent(it.RecipientID); se != nil {
				return se
			}
			w.log(logging.LevelInfo, "relay.settled.late", it, nil)
			continue
		}
		if be := w.giveUp(it, errInterruptedDelivery); be != nil {
			// The sender was never told, so settling here would erase the message
			// with nothing left to recover it from. Keep the row queued, where the
			// mail-queue page shows it, and try the notice again later.
			//
			// Clear the in-flight stamp first: Unsettled selects purely on
			// delivery_started > 0 with no next_attempt filter, so a row left stamped
			// would be reprocessed every tick, ignoring the backoff just written.
			// Clearing it returns the row to the Claim path, which honors next_attempt.
			if ce := w.Spool.ClearStarted(it.RecipientID); ce != nil {
				return ce
			}
			if re := w.Spool.Retry(it.RecipientID, now.Add(bounceRetryBackoff), "interrupted delivery, bounce undeliverable: "+be.Error()); re != nil {
				return re
			}
			w.log(logging.LevelError, "relay.bounce.stuck", it, be)
			continue
		}
		if fe := w.Spool.Fail(it.RecipientID); fe != nil {
			return fe
		}
		w.log(logging.LevelWarn, "relay.interrupted", it, errInterruptedDelivery)
	}
	return nil
}

// giveUp abandons a recipient: it logs loudly and notifies the sender via the
// OnGiveUp hook (if any). It returns the hook's error, which tells the caller
// whether the sender was told and so whether the recipient may be settled.
func (w *Worker) giveUp(it Item, cause error) error {
	w.log(logging.LevelError, "relay.bounce", it, cause)
	if w.OnGiveUp == nil {
		return nil
	}
	return w.OnGiveUp(it, cause)
}

func (w *Worker) maxAttempts() int {
	if n := w.maxAttemptsOverride.Load(); n > 0 {
		return int(n)
	}
	if w.MaxAttempts > 0 {
		return w.MaxAttempts
	}
	return defaultMaxAttempts
}

// retryDelay is the wait before the next attempt: the base backoff doubled once
// per attempt already made, capped so it cannot overflow or grow without bound.
func (w *Worker) retryDelay(attempts int) time.Duration {
	return w.retryDelayForLane(LaneNormal, attempts)
}

func (w *Worker) retryDelayForLane(lane string, attempts int) time.Duration {
	pol := w.lanePolicy()
	var base time.Duration
	switch lane {
	case LaneHigh:
		base = pol.HighBackoff
	case LaneBulk:
		base = pol.BulkBackoff
	default:
		base = time.Duration(w.backoffOverride.Load())
		if base <= 0 {
			base = w.Backoff
		}
		if base <= 0 {
			base = defaultBackoff
		}
	}
	d := base << attempts
	if d <= 0 || d > maxBackoff {
		return maxBackoff
	}
	return d
}

// mailFrom opens the transaction, refusing a host that cannot receive this
// item's envelope. An item needs the SMTPUTF8 extension (RFC 6531 §3.2) as soon
// as either address carries a byte outside ASCII; the message body is not
// consulted, because an internationalized header travels as MIME-encoded ASCII
// and the envelope is what a next hop must be able to read.
//
// net/smtp attaches the SMTPUTF8 keyword whenever the server advertises it, but
// it never inspects the address, so without this check a UTF-8 envelope goes out
// raw on a session that never negotiated the extension.
// isASCII reports whether every byte of s is in the ASCII range.
func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// isPermanent reports whether err is a permanent SMTP rejection (a 5xx reply)
// or a permanent RFC 8689 REQUIRETLS policy failure, neither of which may be retried.
func isPermanent(err error) bool {
	if isDeliverByPermanent(err) {
		return true
	}
	if reqErr, ok := errors.AsType[*RequireTLSError](err); ok && reqErr != nil {
		return true
	}
	if terr, ok := errors.AsType[*textproto.Error](err); ok {
		return terr.Code >= 500 && terr.Code < 600
	}
	return false
}

// deliver resolves the recipient's domain to its mail exchangers and tries each
// in priority order until one accepts the message. It returns the last error
// when every host fails.
func (w *Worker) deliver(it Item) error {
	if outcome, err := w.deliverWithOutcome(it); err != nil {
		return err
	} else if outcome.host == "" {
		return nil
	}
	return nil
}

func (w *Worker) deliverWithOutcome(it Item) (deliverOutcome, error) {
	domain := domainPart(it.Recipient)
	if domain == "" {
		return deliverOutcome{}, fmt.Errorf("recipient %q has no domain", it.Recipient)
	}
	// A split domain's address belongs to the other mail system that shares the
	// domain, so it goes straight to that host: the domain's MX names this server,
	// and an outbound gateway would carry the mail outside the organization.
	if handled, out, err := w.deliverSplitWithOutcome(domain, it); handled {
		return out, err
	}
	// Outbound partner connectors match recipient domains and take precedence over
	// sender-based global/per-domain gateways so pinned partner routes always apply.
	if pc, ok := w.partnerConnectorFor(it.From, domain); ok {
		return w.deliverViaPartnerConnector(pc, domain, it)
	}
	// An outbound gateway replaces the whole mail-exchanger path: the operator has
	// decided every message leaves through this one server, so there is no MX to
	// resolve and no recipient-domain TLS policy that could describe it.
	if gw, ok := w.gatewayFor(domainPart(it.From)); ok {
		return w.sendVia(gw, it)
	}
	hosts, err := w.mailExchangers(domain)
	if err != nil {
		return deliverOutcome{}, err
	}
	pol := w.stsPolicy(domain, it)
	return w.deliverToHosts(hosts, domain, it, pol)
}

// deliverToHosts tries each mail exchanger in priority order. In enforce mode,
// only hosts matching the MTA-STS policy are tried unless TLS-Required: No applies.
func (w *Worker) deliverToHosts(hosts []string, domain string, it Item, pol *mtasts.Policy) (deliverOutcome, error) {
	enforce := (it.RequireTLS || !hasTLSRequiredNo(it.Body)) && pol != nil && pol.Mode == mtasts.ModeEnforce
	var lastErr error
	var lastOut deliverOutcome
	var reqErr *RequireTLSError
	for idx := range hosts {
		host := hosts[idx]
		out, err := w.deliverToSingleHost(host, domain, it, pol, enforce)
		if err == nil {
			return out, nil
		}
		lastOut = out
		lastErr = err
		if rErr, ok := errors.AsType[*RequireTLSError](err); ok {
			reqErr = rErr
		}
	}
	if it.RequireTLS && reqErr != nil {
		return lastOut, reqErr
	}
	return lastOut, lastErr
}

func (w *Worker) deliverToSingleHost(host, domain string, it Item, pol *mtasts.Policy, enforce bool) (deliverOutcome, error) {
	if enforce && !pol.MatchesMX(host) {
		return deliverOutcome{host: host}, fmt.Errorf("mtasts: %s is not listed in the enforce policy for %s", host, domain)
	}
	return w.sendWithOutcome(host, it, pol)
}

func (w *Worker) deliverSplitWithOutcome(domain string, it Item) (handled bool, out deliverOutcome, err error) {
	if w.SplitHost == nil {
		return false, deliverOutcome{}, nil
	}
	host, err := w.SplitHost(domain)
	if err != nil {
		return true, deliverOutcome{}, fmt.Errorf("split domain %s: %w", domain, err)
	}
	if host == "" {
		return false, deliverOutcome{}, nil
	}
	out, err = w.sendWithOutcome(host, it, nil)
	return true, out, err
}

// mailExchangers resolves a domain to the hosts to try, in priority order.
func (w *Worker) mailExchangers(domain string) ([]string, error) {
	route := w.Router
	if route == nil {
		route = LookupMX
	}
	hosts, err := route(domain)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", domain, err)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no mail exchanger for %s", domain)
	}
	return hosts, nil
}

// stsPolicy looks up a domain's MTA-STS policy once per delivery. A lookup
// failure does not block mail, it falls back to opportunistic TLS (the
// pre-MTA-STS behaviour); the resolver's cache is what carries a published policy
// through a transient policy-host outage, so this fallback only fires before a
// policy is ever seen.
func (w *Worker) stsPolicy(domain string, it Item) *mtasts.Policy {
	if w.Policy == nil {
		return nil
	}
	pol, err := w.Policy(domain)
	if err != nil {
		w.log(logging.LevelWarn, "mtasts.lookup", it, err)
		return nil
	}
	return pol
}

// send delivers one message to one mail exchanger over SMTP. pol is the
// recipient domain's MTA-STS policy (or nil when none). In enforce mode,
// STARTTLS is mandatory and the certificate is validated; in testing mode,
// validation is checked and recorded for TLS-RPT without failing delivery;
// otherwise TLS is opportunistic.
func (w *Worker) send(host string, it Item, pol *mtasts.Policy) error {
	_, err := w.sendWithOutcome(host, it, pol)
	return err
}

func (w *Worker) sendWithOutcome(host string, it Item, pol *mtasts.Policy) (out deliverOutcome, err error) {
	out = deliverOutcome{host: host}
	sel, err := w.selectEgressForItem(host, it)
	if err != nil {
		return out, err
	}
	out.egressIP = sel.IPSpec.IP
	if sel.FallbackWarn != "" {
		w.log(logging.LevelWarn, "relay.egress.fallback", it, errors.New(sel.FallbackWarn))
	}
	raw, err := w.dialHostForEgress(host, sel.IPSpec.IP)
	if err != nil {
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	out.remoteIP = peerIPString(raw.RemoteAddr())
	// A session without its deadline could hang on a stalled exchanger forever.
	if err := raw.SetDeadline(time.Now().Add(sessionTimeout)); err != nil {
		err = errors.Join(err, raw.Close())
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	conn := &turnCapConn{Conn: raw}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		err = errors.Join(err, conn.Close())
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	defer func() {
		closeSession(c, &err)
		w.recordEgressOutcome(it, sel, err)
	}()
	return w.runRelayClientSession(c, conn, host, it, pol, sel.IPSpec.HeloName, out)
}

func (w *Worker) runRelayClientSession(c *smtp.Client, conn net.Conn, host string, it Item, pol *mtasts.Policy, heloName string, out deliverOutcome) (deliverOutcome, error) {
	if err := c.Hello(w.heloFor(conn.LocalAddr(), heloName)); err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	policyType, err := w.negotiateTLSWithPolicy(c, host, it, pol)
	out.tlsPolicy = policyType
	populateClientTLS(c, &out)
	if err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	remoteDSN, remoteDB, err := w.sendMessageWithWorker(c, it, host)
	out.remoteDSN = remoteDSN
	out.remoteDeliverBy = remoteDB
	out.smtpCode = smtpCodeOf(err)
	return out, err
}

func peerIPString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err == nil && host != "" && port != "" {
		return host
	}
	return addr.String()
}

func populateClientTLS(c *smtp.Client, out *deliverOutcome) {
	st, ok := c.TLSConnectionState()
	if !ok {
		return
	}
	out.tlsVersion = formatRelayTLSVersion(st.Version)
	out.tlsCipher = tls.CipherSuiteName(st.CipherSuite)
	out.tlsCurve = observability.FormatTLSCurve(st.CurveID)
}

func formatRelayTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}

func (w *Worker) selectEgressForItem(host string, it Item) (EgressSelection, error) {
	st := w.egress.Load()
	if st == nil {
		return EgressSelection{}, nil
	}
	senderDomain := domainPart(it.From)
	family := ""
	poolID := st.resolvePoolID(senderDomain)
	if hasV4, hasV6 := st.hasDualStack(poolID); hasV4 && hasV6 && w.Dialer == nil && w.DialerWithLocal == nil {
		family = probeTargetFamily(host)
	}
	return st.selectEgress(senderDomain, w.currentTime(), w.EgressQuota, family)
}

func (w *Worker) dialHostForEgress(host, localIP string) (net.Conn, error) {
	if localIP != "" {
		if w.DialerWithLocal != nil {
			return w.DialerWithLocal(host, localIP)
		}
		if w.Dialer == nil {
			return dialPort25WithLocal(host, localIP)
		}
	}
	if w.Dialer != nil {
		return w.Dialer(host)
	}
	return dialPort25(host)
}

func (w *Worker) heloFor(local net.Addr, egressHelo string) string {
	if egressHelo != "" {
		return egressHelo
	}
	return w.heloName(local)
}

func (w *Worker) recordEgressOutcome(it Item, sel EgressSelection, err error) {
	if sel.PoolName == "" && sel.IPSpec.IP == "" {
		return
	}
	result := "delivered"
	if err != nil {
		if isPermanent(err) {
			result = "perm_fail"
		} else {
			result = "temp_fail"
		}
	}
	observability.RecordEgressDelivery(sel.PoolName, sel.IPSpec.IP, result)
	if sel.IPSpec.IP == "" || w.EgressQuota == nil {
		return
	}
	w.updateEgressQuotaOutcome(it, sel, err)
}

func (w *Worker) updateEgressQuotaOutcome(it Item, sel EgressSelection, err error) {
	sentDelta, tempFail, permFail := outcomeDeltas(sel.QuotaConsumed, err)
	daySent, dayTemp, dayPerm, rErr := w.EgressQuota.RecordOutcome(sel.IPSpec.IP, w.currentTime(), sentDelta, tempFail, permFail)
	if rErr != nil {
		w.log(logging.LevelWarn, "relay.egress.outcome_fail", it, rErr)
		return
	}
	w.maybeAutoPauseEgress(it, sel.IPSpec, daySent, dayTemp, dayPerm, err)
}

func outcomeDeltas(quotaConsumed bool, err error) (sentDelta int, tempFail, permFail bool) {
	if err == nil {
		if !quotaConsumed {
			return 1, false, false
		}
		return 0, false, false
	}
	permFail = isPermanent(err)
	tempFail = !permFail
	if quotaConsumed {
		return -1, tempFail, permFail
	}
	return 0, tempFail, permFail
}

func (w *Worker) maybeAutoPauseEgress(it Item, spec EgressIPSpec, daySent, dayTemp, dayPerm int, err error) {
	if err == nil || !spec.WarmupAutoPause || w.EgressQuota == nil {
		return
	}
	total := daySent + dayTemp + dayPerm
	errCount := dayTemp + dayPerm
	threshold := max(spec.WarmupErrorThresholdPct, 1)
	if total < 20 || errCount*100 < total*threshold {
		return
	}
	reason := fmt.Sprintf("auto-paused: %d/%d (%d%%) errors reached threshold %d%%", errCount, total, errCount*100/total, threshold)
	if pErr := w.EgressQuota.AutoPauseIP(spec.ID, reason); pErr != nil {
		w.log(logging.LevelWarn, "relay.egress.autopause_fail", it, pErr)
		return
	}
	w.egress.Load().markPaused(spec.ID)
	observability.RecordEgressDelivery("", spec.IP, "auto_paused")
	w.log(logging.LevelWarn, "relay.egress.auto_paused", it, errors.New(reason))
}

func (w *Worker) sendVia(gw Gateway, it Item) (out deliverOutcome, err error) {
	out = deliverOutcome{host: gw.Host, tlsPolicy: "gateway"}
	addr := net.JoinHostPort(gw.Host, strconv.Itoa(gw.Port))
	conn, err := w.dialGateway(addr)
	if err != nil {
		return out, err
	}
	out.remoteIP = peerIPString(conn.RemoteAddr())
	if err := conn.SetDeadline(time.Now().Add(sessionTimeout)); err != nil {
		return out, errors.Join(err, conn.Close())
	}
	conn = &turnCapConn{Conn: conn}
	if gw.ImplicitTLS {
		conn = tls.Client(conn, &tls.Config{
			ServerName:       gw.Host,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: w.outboundCurvePreferences(),
			RootCAs:          w.RootCAs,
		})
	}
	c, err := smtp.NewClient(conn, gw.Host)
	if err != nil {
		return out, errors.Join(err, conn.Close())
	}
	defer closeSession(c, &err)

	if err := c.Hello(w.heloName(conn.LocalAddr())); err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	err = w.ensureGatewayTLS(c, gw, it)
	populateClientTLS(c, &out)
	if err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	if err := gatewayAuth(c, gw); err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	remoteDSN, remoteDB, err := w.sendMessageWithWorker(c, it, gw.Host)
	out.remoteDSN = remoteDSN
	out.remoteDeliverBy = remoteDB
	out.smtpCode = smtpCodeOf(err)
	return out, err
}

// dialGateway opens the connection to a gateway address, using the injected dialer when a
// test supplied one.
func (w *Worker) dialGateway(addr string) (net.Conn, error) {
	if w.GatewayDialer != nil {
		return w.GatewayDialer(addr)
	}
	return net.DialTimeout("tcp", addr, dialTimeout)
}

func (w *Worker) ensureGatewayTLS(c *smtp.Client, gw Gateway, it Item) error {
	if gw.RequireSTARTTLS || (it.RequireTLS && !gw.ImplicitTLS) {
		if err := w.startGatewayTLS(c, gw, it.RequireTLS); err != nil {
			return err
		}
	}
	if it.RequireTLS && !hasExt(c, "REQUIRETLS") {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: gateway %s does not advertise REQUIRETLS", gw.Host)}
	}
	return nil
}

func (w *Worker) startGatewayTLS(c *smtp.Client, gw Gateway, reqTLS bool) error {
	if !hasExt(c, "STARTTLS") {
		if reqTLS {
			return &RequireTLSError{Reason: fmt.Sprintf("requiretls: gateway %s does not offer STARTTLS", gw.Host)}
		}
		return fmt.Errorf("gateway %s does not offer STARTTLS", gw.Host)
	}
	err := c.StartTLS(&tls.Config{
		ServerName:       gw.Host,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: w.outboundCurvePreferences(),
		RootCAs:          w.RootCAs,
	})
	if err != nil && reqTLS {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: gateway %s TLS failed: %v", gw.Host, err)}
	}
	return err
}

// gatewayAuth authenticates to the gateway when a username is configured. PLAIN is refused
// by net/smtp on an unencrypted connection, which is the behaviour wanted: a none gateway
// with credentials would otherwise put the password on the wire in the clear.
func gatewayAuth(c *smtp.Client, gw Gateway) error {
	if gw.Username == "" {
		return nil
	}
	return c.Auth(smtp.PlainAuth("", gw.Username, gw.Password, gw.Host))
}

// negotiateTLS applies the transport security the recipient's domain calls for.
// MTA-STS enforce (RFC 8461): the certificate is validated against host (which
// already matched the policy), and a server that does not offer STARTTLS is
// refused rather than used in the clear. MTA-STS testing mode checks validation
// and records outcomes under policy-type sts (RFC 8460) while delivering
// opportunistically. Otherwise STARTTLS is opportunistic (RFC 7435): encrypt
// when advertised, accepting any certificate.
func (w *Worker) negotiateTLSWithPolicy(c *smtp.Client, host string, it Item, pol *mtasts.Policy) (string, error) {
	relaxed := !it.RequireTLS && hasTLSRequiredNo(it.Body)
	var daneRecs []dane.Record
	var daneTLS bool
	if !relaxed {
		var err error
		daneRecs, daneTLS, err = w.lookupTLSA(host, it)
		if err != nil {
			return "", err
		}
	}
	stsEnforce := !relaxed && pol != nil && pol.Mode == mtasts.ModeEnforce
	stsTesting := !relaxed && pol != nil && pol.Mode == mtasts.ModeTesting
	policyType := tlsPolicyType(daneTLS, stsEnforce, stsTesting)

	if hasExt(c, "STARTTLS") {
		return policyType, w.startTLS(c, host, it, daneRecs, pol, policyType, stsEnforce, stsTesting)
	}
	if it.RequireTLS {
		w.recordTLS(it, host, policyType, tlsrpt.ResultStartTLSNotSupported)
		return policyType, &RequireTLSError{Reason: fmt.Sprintf("requiretls: %s does not offer STARTTLS", host)}
	}
	return policyType, w.handleNoSTARTTLS(host, it, policyType, stsEnforce, stsTesting, daneTLS)
}

func (w *Worker) handleNoSTARTTLS(host string, it Item, policyType string, stsEnforce, stsTesting, daneTLS bool) error {
	if stsEnforce {
		w.recordTLS(it, host, tlsrpt.PolicyTypeSTS, tlsrpt.ResultStartTLSNotSupported)
		return fmt.Errorf("mtasts: %s requires STARTTLS but %s does not offer it", domainPart(it.Recipient), host)
	}
	if stsTesting {
		w.recordTLS(it, host, tlsrpt.PolicyTypeSTS, tlsrpt.ResultStartTLSNotSupported)
		return nil
	}
	if daneTLS {
		w.recordTLS(it, host, tlsrpt.PolicyTypeTLSA, tlsrpt.ResultStartTLSNotSupported)
		return fmt.Errorf("dane: %s publishes TLSA records but %s does not offer STARTTLS", domainPart(it.Recipient), host)
	}
	w.recordTLS(it, host, policyType, tlsrpt.ResultStartTLSNotSupported)
	return nil
}

func (w *Worker) startTLS(c *smtp.Client, host string, it Item, daneRecs []dane.Record, pol *mtasts.Policy, policyType string, stsEnforce, stsTesting bool) error {
	var testCertErr error
	strict := stsEnforce || it.RequireTLS
	cfg := tlsConfigFor(host, daneRecs, strict, stsTesting && !it.RequireTLS, &testCertErr, w.RootCAs, w.outboundCurvePreferences())
	if err := c.StartTLS(cfg); err != nil {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction: "outbound", Protocol: "relay", TLSPolicy: policyType, Outcome: "failure",
		})
		w.recordTLS(it, host, policyType, tlsrpt.Classify(err))
		if it.RequireTLS {
			return &RequireTLSError{Reason: fmt.Sprintf("requiretls: TLS handshake/verification failed for %s: %v", host, err)}
		}
		return err
	}
	if cs, ok := c.TLSConnectionState(); ok {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction:  "outbound",
			Protocol:   "relay",
			TLSVersion: observability.FormatTLSVersion(cs.Version),
			TLSCurve:   observability.FormatTLSCurve(cs.CurveID),
			TLSPolicy:  policyType,
			Outcome:    "success",
		})
	}
	if it.RequireTLS && !hasExt(c, "REQUIRETLS") {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: %s does not advertise REQUIRETLS", host)}
	}
	result := evaluateTLSResult(pol, host, stsTesting && !it.RequireTLS, testCertErr)
	w.recordTLS(it, host, policyType, result)
	return nil
}

func evaluateTLSResult(pol *mtasts.Policy, host string, stsTesting bool, testCertErr error) string {
	if !stsTesting {
		return ""
	}
	if !pol.MatchesMX(host) {
		return tlsrpt.ResultValidationFailure
	}
	if testCertErr != nil {
		return tlsrpt.Classify(testCertErr)
	}
	return ""
}

func verifyPeerCert(certs []*x509.Certificate, host string, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("no peer certificates presented")
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: x509.NewCertPool(),
	}
	for idx := 1; idx < len(certs); idx++ {
		opts.Intermediates.AddCert(certs[idx])
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return err
	}
	if len(chains) == 0 {
		return errors.New("empty certificate chain")
	}
	return nil
}

// lookupTLSA reads a mail exchanger's DANE records (RFC 7672 section 2.2): when
// a DNSSEC-validating resolver is configured and the host publishes a secure
// TLSA RRset, TLS is mandatory (mandatory=true), and its usable records, when
// there are any, authenticate the certificate. A TLSA lookup error (e.g. a
// bogus/SERVFAIL response) fails the host rather than downgrading.
func (w *Worker) lookupTLSA(host string, it Item) (recs []dane.Record, mandatory bool, err error) {
	if w.DANE == nil {
		return nil, false, nil
	}
	recs, mandatory, err = w.DANE.LookupTLSA(host, 25)
	if err != nil {
		// A bogus (DNSSEC-invalid) TLSA answer is a reportable TLS-RPT failure
		// (RFC 8460 dnssec-invalid); a transient lookup error is not (RFC 8460
		// 4.3.4) and only defers delivery.
		if errors.Is(err, dane.ErrBogus) {
			w.recordTLS(it, host, tlsrpt.PolicyTypeTLSA, tlsrpt.ResultDNSSECInvalid)
		}
		return nil, false, err
	}
	return recs, mandatory, nil
}

// tlsPolicyType labels a recorded TLS-RPT session (RFC 8460) by the policy that
// governed the attempt: DANE TLSA, MTA-STS enforce/testing, or neither.
func tlsPolicyType(daneTLS, stsEnforce, stsTesting bool) string {
	switch {
	case daneTLS:
		return tlsrpt.PolicyTypeTLSA
	case stsEnforce || stsTesting:
		return tlsrpt.PolicyTypeSTS
	}
	return tlsrpt.PolicyTypeNoPolicy
}

// tlsConfigFor builds the STARTTLS config for one attempt. With TLSA records the
// certificate is authenticated against them instead of the PKIX trust store: the
// default verification is skipped and the presented chain is matched in
// VerifyConnection (RFC 7672 §3). In MTA-STS testing mode, verification is tested
// without failing the connection so deliveries continue opportunistically.
func tlsConfigFor(host string, daneRecs []dane.Record, stsEnforce, stsTesting bool, testCertErr *error, roots *x509.CertPool, curves []tls.CurveID) *tls.Config {
	if len(daneRecs) > 0 {
		return &tls.Config{
			ServerName:         host,
			CurvePreferences:   curves,
			InsecureSkipVerify: true, // #nosec G402 -- DANE TLSA path, PKIX skipped and the presented chain is checked in VerifyConnection (RFC 7672)
			VerifyConnection: func(cs tls.ConnectionState) error {
				return dane.Match(daneRecs, cs.PeerCertificates, host)
			},
		}
	}
	if stsTesting {
		return &tls.Config{
			ServerName:         host,
			CurvePreferences:   curves,
			InsecureSkipVerify: true, // #nosec G402 -- MTA-STS testing mode, certificate tested in VerifyConnection without failing handshake (RFC 8461 §3.2)
			VerifyConnection: func(cs tls.ConnectionState) error {
				*testCertErr = verifyPeerCert(cs.PeerCertificates, host, roots)
				return nil
			},
		}
	}
	return &tls.Config{
		ServerName:         host,
		RootCAs:            roots,
		CurvePreferences:   curves,
		InsecureSkipVerify: !stsEnforce, // #nosec G402 -- opportunistic STARTTLS, verification is on when stsEnforce and off only for best-effort delivery
	}
}

// sendMessage runs the SMTP transaction using ESMTP DSN, REQUIRETLS,
// PIPELINING (RFC 2920), and CHUNKING/BDAT (RFC 3030) when advertised.
func (w *Worker) sendMessageWithWorker(c *smtp.Client, it Item, host string) (remoteDSN, remoteDB bool, err error) {
	if err = checkSMTPUTF8(c, it, host); err != nil {
		return false, false, err
	}
	byParam, hasRemoteDB, byErr := w.checkAndBuildDeliverByParam(c, it, host)
	if byErr != nil {
		return false, hasRemoteDB, byErr
	}
	remoteDSN = hasExt(c, "DSN")
	mailCmd := buildMailFromCmd(c, it, remoteDSN) + byParam
	rcptCmd := buildRcptToCmdWithDeliverBy(it, remoteDSN, hasRemoteDB)
	wireBody := observability.StripMessageTraceHeaders(it.Body)
	if hasExt(c, "CHUNKING") {
		err = sendChunked(c, mailCmd, rcptCmd, wireBody)
	} else {
		err = sendData(c, mailCmd, rcptCmd, wireBody)
	}
	if err != nil {
		return remoteDSN, hasRemoteDB, err
	}
	if qErr := c.Quit(); qErr != nil {
		slog.Info("relay: QUIT after accepted message failed", "host", host, "err", qErr)
	}
	return remoteDSN, hasRemoteDB, nil
}

func hasExt(c *smtp.Client, name string) bool {
	ok, val := c.Extension(name)
	return ok && len(val) >= 0
}

func checkSMTPUTF8(c *smtp.Client, it Item, host string) error {
	if isASCII(it.From) && isASCII(it.Recipient) {
		return nil
	}
	if !hasExt(c, "SMTPUTF8") {
		return fmt.Errorf("smtputf8: %s carries a non-ASCII envelope address but %s does not offer SMTPUTF8", it.Recipient, host)
	}
	return nil
}

func buildMailFromCmd(c *smtp.Client, it Item, remoteDSN bool) string {
	parts := []string{fmt.Sprintf("MAIL FROM:<%s>", it.From)}
	if hasExt(c, "8BITMIME") {
		parts = append(parts, " BODY=8BITMIME")
	}
	if hasExt(c, "SMTPUTF8") {
		parts = append(parts, " SMTPUTF8")
	}
	if it.RequireTLS {
		parts = append(parts, " REQUIRETLS")
	}
	if hasExt(c, "MT-PRIORITY") {
		parts = append(parts, fmt.Sprintf(" MT-PRIORITY=%d", ClampPriority(it.MTPriority)))
	}
	if remoteDSN {
		if it.RET != "" {
			parts = append(parts, fmt.Sprintf(" RET=%s", it.RET))
		}
		if it.ENVID != "" {
			parts = append(parts, fmt.Sprintf(" ENVID=%s", it.ENVID))
		}
	}
	return strings.Join(parts, "")
}

func buildRcptToCmdWithDeliverBy(it Item, remoteDSN, remoteDeliverBy bool) string {
	parts := []string{fmt.Sprintf("RCPT TO:<%s>", it.Recipient)}
	if remoteDSN {
		notify := deliverByNotifyValue(it.Notify, it.DeliverByMode, remoteDeliverBy)
		if notify != "" {
			parts = append(parts, fmt.Sprintf(" NOTIFY=%s", notify))
		}
		if it.ORCPT != "" {
			parts = append(parts, fmt.Sprintf(" ORCPT=%s", it.ORCPT))
		}
	}
	return strings.Join(parts, "")
}

func sendChunked(c *smtp.Client, mailCmd, rcptCmd string, body []byte) error {
	if err := writeEnvelope(c, mailCmd, rcptCmd, ""); err != nil {
		return err
	}
	if err := writeFormatted(c.Text.W, "BDAT %d LAST\r\n", len(body)); err != nil {
		return err
	}
	if err := writeBytes(c.Text.W, body); err != nil {
		return err
	}
	if err := c.Text.W.Flush(); err != nil {
		return err
	}
	return readExpect(c.Text, 250)
}

func sendData(c *smtp.Client, mailCmd, rcptCmd string, body []byte) error {
	if hasExt(c, "PIPELINING") {
		if err := writeEnvelope(c, mailCmd, rcptCmd, "DATA"); err != nil {
			return err
		}
	} else {
		if err := writeEnvelope(c, mailCmd, rcptCmd, ""); err != nil {
			return err
		}
		if err := sendLineExpect(c.Text, "DATA", 354); err != nil {
			return err
		}
	}
	wc := c.Text.DotWriter()
	if err := writeBytes(wc, body); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return readExpect(c.Text, 250)
}

type byteWriter interface {
	Write([]byte) (int, error)
}

type stringFlushWriter interface {
	WriteString(string) (int, error)
	Flush() error
}

func writeBytes(w byteWriter, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return errors.New("relay: short SMTP write")
	}
	return err
}

func writeFormatted(w interface {
	Write([]byte) (int, error)
}, format string, args ...any) error {
	n, err := fmt.Fprintf(w, format, args...)
	if err == nil && n < 0 {
		return errors.New("relay: negative write count")
	}
	return err
}

func readExpect(tp *textproto.Conn, expectCode int) error {
	code, msg, err := tp.ReadResponse(expectCode)
	if err != nil {
		return err
	}
	if code != expectCode {
		return &textproto.Error{Code: code, Msg: msg}
	}
	return nil
}

func writeEnvelope(c *smtp.Client, mailCmd, rcptCmd, thirdCmd string) error {
	if hasExt(c, "PIPELINING") {
		return writePipelinedEnvelope(c.Text, mailCmd, rcptCmd, thirdCmd)
	}
	if err := sendLineExpect(c.Text, mailCmd, 250); err != nil {
		return err
	}
	if err := sendLineExpect(c.Text, rcptCmd, 250); err != nil {
		return err
	}
	if thirdCmd != "" {
		return sendLineExpect(c.Text, thirdCmd, 354)
	}
	return nil
}

func writePipelinedEnvelope(tp *textproto.Conn, mailCmd, rcptCmd, thirdCmd string) error {
	if err := writeBatch(tp.W, mailCmd, rcptCmd, thirdCmd); err != nil {
		return err
	}
	mailErr := readExpect(tp, 250)
	rcptErr := readExpect(tp, 250)
	var thirdErr error
	if thirdCmd != "" {
		thirdErr = readExpect(tp, 354)
	}
	if mailErr != nil {
		return mailErr
	}
	if rcptErr != nil {
		return rcptErr
	}
	return thirdErr
}

func writeBatch(w stringFlushWriter, mailCmd, rcptCmd, thirdCmd string) error {
	if err := writeStr(w, mailCmd+"\r\n"+rcptCmd+"\r\n"); err != nil {
		return err
	}
	if thirdCmd != "" {
		if err := writeStr(w, thirdCmd+"\r\n"); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writeStr(w interface {
	WriteString(string) (int, error)
}, s string) error {
	n, err := w.WriteString(s)
	if err == nil && n != len(s) {
		return errors.New("relay: short SMTP string write")
	}
	return err
}

func sendLineExpect(tp *textproto.Conn, cmd string, expectCode int) error {
	if err := writeStr(tp.W, cmd+"\r\n"); err != nil {
		return err
	}
	if err := tp.W.Flush(); err != nil {
		return err
	}
	return readExpect(tp, expectCode)
}

func hasTLSRequiredNo(body []byte) bool {
	hdrBytes := headerBlock(body)
	if len(hdrBytes) == 0 {
		return false
	}
	for _, val := range unfoldHeaderValues(hdrBytes, "TLS-Required") {
		if strings.EqualFold(strings.TrimSpace(val), "no") {
			return true
		}
	}
	return false
}

func unfoldHeaderValues(hdrBytes []byte, wantName string) []string {
	normalized := bytes.ReplaceAll(hdrBytes, []byte("\r\n"), []byte("\n"))
	lines := strings.Split(string(normalized), "\n")
	var out []string
	var curName, curVal string
	flush := func() {
		if strings.EqualFold(curName, wantName) {
			out = append(out, curVal)
		}
	}
	for _, line := range lines {
		if isContinuation(line) && curName != "" {
			curVal += " " + strings.TrimSpace(line)
			continue
		}
		flush()
		curName, curVal = splitHeaderLine(line)
	}
	flush()
	return out
}

func isContinuation(line string) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

func splitHeaderLine(line string) (string, string) {
	name, val, ok := strings.Cut(line, ":")
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(name), strings.TrimSpace(val)
}

func headerBlock(body []byte) []byte {
	if hdr, rest, ok := bytes.Cut(body, []byte("\r\n\r\n")); ok && rest != nil {
		return hdr
	}
	if hdr, rest, ok := bytes.Cut(body, []byte("\n\n")); ok && rest != nil {
		return hdr
	}
	return body
}

// closeSession closes an SMTP client and joins a close failure into *err. A
// connection QUIT already closed is the normal end of a session, not a failure.
func closeSession(c *smtp.Client, err *error) {
	if cerr := c.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		*err = errors.Join(*err, cerr)
	}
}

// recordTLS reports one TLS session outcome to the TLS-RPT store (RFC 8460),
// keyed on the recipient's domain and the mail exchanger. It is a no-op when no
// reporter is configured, and a store error is logged rather than propagated so
// reporting never blocks a delivery.
func (w *Worker) recordTLS(it Item, host, policyType, resultType string) {
	if w.TLSReporter == nil {
		return
	}
	if err := w.TLSReporter.RecordTLS(time.Now(), domainPart(it.Recipient), policyType, host, resultType); err != nil {
		w.log(logging.LevelWarn, "tlsrpt.record", it, err)
	}
}

// heloName is the name announced in EHLO. The operator's configured HeloName (the
// MTA's FQDN) is preferred. When unset, it falls back to the OS host name, then to
// an address literal of the connection's local address (RFC 5321 §4.1.4: a host
// with no name announces an address literal). Bare "localhost" is a last resort
// only: it is a local alias an SMTP transaction must not carry (RFC 5321 §2.3.5)
// and receiving MTAs routinely reject it, so a real identity is used whenever one
// is available.
func (w *Worker) heloName(local net.Addr) string {
	if w.HeloName != "" {
		return w.HeloName
	}
	if h, err := os.Hostname(); err == nil && h != "" && h != "localhost" {
		return h
	}
	if lit := addressLiteral(local); lit != "" {
		return lit
	}
	return "localhost"
}

// addressLiteral renders a connection's local address as an SMTP address literal
// ("[192.0.2.1]" or "[IPv6:2001:db8::1]", RFC 5321 §4.1.3), or "" when no IP can
// be taken from it (a nil or non-TCP address).
func addressLiteral(addr net.Addr) string {
	ta, ok := addr.(*net.TCPAddr)
	if !ok || ta.IP == nil {
		return ""
	}
	if ta.IP.To4() != nil {
		return "[" + ta.IP.String() + "]"
	}
	return "[IPv6:" + ta.IP.String() + "]"
}

func (w *Worker) log(level logging.Level, name string, it Item, err error) {
	e := logging.Event{
		Level:     level,
		Subsystem: logging.MTA,
		Name:      name,
		User:      it.Recipient,
		Fields:    logging.Fields{"from": it.From, "attempts": it.Attempts},
	}
	if err != nil {
		e.Err = err.Error()
	}
	w.Logger.Emit(e)
}

// dialPort25 is the default Dialer: a bounded-timeout TCP connection to the host
// on the SMTP port.
func dialPort25(host string) (net.Conn, error) {
	return net.DialTimeout("tcp", net.JoinHostPort(host, "25"), dialTimeout)
}

// LookupMX is the default Router: the domain's MX hosts in priority order, or,
// when the domain publishes no usable MX, the domain itself as an implicit mail
// exchanger (RFC 5321 §5.1), provided it has an address record.
//
// Every query carries a deadline. Exactly one process drains the spool at a time
// and this lookup starts each delivery attempt, before any of the worker's
// connection deadlines engage, so a recipient domain whose nameserver never
// answers (by misconfiguration, or a throwaway domain pointed at a black hole)
// would otherwise hold the single drainer for the OS resolver's whole retry
// budget and stall every other queued message behind it. Bounded, it degrades to
// an ordinary retried failure. This matches the deadlines the inbound checks put
// on their own lookups.
func LookupMX(domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), mxLookupTimeout)
	defer cancel()
	mxs, err := mxResolver.LookupMX(ctx, domain)
	if err == nil && len(mxs) > 0 {
		hosts := orderMX(mxs)
		if len(hosts) == 0 {
			return nil, fmt.Errorf("%s does not accept mail (null MX)", domain)
		}
		return hosts, nil
	}
	hostCtx, hostCancel := context.WithTimeout(context.Background(), mxLookupTimeout)
	defer hostCancel()
	if _, e := mxResolver.LookupHost(hostCtx, domain); e != nil {
		return nil, fmt.Errorf("no mail exchanger for %s", domain)
	}
	return []string{domain}, nil
}

// orderMX flattens MX records into delivery order: ascending preference (RFC 5321
// §5.1, where lower preference numbers are more preferred), with hosts that share a
// preference shuffled so load spreads across an organization's equal mail
// exchangers (the section's MUST). A lone "." host is a null MX (RFC 7505) and is
// dropped, so an all-null set yields an empty list the caller reports as an error.
func orderMX(mxs []*net.MX) []string {
	sorted := append([]*net.MX(nil), mxs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Pref < sorted[j].Pref })
	hosts := make([]string, 0, len(sorted))
	for i := 0; i < len(sorted); {
		j := i
		for j < len(sorted) && sorted[j].Pref == sorted[i].Pref {
			j++
		}
		group := sorted[i:j]
		// #nosec G404 -- the shuffle spreads load across equal-preference MX hosts; it guards nothing
		rand.Shuffle(len(group), func(a, b int) { group[a], group[b] = group[b], group[a] })
		for _, mx := range group {
			if h := strings.TrimSuffix(mx.Host, "."); h != "" {
				hosts = append(hosts, h)
			}
		}
		i = j
	}
	return hosts
}

// domainPart returns the lowercase domain of an address, or "" when it has none.
func domainPart(addr string) string {
	i := strings.LastIndex(addr, "@")
	if i < 0 || i == len(addr)-1 {
		return ""
	}
	return strings.ToLower(addr[i+1:])
}
