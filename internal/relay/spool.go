// Package relay performs outbound delivery of mail to recipients in domains this
// server is not authoritative for. Authenticated submission splits its
// recipients: local ones are filed into mailboxes, external ones are handed to
// this package's durable Spool. A background worker then drains the spool,
// resolving each recipient's MX and delivering over SMTP, retrying transient
// failures and bouncing permanent ones.
//
// The spool is the crash-survivable boundary. Once Enqueue returns, the message
// is the server's responsibility, so submission may answer 250, an MTA must
// never accept a message and then silently drop it. State is per-recipient: one
// submission to several external recipients yields one row each, so a partial
// failure retries only the recipients that have not yet succeeded and never
// re-sends to those that have.
package relay

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/initlock"
	"hermex/internal/logging"
	"hermex/internal/migrate"
	"hermex/internal/observability"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var spoolMigrationFS embed.FS

// spoolMigrations is the spool's schema history. v1 is the baseline; an existing
// unversioned spool adopts it as a no-op and records the version.
var spoolMigrations = migrate.MustLoadFS(spoolMigrationFS, "migrations")

// Spool is the durable outbound queue backed by MariaDB in production (or a
// single SQLite database in standalone unit tests). A message row holds the raw
// bytes once; a recipient row per external address carries that address's own
// attempt count, next-eligible time, and last error.
type Spool struct {
	db    *sql.DB
	mysql bool
	// Signer optionally DKIM-signs each message once as it is enqueued, before it fans
	// out to recipients. nil leaves outbound mail unsigned.
	Signer Signer
	// Logger records a spool failure a caller deliberately did not propagate. nil
	// keeps the spool silent, which is what a short-lived opener wants.
	Logger *logging.Logger
}

// Signer DKIM-signs an outbound message body. It must fail open, return the body
// unchanged rather than error, so signing never blocks a delivery.
type Signer interface {
	Sign(body []byte) []byte
}

// Item is one due recipient delivery handed to the worker: the envelope sender,
// a single external recipient, and the raw message. RecipientID identifies the
// queue row so the worker can settle the attempt with Sent, Retry, or Fail.
type Item struct {
	RecipientID int64
	From        string
	Recipient   string
	Body        []byte
	Attempts    int
	// Notify is the recipient's RFC 3461 NOTIFY value as received on RCPT TO
	// (e.g. "NEVER" or "SUCCESS,FAILURE"), empty when the sender supplied none.
	// The give-up path consults it to decide whether a failure DSN is wanted.
	Notify string
	// ORCPT is the recipient's RFC 3461 original-recipient value.
	ORCPT string
	// RET is the message-level RFC 3461 RET value ("FULL" or "HDRS").
	RET string
	// ENVID is the message-level RFC 3461 envelope identifier.
	ENVID string
	// RequireTLS preserves RFC 8689 REQUIRETLS across outbound delivery hops.
	RequireTLS bool
	// MTPriority preserves RFC 6710 MT-PRIORITY (-9..9) across outbound hops.
	MTPriority int
	// PriorityLane stores the derived relay lane ("high", "normal", "bulk").
	PriorityLane string
	// EnqueuedAt records when the spool first accepted this message.
	EnqueuedAt time.Time
	// DelayNotified records whether a RFC 3461/3464 delayed DSN has already
	// been emitted for this queued recipient so at most one is sent.
	DelayNotified bool
	// Delivered is set on an item read back by Unsettled: true when the mail
	// exchanger already accepted the message and only the bookkeeping is missing,
	// false when the attempt was started and its outcome is unknown.
	Delivered bool
	// FutureReleaseRequest holds the RFC 4865 DSN field value ("for;..." or "until;...").
	FutureReleaseRequest string
	// ReleaseAt holds the earliest delivery time for an RFC 4865 held message.
	ReleaseAt time.Time
	// DeliverByAt holds the RFC 2852 absolute delivery deadline.
	DeliverByAt time.Time
	// DeliverByMode holds "N" (notify) or "R" (return), empty when unset.
	DeliverByMode string
	// DeliverByTrace records RFC 2852 by-trace flag ("T").
	DeliverByTrace bool
	// LocalRelease marks a future-release message targeting a local mailbox.
	LocalRelease bool
	// DeliverByNotified records whether a mode-N 4.4.7 DSN was already emitted.
	DeliverByNotified bool
	// Traceparent carries the validated W3C Trace Context v00 header from enqueue time.
	Traceparent string
	// Tracestate carries the sanitized W3C Tracestate header from enqueue time.
	Tracestate string
}

// EnqueueOptions carries transport security, priority, and RFC 4865/2852 flags
// attached at submission time.
type EnqueueOptions struct {
	RequireTLS           bool
	MTPriority           int
	FutureReleaseRequest string
	ReleaseAt            time.Time
	DeliverByAt          time.Time
	DeliverByMode        string
	DeliverByTrace       bool
	LocalRelease         bool
	Traceparent          string
	Tracestate           string
}

// DSNRecipient is one external recipient together with its RFC 3461 per-recipient
// DSN parameters: the address, the NOTIFY condition value, and the ORCPT
// original-recipient value. Notify and ORCPT are empty when the sender supplied
// none.
type DSNRecipient struct {
	Addr   string
	Notify string
	ORCPT  string
}

// QueueEntry is one queued recipient delivery as shown in the administrative
// mail-queue view: the message it belongs to, its envelope sender and single
// recipient, how many times delivery has been attempted, when it was enqueued and
// is next eligible, the last transient error (empty before the first attempt), and
// the message size. It is a read-only projection joined across the two tables.
type QueueEntry struct {
	RecipientID int64
	MessageID   int64
	From        string
	Recipient   string
	Attempts    int
	EnqueuedAt  time.Time
	NextAttempt time.Time
	LastError   string
	Size        int
	// Interrupted marks a recipient whose delivery attempt was started but never
	// settled, so the queue page shows why it is sitting there rather than being
	// retried: it is never handed back to delivery, because it may already have
	// been accepted.
	Interrupted bool
	// Held marks a recipient parked after a fault inside this server (Hold). It is
	// not retried until an administrator releases it with RetryNow.
	Held                 bool
	MTPriority           int
	PriorityLane         string
	FutureReleaseRequest string
	ReleaseAt            time.Time
	DeliverByAt          time.Time
	DeliverByMode        string
	LocalRelease         bool
	Traceparent          string
}

// QueueSummary aggregates outbound relay spool counts, lane depths, and oldest message age.
type QueueSummary struct {
	Pending            int
	Deferred           int
	Interrupted        int
	Held               int
	HighCount          int
	NormalCount        int
	BulkCount          int
	Total              int
	OldestEnqueuedUnix int64
}

// journalSizeLimit is the size a checkpoint truncates the write-ahead log back
// to, in bytes. A message row holds the whole body, so one large message writes
// its whole size into the log, and SQLite never shrinks that file on its own.
const journalSizeLimit = 8 << 20

// dsn mirrors the object store's connection string: a busy timeout, WAL
// journaling, enforced foreign keys, FULL synchronous mode for durability, an
// immediate transaction lock, and a bound on the write-ahead log file. The
// object store's dsn explains why each of the last two is there; seven daemons
// write this one spool, so the lock mode matters here most.
func dsn(path string) string {
	return "file:" + path +
		"?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(FULL)" +
		"&_txlock=immediate" +
		fmt.Sprintf("&_pragma=journal_size_limit(%d)", journalSizeLimit)
}

// Open opens the relay spool from either a MariaDB DSN (production) or a local
// SQLite path (isolated unit tests).
func Open(target string) (s *Spool, err error) {
	if isMariaDBDSN(target) {
		return OpenMariaDB(target)
	}
	unlock, err := initlock.Take(target + ".init-lock")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	db, err := sql.Open("sqlite", dsn(target))
	if err != nil {
		return nil, err
	}
	s = &Spool{db: db}
	if err := s.ensureSchema(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

// Close releases the database handle.
func (s *Spool) Close() error { return s.db.Close() }

// Backup writes a consistent SQLite snapshot of the spool to dest via VACUUM INTO.
// MariaDB-backed spools are backed up centrally via backup-db.
func (s *Spool) Backup(dest string) error {
	if s.mysql {
		return errors.New("relay: Backup applies only to SQLite spools; use backup-db for MariaDB")
	}
	tmp := filepath.Join(filepath.Dir(dest), "."+filepath.Base(dest)+atomicfile.TempMarker+"vacuum")
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := execRelayStmt(s.db, `VACUUM INTO ?`, tmp); err != nil {
		if rmErr := os.Remove(tmp); rmErr != nil && !os.IsNotExist(rmErr) {
			return errors.Join(err, rmErr)
		}
		return err
	}
	return atomicfile.SyncRename(tmp, dest)
}

func (s *Spool) ensureSchema() error {
	if err := migrate.Run(context.Background(),
		&migrate.SQLiteDriver{DB: s.db, Ver: migrate.UserVersion()}, 0, spoolMigrations); err != nil {
		return fmt.Errorf("relay: apply spool schema: %w", err)
	}
	return nil
}

// Enqueue durably stores body for delivery to each external recipient, all due
// immediately (now). It returns only after the data is committed, so the caller
// may then answer 250: the message has become the server's responsibility. An
// empty recipient list is a no-op.
func (s *Spool) Enqueue(from string, recipients []string, body []byte, now time.Time) error {
	rcpts := make([]DSNRecipient, len(recipients))
	for i, r := range recipients {
		rcpts[i] = DSNRecipient{Addr: r}
	}
	return s.EnqueueDSN(from, "", "", rcpts, body, now)
}

// EnqueueDSN is Enqueue with RFC 3461 DSN parameters: the message-level RET and
// ENVID, and each recipient's NOTIFY and ORCPT. They are stored alongside the
// delivery so the worker's give-up path can honor NOTIFY (suppress an unwanted
// bounce) and a future failure report can echo ENVID/ORCPT/RET. Empty strings
// mean the sender supplied no preference, which preserves the pre-DSN behavior.
func (s *Spool) EnqueueDSN(from, ret, envid string, recipients []DSNRecipient, body []byte, now time.Time) error {
	return s.EnqueueDSNWithOptions(from, ret, envid, recipients, body, now, EnqueueOptions{})
}

// EnqueueDSNWithOptions is EnqueueDSN with transport security options such as
// RFC 8689 REQUIRETLS.
func (s *Spool) EnqueueDSNWithOptions(from, ret, envid string, recipients []DSNRecipient, body []byte, now time.Time, opts EnqueueOptions) error {
	if len(recipients) == 0 {
		return nil
	}
	// DKIM-sign once here, the single point both submission paths converge on, so the
	// signed form is what is stored and sent to every recipient.
	if s.Signer != nil {
		body = s.Signer.Sign(body)
	}
	return s.insert(from, ret, envid, recipients, body, now, opts)
}

// EnqueueForward is EnqueueDSN without the author signature, for content this
// server relays but did not authorize: mail from an unauthenticated sender that a
// list or a forward sends on. The signer keys on the From header, so signing such
// a message would give a forged From in a hosted domain that domain's valid DKIM
// signature. The forwarder vouches for it with an ARC seal instead.
func (s *Spool) EnqueueForward(from, ret, envid string, recipients []DSNRecipient, body []byte, now time.Time) error {
	return s.EnqueueForwardWithOptions(from, ret, envid, recipients, body, now, EnqueueOptions{})
}

// EnqueueForwardWithOptions is EnqueueForward with transport security options
// such as RFC 8689 REQUIRETLS.
func (s *Spool) EnqueueForwardWithOptions(from, ret, envid string, recipients []DSNRecipient, body []byte, now time.Time, opts EnqueueOptions) error {
	if len(recipients) == 0 {
		return nil
	}
	return s.insert(from, ret, envid, recipients, body, now, opts)
}

// insert stores one message and its recipients in a single transaction.
func (s *Spool) insert(from, ret, envid string, recipients []DSNRecipient, body []byte, now time.Time, opts EnqueueOptions) (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	reqTLS := 0
	if opts.RequireTLS {
		reqTLS = 1
	}
	prio := ClampPriority(opts.MTPriority)
	lane := LaneForPriority(prio)
	relUnix := unixOrZero(opts.ReleaseAt)
	byUnix := unixOrZero(opts.DeliverByAt)
	nextUnix := max(relUnix, now.Unix())
	traceFlag := boolInt(opts.DeliverByTrace)
	localFlag := boolInt(opts.LocalRelease)
	tp, ts := sanitizeEnqueueTrace(opts)
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := tx.Exec(`INSERT INTO `+s.table("messages")+`
		(envelope_from, body, enqueued_at, ret, envid, require_tls, mt_priority, priority_lane,
		 future_release_request, release_at, deliver_by_at, deliver_by_mode, deliver_by_trace, is_local_release,
		 traceparent, tracestate)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		from, body, now.Unix(), ret, envid, reqTLS, prio, lane,
		opts.FutureReleaseRequest, relUnix, byUnix, opts.DeliverByMode, traceFlag, localFlag, tp, ts)
	if err != nil {
		return err
	}
	mid, err := res.LastInsertId()
	if err != nil {
		return err
	}
	for idx := range recipients {
		rcpt := recipients[idx]
		// #nosec G202 -- s.table returns fixed literal table name
		if err := execRelayStmt(tx,
			`INSERT INTO `+s.table("recipients")+` (message_id, recipient, next_attempt, last_error, notify, orcpt, mt_priority, priority_lane) VALUES (?, ?, ?, '', ?, ?, ?, ?)`,
			mid, rcpt.Addr, nextUnix, rcpt.Notify, rcpt.ORCPT, prio, lane); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().Unix()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func sanitizeEnqueueTrace(opts EnqueueOptions) (traceparent, tracestate string) {
	if observability.ValidateTraceparent(opts.Traceparent) {
		traceparent = opts.Traceparent
	}
	tracestate = observability.SanitizeTracestate(opts.Tracestate)
	return traceparent, tracestate
}

// Claim returns up to limit due recipient deliveries using DefaultLanePolicy.
func (s *Spool) Claim(now time.Time, limit int) ([]Item, error) {
	return s.ClaimWithPolicy(now, limit, DefaultLanePolicy())
}

// ClaimWithPolicy claims up to limit due recipient deliveries across high,
// normal, and bulk lanes using weighted quotas; unused quota from empty lanes
// rolls over to non-empty lanes so capacity is never wasted.
func (s *Spool) ClaimWithPolicy(now time.Time, limit int, pol LanePolicy) ([]Item, error) {
	if limit <= 0 {
		return nil, nil
	}
	budgets := ComputeLaneBudgets(limit, pol)
	seen := make(map[int64]bool, limit)
	out := make([]Item, 0, limit)
	for i, lane := range LaneOrder {
		if budgets[i] <= 0 || len(out) >= limit {
			continue
		}
		batch, err := s.claimLane(now, lane, budgets[i], nil)
		if err != nil {
			return nil, err
		}
		appendUniqueItems(&out, seen, batch)
	}
	if len(out) < limit {
		if err := s.fillRemainingLaneQuota(now, limit, seen, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Spool) fillRemainingLaneQuota(now time.Time, limit int, seen map[int64]bool, out *[]Item) error {
	for _, lane := range LaneOrder {
		if len(*out) >= limit {
			return nil
		}
		batch, err := s.claimLane(now, lane, limit-len(*out), seen)
		if err != nil {
			return err
		}
		appendUniqueItems(out, seen, batch)
	}
	return nil
}

func appendUniqueItems(out *[]Item, seen map[int64]bool, batch []Item) {
	for i := range batch {
		if seen[batch[i].RecipientID] {
			continue
		}
		seen[batch[i].RecipientID] = true
		*out = append(*out, batch[i])
	}
}

func (s *Spool) claimLane(now time.Time, lane string, limit int, exclude map[int64]bool) (got []Item, err error) {
	if limit <= 0 {
		return nil, nil
	}
	fetchLimit := limit + len(exclude)
	var batch []Item
	if s.mysql {
		batch, err = s.claimMariaDBLane(now, lane, fetchLimit)
	} else {
		batch, err = s.claimSQLiteLane(now, lane, fetchLimit)
	}
	if err != nil {
		return nil, err
	}
	if len(exclude) == 0 {
		return batch, nil
	}
	filtered := make([]Item, 0, min(len(batch), limit))
	for i := range batch {
		if exclude[batch[i].RecipientID] {
			continue
		}
		filtered = append(filtered, batch[i])
		if len(filtered) >= limit {
			break
		}
	}
	return filtered, nil
}

func (s *Spool) claimSQLiteLane(now time.Time, lane string, limit int) (got []Item, err error) {
	rows, err := s.db.Query(`
SELECT r.id, m.envelope_from, r.recipient, m.body, r.attempts, r.notify,
       r.orcpt, m.ret, m.envid, m.require_tls, m.enqueued_at, r.delay_notified,
       r.mt_priority, r.priority_lane,
       m.future_release_request, m.release_at, m.deliver_by_at, m.deliver_by_mode,
       m.deliver_by_trace, m.is_local_release, r.deliver_by_notified,
       m.traceparent, m.tracestate
  FROM recipients r JOIN messages m ON m.id = r.message_id
 WHERE r.priority_lane = ? AND r.next_attempt <= ? AND r.delivery_started = 0 AND r.delivered = 0 AND r.held = 0
 ORDER BY r.mt_priority DESC, r.next_attempt, r.id
 LIMIT ?`, lane, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanClaimRows(rows)
}

// TryMarkStarted atomically claims recipientID for a delivery attempt. It
// returns (false, nil) when another worker already claimed, delivered, or held
// the row.
func (s *Spool) TryMarkStarted(recipientID int64, now time.Time) (bool, error) {
	if s.mysql {
		return s.tryMarkStartedMariaDB(recipientID, now)
	}
	res, err := s.db.Exec(
		`UPDATE recipients SET delivery_started = ? WHERE id = ? AND delivery_started = 0 AND delivered = 0 AND held = 0`,
		now.Unix(), recipientID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// MarkStarted records that a delivery attempt for this recipient is under way.
func (s *Spool) MarkStarted(recipientID int64, now time.Time) error {
	claimed, err := s.TryMarkStarted(recipientID, now)
	if err != nil {
		return err
	}
	if !claimed {
		return errors.New("relay: recipient already claimed or settled")
	}
	return nil
}

// ClearStarted removes the in-flight stamp after an attempt that answered with a
// failure.
func (s *Spool) ClearStarted(recipientID int64) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET delivery_started = 0 WHERE id = ?`, recipientID)
}

// MarkDelivered records that the recipient's mail exchanger accepted the message.
func (s *Spool) MarkDelivered(recipientID int64) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET delivered = 1 WHERE id = ?`, recipientID)
}

// MarkDelayNotified records that a delayed delivery status notification was sent
// for this queued recipient so later retries do not repeat the delay notice.
func (s *Spool) MarkDelayNotified(recipientID int64) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET delay_notified = 1 WHERE id = ?`, recipientID)
}

// MarkDeliverByNotified records that an RFC 2852 mode-N 4.4.7 DSN was emitted.
func (s *Spool) MarkDeliverByNotified(recipientID int64) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET deliver_by_notified = 1 WHERE id = ?`, recipientID)
}

// CountFutureRelease returns queued RFC 4865 message counts for owner and the whole system.
func (s *Spool) CountFutureRelease(owner string) (userCount, systemCount int, err error) {
	// #nosec G202 -- s.table returns fixed literal table name
	tbl := s.table("messages")
	// #nosec G202 -- s.table returns fixed literal table name
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM ` + tbl + ` WHERE release_at > 0`).Scan(&systemCount); err != nil {
		return 0, 0, err
	}
	// #nosec G202 -- s.table returns fixed literal table name
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM `+tbl+` WHERE release_at > 0 AND envelope_from = ?`, owner).Scan(&userCount); err != nil {
		return 0, 0, err
	}
	return userCount, systemCount, nil
}

// Unsettled returns every recipient whose delivery was started or completed but
// whose row was never removed, oldest first.
func (s *Spool) Unsettled() (got []Item, err error) {
	// #nosec G202 -- s.table returns fixed literal table name
	rows, err := s.db.Query(`
SELECT r.id, m.envelope_from, r.recipient, m.body, r.attempts, r.notify,
       r.orcpt, m.ret, m.envid, m.require_tls, m.enqueued_at, r.delay_notified, r.delivered,
       r.mt_priority, r.priority_lane,
       m.future_release_request, m.release_at, m.deliver_by_at, m.deliver_by_mode,
       m.deliver_by_trace, m.is_local_release, r.deliver_by_notified,
       m.traceparent, m.tracestate
  FROM ` + s.table("recipients") + ` r JOIN ` + s.table("messages") + ` m ON m.id = r.message_id
 WHERE r.delivery_started > 0 OR r.delivered > 0
 ORDER BY r.id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var items []Item
	for rows.Next() {
		var it Item
		var reqTLS, delayNotif, delivered, dbTrace, isLocal, dbNotif int
		var enqUnix, relUnix, byUnix int64
		if err := rows.Scan(&it.RecipientID, &it.From, &it.Recipient, &it.Body, &it.Attempts, &it.Notify,
			&it.ORCPT, &it.RET, &it.ENVID, &reqTLS, &enqUnix, &delayNotif, &delivered,
			&it.MTPriority, &it.PriorityLane,
			&it.FutureReleaseRequest, &relUnix, &byUnix, &it.DeliverByMode,
			&dbTrace, &isLocal, &dbNotif, &it.Traceparent, &it.Tracestate); err != nil {
			return nil, err
		}
		applyScannedFlags(&it, reqTLS, delayNotif, delivered, enqUnix, relUnix, byUnix, dbTrace, isLocal, dbNotif)
		items = append(items, it)
	}
	return items, rows.Err()
}

func applyScannedFlags(it *Item, reqTLS, delayNotif, delivered int, enqUnix, relUnix, byUnix int64, dbTrace, isLocal, dbNotif int) {
	it.RequireTLS = reqTLS != 0
	it.EnqueuedAt = time.Unix(enqUnix, 0).UTC()
	it.DelayNotified = delayNotif != 0
	it.Delivered = delivered != 0
	it.ReleaseAt = timeFromUnixPositive(relUnix)
	it.DeliverByAt = timeFromUnixPositive(byUnix)
	it.DeliverByTrace = dbTrace != 0
	it.LocalRelease = isLocal != 0
	it.DeliverByNotified = dbNotif != 0
}

func timeFromUnixPositive(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

// Sent removes a delivered recipient. When it was the message's last remaining
// recipient, the message row, and its body, is removed too.
func (s *Spool) Sent(recipientID int64) error { return s.settle(recipientID) }

// Fail removes a permanently undeliverable recipient.
func (s *Spool) Fail(recipientID int64) error { return s.settle(recipientID) }

// Retry reschedules a recipient after a transient failure, recording the next
// eligible time, the incremented attempt count, and the error that deferred it.
func (s *Spool) Retry(recipientID int64, nextAttempt time.Time, lastErr string) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db,
		`UPDATE `+s.table("recipients")+` SET attempts = attempts + 1, next_attempt = ?, last_error = ? WHERE id = ?`,
		nextAttempt.Unix(), lastErr, recipientID)
}

// Defer reschedules a recipient to nextAttempt without incrementing attempts,
// used when egress warmup quota or strict-local constraints defer delivery.
func (s *Spool) Defer(recipientID int64, nextAttempt time.Time, lastErr string) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db,
		`UPDATE `+s.table("recipients")+` SET next_attempt = ?, last_error = ? WHERE id = ?`,
		nextAttempt.Unix(), lastErr, recipientID)
}

// Hold parks a recipient whose delivery failed inside this server.
func (s *Spool) Hold(recipientID int64, lastErr string) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET held = 1, last_error = ? WHERE id = ?`, lastErr, recipientID)
}

// List returns every queued recipient delivery joined with its message, newest
// enqueue first, for the administrative mail-queue view.
func (s *Spool) List() ([]QueueEntry, error) {
	return s.ListFiltered("")
}

// ListFiltered returns queued recipient deliveries optionally filtered to one
// priority lane ("high", "normal", or "bulk").
func (s *Spool) ListFiltered(lane string) (got []QueueEntry, err error) {
	cleanLane, err := NormalizeLaneFilter(lane)
	if err != nil {
		return nil, err
	}
	// #nosec G202 -- s.table returns fixed literal table names
	q := `
SELECT r.id, m.id, m.envelope_from, r.recipient, r.attempts,
       m.enqueued_at, r.next_attempt, r.last_error, LENGTH(m.body),
       r.delivery_started, r.delivered, r.held, r.mt_priority, r.priority_lane,
       m.future_release_request, m.release_at, m.deliver_by_at, m.deliver_by_mode, m.is_local_release,
       m.traceparent
  FROM ` + s.table("recipients") + ` r JOIN ` + s.table("messages") + ` m ON m.id = r.message_id`
	var args []any
	if cleanLane != "" {
		q += ` WHERE r.priority_lane = ?`
		args = append(args, cleanLane)
	}
	q += ` ORDER BY r.mt_priority DESC, m.enqueued_at DESC, r.id`
	// #nosec G202 -- s.table returns fixed literal table name
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var out []QueueEntry
	for rows.Next() {
		var e QueueEntry
		var enq, next, started, delivered, relUnix, byUnix, isLocal int64
		if err := rows.Scan(&e.RecipientID, &e.MessageID, &e.From, &e.Recipient,
			&e.Attempts, &enq, &next, &e.LastError, &e.Size, &started, &delivered, &e.Held,
			&e.MTPriority, &e.PriorityLane,
			&e.FutureReleaseRequest, &relUnix, &byUnix, &e.DeliverByMode, &isLocal, &e.Traceparent); err != nil {
			return nil, err
		}
		e.Interrupted = started > 0 || delivered > 0
		e.EnqueuedAt = time.Unix(enq, 0).UTC()
		e.NextAttempt = time.Unix(next, 0).UTC()
		e.ReleaseAt = timeFromUnixPositive(relUnix)
		e.DeliverByAt = timeFromUnixPositive(byUnix)
		e.LocalRelease = isLocal != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// Reprioritize updates a queued recipient's RFC 6710 MT-PRIORITY (-9..9) and
// moves it to the matching priority lane immediately.
func (s *Spool) Reprioritize(recipientID int64, priority int) error {
	if !ValidPriority(priority) {
		return fmt.Errorf("relay: priority %d must be between %d and %d", priority, PriorityMin, PriorityMax)
	}
	lane := LaneForPriority(priority)
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := s.db.Exec(`UPDATE `+s.table("recipients")+` SET mt_priority = ?, priority_lane = ? WHERE id = ?`,
		priority, lane, recipientID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("relay: queued recipient not found")
	}
	return nil
}

// RetryNow makes a deferred recipient eligible for immediate delivery.
func (s *Spool) RetryNow(recipientID int64, when time.Time) error {
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+s.table("recipients")+` SET next_attempt = ?, held = 0 WHERE id = ?`,
		when.Unix(), recipientID)
}

// Delete removes a queued recipient at an administrator's request.
func (s *Spool) Delete(recipientID int64) error { return s.settle(recipientID) }

// QueueStats summarizes relay queue states and oldest enqueue unix timestamp.
func (s *Spool) QueueStats() (sum QueueSummary, err error) {
	// #nosec G202 -- s.table returns fixed literal table name
	rows, err := s.db.Query(`
SELECT r.attempts, r.delivery_started, r.delivered, r.held, m.enqueued_at, r.priority_lane
  FROM ` + s.table("recipients") + ` r JOIN ` + s.table("messages") + ` m ON m.id = r.message_id`)
	if err != nil {
		return QueueSummary{}, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var attempts, started, delivered, held, enq int64
		var lane string
		if err := rows.Scan(&attempts, &started, &delivered, &held, &enq, &lane); err != nil {
			return QueueSummary{}, err
		}
		classifyQueueRow(&sum, attempts, started, delivered, held, enq, lane)
	}
	return sum, rows.Err()
}

func classifyQueueRow(sum *QueueSummary, attempts, started, delivered, held, enq int64, lane string) {
	sum.Total++
	switch lane {
	case LaneHigh:
		sum.HighCount++
	case LaneBulk:
		sum.BulkCount++
	default:
		sum.NormalCount++
	}
	if enq > 0 && (sum.OldestEnqueuedUnix == 0 || enq < sum.OldestEnqueuedUnix) {
		sum.OldestEnqueuedUnix = enq
	}
	switch {
	case held != 0:
		sum.Held++
	case started > 0 || delivered > 0:
		sum.Interrupted++
	case attempts > 0:
		sum.Deferred++
	default:
		sum.Pending++
	}
}

// settle deletes a recipient row and, when its message has no recipients left,
// the message itself. A recipient already gone is treated as settled.
func (s *Spool) settle(recipientID int64) (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var mid int64
	// #nosec G202 -- s.table returns fixed literal table name
	if err := tx.QueryRow(`SELECT message_id FROM `+s.table("recipients")+` WHERE id = ?`, recipientID).Scan(&mid); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	// #nosec G202 -- s.table returns fixed literal table name
	if err := execRelayStmt(tx, `DELETE FROM `+s.table("recipients")+` WHERE id = ?`, recipientID); err != nil {
		return err
	}
	var remaining int
	// #nosec G202 -- s.table returns fixed literal table name
	if err := tx.QueryRow(`SELECT COUNT(*) FROM `+s.table("recipients")+` WHERE message_id = ?`, mid).Scan(&remaining); err != nil {
		return err
	}
	if remaining == 0 {
		// #nosec G202 -- s.table returns fixed literal table name
		if err := execRelayStmt(tx, `DELETE FROM `+s.table("messages")+` WHERE id = ?`, mid); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.reclaimWhenDrained()
	return nil
}

// reclaimWhenDrained returns the SQLite spool database and its write-ahead log
// to their empty size once the spool holds no message at all.
func (s *Spool) reclaimWhenDrained() {
	if s.mysql {
		return
	}
	var messages int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&messages); err != nil {
		s.logSwallowed("count the queued messages", err)
		return
	}
	if messages != 0 {
		return
	}
	if err := execRelayStmt(s.db, `VACUUM`); err != nil {
		s.logSwallowed("compact the spool database", err)
		return
	}
	if err := execRelayStmt(s.db, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		s.logSwallowed("truncate the write-ahead log", err)
	}
}

// logSwallowed records a spool failure the caller deliberately did not
// propagate, so a step that keeps failing does not leave the operator's log
// showing a clean run. A spool with no logger stays silent.
func (s *Spool) logSwallowed(op string, err error) {
	if s.Logger == nil {
		return
	}
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      "relay.spool_maintenance_failed",
		Fields: logging.Fields{
			"operation": op,
			"error":     err.Error(),
		},
	})
}
