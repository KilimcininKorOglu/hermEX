package directory

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultMessageTraceRetentionDays is the default retention window for message traces.
	DefaultMessageTraceRetentionDays = 30
	// MinMessageTraceRetentionDays is the minimum allowed trace retention in days.
	MinMessageTraceRetentionDays = 1
	// MaxMessageTraceRetentionDays is the maximum allowed trace retention in days.
	MaxMessageTraceRetentionDays = 3650

	// Trace directions.
	TraceDirectionInbound  = "inbound"
	TraceDirectionOutbound = "outbound"
	TraceDirectionInternal = "internal"

	// Trace lifecycle statuses.
	TraceStatusReceived    = "received"
	TraceStatusDelivered   = "delivered"
	TraceStatusRelayed     = "relayed"
	TraceStatusDeferred    = "deferred"
	TraceStatusBounced     = "bounced"
	TraceStatusRejected    = "rejected"
	TraceStatusQuarantined = "quarantined"
	TraceStatusModerated   = "moderated"
	TraceStatusDropped     = "dropped"
	TraceStatusFailed      = "failed"

	// Trace timeline stages.
	TraceStageReceive        = "receive"
	TraceStageAntispam       = "antispam"
	TraceStageAntivirus      = "antivirus"
	TraceStageDLP            = "dlp"
	TraceStageTransportRule  = "transport_rule"
	TraceStageModeration     = "moderation"
	TraceStageDelivery       = "delivery"
	TraceStageRelayQueue     = "relay_queue"
	TraceStageRelayAttempt   = "relay_attempt"
	TraceStageRelayDelivered = "relay_delivered"
	TraceStageRelayDeferred  = "relay_deferred"
	TraceStageRelayHeld      = "relay_held"
	TraceStageBounce         = "bounce"
	TraceStageDSN            = "dsn"
	TraceStageJournal        = "journal"
	TraceStageForward        = "forward"
	TraceStageAntiBEC        = "antibec"
	TraceStageClusterHandoff = "cluster_handoff"

	maxTraceSubjectLen = 256
	maxTraceDetailLen  = 512
	maxTraceSummaryLen = 512
	maxTraceLimit      = 1000
	defaultTraceLimit  = 100
)

// ErrInvalidMessageTraceSettings reports an out-of-range message trace configuration.
var ErrInvalidMessageTraceSettings = errors.New("directory: invalid message trace settings")

// MessageTrace summarizes one tracked message delivery journey for a single recipient.
type MessageTrace struct {
	ID                int64  `json:"id"`
	TraceID           string `json:"trace_id"`
	OTelTraceID       string `json:"otel_trace_id"`
	Traceparent       string `json:"traceparent"`
	Tracestate        string `json:"tracestate"`
	MessageID         string `json:"message_id"`
	Direction         string `json:"direction"`
	Source            string `json:"source"`
	Sender            string `json:"sender"`
	SenderDomainID    int64  `json:"sender_domain_id"`
	Recipient         string `json:"recipient"`
	RecipientDomainID int64  `json:"recipient_domain_id"`
	Subject           string `json:"subject"`
	SizeBytes         int64  `json:"size_bytes"`
	RemoteIP          string `json:"remote_ip"`
	TLSVersion        string `json:"tls_version"`
	TLSCipher         string `json:"tls_cipher"`
	TLSCurve          string `json:"tls_curve"`
	SpamScore         int    `json:"spam_score"`
	SpamVerdict       string `json:"spam_verdict"`
	AVVerdict         string `json:"av_verdict"`
	Status            string `json:"status"`
	StatusDetail      string `json:"status_detail"`
	BounceCategory    string `json:"bounce_category"`
	StartedAt         int64  `json:"started_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// MessageTraceEvent records one chronological step in a message delivery timeline.
type MessageTraceEvent struct {
	ID             int64  `json:"id"`
	TraceID        string `json:"trace_id"`
	Seq            int    `json:"seq"`
	SpanID         string `json:"span_id"`
	ParentSpanID   string `json:"parent_span_id"`
	Stage          string `json:"stage"`
	Status         string `json:"status"`
	NodeID         int    `json:"node_id"`
	RemoteHost     string `json:"remote_host"`
	RemoteIP       string `json:"remote_ip"`
	EgressIP       string `json:"egress_ip"`
	TLSVersion     string `json:"tls_version"`
	TLSCipher      string `json:"tls_cipher"`
	TLSCurve       string `json:"tls_curve"`
	TLSPolicy      string `json:"tls_policy"`
	SMTPCode       int    `json:"smtp_code"`
	BounceCategory string `json:"bounce_category"`
	Summary        string `json:"summary"`
	DetailsJSON    string `json:"details_json"`
	OccurredAt     int64  `json:"occurred_at"`
}

// MessageTracePatch applies optional summary column updates alongside an appended event.
type MessageTracePatch struct {
	Status         *string
	StatusDetail   *string
	BounceCategory *string
	TLSVersion     *string
	TLSCipher      *string
	TLSCurve       *string
	SpamScore      *int
	SpamVerdict    *string
	AVVerdict      *string
}

// MessageTraceDetail pairs a trace summary with its ordered timeline events.
type MessageTraceDetail struct {
	Trace  MessageTrace        `json:"trace"`
	Events []MessageTraceEvent `json:"events"`
}

// MessageTraceFilter scopes and filters message trace listings.
type MessageTraceFilter struct {
	AllScopes   bool
	DomainIDs   []int64
	OTelTraceID string
	Sender      string
	Recipient   string
	MessageID   string
	Status      string
	Direction   string
	Source      string
	Query       string
	Since       int64
	Until       int64
	Limit       int
	Offset      int
}

// MessageTraceSettings controls live message trace collection and retention.
type MessageTraceSettings struct {
	Enabled       bool  `json:"enabled"`
	RetentionDays int   `json:"retention_days"`
	UpdatedAt     int64 `json:"updated_at"`
}

func newTraceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (d *SQLDirectory) resolveTraceDomainID(addr string, existing int64) int64 {
	if existing > 0 {
		return existing
	}
	dom := AddressDomain(addr)
	if dom == "" {
		return 0
	}
	id, found, err := d.DomainID(dom)
	if err != nil || !found {
		return 0
	}
	return id
}

func normalizeTraceInput(t MessageTrace, now int64) MessageTrace {
	t.OTelTraceID = capString(strings.ToLower(strings.TrimSpace(t.OTelTraceID)), 32)
	t.Traceparent = capString(strings.TrimSpace(t.Traceparent), 128)
	t.Tracestate = capString(strings.TrimSpace(t.Tracestate), 512)
	t.MessageID = capString(strings.TrimSpace(t.MessageID), 255)
	t.Direction = capString(defaultStr(strings.ToLower(strings.TrimSpace(t.Direction)), TraceDirectionInbound), 16)
	t.Source = capString(defaultStr(strings.ToLower(strings.TrimSpace(t.Source)), "smtp"), 32)
	t.Sender = capString(strings.ToLower(strings.TrimSpace(t.Sender)), 320)
	t.Recipient = capString(strings.ToLower(strings.TrimSpace(t.Recipient)), 320)
	t.Subject = capString(strings.TrimSpace(t.Subject), maxTraceSubjectLen)
	t.RemoteIP = capString(strings.TrimSpace(t.RemoteIP), 64)
	t.TLSVersion = capString(strings.TrimSpace(t.TLSVersion), 32)
	t.TLSCipher = capString(strings.TrimSpace(t.TLSCipher), 128)
	t.TLSCurve = capString(strings.TrimSpace(t.TLSCurve), 64)
	t.SpamVerdict = capString(strings.TrimSpace(t.SpamVerdict), 32)
	t.AVVerdict = capString(strings.TrimSpace(t.AVVerdict), 32)
	t.Status = capString(defaultStr(strings.ToLower(strings.TrimSpace(t.Status)), TraceStatusReceived), 32)
	t.StatusDetail = capString(strings.TrimSpace(t.StatusDetail), maxTraceDetailLen)
	t.BounceCategory = capString(strings.ToLower(strings.TrimSpace(t.BounceCategory)), 48)
	if t.SizeBytes < 0 {
		t.SizeBytes = 0
	}
	if t.StartedAt <= 0 {
		t.StartedAt = now
	}
	if t.UpdatedAt <= 0 {
		t.UpdatedAt = t.StartedAt
	}
	return t
}

func defaultStr(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

// RecordMessageTrace inserts a new trace summary row and returns its trace_id.
func (d *SQLDirectory) RecordMessageTrace(t MessageTrace) (string, error) {
	now := time.Now().Unix()
	t = normalizeTraceInput(t, now)
	if t.TraceID == "" {
		id, err := newTraceID()
		if err != nil {
			return "", err
		}
		t.TraceID = id
	}
	t.SenderDomainID = d.resolveTraceDomainID(t.Sender, t.SenderDomainID)
	t.RecipientDomainID = d.resolveTraceDomainID(t.Recipient, t.RecipientDomainID)

	_, err := d.db.Exec(`INSERT INTO message_traces (
		trace_id, otel_trace_id, traceparent, tracestate, message_id, direction, source, sender, sender_domain_id,
		recipient, recipient_domain_id, subject, size_bytes, remote_ip,
		tls_version, tls_cipher, tls_curve, spam_score, spam_verdict, av_verdict,
		status, status_detail, bounce_category, started_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.TraceID, t.OTelTraceID, t.Traceparent, t.Tracestate, t.MessageID, t.Direction, t.Source, t.Sender, t.SenderDomainID,
		t.Recipient, t.RecipientDomainID, t.Subject, t.SizeBytes, t.RemoteIP,
		t.TLSVersion, t.TLSCipher, t.TLSCurve, t.SpamScore, t.SpamVerdict, t.AVVerdict,
		t.Status, t.StatusDetail, t.BounceCategory, t.StartedAt, t.UpdatedAt,
	)
	if err != nil {
		return "", err
	}
	return t.TraceID, nil
}

func normalizeTraceEvent(traceID string, ev MessageTraceEvent, now int64) MessageTraceEvent {
	ev.TraceID = strings.TrimSpace(traceID)
	ev.SpanID = capString(strings.ToLower(strings.TrimSpace(ev.SpanID)), 16)
	ev.ParentSpanID = capString(strings.ToLower(strings.TrimSpace(ev.ParentSpanID)), 16)
	ev.Stage = capString(strings.ToLower(strings.TrimSpace(ev.Stage)), 32)
	ev.Status = capString(strings.ToLower(strings.TrimSpace(ev.Status)), 32)
	ev.RemoteHost = capString(strings.TrimSpace(ev.RemoteHost), 255)
	ev.RemoteIP = capString(strings.TrimSpace(ev.RemoteIP), 64)
	ev.EgressIP = capString(strings.TrimSpace(ev.EgressIP), 64)
	ev.TLSVersion = capString(strings.TrimSpace(ev.TLSVersion), 32)
	ev.TLSCipher = capString(strings.TrimSpace(ev.TLSCipher), 128)
	ev.TLSCurve = capString(strings.TrimSpace(ev.TLSCurve), 64)
	ev.TLSPolicy = capString(strings.TrimSpace(ev.TLSPolicy), 32)
	ev.BounceCategory = capString(strings.ToLower(strings.TrimSpace(ev.BounceCategory)), 48)
	ev.Summary = capString(strings.TrimSpace(ev.Summary), maxTraceSummaryLen)
	ev.DetailsJSON = strings.TrimSpace(ev.DetailsJSON)
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	if ev.OccurredAt <= 0 {
		ev.OccurredAt = now
	}
	return ev
}

// AppendMessageTraceEvent adds a timeline event and updates summary fields on message_traces.
func (d *SQLDirectory) AppendMessageTraceEvent(traceID string, ev MessageTraceEvent, patch MessageTracePatch) (err error) {
	tid := strings.TrimSpace(traceID)
	if tid == "" {
		return errors.New("directory: trace_id is required")
	}
	now := time.Now().Unix()
	ev = normalizeTraceEvent(tid, ev, now)
	if ev.Stage == "" || ev.Status == "" {
		return errors.New("directory: trace event stage and status are required")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err = insertTraceEventTx(tx, ev); err != nil {
		return err
	}
	if err = updateTraceSummaryTx(tx, tid, ev.OccurredAt, patch); err != nil {
		return err
	}
	return tx.Commit()
}

func insertTraceEventTx(tx *sql.Tx, ev MessageTraceEvent) error {
	var seq int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq), 0) + 1 FROM message_trace_events WHERE trace_id = ?`, ev.TraceID).Scan(&seq); err != nil {
		return err
	}
	if ev.Seq <= 0 {
		ev.Seq = seq
	}
	_, err := tx.Exec(`INSERT INTO message_trace_events (
		trace_id, seq, span_id, parent_span_id, stage, status, node_id, remote_host, remote_ip, egress_ip,
		tls_version, tls_cipher, tls_curve, tls_policy, smtp_code, bounce_category, summary, details_json, occurred_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.TraceID, ev.Seq, ev.SpanID, ev.ParentSpanID, ev.Stage, ev.Status, ev.NodeID, ev.RemoteHost, ev.RemoteIP, ev.EgressIP,
		ev.TLSVersion, ev.TLSCipher, ev.TLSCurve, ev.TLSPolicy, ev.SMTPCode, ev.BounceCategory, ev.Summary, ev.DetailsJSON, ev.OccurredAt,
	)
	return err
}

func updateTraceSummaryTx(tx *sql.Tx, traceID string, updatedAt int64, patch MessageTracePatch) error {
	sets := []string{"updated_at = ?"}
	args := []any{updatedAt}
	addStr := func(col string, val *string, limit int) {
		if val != nil {
			sets = append(sets, col+" = ?")
			args = append(args, capString(strings.TrimSpace(*val), limit))
		}
	}
	addStr("status", patch.Status, 32)
	addStr("status_detail", patch.StatusDetail, maxTraceDetailLen)
	addStr("bounce_category", patch.BounceCategory, 48)
	addStr("tls_version", patch.TLSVersion, 32)
	addStr("tls_cipher", patch.TLSCipher, 128)
	addStr("tls_curve", patch.TLSCurve, 64)
	addStr("spam_verdict", patch.SpamVerdict, 32)
	addStr("av_verdict", patch.AVVerdict, 32)
	if patch.SpamScore != nil {
		sets = append(sets, "spam_score = ?")
		args = append(args, *patch.SpamScore)
	}
	args = append(args, traceID)
	// #nosec G202 -- sets contains only fixed column literals mapped to "?" placeholders
	q := "UPDATE message_traces SET " + strings.Join(sets, ", ") + " WHERE trace_id = ?"
	_, err := tx.Exec(q, args...)
	return err
}

// FindLatestMessageTraceID locates the most recent trace matching a Message-ID and recipient.
func (d *SQLDirectory) FindLatestMessageTraceID(messageID, recipient string) (string, bool, error) {
	mid := capString(strings.TrimSpace(messageID), 255)
	if mid == "" {
		return "", false, nil
	}
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	var traceID string
	var err error
	if rcpt != "" {
		err = d.db.QueryRow(
			`SELECT trace_id FROM message_traces WHERE message_id = ? AND recipient = ? ORDER BY started_at DESC, id DESC LIMIT 1`,
			mid, rcpt,
		).Scan(&traceID)
	} else {
		err = d.db.QueryRow(
			`SELECT trace_id FROM message_traces WHERE message_id = ? ORDER BY started_at DESC, id DESC LIMIT 1`,
			mid,
		).Scan(&traceID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return traceID, true, nil
}

// FindLatestMessageTraceByOTelID locates the most recent trace matching a W3C trace ID and recipient.
func (d *SQLDirectory) FindLatestMessageTraceByOTelID(otelTraceID, recipient string) (string, bool, error) {
	oid := capString(strings.ToLower(strings.TrimSpace(otelTraceID)), 32)
	if oid == "" {
		return "", false, nil
	}
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	var traceID string
	var err error
	if rcpt != "" {
		err = d.db.QueryRow(
			`SELECT trace_id FROM message_traces WHERE otel_trace_id = ? AND recipient = ? ORDER BY started_at DESC, id DESC LIMIT 1`,
			oid, rcpt,
		).Scan(&traceID)
	} else {
		err = d.db.QueryRow(
			`SELECT trace_id FROM message_traces WHERE otel_trace_id = ? ORDER BY started_at DESC, id DESC LIMIT 1`,
			oid,
		).Scan(&traceID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return traceID, true, nil
}

func buildTraceWhere(f MessageTraceFilter) (string, []any) {
	var clauses []string
	var args []any
	if !f.AllScopes {
		ph := make([]string, len(f.DomainIDs))
		for idx := range f.DomainIDs {
			ph[idx] = "?"
			args = append(args, f.DomainIDs[idx])
		}
		for idx := range f.DomainIDs {
			args = append(args, f.DomainIDs[idx])
		}
		inList := strings.Join(ph, ",")
		clauses = append(clauses, fmt.Sprintf("(sender_domain_id IN (%s) OR recipient_domain_id IN (%s))", inList, inList))
	}
	clauses, args = appendTraceTextFilters(clauses, args, f)
	clauses, args = appendTraceExactFilters(clauses, args, f)
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func appendTraceTextFilters(clauses []string, args []any, f MessageTraceFilter) ([]string, []any) {
	if v := strings.ToLower(strings.TrimSpace(f.Sender)); v != "" {
		clauses = append(clauses, "sender LIKE ?")
		args = append(args, "%"+v+"%")
	}
	if v := strings.ToLower(strings.TrimSpace(f.Recipient)); v != "" {
		clauses = append(clauses, "recipient LIKE ?")
		args = append(args, "%"+v+"%")
	}
	if v := strings.TrimSpace(f.MessageID); v != "" {
		clauses = append(clauses, "message_id = ?")
		args = append(args, v)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		clauses = append(clauses, "(sender LIKE ? OR recipient LIKE ? OR subject LIKE ? OR message_id LIKE ? OR status_detail LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	return clauses, args
}

func appendTraceExactFilters(clauses []string, args []any, f MessageTraceFilter) ([]string, []any) {
	if v := strings.ToLower(strings.TrimSpace(f.OTelTraceID)); v != "" {
		clauses = append(clauses, "otel_trace_id = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(f.Status)); v != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(f.Direction)); v != "" {
		clauses = append(clauses, "direction = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(f.Source)); v != "" {
		clauses = append(clauses, "source = ?")
		args = append(args, v)
	}
	if f.Since > 0 {
		clauses = append(clauses, "started_at >= ?")
		args = append(args, f.Since)
	}
	if f.Until > 0 {
		clauses = append(clauses, "started_at <= ?")
		args = append(args, f.Until)
	}
	return clauses, args
}

func boundTracePaging(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = defaultTraceLimit
	}
	if limit > maxTraceLimit {
		limit = maxTraceLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// ListMessageTraces returns message traces matching filter within caller scope (fail-closed).
func (d *SQLDirectory) ListMessageTraces(f MessageTraceFilter) (out []MessageTrace, total int, err error) {
	if !f.AllScopes && len(f.DomainIDs) == 0 {
		return []MessageTrace{}, 0, nil
	}
	limit, offset := boundTracePaging(f.Limit, f.Offset)
	where, args := buildTraceWhere(f)
	// #nosec G202 -- where is built from static predicates; values are parameterized
	if err = d.readQueryRowScan("SELECT COUNT(*) FROM message_traces"+where, args, func(row *sql.Row) error {
		return row.Scan(&total)
	}); err != nil {
		return nil, 0, err
	}
	// #nosec G202 -- where is built from static predicates; values are parameterized
	query := `SELECT id, trace_id, otel_trace_id, traceparent, tracestate, message_id, direction, source, sender, sender_domain_id,
		recipient, recipient_domain_id, subject, size_bytes, remote_ip, tls_version, tls_cipher, tls_curve,
		spam_score, spam_verdict, av_verdict, status, status_detail, bounce_category, started_at, updated_at
		FROM message_traces` + where + ` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := d.readQuery(query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer closeRows(rows, &err)
	out, err = scanMessageTraces(rows)
	return out, total, err
}

func scanMessageTraces(rows *sql.Rows) ([]MessageTrace, error) {
	out := make([]MessageTrace, 0)
	for rows.Next() {
		var t MessageTrace
		if err := rows.Scan(
			&t.ID, &t.TraceID, &t.OTelTraceID, &t.Traceparent, &t.Tracestate, &t.MessageID, &t.Direction, &t.Source, &t.Sender, &t.SenderDomainID,
			&t.Recipient, &t.RecipientDomainID, &t.Subject, &t.SizeBytes, &t.RemoteIP, &t.TLSVersion, &t.TLSCipher, &t.TLSCurve,
			&t.SpamScore, &t.SpamVerdict, &t.AVVerdict, &t.Status, &t.StatusDetail, &t.BounceCategory, &t.StartedAt, &t.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetMessageTrace returns one trace summary and its ordered timeline events.
func (d *SQLDirectory) GetMessageTrace(traceID string) (MessageTraceDetail, bool, error) {
	tid := strings.TrimSpace(traceID)
	if tid == "" {
		return MessageTraceDetail{}, false, nil
	}
	var t MessageTrace
	err := d.readQueryRowScan(`SELECT id, trace_id, otel_trace_id, traceparent, tracestate, message_id, direction, source, sender, sender_domain_id,
		recipient, recipient_domain_id, subject, size_bytes, remote_ip, tls_version, tls_cipher, tls_curve,
		spam_score, spam_verdict, av_verdict, status, status_detail, bounce_category, started_at, updated_at
		FROM message_traces WHERE trace_id = ?`, []any{tid}, func(row *sql.Row) error {
		return row.Scan(
			&t.ID, &t.TraceID, &t.OTelTraceID, &t.Traceparent, &t.Tracestate, &t.MessageID, &t.Direction, &t.Source, &t.Sender, &t.SenderDomainID,
			&t.Recipient, &t.RecipientDomainID, &t.Subject, &t.SizeBytes, &t.RemoteIP, &t.TLSVersion, &t.TLSCipher, &t.TLSCurve,
			&t.SpamScore, &t.SpamVerdict, &t.AVVerdict, &t.Status, &t.StatusDetail, &t.BounceCategory, &t.StartedAt, &t.UpdatedAt,
		)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return MessageTraceDetail{}, false, nil
	}
	if err != nil {
		return MessageTraceDetail{}, false, err
	}
	events, err := d.listTraceEvents(tid)
	if err != nil {
		return MessageTraceDetail{}, false, err
	}
	return MessageTraceDetail{Trace: t, Events: events}, true, nil
}

func (d *SQLDirectory) listTraceEvents(traceID string) (out []MessageTraceEvent, err error) {
	rows, err := d.readQuery(`SELECT id, trace_id, seq, span_id, parent_span_id, stage, status, node_id, remote_host, remote_ip, egress_ip,
		tls_version, tls_cipher, tls_curve, tls_policy, smtp_code, bounce_category, summary, details_json, occurred_at
		FROM message_trace_events WHERE trace_id = ? ORDER BY occurred_at ASC, seq ASC, id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]MessageTraceEvent, 0)
	for rows.Next() {
		var ev MessageTraceEvent
		if err = rows.Scan(
			&ev.ID, &ev.TraceID, &ev.Seq, &ev.SpanID, &ev.ParentSpanID, &ev.Stage, &ev.Status, &ev.NodeID, &ev.RemoteHost, &ev.RemoteIP, &ev.EgressIP,
			&ev.TLSVersion, &ev.TLSCipher, &ev.TLSCurve, &ev.TLSPolicy, &ev.SMTPCode, &ev.BounceCategory, &ev.Summary, &ev.DetailsJSON, &ev.OccurredAt,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// GetMessageTraceSettings returns the active message trace settings or defaults.
func (d *SQLDirectory) GetMessageTraceSettings() (MessageTraceSettings, error) {
	var s MessageTraceSettings
	var enabled int
	err := d.db.QueryRow(`SELECT enabled, retention_days, updated_at FROM message_trace_settings WHERE id = 1`).
		Scan(&enabled, &s.RetentionDays, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MessageTraceSettings{Enabled: true, RetentionDays: DefaultMessageTraceRetentionDays}, nil
	}
	if err != nil {
		return MessageTraceSettings{}, err
	}
	s.Enabled = enabled != 0
	return s, nil
}

// SetMessageTraceSettings validates and saves the message trace settings.
func (d *SQLDirectory) SetMessageTraceSettings(s MessageTraceSettings) error {
	if s.RetentionDays < MinMessageTraceRetentionDays || s.RetentionDays > MaxMessageTraceRetentionDays {
		return fmt.Errorf("%w: retention_days must be between %d and %d", ErrInvalidMessageTraceSettings, MinMessageTraceRetentionDays, MaxMessageTraceRetentionDays)
	}
	enabled := 0
	if s.Enabled {
		enabled = 1
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(`INSERT INTO message_trace_settings (id, enabled, retention_days, updated_at)
		VALUES (1, ?, ?, ?)
		ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), retention_days = VALUES(retention_days), updated_at = VALUES(updated_at)`,
		enabled, s.RetentionDays, now,
	)
	return err
}

// PruneMessageTraces deletes message traces older than beforeUnix (cascading to events).
func (d *SQLDirectory) PruneMessageTraces(beforeUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM message_traces WHERE started_at < ?`, beforeUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
