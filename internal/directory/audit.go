package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AuditGenesisHash is the initial prev_hash for the very first unpruned audit event.
const AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// DefaultAuditRetentionDays is the initial retention window when no operator setting exists.
const DefaultAuditRetentionDays = 365

// Canonical audit source identifiers.
const (
	AuditSourceAdminUI    = "admin_ui"
	AuditSourceAdminAPI   = "admin_api"
	AuditSourceMCP        = "mcp"
	AuditSourceCLI        = "cli"
	AuditSourceWebmail    = "webmail"
	AuditSourceEWS        = "ews"
	AuditSourceIMAP       = "imap"
	AuditSourceDAV        = "dav"
	AuditSourceMAPI       = "mapi"
	AuditSourceActiveSync = "activesync"
	AuditSourceMTA        = "mta"
)

// Canonical audit actor types aligned with Exchange Admin/Mailbox auditing.
const (
	AuditActorAdmin         = "admin"
	AuditActorDelegate      = "delegate"
	AuditActorImpersonation = "impersonation"
	AuditActorOwner         = "owner"
	AuditActorSystem        = "system"
)

// Canonical audit outcomes aligned with RFC 3881 event outcome indicators.
const (
	AuditOutcomeSuccess = "success"
	AuditOutcomeDenied  = "denied"
	AuditOutcomeFailure = "failure"
)

// AuditEvent represents one immutable, hash-chained audit trail record.
type AuditEvent struct {
	ID            int64  `json:"id"`
	OccurredAt    int64  `json:"occurred_at"`
	Source        string `json:"source"`
	Category      string `json:"category"`
	Action        string `json:"action"`
	Outcome       string `json:"outcome"`
	Actor         string `json:"actor"`
	ActorUserID   int64  `json:"actor_user_id"`
	ActorType     string `json:"actor_type"`
	AuthMethod    string `json:"auth_method"`
	AuthTokenID   int64  `json:"auth_token_id"`
	AuthTokenName string `json:"auth_token_name"`
	SessionID     string `json:"session_id"`
	CorrelationID string `json:"correlation_id"`
	RemoteIP      string `json:"remote_ip"`
	TargetType    string `json:"target_type"`
	Target        string `json:"target"`
	OrgID         int64  `json:"org_id"`
	DomainID      int64  `json:"domain_id"`
	DetailsJSON   string `json:"details_json"`
	PrevHash      string `json:"prev_hash"`
	EventHash     string `json:"event_hash"`
}

// AuditFilter constrains AuditEvent queries with optional correlation and scope bounds.
type AuditFilter struct {
	Source        string
	Category      string
	Action        string
	Outcome       string
	Actor         string
	ActorType     string
	Target        string
	TargetType    string
	AuthTokenID   int64
	SessionID     string
	CorrelationID string
	RemoteIP      string
	Query         string
	Since         int64
	Until         int64
	AllScopes     bool
	OrgIDs        []int64
	DomainIDs     []int64
	Limit         int
	Offset        int
}

// AuditSettings holds global audit retention configuration and chain prune anchor state.
type AuditSettings struct {
	RetentionDays    int    `json:"retention_days"`
	PrunedThroughID  int64  `json:"pruned_through_id"`
	PrunedAnchorHash string `json:"pruned_anchor_hash"`
	UpdatedAt        int64  `json:"updated_at"`
}

// AuditVerifyResult reports SHA-256 hash-chain verification over audit_events.
type AuditVerifyResult struct {
	Valid           bool   `json:"valid"`
	Checked         int    `json:"checked"`
	FirstID         int64  `json:"first_id"`
	LastID          int64  `json:"last_id"`
	PrunedThroughID int64  `json:"pruned_through_id"`
	BrokenID        int64  `json:"broken_id,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// AuditRecorder is the minimal capability protocol servers use to emit audit events.
type AuditRecorder interface {
	RecordAuditEvent(ev AuditEvent) (int64, error)
}

var errNegativeRetention = errors.New("directory: audit retention days must be >= 0")

// ComputeAuditHash computes the SHA-256 digest binding prevHash and all immutable fields.
func ComputeAuditHash(prevHash string, ev AuditEvent) string {
	h := sha256.New()
	writeLenField(h, prevHash)
	writeLenField(h, fmt.Sprintf("%d", ev.OccurredAt))
	writeLenField(h, ev.Source)
	writeLenField(h, ev.Category)
	writeLenField(h, ev.Action)
	writeLenField(h, ev.Outcome)
	writeLenField(h, ev.Actor)
	writeLenField(h, fmt.Sprintf("%d", ev.ActorUserID))
	writeLenField(h, ev.ActorType)
	writeLenField(h, ev.AuthMethod)
	writeLenField(h, fmt.Sprintf("%d", ev.AuthTokenID))
	writeLenField(h, ev.AuthTokenName)
	writeLenField(h, ev.SessionID)
	writeLenField(h, ev.CorrelationID)
	writeLenField(h, ev.RemoteIP)
	writeLenField(h, ev.TargetType)
	writeLenField(h, ev.Target)
	writeLenField(h, fmt.Sprintf("%d", ev.OrgID))
	writeLenField(h, fmt.Sprintf("%d", ev.DomainID))
	writeLenField(h, ev.DetailsJSON)
	return hex.EncodeToString(h.Sum(nil))
}

func writeLenField(w interface{ Write([]byte) (int, error) }, v string) {
	if writeErr := writeLenFieldPart(w, fmt.Sprintf("%d:%s|", len(v), v)); writeErr != nil {
		return
	}
}

func writeLenFieldPart(w interface{ Write([]byte) (int, error) }, chunk string) error {
	n, err := w.Write([]byte(chunk))
	if err != nil {
		return err
	}
	if n != len(chunk) {
		return sql.ErrTxDone
	}
	return nil
}

func normalizeAuditEvent(ev AuditEvent) AuditEvent {
	if ev.OccurredAt == 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	ev.Source = capString(strings.TrimSpace(ev.Source), 32)
	ev.Category = capString(strings.TrimSpace(ev.Category), 32)
	ev.Action = capString(strings.TrimSpace(ev.Action), 64)
	ev.Outcome = capString(strings.TrimSpace(ev.Outcome), 16)
	if ev.Outcome == "" {
		ev.Outcome = AuditOutcomeSuccess
	}
	ev.Actor = capString(strings.TrimSpace(ev.Actor), 255)
	ev.ActorType = capString(strings.TrimSpace(ev.ActorType), 24)
	if ev.ActorType == "" {
		ev.ActorType = AuditActorAdmin
	}
	ev.AuthMethod = capString(strings.TrimSpace(ev.AuthMethod), 32)
	ev.AuthTokenName = capString(strings.TrimSpace(ev.AuthTokenName), 128)
	ev.SessionID = capString(strings.TrimSpace(ev.SessionID), 64)
	ev.CorrelationID = capString(strings.TrimSpace(ev.CorrelationID), 64)
	ev.RemoteIP = capString(strings.TrimSpace(ev.RemoteIP), 64)
	ev.TargetType = capString(strings.TrimSpace(ev.TargetType), 32)
	ev.Target = capString(strings.TrimSpace(ev.Target), 255)
	if strings.TrimSpace(ev.DetailsJSON) == "" {
		ev.DetailsJSON = "{}"
	}
	return ev
}

func lockAuditChainTx(tx *sql.Tx) (int64, string, error) {
	var prunedID int64
	var anchorHash string
	if err := tx.QueryRow(`SELECT pruned_through_id, pruned_anchor_hash FROM audit_settings WHERE id = 1 FOR UPDATE`).
		Scan(&prunedID, &anchorHash); errors.Is(err, sql.ErrNoRows) {
		insRes, iErr := tx.Exec(`INSERT IGNORE INTO audit_settings (id) VALUES (1)`)
		if iErr != nil || insRes == nil {
			return 0, "", iErr
		}
		if qErr := tx.QueryRow(`SELECT pruned_through_id, pruned_anchor_hash FROM audit_settings WHERE id = 1 FOR UPDATE`).
			Scan(&prunedID, &anchorHash); qErr != nil {
			return 0, "", qErr
		}
	} else if err != nil {
		return 0, "", err
	}
	return prunedID, anchorHash, nil
}

func isDeadlockErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "1213")
}

// RecordAuditEvent appends an audit event to the SHA-256 hash chain under a chain lock.
func (d *SQLDirectory) RecordAuditEvent(ev AuditEvent) (int64, error) {
	ev = normalizeAuditEvent(ev)
	for attempt := range 6 {
		id, err := d.recordAuditEventOnce(ev)
		if err == nil || !isDeadlockErr(err) || attempt == 5 {
			return id, err
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	return 0, errors.New("directory: audit chain lock retry exhausted")
}

func (d *SQLDirectory) recordAuditEventOnce(ev AuditEvent) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	prunedID, anchorHash, err := lockAuditChainTx(tx)
	if err != nil {
		return 0, err
	}
	if prunedID < 0 {
		return 0, errors.New("directory: invalid audit anchor id")
	}
	prevHash, err := readChainTailHash(tx, anchorHash)
	if err != nil {
		return 0, err
	}
	ev.PrevHash = prevHash
	ev.EventHash = ComputeAuditHash(prevHash, ev)
	id, err = insertAuditEventTx(tx, ev)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func readChainTailHash(tx *sql.Tx, anchorHash string) (string, error) {
	var tailHash string
	err := tx.QueryRow(`SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&tailHash)
	if err == nil {
		return tailHash, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if anchorHash != "" {
		return anchorHash, nil
	}
	return AuditGenesisHash, nil
}

func insertAuditEventTx(tx *sql.Tx, ev AuditEvent) (int64, error) {
	res, err := tx.Exec(
		`INSERT INTO audit_events (
			occurred_at, source, category, action, outcome,
			actor, actor_user_id, actor_type, auth_method, auth_token_id, auth_token_name,
			session_id, correlation_id, remote_ip, target_type, target, org_id, domain_id,
			details_json, prev_hash, event_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.OccurredAt, ev.Source, ev.Category, ev.Action, ev.Outcome,
		ev.Actor, ev.ActorUserID, ev.ActorType, ev.AuthMethod, ev.AuthTokenID, ev.AuthTokenName,
		ev.SessionID, ev.CorrelationID, ev.RemoteIP, ev.TargetType, ev.Target, ev.OrgID, ev.DomainID,
		ev.DetailsJSON, ev.PrevHash, ev.EventHash,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func hasAuditScope(f AuditFilter) bool {
	return f.AllScopes || len(f.OrgIDs) > 0 || len(f.DomainIDs) > 0
}

func appendInClause(col string, ids []int64, clauses *[]string, args *[]any) {
	if len(ids) == 0 {
		return
	}
	marks := make([]string, len(ids))
	for i := range ids {
		marks[i] = "?"
		*args = append(*args, ids[i])
	}
	*clauses = append(*clauses, col+" IN ("+strings.Join(marks, ",")+")")
}

func appendScopeClause(f AuditFilter, parts *[]string, args *[]any) {
	if f.AllScopes {
		return
	}
	var scopeOr []string
	appendInClause("org_id", f.OrgIDs, &scopeOr, args)
	appendInClause("domain_id", f.DomainIDs, &scopeOr, args)
	*parts = append(*parts, "("+strings.Join(scopeOr, " OR ")+")")
}

func appendEqualClause(col, val string, parts *[]string, args *[]any) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	*parts = append(*parts, col+" = ?")
	*args = append(*args, val)
}

func appendIntClause(col string, val int64, parts *[]string, args *[]any) {
	if val <= 0 {
		return
	}
	*parts = append(*parts, col+" = ?")
	*args = append(*args, val)
}

func buildAuditWhere(f AuditFilter) (string, []any) {
	var parts []string
	var args []any
	appendScopeClause(f, &parts, &args)
	appendEqualClause("source", f.Source, &parts, &args)
	appendEqualClause("category", f.Category, &parts, &args)
	appendEqualClause("action", f.Action, &parts, &args)
	appendEqualClause("outcome", f.Outcome, &parts, &args)
	appendEqualClause("actor", f.Actor, &parts, &args)
	appendEqualClause("actor_type", f.ActorType, &parts, &args)
	appendEqualClause("target", f.Target, &parts, &args)
	appendEqualClause("target_type", f.TargetType, &parts, &args)
	appendIntClause("auth_token_id", f.AuthTokenID, &parts, &args)
	appendEqualClause("session_id", f.SessionID, &parts, &args)
	appendEqualClause("correlation_id", f.CorrelationID, &parts, &args)
	appendEqualClause("remote_ip", f.RemoteIP, &parts, &args)
	appendAuditTimeAndSearch(f, &parts, &args)
	if len(parts) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(parts, " AND "), args
}

func appendAuditTimeAndSearch(f AuditFilter, parts *[]string, args *[]any) {
	if f.Since > 0 {
		*parts = append(*parts, "occurred_at >= ?")
		*args = append(*args, f.Since)
	}
	if f.Until > 0 {
		*parts = append(*parts, "occurred_at <= ?")
		*args = append(*args, f.Until)
	}
	q := strings.TrimSpace(f.Query)
	if q != "" {
		pat := "%" + q + "%"
		*parts = append(*parts, "(actor LIKE ? OR target LIKE ? OR action LIKE ? OR auth_token_name LIKE ? OR details_json LIKE ?)")
		*args = append(*args, pat, pat, pat, pat, pat)
	}
}

const auditSelectCols = `id, occurred_at, source, category, action, outcome,
	actor, actor_user_id, actor_type, auth_method, auth_token_id, auth_token_name,
	session_id, correlation_id, remote_ip, target_type, target, org_id, domain_id,
	details_json, prev_hash, event_hash`

func scanAuditEvent(rows interface{ Scan(...any) error }) (AuditEvent, error) {
	var ev AuditEvent
	err := rows.Scan(
		&ev.ID, &ev.OccurredAt, &ev.Source, &ev.Category, &ev.Action, &ev.Outcome,
		&ev.Actor, &ev.ActorUserID, &ev.ActorType, &ev.AuthMethod, &ev.AuthTokenID, &ev.AuthTokenName,
		&ev.SessionID, &ev.CorrelationID, &ev.RemoteIP, &ev.TargetType, &ev.Target, &ev.OrgID, &ev.DomainID,
		&ev.DetailsJSON, &ev.PrevHash, &ev.EventHash,
	)
	return ev, err
}

// ListAuditEvents queries audit events matching filter criteria and caller scope.
func (d *SQLDirectory) ListAuditEvents(f AuditFilter) (items []AuditEvent, total int, err error) {
	if !hasAuditScope(f) {
		return []AuditEvent{}, 0, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	offset := max(f.Offset, 0)
	where, args := buildAuditWhere(f)
	if err = d.db.QueryRow(`SELECT COUNT(*) FROM audit_events`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := d.db.Query(`SELECT `+auditSelectCols+` FROM audit_events`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer closeRows(rows, &err)
	items = []AuditEvent{}
	for rows.Next() {
		ev, sErr := scanAuditEvent(rows)
		if sErr != nil {
			return nil, 0, sErr
		}
		items = append(items, ev)
	}
	return items, total, rows.Err()
}

// GetAuditEvent fetches one audit event by id.
func (d *SQLDirectory) GetAuditEvent(id int64) (AuditEvent, bool, error) {
	row := d.db.QueryRow(`SELECT `+auditSelectCols+` FROM audit_events WHERE id = ?`, id)
	ev, err := scanAuditEvent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditEvent{}, false, nil
	}
	if err != nil {
		return AuditEvent{}, false, err
	}
	return ev, true, nil
}

// VerifyAuditChain validates the SHA-256 hash chain from the prune anchor through the tail.
func (d *SQLDirectory) VerifyAuditChain() (res AuditVerifyResult, err error) {
	st, found, err := d.GetAuditSettings()
	if err != nil {
		return AuditVerifyResult{}, err
	}
	expectedPrev := AuditGenesisHash
	if found && st.PrunedAnchorHash != "" {
		expectedPrev = st.PrunedAnchorHash
	}
	res = AuditVerifyResult{Valid: true, PrunedThroughID: st.PrunedThroughID}
	rows, err := d.db.Query(`SELECT ` + auditSelectCols + ` FROM audit_events ORDER BY id ASC`)
	if err != nil {
		return AuditVerifyResult{}, err
	}
	defer closeRows(rows, &err)
	return scanAndVerifyAuditRows(rows, res, expectedPrev)
}

func scanAndVerifyAuditRows(rows *sql.Rows, res AuditVerifyResult, expectedPrev string) (AuditVerifyResult, error) {
	for rows.Next() {
		ev, err := scanAuditEvent(rows)
		if err != nil {
			return AuditVerifyResult{}, err
		}
		if res.Checked == 0 {
			res.FirstID = ev.ID
		}
		res.LastID = ev.ID
		res.Checked++
		if ev.PrevHash != expectedPrev {
			res.Valid = false
			res.BrokenID = ev.ID
			res.Reason = "prev_hash mismatch"
			return res, nil
		}
		if ComputeAuditHash(ev.PrevHash, ev) != ev.EventHash {
			res.Valid = false
			res.BrokenID = ev.ID
			res.Reason = "event_hash mismatch"
			return res, nil
		}
		expectedPrev = ev.EventHash
	}
	if err := rows.Err(); err != nil {
		return AuditVerifyResult{}, err
	}
	return res, nil
}

// GetAuditSettings reads the global audit retention and prune anchor settings.
func (d *SQLDirectory) GetAuditSettings() (AuditSettings, bool, error) {
	var st AuditSettings
	err := d.db.QueryRow(
		`SELECT retention_days, pruned_through_id, pruned_anchor_hash, updated_at FROM audit_settings WHERE id = 1`,
	).Scan(&st.RetentionDays, &st.PrunedThroughID, &st.PrunedAnchorHash, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditSettings{RetentionDays: DefaultAuditRetentionDays}, false, nil
	}
	if err != nil {
		return AuditSettings{}, false, err
	}
	return st, true, nil
}

// SetAuditRetentionDays updates the audit retention window in days (0 disables pruning).
func (d *SQLDirectory) SetAuditRetentionDays(days int) error {
	if days < 0 {
		return errNegativeRetention
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO audit_settings (id, retention_days, updated_at) VALUES (1, ?, ?)
		 ON DUPLICATE KEY UPDATE retention_days = VALUES(retention_days), updated_at = VALUES(updated_at)`,
		days, now,
	)
	if err == nil && res == nil {
		return errors.New("directory: unexpected nil exec result")
	}
	return err
}

func pruneAnchorTargetTx(tx *sql.Tx, beforeUnix int64) (maxID int64, anchorHash string, found bool, err error) {
	err = tx.QueryRow(
		`SELECT id, event_hash FROM audit_events WHERE occurred_at < ? ORDER BY id DESC LIMIT 1`,
		beforeUnix,
	).Scan(&maxID, &anchorHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	return maxID, anchorHash, true, nil
}

func deletePrunedAuditTx(tx *sql.Tx, maxID int64, nextAnchor string) (int64, error) {
	updRes, err := tx.Exec(
		`UPDATE audit_settings SET pruned_through_id = ?, pruned_anchor_hash = ?, updated_at = ? WHERE id = 1`,
		maxID, nextAnchor, time.Now().Unix(),
	)
	if err != nil || updRes == nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM audit_events WHERE id <= ?`, maxID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneAuditEvents deletes events older than beforeUnix while advancing the chain anchor.
func (d *SQLDirectory) PruneAuditEvents(beforeUnix int64) (deleted int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	prunedID, anchorHash, err := lockAuditChainTx(tx)
	if err != nil || prunedID < 0 {
		return 0, err
	}
	maxID, nextAnchor, found, err := pruneAnchorTargetTx(tx, beforeUnix)
	if err != nil || !found || (anchorHash == "" && nextAnchor == "") {
		return 0, err
	}
	deleted, err = deletePrunedAuditTx(tx, maxID, nextAnchor)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

type auditDomainScopeResolver interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
}

// RecordScopedAudit fills domain/org scope from scopeAddr when accounts supports it and
// emits ev when accounts implements AuditRecorder. Returns (false, nil) if unsupported.
func RecordScopedAudit(accounts any, ev AuditEvent, scopeAddr string) (bool, error) {
	rec, ok := accounts.(AuditRecorder)
	if !ok {
		return false, nil
	}
	if res, okScope := accounts.(auditDomainScopeResolver); okScope && ev.DomainID == 0 {
		addr := strings.TrimSpace(scopeAddr)
		if at := strings.LastIndexByte(addr, '@'); at >= 0 {
			if domID, orgID, found, err := res.DomainScope(addr[at+1:]); err == nil && found {
				ev.DomainID = domID
				ev.OrgID = orgID
			}
		}
	}
	id, err := rec.RecordAuditEvent(ev)
	return id > 0, err
}
