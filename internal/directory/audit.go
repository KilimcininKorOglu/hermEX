package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"
)

// AuditGenesisHash is the initial prev_hash for the very first unpruned audit event.
const AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditChainShardCount is the number of independent active hash-chain shards (1..16).
// Legacy rows created before sharding stay on chain_id 0 and are verified alongside active shards.
const AuditChainShardCount = 16

const auditBatchMaxSize = 64

// DefaultAuditRetentionDays is the initial retention window when no operator setting exists.
const DefaultAuditRetentionDays = 365

// Canonical audit source identifiers.
const (
	AuditSourceAdminUI    = "admin_ui"
	AuditSourceAdminAPI   = "admin_api"
	AuditSourceMCP        = "mcp"
	AuditSourceUserMCP    = "user_mcp"
	AuditSourceCLI        = "cli"
	AuditSourceWebmail    = "webmail"
	AuditSourceEWS        = "ews"
	AuditSourceIMAP       = "imap"
	AuditSourceDAV        = "dav"
	AuditSourceMAPI       = "mapi"
	AuditSourceActiveSync = "activesync"
	AuditSourceJMAP       = "jmap"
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
	ChainID       int    `json:"chain_id"`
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
	ShardCount      int    `json:"shard_count,omitempty"`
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

type auditChainHead struct {
	ChainID          int
	TailID           int64
	TailHash         string
	PrunedThroughID  int64
	PrunedAnchorHash string
}

type auditWriteResult struct {
	id  int64
	err error
}

type auditWriteReq struct {
	ev   AuditEvent
	done chan auditWriteResult
}

type auditShardQueue struct {
	flushing bool
	pending  []*auditWriteReq
}

func auditShardForEvent(ev AuditEvent) int {
	h := fnv.New32a()
	key := ev.Source + "|" + strconv.FormatInt(ev.DomainID, 10)
	if n, err := h.Write([]byte(key)); err != nil || n != len(key) {
		return 1
	}
	return int(h.Sum32()%AuditChainShardCount) + 1
}

func lockAuditShardTx(tx *sql.Tx, chainID int) (auditChainHead, error) {
	var head auditChainHead
	head.ChainID = chainID
	const sel = `SELECT tail_id, tail_hash, pruned_through_id, pruned_anchor_hash FROM audit_chain_heads WHERE chain_id = ? FOR UPDATE`
	err := tx.QueryRow(sel, chainID).Scan(&head.TailID, &head.TailHash, &head.PrunedThroughID, &head.PrunedAnchorHash)
	if errors.Is(err, sql.ErrNoRows) {
		insRes, iErr := tx.Exec(`INSERT IGNORE INTO audit_chain_heads (chain_id) VALUES (?)`, chainID)
		if iErr != nil || insRes == nil {
			return auditChainHead{}, iErr
		}
		if qErr := tx.QueryRow(sel, chainID).Scan(&head.TailID, &head.TailHash, &head.PrunedThroughID, &head.PrunedAnchorHash); qErr != nil {
			return auditChainHead{}, qErr
		}
		return head, nil
	}
	return head, err
}

func initialShardPrevHash(head auditChainHead) string {
	if head.TailHash != "" {
		return head.TailHash
	}
	if head.PrunedAnchorHash != "" {
		return head.PrunedAnchorHash
	}
	return AuditGenesisHash
}

func isDeadlockErr(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "1213") || strings.Contains(err.Error(), "1205"))
}

// RecordAuditEvent appends an audit event to its sharded SHA-256 hash chain using
// per-shard row locks and in-process group-commit batching.
func (d *SQLDirectory) RecordAuditEvent(ev AuditEvent) (int64, error) {
	ev = normalizeAuditEvent(ev)
	ev.ChainID = auditShardForEvent(ev)
	req := &auditWriteReq{ev: ev, done: make(chan auditWriteResult, 1)}

	d.auditMu.Lock()
	if d.auditQueues == nil {
		d.auditQueues = make(map[int]*auditShardQueue)
	}
	q := d.auditQueues[ev.ChainID]
	if q == nil {
		q = &auditShardQueue{}
		d.auditQueues[ev.ChainID] = q
	}
	q.pending = append(q.pending, req)
	isLeader := !q.flushing
	if isLeader {
		q.flushing = true
	}
	d.auditMu.Unlock()

	if isLeader {
		d.drainAuditShardQueue(ev.ChainID, q)
	}
	res := <-req.done
	return res.id, res.err
}

func (d *SQLDirectory) drainAuditShardQueue(chainID int, q *auditShardQueue) {
	for {
		batch := d.popAuditShardBatch(q)
		if len(batch) == 0 {
			return
		}
		ids, err := d.flushAuditBatchWithRetry(chainID, batch)
		for i := range batch {
			var id int64
			if err == nil && i < len(ids) {
				id = ids[i]
			}
			batch[i].done <- auditWriteResult{id: id, err: err}
		}
	}
}

func (d *SQLDirectory) popAuditShardBatch(q *auditShardQueue) []*auditWriteReq {
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	if len(q.pending) == 0 {
		q.flushing = false
		return nil
	}
	n := min(len(q.pending), auditBatchMaxSize)
	batch := make([]*auditWriteReq, n)
	copy(batch, q.pending[:n])
	q.pending = q.pending[n:]
	return batch
}

func (d *SQLDirectory) flushAuditBatchWithRetry(chainID int, batch []*auditWriteReq) ([]int64, error) {
	for attempt := range 6 {
		ids, err := d.flushAuditBatchOnce(chainID, batch)
		if err == nil || !isDeadlockErr(err) || attempt == 5 {
			return ids, err
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	return nil, errors.New("directory: audit chain lock retry exhausted")
}

func (d *SQLDirectory) flushAuditBatchOnce(chainID int, batch []*auditWriteReq) (ids []int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx, &err)

	head, err := lockAuditShardTx(tx, chainID)
	if err != nil {
		return nil, err
	}
	prevHash := initialShardPrevHash(head)
	events := make([]AuditEvent, len(batch))
	for i := range batch {
		ev := batch[i].ev
		ev.PrevHash = prevHash
		ev.EventHash = ComputeAuditHash(prevHash, ev)
		prevHash = ev.EventHash
		events[i] = ev
	}
	ids, err = insertAuditBatchTx(tx, events)
	if err != nil {
		return nil, err
	}
	lastID := ids[len(ids)-1]
	updRes, err := tx.Exec(
		`UPDATE audit_chain_heads SET tail_id = ?, tail_hash = ?, updated_at = ? WHERE chain_id = ?`,
		lastID, prevHash, time.Now().Unix(), chainID,
	)
	if err != nil || updRes == nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

func insertAuditBatchTx(tx *sql.Tx, events []AuditEvent) (ids []int64, err error) {
	placeholders := make([]string, len(events))
	args := make([]any, 0, len(events)*22)
	for i := range events {
		ev := events[i]
		placeholders[i] = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		args = append(args,
			ev.OccurredAt, ev.Source, ev.Category, ev.Action, ev.Outcome,
			ev.Actor, ev.ActorUserID, ev.ActorType, ev.AuthMethod, ev.AuthTokenID, ev.AuthTokenName,
			ev.SessionID, ev.CorrelationID, ev.RemoteIP, ev.TargetType, ev.Target, ev.OrgID, ev.DomainID,
			ev.DetailsJSON, ev.PrevHash, ev.EventHash, ev.ChainID,
		)
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	query := `INSERT INTO audit_events (
		occurred_at, source, category, action, outcome,
		actor, actor_user_id, actor_type, auth_method, auth_token_id, auth_token_name,
		session_id, correlation_id, remote_ip, target_type, target, org_id, domain_id,
		details_json, prev_hash, event_hash, chain_id
	) VALUES ` + strings.Join(placeholders, ",") + ` RETURNING id`
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	ids = make([]int64, 0, len(events))
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			return nil, sErr
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) != len(events) {
		return nil, fmt.Errorf("directory: audit batch insert returned %d ids for %d events", len(ids), len(events))
	}
	return ids, nil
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
	details_json, prev_hash, event_hash, chain_id`

func scanAuditEvent(rows interface{ Scan(...any) error }) (AuditEvent, error) {
	var ev AuditEvent
	err := rows.Scan(
		&ev.ID, &ev.OccurredAt, &ev.Source, &ev.Category, &ev.Action, &ev.Outcome,
		&ev.Actor, &ev.ActorUserID, &ev.ActorType, &ev.AuthMethod, &ev.AuthTokenID, &ev.AuthTokenName,
		&ev.SessionID, &ev.CorrelationID, &ev.RemoteIP, &ev.TargetType, &ev.Target, &ev.OrgID, &ev.DomainID,
		&ev.DetailsJSON, &ev.PrevHash, &ev.EventHash, &ev.ChainID,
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
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	if err = d.readQueryRowScan(`SELECT COUNT(*) FROM audit_events`+where, args, func(row *sql.Row) error {
		return row.Scan(&total)
	}); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.readQuery(`SELECT `+auditSelectCols+` FROM audit_events`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, queryArgs...)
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
	var ev AuditEvent
	err := d.readQueryRowScan(`SELECT `+auditSelectCols+` FROM audit_events WHERE id = ?`, []any{id}, func(row *sql.Row) error {
		var sErr error
		ev, sErr = scanAuditEvent(row)
		return sErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return AuditEvent{}, false, nil
	}
	if err != nil {
		return AuditEvent{}, false, err
	}
	return ev, true, nil
}

// VerifyAuditChain validates the SHA-256 hash chain across all legacy and active shards,
// including per-shard prune anchors and tail hashes.
func (d *SQLDirectory) VerifyAuditChain() (res AuditVerifyResult, err error) {
	st, _, err := d.GetAuditSettings()
	if err != nil {
		return AuditVerifyResult{}, err
	}
	heads, err := d.loadAuditVerificationShards(st)
	if err != nil {
		return AuditVerifyResult{}, err
	}
	res = AuditVerifyResult{Valid: true, PrunedThroughID: st.PrunedThroughID}
	for i := range heads {
		if heads[i].PrunedThroughID > res.PrunedThroughID {
			res.PrunedThroughID = heads[i].PrunedThroughID
		}
		if err = d.verifySingleAuditShard(heads[i], &res); err != nil {
			return AuditVerifyResult{}, err
		}
		if !res.Valid {
			return res, nil
		}
	}
	return res, nil
}

func (d *SQLDirectory) loadAuditVerificationShards(st AuditSettings) (out []auditChainHead, err error) {
	byID := map[int]auditChainHead{}
	if err = d.scanAuditChainHeadRows(byID); err != nil {
		return nil, err
	}
	if err = d.scanDistinctAuditEventShards(byID, st); err != nil {
		return nil, err
	}
	for cid := 0; cid <= AuditChainShardCount; cid++ {
		if h, ok := byID[cid]; ok {
			out = append(out, h)
		}
	}
	return out, nil
}

func (d *SQLDirectory) scanAuditChainHeadRows(byID map[int]auditChainHead) (err error) {
	rows, err := d.db.Query(`SELECT chain_id, tail_id, tail_hash, pruned_through_id, pruned_anchor_hash FROM audit_chain_heads ORDER BY chain_id ASC`)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var h auditChainHead
		if sErr := rows.Scan(&h.ChainID, &h.TailID, &h.TailHash, &h.PrunedThroughID, &h.PrunedAnchorHash); sErr != nil {
			return sErr
		}
		byID[h.ChainID] = h
	}
	return rows.Err()
}

func (d *SQLDirectory) scanDistinctAuditEventShards(byID map[int]auditChainHead, st AuditSettings) (err error) {
	rows, err := d.db.Query(`SELECT DISTINCT chain_id FROM audit_events ORDER BY chain_id ASC`)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var cid int
		if sErr := rows.Scan(&cid); sErr != nil {
			return sErr
		}
		if _, exists := byID[cid]; !exists {
			h := auditChainHead{ChainID: cid}
			if cid == 0 {
				h.PrunedThroughID = st.PrunedThroughID
				h.PrunedAnchorHash = st.PrunedAnchorHash
			}
			byID[cid] = h
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) verifySingleAuditShard(head auditChainHead, res *AuditVerifyResult) (err error) {
	expectedPrev := AuditGenesisHash
	if head.PrunedAnchorHash != "" {
		expectedPrev = head.PrunedAnchorHash
	}
	rows, err := d.db.Query(`SELECT `+auditSelectCols+` FROM audit_events WHERE chain_id = ? ORDER BY id ASC`, head.ChainID)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)

	shardChecked, shardLastID, shardLastHash, vErr := scanAndVerifyShardRows(rows, res, expectedPrev)
	if vErr != nil || !res.Valid {
		return vErr
	}
	if shardChecked > 0 {
		res.ShardCount++
	}
	checkShardTailIntegrity(head, shardChecked, shardLastID, shardLastHash, res)
	return nil
}

func scanAndVerifyShardRows(rows *sql.Rows, res *AuditVerifyResult, expectedPrev string) (int, int64, string, error) {
	var shardChecked int
	var shardLastID int64
	var shardLastHash string
	for rows.Next() {
		ev, err := scanAuditEvent(rows)
		if err != nil {
			return 0, 0, "", err
		}
		updateAuditRangeBounds(res, ev.ID)
		res.Checked++
		shardChecked++
		shardLastID = ev.ID
		shardLastHash = ev.EventHash
		if ev.PrevHash != expectedPrev {
			markAuditBroken(res, ev.ID, "prev_hash mismatch")
			return shardChecked, shardLastID, shardLastHash, nil
		}
		if ComputeAuditHash(ev.PrevHash, ev) != ev.EventHash {
			markAuditBroken(res, ev.ID, "event_hash mismatch")
			return shardChecked, shardLastID, shardLastHash, nil
		}
		expectedPrev = ev.EventHash
	}
	return shardChecked, shardLastID, shardLastHash, rows.Err()
}

func updateAuditRangeBounds(res *AuditVerifyResult, id int64) {
	if res.FirstID == 0 || id < res.FirstID {
		res.FirstID = id
	}
	if id > res.LastID {
		res.LastID = id
	}
}

func markAuditBroken(res *AuditVerifyResult, id int64, reason string) {
	res.Valid = false
	res.BrokenID = id
	res.Reason = reason
}

func checkShardTailIntegrity(head auditChainHead, shardChecked int, lastID int64, lastHash string, res *AuditVerifyResult) {
	if head.TailID <= 0 {
		return
	}
	if shardChecked == 0 {
		if head.PrunedThroughID < head.TailID {
			markAuditBroken(res, head.TailID, "tail rows deleted")
		}
		return
	}
	if lastID != head.TailID || lastHash != head.TailHash {
		markAuditBroken(res, head.TailID, "tail_hash mismatch")
	}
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

func pruneShardAnchorTargetTx(tx *sql.Tx, chainID int, beforeUnix int64) (maxID int64, anchorHash string, found bool, err error) {
	err = tx.QueryRow(
		`SELECT id, event_hash FROM audit_events WHERE chain_id = ? AND occurred_at < ? ORDER BY id DESC LIMIT 1`,
		chainID, beforeUnix,
	).Scan(&maxID, &anchorHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	return maxID, anchorHash, true, nil
}

func deletePrunedShardAuditTx(tx *sql.Tx, chainID int, maxID int64, nextAnchor string) (int64, error) {
	updRes, err := tx.Exec(
		`UPDATE audit_chain_heads SET pruned_through_id = ?, pruned_anchor_hash = ?, updated_at = ? WHERE chain_id = ?`,
		maxID, nextAnchor, time.Now().Unix(), chainID,
	)
	if err != nil || updRes == nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM audit_events WHERE chain_id = ? AND id <= ?`, chainID, maxID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *SQLDirectory) pruneSingleAuditShard(chainID int, beforeUnix int64) (deleted, maxID int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer rollbackTx(tx, &err)

	head, err := lockAuditShardTx(tx, chainID)
	if err != nil || head.PrunedThroughID < 0 {
		return 0, 0, err
	}
	maxID, nextAnchor, found, err := pruneShardAnchorTargetTx(tx, chainID, beforeUnix)
	if err != nil || !found || nextAnchor == "" {
		return 0, 0, err
	}
	deleted, err = deletePrunedShardAuditTx(tx, chainID, maxID, nextAnchor)
	if err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return deleted, maxID, nil
}

func (d *SQLDirectory) listPrunableAuditShards(beforeUnix int64) (shards []int, err error) {
	rows, err := d.db.Query(`SELECT DISTINCT chain_id FROM audit_events WHERE occurred_at < ? ORDER BY chain_id ASC`, beforeUnix)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var cid int
		if sErr := rows.Scan(&cid); sErr != nil {
			return nil, sErr
		}
		shards = append(shards, cid)
	}
	return shards, rows.Err()
}

// PruneAuditEvents deletes events older than beforeUnix across all shards while advancing each shard's chain anchor.
func (d *SQLDirectory) PruneAuditEvents(beforeUnix int64) (deleted int64, err error) {
	shards, err := d.listPrunableAuditShards(beforeUnix)
	if err != nil || len(shards) == 0 {
		return 0, err
	}
	var maxPrunedID int64
	for i := range shards {
		n, mID, pErr := d.pruneSingleAuditShard(shards[i], beforeUnix)
		if pErr != nil {
			return deleted, pErr
		}
		deleted += n
		if mID > maxPrunedID {
			maxPrunedID = mID
		}
	}
	if maxPrunedID > 0 {
		res, uErr := d.db.Exec(
			`INSERT INTO audit_settings (id, pruned_through_id, updated_at) VALUES (1, ?, ?)
			 ON DUPLICATE KEY UPDATE pruned_through_id = GREATEST(pruned_through_id, VALUES(pruned_through_id)), updated_at = VALUES(updated_at)`,
			maxPrunedID, time.Now().Unix(),
		)
		if uErr != nil || res == nil {
			return deleted, uErr
		}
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
