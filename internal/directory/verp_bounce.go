package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// VERP bounce actions, tracked source types, and distributed prune lock name.
const (
	VERPActionMute       = "mute"
	VERPActionRemove     = "remove"
	VERPActionReportOnly = "report_only"

	VERPSourceMList     = "mlist"
	VERPSourceMailMerge = "mail_merge"

	LockVERPPrune = "hermex_verp_prune"
)

// VERPBounceSettings holds singleton VERP bounce hygiene policy settings.
type VERPBounceSettings struct {
	Enabled             bool   `json:"enabled"`
	HardBounceThreshold int    `json:"hard_bounce_threshold"`
	WindowDays          int    `json:"window_days"`
	TokenTTLDays        int    `json:"token_ttl_days"`
	DefaultAction       string `json:"default_action"`
	NotifyListOwner     bool   `json:"notify_list_owner"`
	SuppressMailMerge   bool   `json:"suppress_mail_merge"`
	EventRetentionDays  int    `json:"event_retention_days"`
	UpdatedAt           int64  `json:"updated_at"`
}

// VERPEnvelope stores the metadata referenced by a compact HMAC-signed VERP token.
type VERPEnvelope struct {
	ID         int64  `json:"id"`
	SourceType string `json:"source_type"`
	SourceAddr string `json:"source_addr"`
	Recipient  string `json:"recipient"`
	Domain     string `json:"domain"`
	OrigSender string `json:"orig_sender"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

// VERPBounceEvent records one processed bounce notification for a VERP envelope.
type VERPBounceEvent struct {
	ID             int64  `json:"id"`
	EnvelopeID     int64  `json:"envelope_id"`
	SourceType     string `json:"source_type"`
	SourceAddr     string `json:"source_addr"`
	Recipient      string `json:"recipient"`
	SMTPCode       int    `json:"smtp_code"`
	EnhancedStatus string `json:"enhanced_status"`
	IsHard         bool   `json:"is_hard"`
	Diagnostic     string `json:"diagnostic"`
	ActionTaken    string `json:"action_taken"`
	CreatedAt      int64  `json:"created_at"`
}

// VERPMemberState summarizes the rolling bounce state of a recipient within a source.
type VERPMemberState struct {
	ID              int64  `json:"id"`
	SourceType      string `json:"source_type"`
	SourceAddr      string `json:"source_addr"`
	Recipient       string `json:"recipient"`
	HardBounceCount int    `json:"hard_bounce_count"`
	LastBounceAt    int64  `json:"last_bounce_at"`
	LastStatus      string `json:"last_status"`
	LastReason      string `json:"last_reason"`
	Muted           bool   `json:"muted"`
	Removed         bool   `json:"removed"`
	OwnerNotified   bool   `json:"owner_notified"`
	MutedAt         int64  `json:"muted_at"`
	ResetAt         int64  `json:"reset_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// VERPBounceInput carries one decoded DSN or relay give-up bounce for persistence.
type VERPBounceInput struct {
	EnvelopeID     int64
	SourceType     string
	SourceAddr     string
	Recipient      string
	SMTPCode       int
	EnhancedStatus string
	IsHard         bool
	Diagnostic     string
	Now            time.Time
}

// VERPBounceResult reports the persisted bounce outcome and owner-report directive.
type VERPBounceResult struct {
	Event            VERPBounceEvent `json:"event"`
	Member           VERPMemberState `json:"member"`
	ActionTaken      string          `json:"action_taken"`
	ThresholdCrossed bool            `json:"threshold_crossed"`
	NotifyOwner      bool            `json:"notify_owner"`
	OwnerAddr        string          `json:"owner_addr,omitempty"`
}

// DefaultVERPBounceSettings returns safe default settings for VERP bounce hygiene.
func DefaultVERPBounceSettings() VERPBounceSettings {
	return VERPBounceSettings{
		Enabled:             true,
		HardBounceThreshold: 3,
		WindowDays:          30,
		TokenTTLDays:        14,
		DefaultAction:       VERPActionMute,
		NotifyListOwner:     true,
		SuppressMailMerge:   true,
		EventRetentionDays:  90,
	}
}

func validateVERPBounceSettings(s *VERPBounceSettings) error {
	s.DefaultAction = strings.ToLower(strings.TrimSpace(s.DefaultAction))
	if s.DefaultAction == "" {
		s.DefaultAction = VERPActionMute
	}
	if !validVERPAction(s.DefaultAction) {
		return fmt.Errorf("directory: invalid VERP default_action %q", s.DefaultAction)
	}
	return validateVERPBounds(s)
}

func validVERPAction(action string) bool {
	switch action {
	case VERPActionMute, VERPActionRemove, VERPActionReportOnly:
		return true
	default:
		return false
	}
}

func validateVERPBounds(s *VERPBounceSettings) error {
	if s.HardBounceThreshold < 1 || s.HardBounceThreshold > 50 {
		return errors.New("directory: hard_bounce_threshold must be between 1 and 50")
	}
	if s.WindowDays < 1 || s.WindowDays > 365 {
		return errors.New("directory: window_days must be between 1 and 365")
	}
	if s.TokenTTLDays < 1 || s.TokenTTLDays > 90 {
		return errors.New("directory: token_ttl_days must be between 1 and 90")
	}
	if s.EventRetentionDays < 1 || s.EventRetentionDays > 3650 {
		return errors.New("directory: event_retention_days must be between 1 and 3650")
	}
	return nil
}

func normalizeVERPSource(sourceType, sourceAddr, recipient string) (sType, sAddr, rcpt string, err error) {
	sType = strings.ToLower(strings.TrimSpace(sourceType))
	if sType != VERPSourceMList && sType != VERPSourceMailMerge {
		return "", "", "", fmt.Errorf("directory: invalid VERP source_type %q", sourceType)
	}
	sAddr = strings.ToLower(strings.TrimSpace(sourceAddr))
	rcpt = strings.ToLower(strings.TrimSpace(recipient))
	if sAddr == "" || rcpt == "" {
		return "", "", "", errors.New("directory: source_addr and recipient are required")
	}
	return sType, sAddr, rcpt, nil
}

// GetVERPBounceSettings returns singleton VERP bounce hygiene settings.
func (d *SQLDirectory) GetVERPBounceSettings() (VERPBounceSettings, bool, error) {
	var s VERPBounceSettings
	var enabled, notify, suppress int
	err := d.db.QueryRow(`SELECT enabled, hard_bounce_threshold, window_days, token_ttl_days,
		default_action, notify_list_owner, suppress_mail_merge, event_retention_days, updated_at
		FROM verp_bounce_settings WHERE id = 1`).
		Scan(&enabled, &s.HardBounceThreshold, &s.WindowDays, &s.TokenTTLDays,
			&s.DefaultAction, &notify, &suppress, &s.EventRetentionDays, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultVERPBounceSettings(), false, nil
	}
	if err != nil {
		return VERPBounceSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.NotifyListOwner = notify != 0
	s.SuppressMailMerge = suppress != 0
	return s, true, nil
}

// SetVERPBounceSettings validates and persists singleton VERP bounce hygiene settings.
func (d *SQLDirectory) SetVERPBounceSettings(s VERPBounceSettings) error {
	if err := validateVERPBounceSettings(&s); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(`INSERT INTO verp_bounce_settings
		(id, enabled, hard_bounce_threshold, window_days, token_ttl_days,
		 default_action, notify_list_owner, suppress_mail_merge, event_retention_days, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
		 enabled = VALUES(enabled),
		 hard_bounce_threshold = VALUES(hard_bounce_threshold),
		 window_days = VALUES(window_days),
		 token_ttl_days = VALUES(token_ttl_days),
		 default_action = VALUES(default_action),
		 notify_list_owner = VALUES(notify_list_owner),
		 suppress_mail_merge = VALUES(suppress_mail_merge),
		 event_retention_days = VALUES(event_retention_days),
		 updated_at = VALUES(updated_at)`,
		boolInt(s.Enabled), s.HardBounceThreshold, s.WindowDays, s.TokenTTLDays,
		s.DefaultAction, boolInt(s.NotifyListOwner), boolInt(s.SuppressMailMerge),
		s.EventRetentionDays, now)
	return err
}

// CreateVERPEnvelope persists one outbound VERP return-path envelope row.
func (d *SQLDirectory) CreateVERPEnvelope(env VERPEnvelope) (VERPEnvelope, error) {
	sType, sAddr, rcpt, err := normalizeVERPSource(env.SourceType, env.SourceAddr, env.Recipient)
	if err != nil {
		return VERPEnvelope{}, err
	}
	dom := strings.ToLower(strings.TrimSpace(env.Domain))
	if dom == "" {
		return VERPEnvelope{}, errors.New("directory: VERP domain is required")
	}
	orig := strings.ToLower(strings.TrimSpace(env.OrigSender))
	if env.CreatedAt <= 0 {
		env.CreatedAt = time.Now().UTC().Unix()
	}
	res, err := d.db.Exec(`INSERT INTO verp_envelopes
		(source_type, source_addr, recipient, domain, orig_sender, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sType, sAddr, rcpt, dom, orig, env.CreatedAt, env.ExpiresAt)
	if err != nil {
		return VERPEnvelope{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return VERPEnvelope{}, err
	}
	env.ID, env.SourceType, env.SourceAddr, env.Recipient, env.Domain, env.OrigSender = id, sType, sAddr, rcpt, dom, orig
	return env, nil
}

// GetVERPEnvelope loads one VERP envelope by numeric ID.
func (d *SQLDirectory) GetVERPEnvelope(id int64) (VERPEnvelope, bool, error) {
	if id <= 0 {
		return VERPEnvelope{}, false, nil
	}
	var env VERPEnvelope
	err := d.db.QueryRow(`SELECT id, source_type, source_addr, recipient, domain, orig_sender, created_at, expires_at
		FROM verp_envelopes WHERE id = ?`, id).
		Scan(&env.ID, &env.SourceType, &env.SourceAddr, &env.Recipient, &env.Domain, &env.OrigSender, &env.CreatedAt, &env.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return VERPEnvelope{}, false, nil
	}
	return env, err == nil, err
}

// RecordVERPBounce stores one bounce event, updates rolling hard-bounce counts,
// applies the configured hygiene action at threshold, and signals one-shot owner reporting.
func (d *SQLDirectory) RecordVERPBounce(in VERPBounceInput) (out VERPBounceResult, err error) {
	sType, sAddr, rcpt, err := normalizeVERPSource(in.SourceType, in.SourceAddr, in.Recipient)
	if err != nil {
		return VERPBounceResult{}, err
	}
	nowUnix := verpNowUnix(in.Now)
	diag := truncateVERPText(in.Diagnostic, 512)
	statusStr := verpStatusString(in.EnhancedStatus, in.SMTPCode)
	cfg, err := d.effectiveVERPSettings()
	if err != nil {
		return VERPBounceResult{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return VERPBounceResult{}, err
	}
	defer rollbackTx(tx, &err)
	evID, err := insertVERPBounceEventTx(tx, in, sType, sAddr, rcpt, diag, nowUnix)
	if err != nil {
		return VERPBounceResult{}, err
	}
	state, err := loadOrCreateVERPStateTx(tx, sType, sAddr, rcpt, nowUnix)
	if err != nil {
		return VERPBounceResult{}, err
	}
	hardCount, err := countVERPHardBouncesTx(tx, sType, sAddr, rcpt, cfg.WindowDays, state.ResetAt, nowUnix)
	if err != nil {
		return VERPBounceResult{}, err
	}
	action, crossed, notifyOwner, ownerAddr, err := applyVERPThresholdTx(tx, cfg, &state, in.IsHard, hardCount, nowUnix)
	if err != nil {
		return VERPBounceResult{}, err
	}
	if err := finalizeVERPBounceTx(tx, evID, &state, hardCount, nowUnix, statusStr, diag, action); err != nil {
		return VERPBounceResult{}, err
	}
	out = VERPBounceResult{
		Event: VERPBounceEvent{
			ID: evID, EnvelopeID: in.EnvelopeID, SourceType: sType, SourceAddr: sAddr, Recipient: rcpt,
			SMTPCode: in.SMTPCode, EnhancedStatus: in.EnhancedStatus, IsHard: in.IsHard,
			Diagnostic: diag, ActionTaken: action, CreatedAt: nowUnix,
		},
		Member:           state,
		ActionTaken:      action,
		ThresholdCrossed: crossed,
		NotifyOwner:      notifyOwner,
		OwnerAddr:        ownerAddr,
	}
	return out, tx.Commit()
}

func (d *SQLDirectory) effectiveVERPSettings() (VERPBounceSettings, error) {
	cfg, _, err := d.GetVERPBounceSettings()
	return cfg, err
}

func insertVERPBounceEventTx(tx *sql.Tx, in VERPBounceInput, sType, sAddr, rcpt, diag string, nowUnix int64) (int64, error) {
	res, err := tx.Exec(`INSERT INTO verp_bounce_events
		(envelope_id, source_type, source_addr, recipient, smtp_code, enhanced_status, is_hard, diagnostic, action_taken, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'recorded', ?)`,
		in.EnvelopeID, sType, sAddr, rcpt, in.SMTPCode, truncateVERPText(in.EnhancedStatus, 16), boolInt(in.IsHard), diag, nowUnix)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func loadOrCreateVERPStateTx(tx *sql.Tx, sType, sAddr, rcpt string, nowUnix int64) (VERPMemberState, error) {
	if _, err := tx.Exec(`INSERT IGNORE INTO verp_member_states
		(source_type, source_addr, recipient, updated_at) VALUES (?, ?, ?, ?)`,
		sType, sAddr, rcpt, nowUnix); err != nil {
		return VERPMemberState{}, err
	}
	var st VERPMemberState
	var muted, removed, notified int
	err := tx.QueryRow(`SELECT id, source_type, source_addr, recipient, hard_bounce_count,
		last_bounce_at, last_status, last_reason, muted, removed, owner_notified, muted_at, reset_at, updated_at
		FROM verp_member_states WHERE source_type = ? AND source_addr = ? AND recipient = ? FOR UPDATE`,
		sType, sAddr, rcpt).
		Scan(&st.ID, &st.SourceType, &st.SourceAddr, &st.Recipient, &st.HardBounceCount,
			&st.LastBounceAt, &st.LastStatus, &st.LastReason, &muted, &removed, &notified,
			&st.MutedAt, &st.ResetAt, &st.UpdatedAt)
	if err != nil {
		return VERPMemberState{}, err
	}
	st.Muted = muted != 0
	st.Removed = removed != 0
	st.OwnerNotified = notified != 0
	return st, nil
}

func countVERPHardBouncesTx(tx *sql.Tx, sType, sAddr, rcpt string, windowDays int, resetAt, nowUnix int64) (int, error) {
	cutoff := nowUnix - int64(windowDays)*86400
	if resetAt > cutoff {
		cutoff = resetAt
	}
	var count int
	err := tx.QueryRow(`SELECT COUNT(*) FROM verp_bounce_events
		WHERE source_type = ? AND source_addr = ? AND recipient = ? AND is_hard = 1 AND created_at > ?`,
		sType, sAddr, rcpt, cutoff).Scan(&count)
	return count, err
}

func applyVERPThresholdTx(tx *sql.Tx, cfg VERPBounceSettings, state *VERPMemberState, isHard bool, hardCount int, nowUnix int64) (action string, crossed, notifyOwner bool, ownerAddr string, err error) {
	action = "recorded"
	if !isHard || hardCount < cfg.HardBounceThreshold {
		return action, false, false, "", nil
	}
	crossed = true
	action, err = executeVERPActionTx(tx, cfg.DefaultAction, state, nowUnix)
	if err != nil {
		return "", false, false, "", err
	}
	if !state.OwnerNotified && cfg.NotifyListOwner {
		ownerAddr, err = lookupVERPOwnerTx(tx, state.SourceType, state.SourceAddr)
		if err != nil {
			return "", false, false, "", err
		}
		if ownerAddr != "" {
			state.OwnerNotified = true
			notifyOwner = true
		}
	}
	return action, crossed, notifyOwner, ownerAddr, nil
}

func executeVERPActionTx(tx *sql.Tx, defaultAction string, state *VERPMemberState, nowUnix int64) (string, error) {
	switch defaultAction {
	case VERPActionMute:
		if !state.Muted {
			state.Muted = true
			state.MutedAt = nowUnix
		}
		return "muted", nil
	case VERPActionRemove:
		state.Removed = true
		if state.SourceType == VERPSourceMList {
			if err := removeMListMemberTx(tx, state.SourceAddr, state.Recipient); err != nil {
				return "", err
			}
		} else if !state.Muted {
			state.Muted = true
			state.MutedAt = nowUnix
		}
		return "removed", nil
	default:
		return "reported", nil
	}
}

func removeMListMemberTx(tx *sql.Tx, listAddr, recipient string) error {
	var id int64
	var listType int
	var ext []byte
	err := tx.QueryRow(`SELECT id, list_type, externid FROM mlists WHERE listname = ? FOR UPDATE`, listAddr).Scan(&id, &listType, &ext)
	if errors.Is(err, sql.ErrNoRows) || len(ext) > 0 || listType != mlistTypeNormal {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM associations WHERE list_id = ? AND username = ?`, id, recipient)
	return err
}

func lookupVERPOwnerTx(tx *sql.Tx, sourceType, sourceAddr string) (string, error) {
	if sourceType == VERPSourceMailMerge {
		return sourceAddr, nil
	}
	var owner string
	err := tx.QueryRow(`SELECT COALESCE(owner, '') FROM mlists WHERE listname = ?`, sourceAddr).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return strings.ToLower(strings.TrimSpace(owner)), err
}

func finalizeVERPBounceTx(tx *sql.Tx, evID int64, st *VERPMemberState, hardCount int, nowUnix int64, statusStr, diag, action string) error {
	st.HardBounceCount = hardCount
	st.LastBounceAt = nowUnix
	st.LastStatus = statusStr
	st.LastReason = diag
	st.UpdatedAt = nowUnix
	if _, err := tx.Exec(`UPDATE verp_bounce_events SET action_taken = ? WHERE id = ?`, action, evID); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE verp_member_states
		SET hard_bounce_count = ?, last_bounce_at = ?, last_status = ?, last_reason = ?,
		    muted = ?, removed = ?, owner_notified = ?, muted_at = ?, updated_at = ?
		WHERE id = ?`,
		st.HardBounceCount, st.LastBounceAt, st.LastStatus, st.LastReason,
		boolInt(st.Muted), boolInt(st.Removed), boolInt(st.OwnerNotified), st.MutedAt, st.UpdatedAt, st.ID)
	return err
}

// ListVERPBounceEvents returns recent bounce events filtered by optional parameters.
func (d *SQLDirectory) ListVERPBounceEvents(sourceType, sourceAddr, recipient string, limit int) (out []VERPBounceEvent, err error) {
	lim := clampVERPLimit(limit, 100)
	query, args := buildVERPEventsQuery(sourceType, sourceAddr, recipient, lim)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ev VERPBounceEvent
		var isHard int
		if err := rows.Scan(&ev.ID, &ev.EnvelopeID, &ev.SourceType, &ev.SourceAddr, &ev.Recipient,
			&ev.SMTPCode, &ev.EnhancedStatus, &isHard, &ev.Diagnostic, &ev.ActionTaken, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.IsHard = isHard != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func buildVERPEventsQuery(sourceType, sourceAddr, recipient string, limit int) (string, []any) {
	var conds []string
	var args []any
	if s := strings.ToLower(strings.TrimSpace(sourceType)); s != "" {
		conds = append(conds, "source_type = ?")
		args = append(args, s)
	}
	if s := strings.ToLower(strings.TrimSpace(sourceAddr)); s != "" {
		conds = append(conds, "source_addr = ?")
		args = append(args, s)
	}
	if s := strings.ToLower(strings.TrimSpace(recipient)); s != "" {
		conds = append(conds, "recipient = ?")
		args = append(args, s)
	}
	query := `SELECT id, envelope_id, source_type, source_addr, recipient, smtp_code, enhanced_status, is_hard, diagnostic, action_taken, created_at FROM verp_bounce_events`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	return query, args
}

// ListVERPMemberStates returns tracked member bounce states filtered by optional criteria.
func (d *SQLDirectory) ListVERPMemberStates(sourceType, sourceAddr string, mutedOnly bool, limit int) (out []VERPMemberState, err error) {
	lim := clampVERPLimit(limit, 200)
	query, args := buildVERPMembersQuery(sourceType, sourceAddr, mutedOnly, lim)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var st VERPMemberState
		var muted, removed, notified int
		if err := rows.Scan(&st.ID, &st.SourceType, &st.SourceAddr, &st.Recipient, &st.HardBounceCount,
			&st.LastBounceAt, &st.LastStatus, &st.LastReason, &muted, &removed, &notified,
			&st.MutedAt, &st.ResetAt, &st.UpdatedAt); err != nil {
			return nil, err
		}
		st.Muted = muted != 0
		st.Removed = removed != 0
		st.OwnerNotified = notified != 0
		out = append(out, st)
	}
	return out, rows.Err()
}

func buildVERPMembersQuery(sourceType, sourceAddr string, mutedOnly bool, limit int) (string, []any) {
	var conds []string
	var args []any
	if s := strings.ToLower(strings.TrimSpace(sourceType)); s != "" {
		conds = append(conds, "source_type = ?")
		args = append(args, s)
	}
	if s := strings.ToLower(strings.TrimSpace(sourceAddr)); s != "" {
		conds = append(conds, "source_addr = ?")
		args = append(args, s)
	}
	if mutedOnly {
		conds = append(conds, "muted = 1")
	}
	query := `SELECT id, source_type, source_addr, recipient, hard_bounce_count, last_bounce_at, last_status, last_reason, muted, removed, owner_notified, muted_at, reset_at, updated_at FROM verp_member_states`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY updated_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	return query, args
}

// SetVERPMemberMuted mutes or unmutes a recipient for a distribution list or mail-merge source.
func (d *SQLDirectory) SetVERPMemberMuted(sourceType, sourceAddr, recipient string, muted bool, nowUnix int64) (bool, error) {
	sType, sAddr, rcpt, err := normalizeVERPSource(sourceType, sourceAddr, recipient)
	if err != nil {
		return false, err
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	mutedAt := int64(0)
	if muted {
		mutedAt = nowUnix
	}
	_, err = d.db.Exec(`INSERT INTO verp_member_states
		(source_type, source_addr, recipient, muted, muted_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE muted = VALUES(muted), muted_at = VALUES(muted_at), updated_at = VALUES(updated_at)`,
		sType, sAddr, rcpt, boolInt(muted), mutedAt, nowUnix)
	return err == nil, err
}

// ResetVERPMemberState clears mute, removal, notification, and rolling hard-bounce counters
// while preserving historical rows in verp_bounce_events for auditability.
func (d *SQLDirectory) ResetVERPMemberState(sourceType, sourceAddr, recipient string, nowUnix int64) (bool, error) {
	sType, sAddr, rcpt, err := normalizeVERPSource(sourceType, sourceAddr, recipient)
	if err != nil {
		return false, err
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	res, err := d.db.Exec(`UPDATE verp_member_states
		SET hard_bounce_count = 0, muted = 0, removed = 0, owner_notified = 0, muted_at = 0, reset_at = ?, updated_at = ?
		WHERE source_type = ? AND source_addr = ? AND recipient = ?`,
		nowUnix, nowUnix, sType, sAddr, rcpt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IsVERPMemberMuted reports whether recipient is muted for the given source.
func (d *SQLDirectory) IsVERPMemberMuted(sourceType, sourceAddr, recipient string) (bool, error) {
	sType, sAddr, rcpt, err := normalizeVERPSource(sourceType, sourceAddr, recipient)
	if err != nil {
		return false, err
	}
	var muted int
	err = d.db.QueryRow(`SELECT muted FROM verp_member_states
		WHERE source_type = ? AND source_addr = ? AND recipient = ?`,
		sType, sAddr, rcpt).Scan(&muted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return muted != 0, err
}

func (d *SQLDirectory) filterMutedVERPMembersByListID(listID int64, members []string) ([]string, error) {
	if len(members) == 0 {
		return members, nil
	}
	cfg, _, err := d.GetVERPBounceSettings()
	if err != nil || !cfg.Enabled {
		return members, err
	}
	muted, err := d.loadMutedMListMembers(listID)
	if err != nil || len(muted) == 0 {
		return members, err
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if !muted[strings.ToLower(strings.TrimSpace(m))] {
			out = append(out, m)
		}
	}
	return out, nil
}

func (d *SQLDirectory) loadMutedMListMembers(listID int64) (muted map[string]bool, err error) {
	rows, err := d.db.Query(`SELECT v.recipient FROM verp_member_states v
		JOIN mlists m ON m.listname = v.source_addr
		WHERE m.id = ? AND v.source_type = ? AND v.muted = 1`,
		listID, VERPSourceMList)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var rcpt string
		if err := rows.Scan(&rcpt); err != nil {
			return nil, err
		}
		if muted == nil {
			muted = map[string]bool{}
		}
		muted[strings.ToLower(strings.TrimSpace(rcpt))] = true
	}
	return muted, rows.Err()
}

// PruneVERPData removes expired VERP envelopes and old bounce events.
func (d *SQLDirectory) PruneVERPData(nowUnix, eventCutoff int64) (prunedEnvelopes, prunedEvents int64, err error) {
	resEnv, err := d.db.Exec(`DELETE FROM verp_envelopes WHERE expires_at > 0 AND expires_at < ?`, nowUnix)
	if err != nil {
		return 0, 0, err
	}
	prunedEnvelopes, err = resEnv.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	resEv, err := d.db.Exec(`DELETE FROM verp_bounce_events WHERE created_at < ?`, eventCutoff)
	if err != nil {
		return prunedEnvelopes, 0, err
	}
	prunedEvents, err = resEv.RowsAffected()
	return prunedEnvelopes, prunedEvents, err
}

func clampVERPLimit(limit, fallback int) int {
	if limit <= 0 {
		return fallback
	}
	if limit > 500 {
		return 500
	}
	return limit
}

func verpNowUnix(now time.Time) int64 {
	if now.IsZero() {
		return time.Now().UTC().Unix()
	}
	return now.UTC().Unix()
}

func verpStatusString(enhanced string, smtpCode int) string {
	if s := strings.TrimSpace(enhanced); s != "" {
		return truncateVERPText(s, 16)
	}
	if smtpCode > 0 {
		return fmt.Sprintf("%d", smtpCode)
	}
	return ""
}

func truncateVERPText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}
