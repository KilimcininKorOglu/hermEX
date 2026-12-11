package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// AV quarantine status and user-access policy constants.
const (
	AVStatusHeld     = "held"
	AVStatusReleased = "released"

	AVUserPolicyInherit        = ""
	AVUserPolicyAdminOnly      = "admin_only"
	AVUserPolicyRequestRelease = "request_release"

	AVReqNone     = ""
	AVReqPending  = "pending"
	AVReqApproved = "approved"
	AVReqDenied   = "denied"

	AVMinRetainDays     = 1
	AVMaxRetainDays     = 365
	AVDefaultRetainDays = 30
)

// QuarantineEntry is the metadata for a message the antivirus scanner held. The
// raw message lives in MariaDB av_quarantine_payloads (with legacy fallback to
// config.QuarantinePath); only this metadata is recorded in av_quarantine.
type QuarantineEntry struct {
	Direction    string   // "inbound", "outbound", or "stored"
	MailFrom     string   // envelope sender
	Recipients   []string // envelope recipients
	Subject      string   // message subject (informational)
	VirusName    string   // the matched signature
	InfectedFile string   // attachment/part name when known
	DomainID     int64    // scoping domain: recipient domain inbound/stored, sender domain outbound
	CreatedAt    int64    // unix seconds
	SizeBytes    int64    // raw RFC 5322 message size in bytes
	ExpiresAt    int64    // unix seconds when row + payload may be pruned (0 = derive from retain_days)
}

// QuarantineRecord is a stored QuarantineEntry with its assigned id, status,
// operator decision tracking, and end-user release-request state.
type QuarantineRecord struct {
	ID int64
	QuarantineEntry
	Status               string
	DecidedBy            string
	DecidedAt            int64
	DecisionReason       string
	ReleaseRequestedBy   string
	ReleaseRequestedAt   int64
	ReleaseRequestReason string
	ReleaseRequestStatus string
}

// AVQuarantineFilter narrows admin AV quarantine queries.
type AVQuarantineFilter struct {
	DomainIDs    []int64
	All          bool
	Status       string // "", "held", "released"
	RequestsOnly bool
	Limit        int
}

// AVQuarantineSettings stores global AV quarantine retention, end-user portal
// visibility policy, and phishing report dispatch settings.
type AVQuarantineSettings struct {
	RetainDays               int    `json:"retain_days"`
	UserAVPolicy             string `json:"user_av_policy"`
	PhishingReportingMailbox string `json:"phishing_reporting_mailbox"`
	PhishingARFEnabled       bool   `json:"phishing_arf_enabled"`
	UpdatedAt                int64  `json:"updated_at"`
}

// quarantineRcptSep joins the recipient list into the single rcpt_to column.
// Envelope addresses never contain a newline, so it round-trips cleanly.
const quarantineRcptSep = "\n"

// rowScanner is the row-reading surface common to *sql.Row and *sql.Rows.
type rowScanner interface{ Scan(dest ...any) error }

const avQuarantineColumns = `id, direction, mail_from, rcpt_to, subject, virus_name, infected_file, domain_id, created_at, status, size_bytes, expires_at, decided_by, decided_at, decision_reason, release_requested_by, release_requested_at, release_request_reason, release_request_status`

// QuarantineMessage records a quarantined message and returns its new id.
func (d *SQLDirectory) QuarantineMessage(e QuarantineEntry) (int64, error) {
	res, err := d.db.Exec(
		`INSERT INTO av_quarantine
		   (direction, mail_from, rcpt_to, subject, virus_name, infected_file, domain_id, created_at, status, size_bytes, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'held', ?, ?)`,
		e.Direction, e.MailFrom, strings.Join(e.Recipients, quarantineRcptSep),
		capString(e.Subject, 255), capString(e.VirusName, 255), capString(e.InfectedFile, 255),
		e.DomainID, e.CreatedAt, e.SizeBytes, e.ExpiresAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventQuarantineAVHeld,
		DomainID:   e.DomainID,
		Actor:      e.MailFrom,
		Subject:    e.Subject,
		OccurredAt: e.CreatedAt,
		Data: map[string]any{
			"quarantine_id":   id,
			"direction":       e.Direction,
			"mail_from":       e.MailFrom,
			"recipient_count": len(e.Recipients),
			"virus_name":      e.VirusName,
			"infected_file":   e.InfectedFile,
			"size_bytes":      e.SizeBytes,
		},
	})
	return id, nil
}

// ListQuarantine returns quarantine records newest first. With all=true every
// record is returned; otherwise only records whose domain_id is in domainIDs.
func (d *SQLDirectory) ListQuarantine(domainIDs []int64, all bool, limit int) ([]QuarantineRecord, error) {
	return d.ListQuarantineFiltered(AVQuarantineFilter{
		DomainIDs: domainIDs,
		All:       all,
		Limit:     limit,
	})
}

// ListQuarantineFiltered returns quarantine records newest first matching f.
func (d *SQLDirectory) ListQuarantineFiltered(f AVQuarantineFilter) (out []QuarantineRecord, err error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	where, args, empty := buildAVQuarantineWhere(f)
	if empty {
		return nil, nil
	}
	// #nosec G202 -- predicates are fixed literals with ? placeholders
	q := `SELECT ` + avQuarantineColumns + ` FROM av_quarantine` + where + ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	return d.queryQuarantineRows(q, args...)
}

func buildAVQuarantineWhere(f AVQuarantineFilter) (where string, args []any, empty bool) {
	var preds []string
	if !f.All {
		if len(f.DomainIDs) == 0 {
			return "", nil, true
		}
		ph := make([]string, len(f.DomainIDs))
		for i, id := range f.DomainIDs {
			ph[i] = "?"
			args = append(args, id)
		}
		preds = append(preds, "domain_id IN ("+strings.Join(ph, ",")+")")
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		preds = append(preds, "status = ?")
		args = append(args, s)
	}
	if f.RequestsOnly {
		preds = append(preds, "release_request_status = ?")
		args = append(args, AVReqPending)
	}
	if len(preds) == 0 {
		return "", args, false
	}
	return " WHERE " + strings.Join(preds, " AND "), args, false
}

func (d *SQLDirectory) queryQuarantineRows(q string, args ...any) (out []QuarantineRecord, err error) {
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, err := scanQuarantine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListUserAVQuarantine returns AV quarantine metadata visible to email (outbound
// items sent by email, or inbound/stored items addressed to email).
func (d *SQLDirectory) ListUserAVQuarantine(email string, limit int) ([]QuarantineRecord, error) {
	addr := strings.ToLower(strings.TrimSpace(email))
	if addr == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 200
	}
	likeArg := "%" + escapeSQLLike(addr) + "%"
	// Fetch bounded candidate rows and exact-match envelope addresses in Go so
	// substring matches like "bob@x" never leak "mybob@x".
	q := `SELECT ` + avQuarantineColumns + ` FROM av_quarantine
		WHERE LOWER(mail_from) = ? OR LOWER(rcpt_to) LIKE ? ESCAPE '\\'
		ORDER BY id DESC LIMIT ?`
	rows, err := d.queryQuarantineRows(q, addr, likeArg, limit*2)
	if err != nil {
		return nil, err
	}
	out := make([]QuarantineRecord, 0, len(rows))
	for i := range rows {
		if quarantineOwnedByUser(rows[i], addr) {
			out = append(out, rows[i])
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func quarantineOwnedByUser(rec QuarantineRecord, addr string) bool {
	if rec.Direction == "outbound" {
		return strings.EqualFold(strings.TrimSpace(rec.MailFrom), addr)
	}
	for _, rcpt := range rec.Recipients {
		if strings.EqualFold(strings.TrimSpace(rcpt), addr) {
			return true
		}
	}
	return false
}

// GetQuarantine returns one record by id (ok=false when absent).
func (d *SQLDirectory) GetQuarantine(id int64) (rec QuarantineRecord, ok bool, err error) {
	rec, err = scanQuarantine(d.db.QueryRow(
		`SELECT `+avQuarantineColumns+` FROM av_quarantine WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return QuarantineRecord{}, false, nil
	}
	if err != nil {
		return QuarantineRecord{}, false, err
	}
	return rec, true, nil
}

// DecideAVQuarantine atomically transitions an AV quarantine record from
// expectedStatus to newStatus and records actor, reason, and timestamp.
func (d *SQLDirectory) DecideAVQuarantine(id int64, expectedStatus, newStatus, actor, reason string, when int64) (bool, error) {
	reqStatus := AVReqNone
	if newStatus == AVStatusReleased {
		reqStatus = AVReqApproved
	}
	res, err := d.db.Exec(
		`UPDATE av_quarantine
		    SET status = ?,
		        decided_by = ?,
		        decided_at = ?,
		        decision_reason = ?,
		        release_request_status = CASE WHEN release_request_status = 'pending' AND ? <> '' THEN ? ELSE release_request_status END
		  WHERE id = ? AND status = ?`,
		newStatus, capString(actor, 320), when, capString(reason, 512),
		reqStatus, reqStatus, id, expectedStatus)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 && newStatus == AVStatusReleased {
		d.emitAVLifecycleWebhook(id, WebhookEventQuarantineAVReleased, actor, reason)
	}
	return n > 0, err
}

// RequestAVQuarantineRelease records an end-user's request to release a held
// item. It refuses items already released or already pending release review.
func (d *SQLDirectory) RequestAVQuarantineRelease(id int64, requester, reason string, when int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE av_quarantine
		    SET release_requested_by = ?,
		        release_requested_at = ?,
		        release_request_reason = ?,
		        release_request_status = 'pending'
		  WHERE id = ? AND status = 'held' AND release_request_status IN ('', 'denied')`,
		capString(requester, 320), when, capString(reason, 512), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 {
		d.emitAVLifecycleWebhook(id, WebhookEventQuarantineAVReleaseReq, requester, reason)
	}
	return n > 0, err
}

// DenyAVQuarantineReleaseRequest marks a pending release request denied while
// keeping the quarantine record held.
func (d *SQLDirectory) DenyAVQuarantineReleaseRequest(id int64, actor, reason string, when int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE av_quarantine
		    SET release_request_status = 'denied',
		        decided_by = ?,
		        decided_at = ?,
		        decision_reason = ?
		  WHERE id = ? AND status = 'held' AND release_request_status = 'pending'`,
		capString(actor, 320), when, capString(reason, 512), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 {
		d.emitAVLifecycleWebhook(id, WebhookEventQuarantineAVReleaseDenied, actor, reason)
	}
	return n > 0, err
}

// DeleteQuarantine removes a record by id; ON DELETE CASCADE drops any stored
// payload in av_quarantine_payloads as well.
func (d *SQLDirectory) DeleteQuarantine(id int64) error {
	rec, found, gerr := d.GetQuarantine(id)
	if _, err := d.db.Exec(`DELETE FROM av_quarantine WHERE id = ?`, id); err != nil {
		return err
	}
	if gerr == nil && found {
		d.EmitWebhookEvent(WebhookEvent{
			EventType: WebhookEventQuarantineAVDeleted,
			DomainID:  rec.DomainID,
			Actor:     "admin",
			Subject:   rec.Subject,
			Data:      map[string]any{"quarantine_id": id, "virus_name": rec.VirusName},
		})
	}
	return nil
}

func (d *SQLDirectory) emitAVLifecycleWebhook(id int64, eventType, actor, reason string) {
	rec, found, err := d.GetQuarantine(id)
	var domID int64
	var subj, virus string
	if err == nil && found {
		domID = rec.DomainID
		subj = rec.Subject
		virus = rec.VirusName
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType: eventType,
		DomainID:  domID,
		Actor:     actor,
		Subject:   subj,
		Data:      map[string]any{"quarantine_id": id, "virus_name": virus, "reason": reason},
	})
}

// PruneExpiredAVQuarantine removes AV quarantine rows whose retention window has
// elapsed (CASCADE also removes av_quarantine_payloads).
func (d *SQLDirectory) PruneExpiredAVQuarantine(now int64) (int64, error) {
	cfg, err := d.GetAVQuarantineSettings()
	if err != nil {
		return 0, err
	}
	retainSec := int64(cfg.RetainDays) * int64(24*time.Hour/time.Second)
	if retainSec <= 0 {
		retainSec = int64(AVDefaultRetainDays) * 86400
	}
	cutoff := now - retainSec
	res, err := d.db.Exec(
		`DELETE FROM av_quarantine
		  WHERE (expires_at > 0 AND expires_at <= ?)
		     OR (expires_at = 0 AND created_at <= ?)`,
		now, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ValidAVUserPolicy reports whether policy is a valid domain or global setting.
func ValidAVUserPolicy(policy string, allowInherit bool) bool {
	switch policy {
	case AVUserPolicyAdminOnly, AVUserPolicyRequestRelease:
		return true
	case AVUserPolicyInherit:
		return allowInherit
	default:
		return false
	}
}

// GetAVQuarantineSettings returns the global AV quarantine retention, user
// visibility policy, and phishing reporting settings.
func (d *SQLDirectory) GetAVQuarantineSettings() (AVQuarantineSettings, error) {
	out := AVQuarantineSettings{
		RetainDays:         AVDefaultRetainDays,
		UserAVPolicy:       AVUserPolicyRequestRelease,
		PhishingARFEnabled: true,
	}
	var arf int
	err := d.db.QueryRow(
		`SELECT retain_days, user_av_policy, phishing_reporting_mailbox, phishing_arf_enabled, updated_at
		   FROM av_quarantine_settings WHERE id = 1`,
	).Scan(&out.RetainDays, &out.UserAVPolicy, &out.PhishingReportingMailbox, &arf, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if out.RetainDays < AVMinRetainDays {
		out.RetainDays = AVDefaultRetainDays
	}
	if !ValidAVUserPolicy(out.UserAVPolicy, false) {
		out.UserAVPolicy = AVUserPolicyRequestRelease
	}
	out.PhishingARFEnabled = arf != 0
	return out, nil
}

// SetAVQuarantineSettings validates and updates the global AV quarantine and
// phishing reporting settings row.
func (d *SQLDirectory) SetAVQuarantineSettings(s AVQuarantineSettings) error {
	if s.RetainDays < AVMinRetainDays || s.RetainDays > AVMaxRetainDays {
		return fmt.Errorf("directory: retain_days %d must be between %d and %d", s.RetainDays, AVMinRetainDays, AVMaxRetainDays)
	}
	if !ValidAVUserPolicy(s.UserAVPolicy, false) {
		return fmt.Errorf("directory: invalid user_av_policy %q", s.UserAVPolicy)
	}
	mailbox := strings.ToLower(strings.TrimSpace(s.PhishingReportingMailbox))
	if mailbox != "" && !strings.Contains(mailbox, "@") {
		return fmt.Errorf("directory: invalid phishing_reporting_mailbox %q", mailbox)
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO av_quarantine_settings
		   (id, retain_days, user_av_policy, phishing_reporting_mailbox, phishing_arf_enabled, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   retain_days = VALUES(retain_days),
		   user_av_policy = VALUES(user_av_policy),
		   phishing_reporting_mailbox = VALUES(phishing_reporting_mailbox),
		   phishing_arf_enabled = VALUES(phishing_arf_enabled),
		   updated_at = VALUES(updated_at)`,
		s.RetainDays, s.UserAVPolicy, capString(mailbox, 320), boolToInt(s.PhishingARFEnabled), now)
	return err
}

// SaveQuarantinePayload stores the raw quarantined bytes in MariaDB for id.
func (d *SQLDirectory) SaveQuarantinePayload(id int64, body []byte, createdAt int64) error {
	if id <= 0 {
		return errors.New("directory: quarantine payload requires positive id")
	}
	res, err := d.db.Exec(
		`INSERT INTO av_quarantine_payloads (quarantine_id, body, created_at)
		 VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE body = VALUES(body), created_at = VALUES(created_at)`,
		id, body, createdAt)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// GetQuarantinePayload loads stored quarantine bytes from MariaDB (ok=false if absent).
func (d *SQLDirectory) GetQuarantinePayload(id int64) ([]byte, bool, error) {
	if id <= 0 {
		return nil, false, nil
	}
	var body []byte
	err := d.db.QueryRow(`SELECT body FROM av_quarantine_payloads WHERE quarantine_id = ?`, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// DomainOrgAdminEmails returns the login addresses of domainID's domain admins
// plus the org admins of that domain's organization (covering both legacy
// admin_roles and named RBAC roles), to notify them when a message is held.
func (d *SQLDirectory) DomainOrgAdminEmails(domainID int64) (out []string, err error) {
	var orgID int64
	if err := d.db.QueryRow(`SELECT org_id FROM domains WHERE id = ?`, domainID).Scan(&orgID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	domText := fmt.Sprintf("%d", domainID)
	orgText := ""
	if orgID > 0 {
		orgText = fmt.Sprintf("%d", orgID)
	}
	rows, err := d.db.Query(
		`SELECT DISTINCT u.username FROM admin_roles ar JOIN users u ON u.id = ar.user_id
		  WHERE (ar.role = ? AND ar.scope_id = ?)
		     OR (? > 0 AND ar.role = ? AND ar.scope_id = ?)
		 UNION
		 SELECT DISTINCT u.username FROM user_roles ur
		   JOIN role_permissions rp ON rp.role_id = ur.role_id
		   JOIN users u ON u.id = ur.user_id
		  WHERE (rp.permission = ? AND (rp.params = '*' OR rp.params = ?))
		     OR (? <> '' AND rp.permission = ? AND (rp.params = '*' OR rp.params = ?))`,
		AdminDomain, domainID, orgID, AdminOrg, orgID,
		PermDomainAdmin, domText, orgText, PermOrgAdmin, orgText)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, rows.Err()
}

func scanQuarantine(s rowScanner) (QuarantineRecord, error) {
	var r QuarantineRecord
	var rcpt string
	if err := s.Scan(
		&r.ID, &r.Direction, &r.MailFrom, &rcpt, &r.Subject,
		&r.VirusName, &r.InfectedFile, &r.DomainID, &r.CreatedAt, &r.Status,
		&r.SizeBytes, &r.ExpiresAt, &r.DecidedBy, &r.DecidedAt, &r.DecisionReason,
		&r.ReleaseRequestedBy, &r.ReleaseRequestedAt, &r.ReleaseRequestReason, &r.ReleaseRequestStatus,
	); err != nil {
		return QuarantineRecord{}, err
	}
	if rcpt != "" {
		r.Recipients = strings.Split(rcpt, quarantineRcptSep)
	}
	return r, nil
}

// capString caps s to at most n bytes for a VARCHAR-bounded column. The cut backs
// off to the start of a character, because a cut inside a multi-byte character
// leaves invalid UTF-8 and MariaDB then refuses the whole row. For the same
// reason, bytes that are not UTF-8 (a sender writes these fields) are replaced
// with U+FFFD first.
func capString(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
