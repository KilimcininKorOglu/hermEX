package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Phishing and abuse report types and triage statuses.
const (
	ReportTypePhishing = "phishing"
	ReportTypeSpam     = "spam"
	ReportTypeNotSpam  = "not_spam"

	PhishStatusOpen              = "open"
	PhishStatusConfirmedPhishing = "confirmed_phishing"
	PhishStatusConfirmedSpam     = "confirmed_spam"
	PhishStatusFalsePositive     = "false_positive"
	PhishStatusDismissed         = "dismissed"
)

// PhishingReport holds one user-submitted phishing/spam/not-spam report row.
type PhishingReport struct {
	ID           int64    `json:"id"`
	ReportType   string   `json:"report_type"`
	Reporter     string   `json:"reporter"`
	DomainID     int64    `json:"domain_id"`
	FolderSlug   string   `json:"folder_slug"`
	SourceUID    uint32   `json:"source_uid"`
	MailFrom     string   `json:"mail_from"`
	Recipients   []string `json:"recipients"`
	Subject      string   `json:"subject"`
	MessageIDHdr string   `json:"message_id_hdr"`
	SHA256       string   `json:"sha256"`
	SizeBytes    int64    `json:"size_bytes"`
	Comment      string   `json:"comment"`
	Status       string   `json:"status"`
	ARFSent      bool     `json:"arf_sent"`
	ARFTarget    string   `json:"arf_target"`
	CreatedAt    int64    `json:"created_at"`
	DecidedBy    string   `json:"decided_by"`
	DecidedAt    int64    `json:"decided_at"`
	DecisionNote string   `json:"decision_note"`
}

// PhishingReportFilter narrows admin listing of phishing reports.
type PhishingReportFilter struct {
	DomainIDs []int64
	All       bool
	Status    string
	Type      string
	Limit     int
}

// ValidPhishingReportType reports whether kind is a valid user submission kind.
func ValidPhishingReportType(kind string) bool {
	return kind == ReportTypePhishing || kind == ReportTypeSpam || kind == ReportTypeNotSpam
}

// ValidPhishingDecisionStatus reports whether status is a valid admin triage outcome.
func ValidPhishingDecisionStatus(status string) bool {
	switch status {
	case PhishStatusOpen, PhishStatusConfirmedPhishing, PhishStatusConfirmedSpam, PhishStatusFalsePositive, PhishStatusDismissed:
		return true
	default:
		return false
	}
}

const phishingReportCols = `id, report_type, reporter, domain_id, folder_slug, source_uid, mail_from, rcpt_to, subject, message_id_hdr, sha256, size_bytes, comment, status, arf_sent, arf_target, created_at, decided_by, decided_at, decision_note`

// CreatePhishingReport stores a user phishing/spam/not-spam report and optional
// raw RFC 5322 evidence payload in MariaDB.
func (d *SQLDirectory) CreatePhishingReport(r PhishingReport, raw []byte) (int64, error) {
	if !ValidPhishingReportType(r.ReportType) {
		return 0, fmt.Errorf("directory: invalid phishing report type %q", r.ReportType)
	}
	reporter := strings.ToLower(strings.TrimSpace(r.Reporter))
	if reporter == "" {
		return 0, errors.New("directory: phishing report requires reporter")
	}
	res, err := d.db.Exec(
		`INSERT INTO phishing_reports
		   (report_type, reporter, domain_id, folder_slug, source_uid, mail_from, rcpt_to, subject, message_id_hdr, sha256, size_bytes, comment, status, arf_sent, arf_target, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)`,
		r.ReportType, capString(reporter, 320), r.DomainID, capString(r.FolderSlug, 64), r.SourceUID,
		capString(r.MailFrom, 320), strings.Join(r.Recipients, quarantineRcptSep),
		capString(r.Subject, 255), capString(r.MessageIDHdr, 512), capString(r.SHA256, 64),
		r.SizeBytes, capString(r.Comment, 512), boolToInt(r.ARFSent), capString(r.ARFTarget, 320), r.CreatedAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if len(raw) > 0 {
		if _, pErr := d.db.Exec(
			`INSERT INTO phishing_report_payloads (report_id, body, created_at) VALUES (?, ?, ?)`,
			id, raw, r.CreatedAt); pErr != nil {
			if _, delErr := d.db.Exec(`DELETE FROM phishing_reports WHERE id = ?`, id); delErr != nil {
				return 0, fmt.Errorf("%w (rollback delete: %v)", pErr, delErr)
			}
			return 0, pErr
		}
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventQuarantinePhishingReported,
		DomainID:   r.DomainID,
		Actor:      reporter,
		Subject:    r.Subject,
		OccurredAt: r.CreatedAt,
		Data: map[string]any{
			"report_id":   id,
			"report_type": r.ReportType,
			"reporter":    reporter,
			"mail_from":   r.MailFrom,
			"sha256":      r.SHA256,
		},
	})
	return id, nil
}

// ListPhishingReports lists phishing/abuse reports newest first matching f.
func (d *SQLDirectory) ListPhishingReports(f PhishingReportFilter) (out []PhishingReport, err error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	where, args, empty := buildPhishingWhere(f)
	if empty {
		return nil, nil
	}
	// #nosec G202 -- predicates are fixed literals with ? placeholders
	q := `SELECT ` + phishingReportCols + ` FROM phishing_reports` + where + ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, err := scanPhishingReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func buildPhishingWhere(f PhishingReportFilter) (where string, args []any, empty bool) {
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
	if tp := strings.TrimSpace(f.Type); tp != "" {
		preds = append(preds, "report_type = ?")
		args = append(args, tp)
	}
	if len(preds) == 0 {
		return "", args, false
	}
	return " WHERE " + strings.Join(preds, " AND "), args, false
}

// GetPhishingReport loads one phishing report by id.
func (d *SQLDirectory) GetPhishingReport(id int64) (PhishingReport, bool, error) {
	r, err := scanPhishingReport(d.db.QueryRow(
		`SELECT `+phishingReportCols+` FROM phishing_reports WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return PhishingReport{}, false, nil
	}
	if err != nil {
		return PhishingReport{}, false, err
	}
	return r, true, nil
}

// GetPhishingReportRaw loads stored evidence bytes for a report id.
func (d *SQLDirectory) GetPhishingReportRaw(id int64) ([]byte, bool, error) {
	if id <= 0 {
		return nil, false, nil
	}
	var raw []byte
	err := d.db.QueryRow(`SELECT body FROM phishing_report_payloads WHERE report_id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// MarkPhishingReportARFSent records that an ARF feedback email was delivered.
func (d *SQLDirectory) MarkPhishingReportARFSent(id int64, target string) error {
	_, err := d.db.Exec(
		`UPDATE phishing_reports SET arf_sent = 1, arf_target = ? WHERE id = ?`,
		capString(target, 320), id)
	return err
}

// DecidePhishingReport records an operator triage decision on a report.
func (d *SQLDirectory) DecidePhishingReport(id int64, status, actor, note string, when int64) (bool, error) {
	if !ValidPhishingDecisionStatus(status) {
		return false, fmt.Errorf("directory: invalid phishing status %q", status)
	}
	res, err := d.db.Exec(
		`UPDATE phishing_reports
		    SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?
		  WHERE id = ?`,
		status, capString(actor, 320), when, capString(note, 512), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 {
		d.emitPhishingDecisionWebhook(id, status, actor, note)
	}
	return n > 0, err
}

func (d *SQLDirectory) emitPhishingDecisionWebhook(id int64, status, actor, note string) {
	rep, found, err := d.GetPhishingReport(id)
	var domID int64
	var subj string
	if err == nil && found {
		domID = rep.DomainID
		subj = rep.Subject
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType: WebhookEventQuarantinePhishingDecided,
		DomainID:  domID,
		Actor:     actor,
		Subject:   subj,
		Data:      map[string]any{"report_id": id, "status": status, "note": note},
	})
}

// DeletePhishingReport deletes a report row (CASCADE removes any stored payload).
func (d *SQLDirectory) DeletePhishingReport(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM phishing_reports WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func scanPhishingReport(s rowScanner) (PhishingReport, error) {
	var r PhishingReport
	var rcpt string
	var arfInt int
	if err := s.Scan(
		&r.ID, &r.ReportType, &r.Reporter, &r.DomainID, &r.FolderSlug, &r.SourceUID,
		&r.MailFrom, &rcpt, &r.Subject, &r.MessageIDHdr, &r.SHA256, &r.SizeBytes,
		&r.Comment, &r.Status, &arfInt, &r.ARFTarget, &r.CreatedAt,
		&r.DecidedBy, &r.DecidedAt, &r.DecisionNote,
	); err != nil {
		return PhishingReport{}, err
	}
	if rcpt != "" {
		r.Recipients = strings.Split(rcpt, quarantineRcptSep)
	}
	r.ARFSent = arfInt != 0
	return r, nil
}
