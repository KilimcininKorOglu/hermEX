package directory

import (
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"
)

// QuarantineEntry is the metadata for a message the antivirus scanner held. The
// raw message lives on disk (config.QuarantinePath); only this is recorded in
// the directory for the admin panel to list.
type QuarantineEntry struct {
	Direction    string   // "inbound" or "outbound"
	MailFrom     string   // envelope sender
	Recipients   []string // envelope recipients
	Subject      string   // message subject (informational)
	VirusName    string   // the matched signature
	InfectedFile string   // attachment/part name when clamd reports one
	DomainID     int64    // scoping domain: recipient domain inbound, sender domain outbound
	CreatedAt    int64    // unix seconds
}

// QuarantineRecord is a stored QuarantineEntry with its assigned id and status.
type QuarantineRecord struct {
	ID int64
	QuarantineEntry
	Status string
}

// quarantineRcptSep joins the recipient list into the single rcpt_to column.
// Envelope addresses never contain a newline, so it round-trips cleanly.
const quarantineRcptSep = "\n"

// rowScanner is the row-reading surface common to *sql.Row and *sql.Rows.
type rowScanner interface{ Scan(dest ...any) error }

// QuarantineMessage records a quarantined message and returns its new id. The
// caller writes the raw bytes to config.QuarantinePath(id) using that id.
func (d *SQLDirectory) QuarantineMessage(e QuarantineEntry) (int64, error) {
	res, err := d.db.Exec(
		`INSERT INTO av_quarantine
		   (direction, mail_from, rcpt_to, subject, virus_name, infected_file, domain_id, created_at, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'held')`,
		e.Direction, e.MailFrom, strings.Join(e.Recipients, quarantineRcptSep),
		capString(e.Subject, 255), capString(e.VirusName, 255), capString(e.InfectedFile, 255),
		e.DomainID, e.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListQuarantine returns quarantine records newest first. With all=true every
// record is returned (a system admin); otherwise only records whose domain_id is
// in domainIDs (a domain admin's scope). all=false with no domainIDs returns
// nothing. limit defaults to 200 when <= 0.
func (d *SQLDirectory) ListQuarantine(domainIDs []int64, all bool, limit int) (out []QuarantineRecord, err error) {
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT id, direction, mail_from, rcpt_to, subject, virus_name, infected_file, domain_id, created_at, status
	        FROM av_quarantine`
	var args []any
	if !all {
		if len(domainIDs) == 0 {
			return nil, nil
		}
		ph := make([]string, len(domainIDs))
		for i, id := range domainIDs {
			ph[i] = "?"
			args = append(args, id)
		}
		// #nosec G202 -- the concatenated part is a run of ? placeholders; every domain id travels as a query argument
		q += " WHERE domain_id IN (" + strings.Join(ph, ",") + ")"
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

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

// GetQuarantine returns one record by id (ok=false when absent).
func (d *SQLDirectory) GetQuarantine(id int64) (rec QuarantineRecord, ok bool, err error) {
	rec, err = scanQuarantine(d.db.QueryRow(
		`SELECT id, direction, mail_from, rcpt_to, subject, virus_name, infected_file, domain_id, created_at, status
		   FROM av_quarantine WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return QuarantineRecord{}, false, nil
	}
	if err != nil {
		return QuarantineRecord{}, false, err
	}
	return rec, true, nil
}

// DeleteQuarantine removes a record by id; ON DELETE CASCADE drops any stored
// payload in av_quarantine_payloads as well.
func (d *SQLDirectory) DeleteQuarantine(id int64) error {
	_, err := d.db.Exec(`DELETE FROM av_quarantine WHERE id = ?`, id)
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
// plus the org admins of that domain's organization, to notify them when a
// message is quarantined. A domain with no organization (org_id 0) yields just
// its domain admins.
func (d *SQLDirectory) DomainOrgAdminEmails(domainID int64) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT DISTINCT u.username
		   FROM admin_roles ar JOIN users u ON u.id = ar.user_id
		  WHERE (ar.role = ? AND ar.scope_id = ?)
		     OR (ar.role = ? AND ar.scope_id = (SELECT org_id FROM domains WHERE id = ? AND org_id <> 0))`,
		AdminDomain, domainID, AdminOrg, domainID)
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
	if err := s.Scan(&r.ID, &r.Direction, &r.MailFrom, &rcpt, &r.Subject,
		&r.VirusName, &r.InfectedFile, &r.DomainID, &r.CreatedAt, &r.Status); err != nil {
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
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
