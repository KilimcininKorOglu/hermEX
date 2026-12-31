package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// eDiscovery case statuses and custodian target types.
const (
	EDiscoveryCaseActive = "active"
	EDiscoveryCaseClosed = "closed"

	EDiscoveryTargetUser         = "user"
	EDiscoveryTargetDomain       = "domain"
	EDiscoveryTargetOrg          = "org"
	EDiscoveryTargetPublicFolder = "public_folder"
	EDiscoveryTargetAll          = "all"
)

// eDiscovery operational bounds.
const (
	MaxEDiscoveryCaseNameLen   = 128
	DefaultEDiscoveryTTLHours  = 168
	DefaultEDiscoveryMaxJobs   = 2
	DefaultEDiscoveryMaxSizeMB = 51200
	DefaultEDiscoveryPSTSplit  = 10240
	DefaultEDiscoveryMaxMboxes = 500
)

// EDiscoveryCase groups legal custodians, In-Place Holds, searches, and exports.
type EDiscoveryCase struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	CaseNumber  string `json:"case_number"`
	Description string `json:"description"`
	Status      string `json:"status"`
	CreatedBy   string `json:"created_by"`
	ClosedBy    string `json:"closed_by"`
	ClosedAt    int64  `json:"closed_at"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// EDiscoveryCustodian identifies one mailbox, domain, org, or public-folder target in a case.
type EDiscoveryCustodian struct {
	ID          int64  `json:"id"`
	CaseID      int64  `json:"case_id"`
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id"`
	TargetLabel string `json:"target_label"`
	Notes       string `json:"notes"`
	AddedBy     string `json:"added_by"`
	CreatedAt   int64  `json:"created_at"`
}

// EDiscoverySettings stores operator-tunable compliance limits for search and export jobs.
type EDiscoverySettings struct {
	ExportTTLHours     int   `json:"export_ttl_hours"`
	MaxConcurrentJobs  int   `json:"max_concurrent_jobs"`
	MaxExportSizeMB    int64 `json:"max_export_size_mb"`
	DefaultPSTSplitMB  int   `json:"default_pst_split_mb"`
	MaxSearchMailboxes int   `json:"max_search_mailboxes"`
	UpdatedAt          int64 `json:"updated_at"`
}

// SearchableMailbox describes a user mailbox or public-folder store eligible for eDiscovery.
type SearchableMailbox struct {
	UserID         int64  `json:"user_id"`
	DomainID       int64  `json:"domain_id"`
	Domain         string `json:"domain"`
	Email          string `json:"email"`
	DisplayName    string `json:"display_name"`
	Maildir        string `json:"maildir"`
	ArchiveMaildir string `json:"archive_maildir,omitempty"`
	ArchiveEnabled bool   `json:"archive_enabled"`
	Homeserver     int    `json:"homeserver"`
	LegacyDN       string `json:"legacy_dn"`
	IsGroup        bool   `json:"is_group"`
	IsExternal     bool   `json:"is_external"`
}

// HasDiscoveryAccessByEmail reports whether email holds SystemAdmin or DiscoveryManagement authority.
func (d *SQLDirectory) HasDiscoveryAccessByEmail(email string) (bool, error) {
	u, found, err := d.GetUser(strings.ToLower(strings.TrimSpace(email)))
	if err != nil || !found {
		return false, err
	}
	perms, err := d.EffectivePermissions(u.ID)
	if err != nil {
		return false, err
	}
	for _, p := range perms {
		if p.Name == PermSystemAdmin || p.Name == PermDiscoveryManagement {
			return true, nil
		}
	}
	return false, nil
}

// ListSearchableMailboxes returns every active/shared mailbox (and distribution lists when expand/include applies)
// matching optional substring filter across primary SMTP address or display name.
func (d *SQLDirectory) ListSearchableMailboxes(filter string, includeGroups bool) (out []SearchableMailbox, err error) {
	rows, err := d.readQuery(
		`SELECT u.id, u.domain_id, dom.domainname, u.username, u.maildir,
		        u.archive_maildir, u.archive_enabled, u.homeserver
		   FROM users u
		   JOIN domains dom ON dom.id = u.domain_id
		  WHERE u.maildir <> ''
		  ORDER BY u.username ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	needle := strings.ToLower(strings.TrimSpace(filter))
	for rows.Next() {
		var m SearchableMailbox
		var archEn int
		if sErr := rows.Scan(&m.UserID, &m.DomainID, &m.Domain, &m.Email, &m.Maildir, &m.ArchiveMaildir, &archEn, &m.Homeserver); sErr != nil {
			return nil, sErr
		}
		m.ArchiveEnabled = archEn != 0
		m.DisplayName = m.Email
		m.LegacyDN = "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=" + m.Email
		if needle != "" && !strings.Contains(strings.ToLower(m.Email), needle) {
			continue
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if includeGroups {
		groups, gErr := d.listSearchableDistLists(needle)
		if gErr != nil {
			return nil, gErr
		}
		out = append(out, groups...)
	}
	return out, nil
}

func (d *SQLDirectory) listSearchableDistLists(needle string) (out []SearchableMailbox, err error) {
	rows, err := d.readQuery(
		`SELECT ml.id, ml.domain_id, dom.domainname, ml.listname
		   FROM mlists ml
		   JOIN domains dom ON dom.id = ml.domain_id
		  ORDER BY ml.listname ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id, domID int64
		var domName, listAddr string
		if sErr := rows.Scan(&id, &domID, &domName, &listAddr); sErr != nil {
			return nil, sErr
		}
		if needle != "" && !strings.Contains(strings.ToLower(listAddr), needle) {
			continue
		}
		out = append(out, SearchableMailbox{
			UserID:      -id,
			DomainID:    domID,
			Domain:      domName,
			Email:       listAddr,
			DisplayName: listAddr,
			LegacyDN:    "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=dl-" + listAddr,
			IsGroup:     true,
		})
	}
	return out, rows.Err()
}

// GetEDiscoverySettings returns global compliance search/export settings.
func (d *SQLDirectory) GetEDiscoverySettings() (EDiscoverySettings, error) {
	var s EDiscoverySettings
	err := d.db.QueryRow(
		`SELECT export_ttl_hours, max_concurrent_jobs, max_export_size_mb,
		        default_pst_split_mb, max_search_mailboxes, updated_at
		   FROM ediscovery_settings WHERE id = 1`,
	).Scan(&s.ExportTTLHours, &s.MaxConcurrentJobs, &s.MaxExportSizeMB,
		&s.DefaultPSTSplitMB, &s.MaxSearchMailboxes, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoverySettings{
			ExportTTLHours:     DefaultEDiscoveryTTLHours,
			MaxConcurrentJobs:  DefaultEDiscoveryMaxJobs,
			MaxExportSizeMB:    DefaultEDiscoveryMaxSizeMB,
			DefaultPSTSplitMB:  DefaultEDiscoveryPSTSplit,
			MaxSearchMailboxes: DefaultEDiscoveryMaxMboxes,
		}, nil
	}
	return s, err
}

// SetEDiscoverySettings validates and saves global compliance search/export limits.
func (d *SQLDirectory) SetEDiscoverySettings(s EDiscoverySettings) error {
	if s.ExportTTLHours < 1 || s.ExportTTLHours > 8760 {
		return errors.New("directory: export_ttl_hours must be between 1 and 8760")
	}
	if s.MaxConcurrentJobs < 1 || s.MaxConcurrentJobs > 16 {
		return errors.New("directory: max_concurrent_jobs must be between 1 and 16")
	}
	if s.MaxExportSizeMB < 10 || s.DefaultPSTSplitMB < 10 || s.MaxSearchMailboxes < 1 {
		return errors.New("directory: ediscovery size/mailbox limits must be positive")
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO ediscovery_settings
		   (id, export_ttl_hours, max_concurrent_jobs, max_export_size_mb, default_pst_split_mb, max_search_mailboxes, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   export_ttl_hours = VALUES(export_ttl_hours),
		   max_concurrent_jobs = VALUES(max_concurrent_jobs),
		   max_export_size_mb = VALUES(max_export_size_mb),
		   default_pst_split_mb = VALUES(default_pst_split_mb),
		   max_search_mailboxes = VALUES(max_search_mailboxes),
		   updated_at = VALUES(updated_at)`,
		s.ExportTTLHours, s.MaxConcurrentJobs, s.MaxExportSizeMB,
		s.DefaultPSTSplitMB, s.MaxSearchMailboxes, now)
	return err
}

// CreateEDiscoveryCase validates and inserts a new eDiscovery matter/case.
func (d *SQLDirectory) CreateEDiscoveryCase(c EDiscoveryCase) (int64, error) {
	c = normalizeEDiscoveryCase(c)
	if err := validateEDiscoveryCase(c); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO ediscovery_cases
		   (name, case_number, description, status, created_by, closed_by, closed_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, '', 0, ?, ?)`,
		c.Name, c.CaseNumber, c.Description, EDiscoveryCaseActive, c.CreatedBy, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetEDiscoveryCase fetches a case by ID.
func (d *SQLDirectory) GetEDiscoveryCase(id int64) (EDiscoveryCase, bool, error) {
	var c EDiscoveryCase
	err := d.readQueryRowScan(
		`SELECT id, name, case_number, description, status, created_by, closed_by, closed_at, created_at, updated_at
		   FROM ediscovery_cases WHERE id = ?`, []any{id}, func(row *sql.Row) error {
			return row.Scan(&c.ID, &c.Name, &c.CaseNumber, &c.Description, &c.Status,
				&c.CreatedBy, &c.ClosedBy, &c.ClosedAt, &c.CreatedAt, &c.UpdatedAt)
		})
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoveryCase{}, false, nil
	}
	return c, err == nil, err
}

// ListEDiscoveryCases lists all eDiscovery cases ordered newest first.
func (d *SQLDirectory) ListEDiscoveryCases() (out []EDiscoveryCase, err error) {
	rows, err := d.readQuery(
		`SELECT id, name, case_number, description, status, created_by, closed_by, closed_at, created_at, updated_at
		   FROM ediscovery_cases ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var c EDiscoveryCase
		if sErr := rows.Scan(&c.ID, &c.Name, &c.CaseNumber, &c.Description, &c.Status,
			&c.CreatedBy, &c.ClosedBy, &c.ClosedAt, &c.CreatedAt, &c.UpdatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateEDiscoveryCase updates mutable metadata on an existing case.
func (d *SQLDirectory) UpdateEDiscoveryCase(c EDiscoveryCase) (bool, error) {
	if c.ID <= 0 {
		return false, errors.New("directory: case id must be positive")
	}
	c = normalizeEDiscoveryCase(c)
	if err := validateEDiscoveryCase(c); err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE ediscovery_cases SET name = ?, case_number = ?, description = ?, updated_at = ? WHERE id = ?`,
		c.Name, c.CaseNumber, c.Description, time.Now().Unix(), c.ID)
	if err != nil {
		return false, err
	}
	return confirmRowUpdated(d.db, "ediscovery_cases", res, c.ID)
}

// SetEDiscoveryCaseStatus transitions a case between active and closed states.
func (d *SQLDirectory) SetEDiscoveryCaseStatus(id int64, status, actor string) (bool, error) {
	st := strings.ToLower(strings.TrimSpace(status))
	if st != EDiscoveryCaseActive && st != EDiscoveryCaseClosed {
		return false, fmt.Errorf("directory: invalid case status %q", status)
	}
	now := time.Now().Unix()
	closedAt := int64(0)
	closedBy := ""
	if st == EDiscoveryCaseClosed {
		closedAt = now
		closedBy = strings.ToLower(strings.TrimSpace(actor))
	}
	res, err := d.db.Exec(
		`UPDATE ediscovery_cases SET status = ?, closed_by = ?, closed_at = ?, updated_at = ? WHERE id = ?`,
		st, closedBy, closedAt, now, id)
	if err != nil {
		return false, err
	}
	return confirmRowUpdated(d.db, "ediscovery_cases", res, id)
}

// DeleteEDiscoveryCase deletes a case and cascades its custodians, holds, searches, and exports.
func (d *SQLDirectory) DeleteEDiscoveryCase(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ediscovery_cases WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AddEDiscoveryCustodian attaches a user, domain, org, or public folder target to caseID.
func (d *SQLDirectory) AddEDiscoveryCustodian(c EDiscoveryCustodian) (int64, error) {
	c.TargetType = strings.ToLower(strings.TrimSpace(c.TargetType))
	c.TargetLabel = strings.TrimSpace(c.TargetLabel)
	c.Notes = strings.TrimSpace(c.Notes)
	c.AddedBy = strings.ToLower(strings.TrimSpace(c.AddedBy))
	if c.CaseID <= 0 || containsControlBreak(c.TargetLabel) || containsControlBreak(c.Notes) {
		return 0, errors.New("directory: invalid custodian payload")
	}
	resTarget, err := d.resolveEDiscoveryTarget(c.TargetType, c.TargetID, c.TargetLabel)
	if err != nil {
		return 0, err
	}
	res, err := d.db.Exec(
		`INSERT INTO ediscovery_case_custodians
		   (case_id, target_type, target_id, target_label, notes, added_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		c.CaseID, c.TargetType, resTarget.id, resTarget.label, c.Notes, c.AddedBy, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListEDiscoveryCustodians returns every custodian attached to caseID.
func (d *SQLDirectory) ListEDiscoveryCustodians(caseID int64) (out []EDiscoveryCustodian, err error) {
	rows, err := d.readQuery(
		`SELECT id, case_id, target_type, target_id, target_label, notes, added_by, created_at
		   FROM ediscovery_case_custodians WHERE case_id = ? ORDER BY id ASC`, caseID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var c EDiscoveryCustodian
		if sErr := rows.Scan(&c.ID, &c.CaseID, &c.TargetType, &c.TargetID, &c.TargetLabel, &c.Notes, &c.AddedBy, &c.CreatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RemoveEDiscoveryCustodian detaches one custodian entry from caseID.
func (d *SQLDirectory) RemoveEDiscoveryCustodian(caseID, custodianID int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ediscovery_case_custodians WHERE case_id = ? AND id = ?`, caseID, custodianID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func normalizeEDiscoveryCase(c EDiscoveryCase) EDiscoveryCase {
	c.Name = strings.TrimSpace(c.Name)
	c.CaseNumber = strings.TrimSpace(c.CaseNumber)
	c.Description = strings.TrimSpace(c.Description)
	c.CreatedBy = strings.ToLower(strings.TrimSpace(c.CreatedBy))
	return c
}

func validateEDiscoveryCase(c EDiscoveryCase) error {
	if c.Name == "" || len([]rune(c.Name)) > MaxEDiscoveryCaseNameLen {
		return fmt.Errorf("directory: case name must be 1..%d characters", MaxEDiscoveryCaseNameLen)
	}
	if containsControlBreak(c.Name) || containsControlBreak(c.CaseNumber) || containsControlBreak(c.Description) {
		return errors.New("directory: case fields cannot contain control characters")
	}
	return nil
}

func (d *SQLDirectory) resolveEDiscoveryTarget(targetType string, targetID int64, label string) (resolvedHoldTarget, error) {
	switch targetType {
	case EDiscoveryTargetAll:
		return resolvedHoldTarget{id: 0, label: "all"}, nil
	case EDiscoveryTargetPublicFolder:
		return d.resolveHoldNamedRow("domains", "domainname", "domain", targetID, strings.ToLower(label))
	case EDiscoveryTargetUser, EDiscoveryTargetDomain, EDiscoveryTargetOrg:
		if targetType == EDiscoveryTargetUser || targetType == EDiscoveryTargetDomain {
			label = strings.ToLower(label)
		}
		return d.resolveHoldTarget(targetType, targetID, label)
	default:
		return resolvedHoldTarget{}, fmt.Errorf("directory: unknown target_type %q", targetType)
	}
}

func confirmRowUpdated(db *sql.DB, table string, res sql.Result, id int64) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var one int
	// #nosec G201 G202 -- table is strictly supplied by internal directory helpers
	if err := db.QueryRow("SELECT 1 FROM "+table+" WHERE id = ?", id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
