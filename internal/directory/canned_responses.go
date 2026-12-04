package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxCannedNameLen     = 120
	maxCannedCategoryLen = 60
	maxCannedShortcutLen = 32
	maxCannedSubjectLen  = 255
	maxCannedBodyLen     = 64 * 1024
)

// ErrDuplicateCannedResponse reports a duplicate name or shortcut within a domain.
var ErrDuplicateCannedResponse = errors.New("directory: duplicate canned response name or shortcut in domain")

// CannedResponse defines a domain-shared reusable reply template.
type CannedResponse struct {
	ID        int64  `json:"id"`
	DomainID  int64  `json:"domain_id"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Shortcut  string `json:"shortcut"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	IsHTML    bool   `json:"is_html"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

func isValidShortcutChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func hasControlLineBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func validateTextField(val string, maxLen int, required bool, label string) error {
	if required && val == "" {
		return fmt.Errorf("directory: invalid canned response %s", label)
	}
	if len(val) > maxLen || hasControlLineBreak(val) {
		return fmt.Errorf("directory: invalid canned response %s", label)
	}
	return nil
}

// ValidateCannedResponse normalizes and validates cr fields before persistence.
func ValidateCannedResponse(cr *CannedResponse) error {
	cr.Name = strings.TrimSpace(cr.Name)
	cr.Category = strings.TrimSpace(cr.Category)
	cr.Shortcut = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cr.Shortcut), "/"))
	cr.Subject = strings.TrimSpace(cr.Subject)
	if err := validateTextField(cr.Name, maxCannedNameLen, true, "name"); err != nil {
		return err
	}
	if err := validateTextField(cr.Category, maxCannedCategoryLen, false, "category"); err != nil {
		return err
	}
	if err := validateShortcut(cr.Shortcut); err != nil {
		return err
	}
	if err := validateTextField(cr.Subject, maxCannedSubjectLen, false, "subject"); err != nil {
		return err
	}
	if len(cr.Body) > maxCannedBodyLen || strings.ContainsRune(cr.Body, '\x00') {
		return fmt.Errorf("directory: canned response body too large or invalid")
	}
	return nil
}

func validateShortcut(sc string) error {
	if sc == "" {
		return nil
	}
	if len(sc) > maxCannedShortcutLen {
		return fmt.Errorf("directory: shortcut exceeds %d characters", maxCannedShortcutLen)
	}
	for i := 0; i < len(sc); i++ {
		if !isValidShortcutChar(sc[i]) {
			return fmt.Errorf("directory: shortcut must match [a-z0-9_-]")
		}
	}
	return nil
}

func scanCannedRows(rows *sql.Rows) ([]CannedResponse, error) {
	out := make([]CannedResponse, 0)
	for rows.Next() {
		var cr CannedResponse
		var htmlFlag int
		if err := rows.Scan(&cr.ID, &cr.DomainID, &cr.Name, &cr.Category, &cr.Shortcut, &cr.Subject, &cr.Body, &htmlFlag, &cr.CreatedAt, &cr.UpdatedAt); err != nil {
			return nil, err
		}
		cr.IsHTML = htmlFlag != 0
		out = append(out, cr)
	}
	return out, rows.Err()
}

// ListDomainCannedResponses lists all shared canned responses configured for domainID.
func (d *SQLDirectory) ListDomainCannedResponses(domainID int64) (out []CannedResponse, err error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("directory: invalid domain id")
	}
	rows, err := d.db.Query(
		`SELECT id, domain_id, name, category, shortcut, subject, body, is_html, created_at, updated_at
		   FROM domain_canned_responses
		  WHERE domain_id = ?
		  ORDER BY category ASC, name ASC`,
		domainID,
	)
	if err != nil {
		return nil, err
	}
	defer closeInto(rows, &err)
	return scanCannedRows(rows)
}

// ListDomainCannedResponsesByDomain lists shared canned responses for an active domain name.
func (d *SQLDirectory) ListDomainCannedResponsesByDomain(domain string) (out []CannedResponse, err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return nil, nil
	}
	rows, err := d.db.Query(
		`SELECT c.id, c.domain_id, c.name, c.category, c.shortcut, c.subject, c.body, c.is_html, c.created_at, c.updated_at
		   FROM domain_canned_responses c
		   JOIN domains dm ON dm.id = c.domain_id
		  WHERE dm.domainname = ? AND dm.domain_status = 0
		  ORDER BY c.category ASC, c.name ASC`,
		dom,
	)
	if err != nil {
		return nil, err
	}
	defer closeInto(rows, &err)
	return scanCannedRows(rows)
}

func (d *SQLDirectory) checkCannedShortcutFree(domainID, excludeID int64, shortcut string) error {
	if shortcut == "" {
		return nil
	}
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM domain_canned_responses WHERE domain_id = ? AND shortcut = ? AND id <> ?`,
		domainID, shortcut, excludeID,
	).Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrDuplicateCannedResponse
	}
	return nil
}

// CreateDomainCannedResponse creates a new domain-shared canned response.
func (d *SQLDirectory) CreateDomainCannedResponse(cr CannedResponse) (int64, error) {
	if cr.DomainID <= 0 {
		return 0, fmt.Errorf("directory: invalid domain id")
	}
	if err := ValidateCannedResponse(&cr); err != nil {
		return 0, err
	}
	if err := d.checkCannedShortcutFree(cr.DomainID, 0, cr.Shortcut); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	isHTML := 0
	if cr.IsHTML {
		isHTML = 1
	}
	res, err := d.db.Exec(
		`INSERT INTO domain_canned_responses (domain_id, name, category, shortcut, subject, body, is_html, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cr.DomainID, cr.Name, cr.Category, cr.Shortcut, cr.Subject, cr.Body, isHTML, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateDomainCannedResponse updates an existing canned response scoped to cr.DomainID.
func (d *SQLDirectory) UpdateDomainCannedResponse(cr CannedResponse) (bool, error) {
	if cr.DomainID <= 0 || cr.ID <= 0 {
		return false, fmt.Errorf("directory: invalid canned response id")
	}
	if err := ValidateCannedResponse(&cr); err != nil {
		return false, err
	}
	if err := d.checkCannedShortcutFree(cr.DomainID, cr.ID, cr.Shortcut); err != nil {
		return false, err
	}
	now := time.Now().Unix()
	isHTML := 0
	if cr.IsHTML {
		isHTML = 1
	}
	res, err := d.db.Exec(
		`UPDATE domain_canned_responses
		    SET name = ?, category = ?, shortcut = ?, subject = ?, body = ?, is_html = ?, updated_at = ?
		  WHERE id = ? AND domain_id = ?`,
		cr.Name, cr.Category, cr.Shortcut, cr.Subject, cr.Body, isHTML, now, cr.ID, cr.DomainID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteDomainCannedResponse removes one canned response scoped to domainID.
func (d *SQLDirectory) DeleteDomainCannedResponse(domainID, id int64) (bool, error) {
	if domainID <= 0 || id <= 0 {
		return false, fmt.Errorf("directory: invalid canned response id")
	}
	res, err := d.db.Exec(
		`DELETE FROM domain_canned_responses WHERE id = ? AND domain_id = ?`,
		id, domainID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
