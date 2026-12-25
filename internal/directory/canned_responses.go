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

	// CannedScopeDomain shares a template with every user in the domain.
	CannedScopeDomain = "domain"
	// CannedScopeTeam shares a template with members of linked team workspaces.
	CannedScopeTeam = "team"
	// CannedScopePersonal keeps a template private to its owner.
	CannedScopePersonal = "personal"
)

var (
	// ErrDuplicateCannedResponse reports a duplicate name or shortcut within scope.
	ErrDuplicateCannedResponse = errors.New("directory: duplicate canned response name or shortcut in domain")
	// ErrCannedResponseNotFound reports a missing canned response or attachment.
	ErrCannedResponseNotFound = errors.New("directory: canned response not found")
	// ErrInvalidCannedWorkspace reports a team workspace missing or outside the domain.
	ErrInvalidCannedWorkspace = errors.New("directory: invalid or cross-domain workspace id")
	// ErrCannedAttachmentLimit reports exceeding attachment count or total size caps.
	ErrCannedAttachmentLimit = errors.New("directory: canned response attachment limit exceeded")
)

// CannedResponseAttachment stores metadata (and optionally bytes on fetch) for a template attachment.
type CannedResponseAttachment struct {
	ID          int64  `json:"id"`
	CannedID    int64  `json:"canned_id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int    `json:"size_bytes"`
	SHA256      string `json:"sha256"`
	CreatedAt   int64  `json:"created_at"`
	Data        []byte `json:"-"`
}

// CannedResponse defines a reusable reply template shared by domain, team, or owner.
type CannedResponse struct {
	ID           int64                      `json:"id"`
	DomainID     int64                      `json:"domain_id"`
	Name         string                     `json:"name"`
	Category     string                     `json:"category"`
	Shortcut     string                     `json:"shortcut"`
	Subject      string                     `json:"subject"`
	Body         string                     `json:"body"`
	IsHTML       bool                       `json:"is_html"`
	Scope        string                     `json:"scope"`
	OwnerEmail   string                     `json:"owner_email,omitempty"`
	DefaultTo    []string                   `json:"default_to,omitempty"`
	DefaultCc    []string                   `json:"default_cc,omitempty"`
	DefaultBcc   []string                   `json:"default_bcc,omitempty"`
	WorkspaceIDs []string                   `json:"workspace_ids,omitempty"`
	Attachments  []CannedResponseAttachment `json:"attachments,omitempty"`
	CreatedAt    int64                      `json:"created_at"`
	UpdatedAt    int64                      `json:"updated_at"`
}

const cannedSelectCols = `c.id, c.domain_id, c.name, c.category, c.shortcut, c.subject, c.body, c.is_html,
	c.scope, c.owner_email, c.default_to, c.default_cc, c.default_bcc, c.created_at, c.updated_at`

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
	if err := validateCannedCore(cr); err != nil {
		return err
	}
	return validateCannedExtended(cr)
}

func validateCannedCore(cr *CannedResponse) error {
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
		var defTo, defCc, defBcc string
		err := rows.Scan(
			&cr.ID, &cr.DomainID, &cr.Name, &cr.Category, &cr.Shortcut,
			&cr.Subject, &cr.Body, &htmlFlag, &cr.Scope, &cr.OwnerEmail,
			&defTo, &defCc, &defBcc, &cr.CreatedAt, &cr.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		cr.IsHTML = htmlFlag != 0
		if cr.Scope == "" {
			cr.Scope = CannedScopeDomain
		}
		cr.DefaultTo = decodeCannedRecipients(defTo)
		cr.DefaultCc = decodeCannedRecipients(defCc)
		cr.DefaultBcc = decodeCannedRecipients(defBcc)
		out = append(out, cr)
	}
	return out, rows.Err()
}

// ListDomainCannedResponses lists all canned responses configured for domainID.
func (d *SQLDirectory) ListDomainCannedResponses(domainID int64) (out []CannedResponse, err error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("directory: invalid domain id")
	}
	rows, err := d.db.Query(
		`SELECT `+cannedSelectCols+`
		   FROM domain_canned_responses c
		  WHERE c.domain_id = ?
		  ORDER BY c.scope ASC, c.category ASC, c.name ASC`,
		domainID,
	)
	if err != nil {
		return nil, err
	}
	list, sErr := scanCannedRows(rows)
	closeErr := rows.Close()
	if sErr != nil {
		return nil, sErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return d.hydrateCannedExtras(list)
}

// ListDomainCannedResponsesByDomain lists domain-wide canned responses for an active domain name.
func (d *SQLDirectory) ListDomainCannedResponsesByDomain(domain string) (out []CannedResponse, err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return nil, nil
	}
	rows, err := d.db.Query(
		`SELECT `+cannedSelectCols+`
		   FROM domain_canned_responses c
		   JOIN domains dm ON dm.id = c.domain_id
		  WHERE dm.domainname = ? AND dm.domain_status = 0 AND c.scope = 'domain'
		  ORDER BY c.category ASC, c.name ASC`,
		dom,
	)
	if err != nil {
		return nil, err
	}
	list, sErr := scanCannedRows(rows)
	closeErr := rows.Close()
	if sErr != nil {
		return nil, sErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return d.hydrateCannedExtras(list)
}

// ListCannedResponsesForUser lists domain, member team, and personal canned responses visible to userEmail.
func (d *SQLDirectory) ListCannedResponsesForUser(domain, userEmail string) (out []CannedResponse, err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	user := strings.ToLower(strings.TrimSpace(userEmail))
	if dom == "" || user == "" {
		return []CannedResponse{}, nil
	}
	rows, err := d.db.Query(
		`SELECT `+cannedSelectCols+`
		   FROM domain_canned_responses c
		   JOIN domains dm ON dm.id = c.domain_id
		  WHERE dm.domainname = ? AND dm.domain_status = 0
		    AND (
		      c.scope = 'domain'
		      OR c.owner_email = ?
		      OR (c.scope = 'team' AND EXISTS (
		            SELECT 1
		              FROM canned_response_teams ct
		              JOIN team_workspace_members m ON m.workspace_id = ct.workspace_id
		             WHERE ct.canned_id = c.id AND m.member_email = ?
		      ))
		    )
		  ORDER BY c.scope ASC, c.category ASC, c.name ASC`,
		dom, user, user,
	)
	if err != nil {
		return nil, err
	}
	list, sErr := scanCannedRows(rows)
	closeErr := rows.Close()
	if sErr != nil {
		return nil, sErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return d.hydrateCannedExtras(list)
}

// GetCannedResponse loads one canned response scoped to domainID.
func (d *SQLDirectory) GetCannedResponse(domainID, id int64) (CannedResponse, bool, error) {
	if domainID <= 0 || id <= 0 {
		return CannedResponse{}, false, fmt.Errorf("directory: invalid canned response id")
	}
	rows, err := d.db.Query(
		`SELECT `+cannedSelectCols+`
		   FROM domain_canned_responses c
		  WHERE c.domain_id = ? AND c.id = ?`,
		domainID, id,
	)
	if err != nil {
		return CannedResponse{}, false, err
	}
	list, sErr := scanCannedRows(rows)
	closeErr := rows.Close()
	if sErr != nil {
		return CannedResponse{}, false, sErr
	}
	if closeErr != nil {
		return CannedResponse{}, false, closeErr
	}
	if len(list) == 0 {
		return CannedResponse{}, false, nil
	}
	list, err = d.hydrateCannedExtras(list)
	if err != nil {
		return CannedResponse{}, false, err
	}
	return list[0], true, nil
}

func (d *SQLDirectory) checkCannedShortcutFree(tx *sql.Tx, cr CannedResponse, excludeID int64) error {
	if cr.Shortcut == "" {
		return nil
	}
	var count int
	var err error
	if cr.Scope == CannedScopePersonal {
		err = tx.QueryRow(
			`SELECT COUNT(*) FROM domain_canned_responses
			  WHERE domain_id = ? AND scope = 'personal' AND owner_email = ? AND shortcut = ? AND id <> ?`,
			cr.DomainID, cr.OwnerEmail, cr.Shortcut, excludeID,
		).Scan(&count)
	} else {
		err = tx.QueryRow(
			`SELECT COUNT(*) FROM domain_canned_responses
			  WHERE domain_id = ? AND scope IN ('domain', 'team') AND shortcut = ? AND id <> ?`,
			cr.DomainID, cr.Shortcut, excludeID,
		).Scan(&count)
	}
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrDuplicateCannedResponse
	}
	return nil
}

// CreateDomainCannedResponse creates a new canned response and its team workspace bindings.
func (d *SQLDirectory) CreateDomainCannedResponse(cr CannedResponse) (id int64, err error) {
	if cr.DomainID <= 0 {
		return 0, fmt.Errorf("directory: invalid domain id")
	}
	if err = ValidateCannedResponse(&cr); err != nil {
		return 0, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	id, err = d.insertCannedTx(tx, cr)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *SQLDirectory) insertCannedTx(tx *sql.Tx, cr CannedResponse) (int64, error) {
	if err := d.checkCannedShortcutFree(tx, cr, 0); err != nil {
		return 0, err
	}
	if err := validateCannedWorkspacesTx(tx, cr.DomainID, cr.WorkspaceIDs); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	isHTML := 0
	if cr.IsHTML {
		isHTML = 1
	}
	res, err := tx.Exec(
		`INSERT INTO domain_canned_responses
		 (domain_id, name, category, shortcut, subject, body, is_html, scope, owner_email, default_to, default_cc, default_bcc, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cr.DomainID, cr.Name, cr.Category, cr.Shortcut, cr.Subject, cr.Body, isHTML,
		cr.Scope, cr.OwnerEmail, encodeCannedRecipients(cr.DefaultTo), encodeCannedRecipients(cr.DefaultCc), encodeCannedRecipients(cr.DefaultBcc),
		now, now,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := replaceCannedTeamsTx(tx, id, cr.WorkspaceIDs); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateDomainCannedResponse updates an existing canned response scoped to cr.DomainID.
func (d *SQLDirectory) UpdateDomainCannedResponse(cr CannedResponse) (updated bool, err error) {
	if cr.DomainID <= 0 || cr.ID <= 0 {
		return false, fmt.Errorf("directory: invalid canned response id")
	}
	if err = ValidateCannedResponse(&cr); err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	updated, err = d.updateCannedTx(tx, cr)
	if err != nil || !updated {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (d *SQLDirectory) updateCannedTx(tx *sql.Tx, cr CannedResponse) (bool, error) {
	if err := d.checkCannedShortcutFree(tx, cr, cr.ID); err != nil {
		return false, err
	}
	if err := validateCannedWorkspacesTx(tx, cr.DomainID, cr.WorkspaceIDs); err != nil {
		return false, err
	}
	var existing int64
	err := tx.QueryRow(`SELECT id FROM domain_canned_responses WHERE id = ? AND domain_id = ? FOR UPDATE`, cr.ID, cr.DomainID).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	isHTML := 0
	if cr.IsHTML {
		isHTML = 1
	}
	_, err = tx.Exec(
		`UPDATE domain_canned_responses
		    SET name = ?, category = ?, shortcut = ?, subject = ?, body = ?, is_html = ?,
		        scope = ?, owner_email = ?, default_to = ?, default_cc = ?, default_bcc = ?, updated_at = ?
		  WHERE id = ? AND domain_id = ?`,
		cr.Name, cr.Category, cr.Shortcut, cr.Subject, cr.Body, isHTML,
		cr.Scope, cr.OwnerEmail, encodeCannedRecipients(cr.DefaultTo), encodeCannedRecipients(cr.DefaultCc), encodeCannedRecipients(cr.DefaultBcc),
		now, cr.ID, cr.DomainID,
	)
	if err != nil {
		return false, err
	}
	if err := replaceCannedTeamsTx(tx, cr.ID, cr.WorkspaceIDs); err != nil {
		return false, err
	}
	return true, nil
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
