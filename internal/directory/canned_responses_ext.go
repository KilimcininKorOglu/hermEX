package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxCannedRecipients bounds default To, Cc, or Bcc recipient entries per field.
	MaxCannedRecipients = 20
	// maxCannedRecipientsColumn caps the comma-joined column length in MariaDB.
	maxCannedRecipientsColumn = 2048
	// MaxCannedAttachments bounds reusable files attached to one canned response.
	MaxCannedAttachments = 5
	// MaxCannedAttachmentBytes bounds a single reusable attachment payload (5 MiB).
	MaxCannedAttachmentBytes = 5 * 1024 * 1024
	// MaxCannedTotalAttachmentBytes bounds combined attachment size per template (10 MiB).
	MaxCannedTotalAttachmentBytes = 10 * 1024 * 1024
	maxCannedFilenameLen          = 200
)

var (
	cannedPlaceholderRe = regexp.MustCompile(`\{\{([a-zA-Z0-9_]+)\}\}|\{([a-zA-Z0-9_]+)\}`)
	cannedKnownKeys     = map[string]bool{
		"first_name":    true,
		"last_name":     true,
		"company":       true,
		"title":         true,
		"email":         true,
		"sender_name":   true,
		"sender_email":  true,
		"my_name":       true,
		"my_email":      true,
		"my_first_name": true,
		"my_company":    true,
		"subject":       true,
		"date":          true,
		"time":          true,
	}
)

// CannedPlaceholderKeys returns the supported dynamic placeholder key names.
func CannedPlaceholderKeys() []string {
	return []string{
		"first_name", "last_name", "company", "title", "email",
		"sender_name", "sender_email", "my_name", "my_email",
		"my_first_name", "my_company", "subject", "date", "time",
	}
}

// ResolveCannedPlaceholders replaces known {{key}} and {key} tokens using vars.
// Unknown tokens are preserved verbatim; values are HTML-escaped when escapeValues is true.
func ResolveCannedPlaceholders(text string, vars map[string]string, escapeValues bool) string {
	return cannedPlaceholderRe.ReplaceAllStringFunc(text, func(match string) string {
		key := strings.Trim(match, "{}")
		if !cannedKnownKeys[key] {
			return match
		}
		val, ok := vars[key]
		if !ok {
			return match
		}
		if escapeValues {
			return html.EscapeString(val)
		}
		return val
	})
}

func validateCannedExtended(cr *CannedResponse) error {
	scope := strings.ToLower(strings.TrimSpace(cr.Scope))
	if scope == "" {
		scope = CannedScopeDomain
	}
	if scope != CannedScopeDomain && scope != CannedScopeTeam && scope != CannedScopePersonal {
		return fmt.Errorf("directory: invalid canned response scope %q", cr.Scope)
	}
	cr.Scope = scope
	cr.OwnerEmail = strings.ToLower(strings.TrimSpace(cr.OwnerEmail))
	if err := validateCannedOwner(cr); err != nil {
		return err
	}
	if err := normalizeCannedRecipientFields(cr); err != nil {
		return err
	}
	return normalizeCannedWorkspaces(cr)
}

func validateCannedOwner(cr *CannedResponse) error {
	if cr.Scope == CannedScopePersonal && cr.OwnerEmail == "" {
		return fmt.Errorf("directory: personal canned response requires owner_email")
	}
	if cr.OwnerEmail == "" {
		return nil
	}
	if err := validateSingleCannedEmail(cr.OwnerEmail); err != nil {
		return fmt.Errorf("directory: invalid canned response owner_email: %w", err)
	}
	return nil
}

func normalizeCannedRecipientFields(cr *CannedResponse) error {
	var err error
	if cr.DefaultTo, err = NormalizeCannedRecipients(cr.DefaultTo); err != nil {
		return fmt.Errorf("directory: invalid default_to: %w", err)
	}
	if cr.DefaultCc, err = NormalizeCannedRecipients(cr.DefaultCc); err != nil {
		return fmt.Errorf("directory: invalid default_cc: %w", err)
	}
	if cr.DefaultBcc, err = NormalizeCannedRecipients(cr.DefaultBcc); err != nil {
		return fmt.Errorf("directory: invalid default_bcc: %w", err)
	}
	return nil
}

func normalizeCannedWorkspaces(cr *CannedResponse) error {
	if cr.Scope != CannedScopeTeam {
		cr.WorkspaceIDs = nil
		return nil
	}
	seen := make(map[string]bool, len(cr.WorkspaceIDs))
	out := make([]string, 0, len(cr.WorkspaceIDs))
	for _, raw := range cr.WorkspaceIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if len(id) > 40 || hasControlLineBreak(id) {
			return ErrInvalidCannedWorkspace
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return fmt.Errorf("directory: team canned response requires at least one workspace_id")
	}
	cr.WorkspaceIDs = out
	return nil
}

func validateSingleCannedEmail(raw string) error {
	if len(raw) > 254 || hasControlLineBreak(raw) {
		return fmt.Errorf("invalid email address")
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" || !strings.Contains(parsed.Address, "@") {
		return fmt.Errorf("invalid email address %q", raw)
	}
	return nil
}

// NormalizeCannedRecipients trims, lowercases, validates, and deduplicates recipient addresses.
func NormalizeCannedRecipients(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		addr, ok, err := cleanCannedRecipient(raw)
		if err != nil {
			return nil, err
		}
		if !ok || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	if len(out) > MaxCannedRecipients || len(encodeCannedRecipients(out)) > maxCannedRecipientsColumn {
		return nil, fmt.Errorf("too many default recipients (max %d)", MaxCannedRecipients)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func cleanCannedRecipient(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, nil
	}
	if hasControlLineBreak(trimmed) || len(trimmed) > 254 {
		return "", false, fmt.Errorf("invalid email address")
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil || !strings.Contains(parsed.Address, "@") {
		return "", false, fmt.Errorf("invalid email address %q", trimmed)
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address)), true, nil
}

func encodeCannedRecipients(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return strings.Join(list, ",")
}

func decodeCannedRecipients(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// SanitizeCannedFilename strips directory components and control characters from an attachment name.
func SanitizeCannedFilename(raw string) (string, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	clean = filepath.Base(clean)
	if clean == "" || clean == "." || clean == ".." || hasControlLineBreak(clean) {
		return "", fmt.Errorf("directory: invalid attachment filename")
	}
	if len(clean) > maxCannedFilenameLen {
		return "", fmt.Errorf("directory: attachment filename exceeds %d bytes", maxCannedFilenameLen)
	}
	return clean, nil
}

// SniffCannedAttachmentType returns a safe Content-Type matching magic bytes or octet-stream.
func SniffCannedAttachmentType(data []byte) string {
	detected := http.DetectContentType(data)
	switch {
	case detected == "application/pdf":
		return "application/pdf"
	case strings.HasPrefix(detected, "image/png"),
		strings.HasPrefix(detected, "image/jpeg"),
		strings.HasPrefix(detected, "image/gif"),
		strings.HasPrefix(detected, "image/webp"):
		return detected
	default:
		return "application/octet-stream"
	}
}

// ValidateCannedAttachment checks filename, payload bounds, safe MIME sniff, and computes SHA-256.
func ValidateCannedAttachment(filename string, data []byte) (cleanName, safeCT, sum string, err error) {
	cleanName, err = SanitizeCannedFilename(filename)
	if err != nil {
		return "", "", "", err
	}
	if len(data) == 0 || len(data) > MaxCannedAttachmentBytes {
		return "", "", "", fmt.Errorf("directory: attachment size must be between 1 and %d bytes", MaxCannedAttachmentBytes)
	}
	safeCT = SniffCannedAttachmentType(data)
	digest := sha256.Sum256(data)
	return cleanName, safeCT, hex.EncodeToString(digest[:]), nil
}

func validateCannedWorkspacesTx(tx *sql.Tx, domainID int64, wsIDs []string) error {
	for _, wsID := range wsIDs {
		var found int
		err := tx.QueryRow(`SELECT COUNT(*) FROM team_workspaces WHERE id = ? AND domain_id = ?`, wsID, domainID).Scan(&found)
		if err != nil {
			return err
		}
		if found == 0 {
			return ErrInvalidCannedWorkspace
		}
	}
	return nil
}

func replaceCannedTeamsTx(tx *sql.Tx, cannedID int64, wsIDs []string) error {
	if _, err := tx.Exec(`DELETE FROM canned_response_teams WHERE canned_id = ?`, cannedID); err != nil {
		return err
	}
	for _, wsID := range wsIDs {
		if _, err := tx.Exec(`INSERT INTO canned_response_teams (canned_id, workspace_id) VALUES (?, ?)`, cannedID, wsID); err != nil {
			return err
		}
	}
	return nil
}

func (d *SQLDirectory) hydrateCannedExtras(list []CannedResponse) ([]CannedResponse, error) {
	if len(list) == 0 {
		return list, nil
	}
	idx := make(map[int64]int, len(list))
	args := make([]any, 0, len(list))
	placeholders := make([]string, 0, len(list))
	for i := range list {
		idx[list[i].ID] = i
		args = append(args, list[i].ID)
		placeholders = append(placeholders, "?")
	}
	inClause := strings.Join(placeholders, ",")
	if err := d.loadCannedTeamsBatch(list, idx, inClause, args); err != nil {
		return nil, err
	}
	if err := d.loadCannedAttachmentsBatch(list, idx, inClause, args); err != nil {
		return nil, err
	}
	return list, nil
}

func (d *SQLDirectory) loadCannedTeamsBatch(list []CannedResponse, idx map[int64]int, inClause string, args []any) (err error) {
	rows, err := d.db.Query(
		// #nosec G202 -- inClause is a list of "?" placeholders matching len(args)
		`SELECT canned_id, workspace_id FROM canned_response_teams WHERE canned_id IN (`+inClause+`) ORDER BY workspace_id ASC`,
		args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var cannedID int64
		var wsID string
		if sErr := rows.Scan(&cannedID, &wsID); sErr != nil {
			return sErr
		}
		if pos, ok := idx[cannedID]; ok {
			list[pos].WorkspaceIDs = append(list[pos].WorkspaceIDs, wsID)
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) loadCannedAttachmentsBatch(list []CannedResponse, idx map[int64]int, inClause string, args []any) (err error) {
	rows, err := d.db.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT id, canned_id, filename, content_type, size_bytes, sha256, created_at
		   FROM canned_response_attachments
		  WHERE canned_id IN (`+inClause+`)
		  ORDER BY id ASC`,
		args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var att CannedResponseAttachment
		if sErr := rows.Scan(&att.ID, &att.CannedID, &att.Filename, &att.ContentType, &att.SizeBytes, &att.SHA256, &att.CreatedAt); sErr != nil {
			return sErr
		}
		if pos, ok := idx[att.CannedID]; ok {
			list[pos].Attachments = append(list[pos].Attachments, att)
		}
	}
	return rows.Err()
}

// AddCannedResponseAttachment validates and stores one reusable binary attachment on a template.
func (d *SQLDirectory) AddCannedResponseAttachment(domainID, cannedID int64, filename string, data []byte) (att CannedResponseAttachment, err error) {
	if domainID <= 0 || cannedID <= 0 {
		return CannedResponseAttachment{}, fmt.Errorf("directory: invalid canned response id")
	}
	cleanName, safeCT, sum, err := ValidateCannedAttachment(filename, data)
	if err != nil {
		return CannedResponseAttachment{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return CannedResponseAttachment{}, err
	}
	defer rollbackTx(tx, &err)
	if err = checkCannedAttachmentQuotaTx(tx, domainID, cannedID, len(data)); err != nil {
		return CannedResponseAttachment{}, err
	}
	now := time.Now().Unix()
	res, err := tx.Exec(
		`INSERT INTO canned_response_attachments (canned_id, filename, content_type, size_bytes, sha256, data, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cannedID, cleanName, safeCT, len(data), sum, data, now,
	)
	if err != nil {
		return CannedResponseAttachment{}, err
	}
	attID, err := res.LastInsertId()
	if err != nil {
		return CannedResponseAttachment{}, err
	}
	if err = tx.Commit(); err != nil {
		return CannedResponseAttachment{}, err
	}
	return CannedResponseAttachment{
		ID: attID, CannedID: cannedID, Filename: cleanName,
		ContentType: safeCT, SizeBytes: len(data), SHA256: sum, CreatedAt: now,
	}, nil
}

func checkCannedAttachmentQuotaTx(tx *sql.Tx, domainID, cannedID int64, addBytes int) error {
	var exists int64
	err := tx.QueryRow(`SELECT id FROM domain_canned_responses WHERE id = ? AND domain_id = ? FOR UPDATE`, cannedID, domainID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCannedResponseNotFound
	}
	if err != nil {
		return err
	}
	var count, total int
	if err := tx.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM canned_response_attachments WHERE canned_id = ?`,
		cannedID,
	).Scan(&count, &total); err != nil {
		return err
	}
	if count >= MaxCannedAttachments || total+addBytes > MaxCannedTotalAttachmentBytes {
		return ErrCannedAttachmentLimit
	}
	return nil
}

// GetCannedResponseAttachment fetches one template attachment including its payload bytes.
func (d *SQLDirectory) GetCannedResponseAttachment(domainID, cannedID, attID int64) (CannedResponseAttachment, bool, error) {
	if domainID <= 0 || cannedID <= 0 || attID <= 0 {
		return CannedResponseAttachment{}, false, fmt.Errorf("directory: invalid attachment id")
	}
	var att CannedResponseAttachment
	err := d.db.QueryRow(
		`SELECT a.id, a.canned_id, a.filename, a.content_type, a.size_bytes, a.sha256, a.created_at, a.data
		   FROM canned_response_attachments a
		   JOIN domain_canned_responses c ON c.id = a.canned_id
		  WHERE c.domain_id = ? AND a.canned_id = ? AND a.id = ?`,
		domainID, cannedID, attID,
	).Scan(&att.ID, &att.CannedID, &att.Filename, &att.ContentType, &att.SizeBytes, &att.SHA256, &att.CreatedAt, &att.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return CannedResponseAttachment{}, false, nil
	}
	if err != nil {
		return CannedResponseAttachment{}, false, err
	}
	return att, true, nil
}

// DeleteCannedResponseAttachment removes one attachment scoped to domainID and cannedID.
func (d *SQLDirectory) DeleteCannedResponseAttachment(domainID, cannedID, attID int64) (bool, error) {
	if domainID <= 0 || cannedID <= 0 || attID <= 0 {
		return false, fmt.Errorf("directory: invalid attachment id")
	}
	res, err := d.db.Exec(
		`DELETE a FROM canned_response_attachments a
		   JOIN domain_canned_responses c ON c.id = a.canned_id
		  WHERE c.domain_id = ? AND a.canned_id = ? AND a.id = ?`,
		domainID, cannedID, attID,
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
