package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// JournalScope values filter which traffic a journal rule copies.
const (
	JournalScopeAll      = "all"
	JournalScopeInternal = "internal"
	JournalScopeExternal = "external"
)

// JournalRule describes a compliance journaling rule scoped globally, to an
// organization, or to a domain, delivering MS-XJRNL envelope reports to
// JournalEmail.
type JournalRule struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	Enabled         bool   `json:"enabled"`
	JournalEmail    string `json:"journal_email"`
	RecipientFilter string `json:"recipient_filter,omitempty"`
	JournalScope    string `json:"journal_scope"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// NormalizeJournalRule trims and lowercases canonical journal rule fields.
func NormalizeJournalRule(r JournalRule) JournalRule {
	r.Name = strings.TrimSpace(r.Name)
	r.ScopeType = strings.ToLower(strings.TrimSpace(r.ScopeType))
	if r.ScopeType == "" {
		r.ScopeType = RuleScopeGlobal
	}
	r.JournalEmail = strings.ToLower(strings.TrimSpace(r.JournalEmail))
	r.RecipientFilter = strings.ToLower(strings.TrimSpace(r.RecipientFilter))
	r.JournalScope = strings.ToLower(strings.TrimSpace(r.JournalScope))
	if r.JournalScope == "" {
		r.JournalScope = JournalScopeAll
	}
	return r
}

// ValidateJournalRule enforces syntactic, scope, and self-loop constraints.
func ValidateJournalRule(r JournalRule) error {
	if containsControlBreak(r.Name) || containsControlBreak(r.JournalEmail) || containsControlBreak(r.RecipientFilter) {
		return errors.New("directory: journal rule fields cannot contain CR/LF/NUL")
	}
	r = NormalizeJournalRule(r)
	if r.Name == "" || len([]rune(r.Name)) > maxRuleNameLen {
		return fmt.Errorf("directory: journal rule name must be 1..%d characters", maxRuleNameLen)
	}
	if err := validateRuleScope(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	if err := validRoutableAddress(r.JournalEmail, "journal_email"); err != nil {
		return err
	}
	if err := validateRecipientFilter(r.RecipientFilter, r.JournalEmail); err != nil {
		return err
	}
	return validateJournalScope(r.JournalScope)
}

func validateRecipientFilter(filter, journalEmail string) error {
	if filter == "" {
		return nil
	}
	if err := ValidateAccessPattern(filter); err != nil {
		return fmt.Errorf("directory: recipient_filter %q is invalid: %w", filter, err)
	}
	if strings.ContainsRune(filter, '@') && strings.EqualFold(filter, journalEmail) {
		return errors.New("directory: journal_email and recipient_filter cannot target the same address")
	}
	return nil
}

func validateJournalScope(scope string) error {
	switch scope {
	case JournalScopeAll, JournalScopeInternal, JournalScopeExternal:
		return nil
	default:
		return fmt.Errorf("directory: unknown journal_scope %q", scope)
	}
}

// CreateJournalRule validates and inserts a new journal rule, returning its ID.
func (d *SQLDirectory) CreateJournalRule(r JournalRule) (int64, error) {
	if err := ValidateJournalRule(r); err != nil {
		return 0, err
	}
	r = NormalizeJournalRule(r)
	if err := d.prepareJournalRule(r); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO journal_rules
		   (name, scope_type, scope_id, enabled, journal_email, recipient_filter,
		    journal_scope, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.ScopeType, r.ScopeID, boolToInt(r.Enabled),
		r.JournalEmail, r.RecipientFilter, r.JournalScope, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateJournalRule validates and updates an existing journal rule.
func (d *SQLDirectory) UpdateJournalRule(r JournalRule) (bool, error) {
	if r.ID <= 0 {
		return false, errors.New("directory: journal rule id must be positive")
	}
	if err := ValidateJournalRule(r); err != nil {
		return false, err
	}
	r = NormalizeJournalRule(r)
	if err := d.prepareJournalRule(r); err != nil {
		return false, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE journal_rules
		    SET name = ?, scope_type = ?, scope_id = ?, enabled = ?,
		        journal_email = ?, recipient_filter = ?, journal_scope = ?,
		        updated_at = ?
		  WHERE id = ?`,
		r.Name, r.ScopeType, r.ScopeID, boolToInt(r.Enabled),
		r.JournalEmail, r.RecipientFilter, r.JournalScope, now, r.ID)
	if err != nil {
		return false, err
	}
	return d.confirmJournalRuleUpdated(res, r.ID)
}

func (d *SQLDirectory) prepareJournalRule(r JournalRule) error {
	if err := ValidateJournalRule(r); err != nil {
		return err
	}
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	return d.ensureNoJournalSelfLoop(r.JournalEmail, r.RecipientFilter)
}

func (d *SQLDirectory) ensureNoJournalSelfLoop(journalEmail, filter string) error {
	if !strings.ContainsRune(filter, '@') {
		return nil
	}
	jDir, jOK := d.Resolve(journalEmail)
	fDir, fOK := d.Resolve(filter)
	if jOK && fOK && jDir != "" && jDir == fDir {
		return errors.New("directory: journal_email and recipient_filter resolve to the same mailbox")
	}
	return nil
}

func (d *SQLDirectory) confirmJournalRuleUpdated(res sql.Result, id int64) (bool, error) {
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows > 0 {
		return true, nil
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM journal_rules WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteJournalRule deletes a journal rule by ID, returning true when a row was deleted.
func (d *SQLDirectory) DeleteJournalRule(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM journal_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetJournalRule fetches one journal rule by ID.
func (d *SQLDirectory) GetJournalRule(id int64) (JournalRule, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, scope_type, scope_id, enabled, journal_email,
		        recipient_filter, journal_scope, created_at, updated_at
		   FROM journal_rules WHERE id = ?`, id)
	r, err := scanJournalRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JournalRule{}, false, nil
	}
	if err != nil {
		return JournalRule{}, false, err
	}
	return r, true, nil
}

// ListJournalRules returns every configured journal rule ordered globally -> org -> domain, id ASC.
func (d *SQLDirectory) ListJournalRules() ([]JournalRule, error) {
	return d.queryJournalRules(`WHERE 1=1`, nil)
}

// ListActiveJournalRules returns enabled journal rules for delivery evaluation.
func (d *SQLDirectory) ListActiveJournalRules() ([]JournalRule, error) {
	return d.queryJournalRules(`WHERE enabled = 1`, nil)
}

// ListJournalRulesForScopes returns rules visible to the caller's administrative scope.
func (d *SQLDirectory) ListJournalRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]JournalRule, error) {
	if all {
		return d.ListJournalRules()
	}
	clause, args := buildScopeFilter("scope_type", "scope_id", orgIDs, domainIDs)
	if clause == "" {
		return nil, nil
	}
	return d.queryJournalRules(`WHERE `+clause, args)
}

func (d *SQLDirectory) queryJournalRules(whereClause string, args []any) (out []JournalRule, err error) {
	// #nosec G202 -- whereClause is built internally from static literals; values are parameterized
	q := `SELECT id, name, scope_type, scope_id, enabled, journal_email,
	             recipient_filter, journal_scope, created_at, updated_at
	        FROM journal_rules ` + whereClause +
		` ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'org' THEN 1 ELSE 2 END, id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, scanErr := scanJournalRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := scopeRank(out[i].ScopeType), scopeRank(out[j].ScopeType)
		if ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func scanJournalRule(s rowScanner) (JournalRule, error) {
	var r JournalRule
	var enabled int
	err := s.Scan(
		&r.ID, &r.Name, &r.ScopeType, &r.ScopeID, &enabled,
		&r.JournalEmail, &r.RecipientFilter, &r.JournalScope,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return JournalRule{}, err
	}
	r.Enabled = enabled != 0
	return r, nil
}
