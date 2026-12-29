package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Auto-labeling modes and extra direction identifiers.
const (
	AutoLabelModeRecommend = "recommend"
	AutoLabelModeApply     = "apply"

	RuleDirDraft = "draft"

	maxAutoLabelAttFilters = 64
	maxAutoLabelAttLen     = 128
)

// AutoLabelDetectors defines content and attachment metadata predicates for an
// automatic sensitivity label classification rule.
type AutoLabelDetectors struct {
	Builtin              []string `json:"builtin,omitempty" yaml:"builtin,omitempty"`
	Keywords             []string `json:"keywords,omitempty" yaml:"keywords,omitempty"`
	Regexes              []string `json:"regexes,omitempty" yaml:"regexes,omitempty"`
	MinMatches           int      `json:"min_matches,omitempty" yaml:"min_matches,omitempty"`
	ScanAttachments      bool     `json:"scan_attachments,omitempty" yaml:"scan_attachments,omitempty"`
	AttachmentExtensions []string `json:"attachment_extensions,omitempty" yaml:"attachment_extensions,omitempty"`
	AttachmentMIMETypes  []string `json:"attachment_mime_types,omitempty" yaml:"attachment_mime_types,omitempty"`
}

// SensitivityAutoLabelRule defines one scoped rule that recommends or applies
// a sensitivity label based on DLP detectors, regex/keywords, or attachment metadata.
type SensitivityAutoLabelRule struct {
	ID             int64              `json:"id"`
	Name           string             `json:"name"`
	ScopeType      string             `json:"scope_type"`
	ScopeID        int64              `json:"scope_id"`
	Priority       int                `json:"priority"`
	Enabled        bool               `json:"enabled"`
	Direction      string             `json:"direction"`
	Mode           string             `json:"mode"`
	LabelUUID      string             `json:"label_uuid"`
	Detectors      AutoLabelDetectors `json:"detectors"`
	Exceptions     DLPExceptions      `json:"exceptions"`
	AllowDowngrade bool               `json:"allow_downgrade"`
	OverrideManual bool               `json:"override_manual"`
	StopProcessing bool               `json:"stop_processing"`
	PolicyTip      string             `json:"policy_tip,omitempty"`
	NotifyUser     bool               `json:"notify_user"`
	CreatedAt      int64              `json:"created_at"`
	UpdatedAt      int64              `json:"updated_at"`
}

// NormalizeSensitivityAutoLabelRule canonicalizes scope, direction, mode, label UUID, and lists.
func NormalizeSensitivityAutoLabelRule(r SensitivityAutoLabelRule) SensitivityAutoLabelRule {
	r.Name = strings.TrimSpace(r.Name)
	r.ScopeType = strings.ToLower(strings.TrimSpace(r.ScopeType))
	if r.ScopeType == "" {
		r.ScopeType = RuleScopeGlobal
	}
	if r.Priority == 0 {
		r.Priority = 100
	}
	r.Direction = strings.ToLower(strings.TrimSpace(r.Direction))
	if r.Direction == "" {
		r.Direction = RuleDirAny
	}
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	if r.Mode == "" {
		r.Mode = AutoLabelModeRecommend
	}
	r.LabelUUID = strings.ToLower(strings.TrimSpace(r.LabelUUID))
	r.PolicyTip = strings.TrimSpace(r.PolicyTip)
	r.Detectors = normalizeAutoLabelDetectors(r.Detectors)
	r.Exceptions = normalizeDLPExceptions(r.Exceptions)
	return r
}

func normalizeAutoLabelDetectors(d AutoLabelDetectors) AutoLabelDetectors {
	d.Builtin = normalizeUniqueLowerList(d.Builtin)
	d.Keywords = normalizeUniqueTrimList(d.Keywords)
	d.Regexes = normalizeUniqueTrimList(d.Regexes)
	d.AttachmentExtensions = normalizeExtensionsList(d.AttachmentExtensions)
	d.AttachmentMIMETypes = normalizeUniqueLowerList(d.AttachmentMIMETypes)
	if d.MinMatches <= 0 {
		d.MinMatches = 1
	}
	return d
}

func normalizeExtensionsList(in []string) []string {
	cleaned := make([]string, 0, len(in))
	for i := range in {
		ext := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in[i])), ".")
		if ext != "" {
			cleaned = append(cleaned, ext)
		}
	}
	return normalizeUniqueLowerList(cleaned)
}

// ValidateSensitivityAutoLabelRule validates syntax, detectors, exceptions, and control bytes.
func ValidateSensitivityAutoLabelRule(r SensitivityAutoLabelRule) error {
	if err := validateAutoLabelControlBreaks(r); err != nil {
		return err
	}
	r = NormalizeSensitivityAutoLabelRule(r)
	if err := validateAutoLabelMetadata(r); err != nil {
		return err
	}
	if err := validateAutoLabelDetectors(r.Detectors); err != nil {
		return err
	}
	return validateDLPExceptions(r.Exceptions)
}

func validateAutoLabelControlBreaks(r SensitivityAutoLabelRule) error {
	if anyControlBreak(r.Name, r.LabelUUID, r.PolicyTip) {
		return errors.New("directory: auto-label rule text fields cannot contain CR/LF/NUL")
	}
	groups := [][]string{
		r.Detectors.Keywords, r.Detectors.Regexes,
		r.Detectors.AttachmentExtensions, r.Detectors.AttachmentMIMETypes,
	}
	for i := range groups {
		if anyControlBreak(groups[i]...) {
			return errors.New("directory: auto-label rule list entries cannot contain CR/LF/NUL")
		}
	}
	return nil
}

func validateAutoLabelMetadata(r SensitivityAutoLabelRule) error {
	if r.Name == "" || len([]rune(r.Name)) > maxRuleNameLen {
		return fmt.Errorf("directory: auto-label rule name must be 1..%d characters", maxRuleNameLen)
	}
	if err := validateRuleScope(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	if r.Priority < -10000 || r.Priority > 10000 {
		return errors.New("directory: auto-label rule priority must be between -10000 and 10000")
	}
	return validateAutoLabelPolicyFields(r)
}

func validateAutoLabelPolicyFields(r SensitivityAutoLabelRule) error {
	if !validAutoLabelDirection(r.Direction) {
		return fmt.Errorf("directory: invalid auto-label direction %q", r.Direction)
	}
	if r.Mode != AutoLabelModeRecommend && r.Mode != AutoLabelModeApply {
		return fmt.Errorf("directory: auto-label mode must be recommend or apply (got %q)", r.Mode)
	}
	if r.LabelUUID == "" {
		return errors.New("directory: auto-label rule label_uuid is required")
	}
	if len(r.PolicyTip) > maxDLPPolicyTipLen {
		return fmt.Errorf("directory: auto-label policy_tip must be <= %d bytes", maxDLPPolicyTipLen)
	}
	return nil
}

func validAutoLabelDirection(dir string) bool {
	switch dir {
	case RuleDirOutbound, RuleDirInbound, RuleDirInternal, RuleDirDraft, RuleDirAny:
		return true
	}
	return false
}

func validateAutoLabelDetectors(d AutoLabelDetectors) error {
	if !hasAutoLabelDetector(d) {
		return errors.New("directory: auto-label rule must define at least one detector, keyword, regex, or attachment filter")
	}
	if err := validateDLPBuiltins(d.Builtin); err != nil {
		return err
	}
	if err := validateDLPKeywordList(d.Keywords); err != nil {
		return err
	}
	if err := validateDLPRegexList(d.Regexes); err != nil {
		return err
	}
	if err := validateAutoLabelAttFilters(d.AttachmentExtensions, d.AttachmentMIMETypes); err != nil {
		return err
	}
	if d.MinMatches < 1 || d.MinMatches > maxDLPMinMatches {
		return fmt.Errorf("directory: auto-label min_matches must be between 1 and %d", maxDLPMinMatches)
	}
	return nil
}

func hasAutoLabelDetector(d AutoLabelDetectors) bool {
	return len(d.Builtin) > 0 || len(d.Keywords) > 0 || len(d.Regexes) > 0 ||
		len(d.AttachmentExtensions) > 0 || len(d.AttachmentMIMETypes) > 0
}

func validateAutoLabelAttFilters(exts, mimes []string) error {
	if len(exts) > maxAutoLabelAttFilters || len(mimes) > maxAutoLabelAttFilters {
		return fmt.Errorf("directory: attachment filters cannot exceed %d entries", maxAutoLabelAttFilters)
	}
	for i := range exts {
		if len(exts[i]) > maxAutoLabelAttLen || strings.ContainsAny(exts[i], "/\\ ") {
			return fmt.Errorf("directory: invalid attachment extension %q", exts[i])
		}
	}
	for i := range mimes {
		if len(mimes[i]) > maxAutoLabelAttLen || !strings.Contains(mimes[i], "/") {
			return fmt.Errorf("directory: invalid attachment MIME filter %q", mimes[i])
		}
	}
	return nil
}

// CreateSensitivityAutoLabelRule validates scope and target label UUID, then inserts a rule.
func (d *SQLDirectory) CreateSensitivityAutoLabelRule(r SensitivityAutoLabelRule) (int64, error) {
	if err := ValidateSensitivityAutoLabelRule(r); err != nil {
		return 0, err
	}
	r = NormalizeSensitivityAutoLabelRule(r)
	if err := d.ensureAutoLabelRefs(r); err != nil {
		return 0, err
	}
	detJSON, excJSON, err := marshalAutoLabelPayloads(r)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO sensitivity_auto_label_rules
		   (name, scope_type, scope_id, priority, enabled, direction, mode, label_uuid,
		    detectors_json, exceptions_json, allow_downgrade, override_manual,
		    stop_processing, policy_tip, notify_user, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled),
		r.Direction, r.Mode, r.LabelUUID, detJSON, excJSON,
		boolToInt(r.AllowDowngrade), boolToInt(r.OverrideManual),
		boolToInt(r.StopProcessing), r.PolicyTip, boolToInt(r.NotifyUser), now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateSensitivityAutoLabelRule validates and updates an existing rule by ID.
func (d *SQLDirectory) UpdateSensitivityAutoLabelRule(r SensitivityAutoLabelRule) (bool, error) {
	if r.ID <= 0 {
		return false, errors.New("directory: auto-label rule id must be positive")
	}
	if err := ValidateSensitivityAutoLabelRule(r); err != nil {
		return false, err
	}
	r = NormalizeSensitivityAutoLabelRule(r)
	if err := d.ensureAutoLabelRefs(r); err != nil {
		return false, err
	}
	detJSON, excJSON, err := marshalAutoLabelPayloads(r)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`UPDATE sensitivity_auto_label_rules
		    SET name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
		        direction = ?, mode = ?, label_uuid = ?, detectors_json = ?, exceptions_json = ?,
		        allow_downgrade = ?, override_manual = ?, stop_processing = ?,
		        policy_tip = ?, notify_user = ?, updated_at = ?
		  WHERE id = ?`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled),
		r.Direction, r.Mode, r.LabelUUID, detJSON, excJSON,
		boolToInt(r.AllowDowngrade), boolToInt(r.OverrideManual),
		boolToInt(r.StopProcessing), r.PolicyTip, boolToInt(r.NotifyUser), now, r.ID)
	if err != nil {
		return false, err
	}
	return d.confirmAutoLabelRuleUpdated(res, r.ID)
}

func (d *SQLDirectory) ensureAutoLabelRefs(r SensitivityAutoLabelRule) error {
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	if _, ok, err := d.GetSensitivityLabelByUUID(r.LabelUUID); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("directory: sensitivity label %q not found", r.LabelUUID)
	}
	return nil
}

func (d *SQLDirectory) confirmAutoLabelRuleUpdated(res sql.Result, id int64) (bool, error) {
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows > 0 {
		return true, nil
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM sensitivity_auto_label_rules WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteSensitivityAutoLabelRule deletes an auto-label rule by ID.
func (d *SQLDirectory) DeleteSensitivityAutoLabelRule(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM sensitivity_auto_label_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetSensitivityAutoLabelRule fetches one auto-label rule by ID.
func (d *SQLDirectory) GetSensitivityAutoLabelRule(id int64) (SensitivityAutoLabelRule, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, scope_type, scope_id, priority, enabled, direction, mode, label_uuid,
		        detectors_json, exceptions_json, allow_downgrade, override_manual,
		        stop_processing, policy_tip, notify_user, created_at, updated_at
		   FROM sensitivity_auto_label_rules WHERE id = ?`, id)
	r, err := scanAutoLabelRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SensitivityAutoLabelRule{}, false, nil
	}
	if err != nil {
		return SensitivityAutoLabelRule{}, false, err
	}
	return r, true, nil
}

// ListSensitivityAutoLabelRules returns all auto-label rules ordered by scope, priority, and ID.
func (d *SQLDirectory) ListSensitivityAutoLabelRules() ([]SensitivityAutoLabelRule, error) {
	return d.queryAutoLabelRules(`WHERE 1=1`, nil)
}

// ListActiveSensitivityAutoLabelRules returns enabled auto-label rules ordered for evaluation.
func (d *SQLDirectory) ListActiveSensitivityAutoLabelRules() ([]SensitivityAutoLabelRule, error) {
	return d.queryAutoLabelRules(`WHERE enabled = 1`, nil)
}

// ListSensitivityAutoLabelRulesForScopes returns auto-label rules visible in caller scopes.
func (d *SQLDirectory) ListSensitivityAutoLabelRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]SensitivityAutoLabelRule, error) {
	if all {
		return d.ListSensitivityAutoLabelRules()
	}
	clause, args := buildScopeFilter("scope_type", "scope_id", orgIDs, domainIDs)
	if clause == "" {
		return []SensitivityAutoLabelRule{}, nil
	}
	return d.queryAutoLabelRules(`WHERE `+clause, args)
}

func (d *SQLDirectory) queryAutoLabelRules(whereClause string, args []any) (out []SensitivityAutoLabelRule, err error) {
	// #nosec G202 -- whereClause is built internally from static literals; values are parameterized
	q := `SELECT id, name, scope_type, scope_id, priority, enabled, direction, mode, label_uuid,
	             detectors_json, exceptions_json, allow_downgrade, override_manual,
	             stop_processing, policy_tip, notify_user, created_at, updated_at
	        FROM sensitivity_auto_label_rules ` + whereClause +
		` ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'org' THEN 1 ELSE 2 END, priority ASC, id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SensitivityAutoLabelRule{}
	for rows.Next() {
		r, scanErr := scanAutoLabelRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortAutoLabelRules(out)
	return out, nil
}

func scanAutoLabelRule(s rowScanner) (SensitivityAutoLabelRule, error) {
	var r SensitivityAutoLabelRule
	var enabled, allowDown, overrideManual, stopProc, notifyUser int
	var detRaw, excRaw string
	err := s.Scan(
		&r.ID, &r.Name, &r.ScopeType, &r.ScopeID, &r.Priority,
		&enabled, &r.Direction, &r.Mode, &r.LabelUUID,
		&detRaw, &excRaw, &allowDown, &overrideManual,
		&stopProc, &r.PolicyTip, &notifyUser, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return SensitivityAutoLabelRule{}, err
	}
	r.Enabled = enabled != 0
	r.AllowDowngrade = allowDown != 0
	r.OverrideManual = overrideManual != 0
	r.StopProcessing = stopProc != 0
	r.NotifyUser = notifyUser != 0
	if err := unmarshalAutoLabelPayloads(r.ID, detRaw, excRaw, &r); err != nil {
		return SensitivityAutoLabelRule{}, err
	}
	return r, nil
}

func unmarshalAutoLabelPayloads(id int64, detRaw, excRaw string, r *SensitivityAutoLabelRule) error {
	if detRaw != "" {
		if err := json.Unmarshal([]byte(detRaw), &r.Detectors); err != nil {
			return fmt.Errorf("directory: auto-label rule %d detectors: %w", id, err)
		}
	}
	if excRaw != "" {
		if err := json.Unmarshal([]byte(excRaw), &r.Exceptions); err != nil {
			return fmt.Errorf("directory: auto-label rule %d exceptions: %w", id, err)
		}
	}
	return nil
}

func marshalAutoLabelPayloads(r SensitivityAutoLabelRule) (string, string, error) {
	detB, err := json.Marshal(r.Detectors)
	if err != nil {
		return "", "", err
	}
	excB, err := json.Marshal(r.Exceptions)
	if err != nil {
		return "", "", err
	}
	return string(detB), string(excB), nil
}

func sortAutoLabelRules(rules []SensitivityAutoLabelRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		ri, rj := scopeRank(rules[i].ScopeType), scopeRank(rules[j].ScopeType)
		if ri != rj {
			return ri < rj
		}
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return rules[i].ID < rules[j].ID
	})
}
