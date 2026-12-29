package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// DLP actions enforced when a rule matches a message.
const (
	DLPActionBlock    = "block"
	DLPActionWarn     = "warn"
	DLPActionModerate = "moderate"
	DLPActionAudit    = "audit"
	DLPActionOverride = "override" // Recorded in incidents when a user overrides a warn rule.
)

// Built-in DLP detector identifiers.
const (
	DLPDetectorCreditCard = "credit_card"
	DLPDetectorIBAN       = "iban"
	DLPDetectorTRTCKN     = "tr_tckn"
	DLPDetectorTRVKN      = "tr_vkn"
	DLPDetectorUSSSN      = "us_ssn"
)

const (
	maxDLPRuleKeywords = 100
	maxDLPRuleRegexes  = 20
	maxDLPMinMatches   = 1000
	maxDLPPolicyTipLen = 512
	maxDLPKeywordLen   = 256
)

// DLPDetectors configures which sensitive content detectors a rule runs.
type DLPDetectors struct {
	Builtin             []string `json:"builtin,omitempty" yaml:"builtin,omitempty"`
	Keywords            []string `json:"keywords,omitempty" yaml:"keywords,omitempty"`
	Regexes             []string `json:"regexes,omitempty" yaml:"regexes,omitempty"`
	MinMatches          int      `json:"min_matches,omitempty" yaml:"min_matches,omitempty"`
	ScanAttachments     bool     `json:"scan_attachments,omitempty" yaml:"scan_attachments,omitempty"`
	MinSensitivityLevel *int     `json:"min_sensitivity_level,omitempty" yaml:"min_sensitivity_level,omitempty"`
	SensitivityLabels   []string `json:"sensitivity_labels,omitempty" yaml:"sensitivity_labels,omitempty"`
}

// DLPExceptions excludes trusted senders or recipients from a DLP rule.
type DLPExceptions struct {
	Senders          []string `json:"senders,omitempty" yaml:"senders,omitempty"`
	SenderDomains    []string `json:"sender_domains,omitempty" yaml:"sender_domains,omitempty"`
	Recipients       []string `json:"recipients,omitempty" yaml:"recipients,omitempty"`
	RecipientDomains []string `json:"recipient_domains,omitempty" yaml:"recipient_domains,omitempty"`
}

// DLPRule defines a scoped Data Loss Prevention policy rule.
type DLPRule struct {
	ID                    int64         `json:"id"`
	Name                  string        `json:"name"`
	ScopeType             string        `json:"scope_type"`
	ScopeID               int64         `json:"scope_id"`
	Priority              int           `json:"priority"`
	Enabled               bool          `json:"enabled"`
	Direction             string        `json:"direction"`
	StopProcessing        bool          `json:"stop_processing"`
	Detectors             DLPDetectors  `json:"detectors"`
	Exceptions            DLPExceptions `json:"exceptions"`
	Action                string        `json:"action"`
	RejectReason          string        `json:"reject_reason,omitempty"`
	PolicyTip             string        `json:"policy_tip,omitempty"`
	AllowOverride         bool          `json:"allow_override"`
	NotifyAdmins          bool          `json:"notify_admins"`
	NotifyEmails          []string      `json:"notify_emails,omitempty"`
	Moderators            []string      `json:"moderators,omitempty"`
	ExpireHours           int           `json:"expire_hours,omitempty"`
	ApplySensitivityLabel string        `json:"apply_sensitivity_label,omitempty"`
	RequireEncryption     bool          `json:"require_encryption,omitempty"`
	CreatedAt             int64         `json:"created_at"`
	UpdatedAt             int64         `json:"updated_at"`
}

// DLPIncidentMatch summarizes one detector match group using a masked preview
// so raw sensitive secrets are never written to logs or the database.
type DLPIncidentMatch struct {
	Type          string `json:"type"`
	Source        string `json:"source"`
	MaskedPreview string `json:"masked_preview"`
	Count         int    `json:"count"`
}

// DLPIncident records one DLP enforcement event with masked match metadata.
type DLPIncident struct {
	ID             int64              `json:"id"`
	RuleID         int64              `json:"rule_id"`
	RuleName       string             `json:"rule_name"`
	ScopeType      string             `json:"scope_type"`
	ScopeID        int64              `json:"scope_id"`
	DomainID       int64              `json:"domain_id"`
	OrgID          int64              `json:"org_id"`
	Direction      string             `json:"direction"`
	Action         string             `json:"action"`
	Sender         string             `json:"sender"`
	Recipients     []string           `json:"recipients"`
	Subject        string             `json:"subject"`
	Matches        []DLPIncidentMatch `json:"matches"`
	TotalMatches   int                `json:"total_matches"`
	OverrideReason string             `json:"override_reason,omitempty"`
	CreatedAt      int64              `json:"created_at"`
}

// ValidDLPBuiltins returns the canonical list of built-in DLP detector names.
func ValidDLPBuiltins() []string {
	return []string{
		DLPDetectorCreditCard,
		DLPDetectorIBAN,
		DLPDetectorTRTCKN,
		DLPDetectorTRVKN,
		DLPDetectorUSSSN,
	}
}

// NormalizeDLPRule canonicalizes scope, direction, action, detectors, and addresses.
func NormalizeDLPRule(r DLPRule) DLPRule {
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
		r.Direction = RuleDirOutbound
	}
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	if r.Action == "" {
		r.Action = DLPActionWarn
	}
	r.RejectReason = strings.TrimSpace(r.RejectReason)
	r.PolicyTip = strings.TrimSpace(r.PolicyTip)
	r.Detectors = normalizeDLPDetectors(r.Detectors)
	r.Exceptions = normalizeDLPExceptions(r.Exceptions)
	r.NotifyEmails = normalizeAddrList(r.NotifyEmails)
	r.Moderators = normalizeAddrList(r.Moderators)
	return r
}

func normalizeDLPDetectors(d DLPDetectors) DLPDetectors {
	d.Builtin = normalizeUniqueLowerList(d.Builtin)
	d.Keywords = normalizeUniqueTrimList(d.Keywords)
	d.Regexes = normalizeUniqueTrimList(d.Regexes)
	if d.MinMatches <= 0 {
		d.MinMatches = 1
	}
	return d
}

func normalizeDLPExceptions(e DLPExceptions) DLPExceptions {
	e.Senders = normalizeAddrList(e.Senders)
	e.SenderDomains = normalizeUniqueLowerList(e.SenderDomains)
	e.Recipients = normalizeAddrList(e.Recipients)
	e.RecipientDomains = normalizeUniqueLowerList(e.RecipientDomains)
	return e
}

func normalizeUniqueLowerList(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for i := range in {
		v := strings.ToLower(strings.TrimSpace(in[i]))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func normalizeUniqueTrimList(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for i := range in {
		v := strings.TrimSpace(in[i])
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ValidateDLPRule validates field syntax, detector configuration, actions, and
// control characters before persistence. Raw CR/LF/NUL checks run before trimming.
func ValidateDLPRule(r DLPRule) error {
	if err := validateDLPControlBreaks(r); err != nil {
		return err
	}
	r = NormalizeDLPRule(r)
	if err := validateDLPMetadata(r); err != nil {
		return err
	}
	if err := validateDLPDetectors(r.Detectors); err != nil {
		return err
	}
	if err := validateDLPExceptions(r.Exceptions); err != nil {
		return err
	}
	return validateDLPActionConfig(r)
}

func validateDLPControlBreaks(r DLPRule) error {
	if anyControlBreak(r.Name, r.RejectReason, r.PolicyTip) {
		return errors.New("directory: dlp rule text fields cannot contain CR/LF/NUL")
	}
	groups := [][]string{r.Detectors.Keywords, r.Detectors.Regexes, r.NotifyEmails, r.Moderators}
	for i := range groups {
		if anyControlBreak(groups[i]...) {
			return errors.New("directory: dlp rule list entries cannot contain CR/LF/NUL")
		}
	}
	return nil
}

func anyControlBreak(vals ...string) bool {
	return slices.ContainsFunc(vals, containsControlBreak)
}

func validateDLPMetadata(r DLPRule) error {
	if r.Name == "" || len([]rune(r.Name)) > maxRuleNameLen {
		return fmt.Errorf("directory: dlp rule name must be 1..%d characters", maxRuleNameLen)
	}
	if err := validateRuleScope(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	if r.Priority < -10000 || r.Priority > 10000 {
		return errors.New("directory: dlp rule priority must be between -10000 and 10000")
	}
	switch r.Direction {
	case RuleDirOutbound, RuleDirInternal, RuleDirAny:
		return nil
	default:
		return fmt.Errorf("directory: dlp direction must be outbound, internal, or any (got %q)", r.Direction)
	}
}

func validateDLPDetectors(d DLPDetectors) error {
	if !hasDLPDetectorOrSensitivity(d) {
		return errors.New("directory: dlp rule must configure at least one builtin detector, keyword, regex, or sensitivity label predicate")
	}
	if d.MinSensitivityLevel != nil && (*d.MinSensitivityLevel < 0 || *d.MinSensitivityLevel > 10) {
		return errors.New("directory: dlp min_sensitivity_level must be between 0 and 10")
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
	if d.MinMatches < 1 || d.MinMatches > maxDLPMinMatches {
		return fmt.Errorf("directory: dlp min_matches must be between 1 and %d", maxDLPMinMatches)
	}
	return nil
}

func hasDLPDetectorOrSensitivity(d DLPDetectors) bool {
	return len(d.Builtin) > 0 || len(d.Keywords) > 0 || len(d.Regexes) > 0 ||
		d.MinSensitivityLevel != nil || len(d.SensitivityLabels) > 0
}

func validateDLPBuiltins(builtins []string) error {
	for i := range builtins {
		if !isValidDLPBuiltin(builtins[i]) {
			return fmt.Errorf("directory: unknown dlp builtin detector %q", builtins[i])
		}
	}
	return nil
}

func validateDLPKeywordList(keywords []string) error {
	if len(keywords) > maxDLPRuleKeywords {
		return fmt.Errorf("directory: dlp keywords cannot exceed %d entries", maxDLPRuleKeywords)
	}
	for i := range keywords {
		if len(keywords[i]) > maxDLPKeywordLen {
			return fmt.Errorf("directory: dlp keyword exceeds %d bytes", maxDLPKeywordLen)
		}
	}
	return nil
}

func validateDLPRegexList(regexes []string) error {
	if len(regexes) > maxDLPRuleRegexes {
		return fmt.Errorf("directory: dlp regexes cannot exceed %d entries", maxDLPRuleRegexes)
	}
	for i := range regexes {
		if err := validateRegexField("detectors.regexes", regexes[i]); err != nil {
			return err
		}
	}
	return nil
}

func isValidDLPBuiltin(name string) bool {
	switch name {
	case DLPDetectorCreditCard, DLPDetectorIBAN, DLPDetectorTRTCKN, DLPDetectorTRVKN, DLPDetectorUSSSN:
		return true
	}
	return false
}

func validateDLPExceptions(e DLPExceptions) error {
	groups := []struct {
		label string
		vals  []string
	}{
		{"exceptions.senders", e.Senders},
		{"exceptions.sender_domains", e.SenderDomains},
		{"exceptions.recipients", e.Recipients},
		{"exceptions.recipient_domains", e.RecipientDomains},
	}
	for i := range groups {
		for j := range groups[i].vals {
			if err := ValidateAccessPattern(groups[i].vals[j]); err != nil {
				return fmt.Errorf("directory: invalid pattern in %s: %w", groups[i].label, err)
			}
		}
	}
	return nil
}

func validateDLPActionConfig(r DLPRule) error {
	switch r.Action {
	case DLPActionBlock, DLPActionWarn, DLPActionModerate, DLPActionAudit:
	default:
		return fmt.Errorf("directory: unknown dlp action %q", r.Action)
	}
	if len(r.RejectReason) > maxRuleReasonLen {
		return fmt.Errorf("directory: dlp reject_reason must be <= %d bytes", maxRuleReasonLen)
	}
	if len(r.PolicyTip) > maxDLPPolicyTipLen {
		return fmt.Errorf("directory: dlp policy_tip must be <= %d bytes", maxDLPPolicyTipLen)
	}
	if r.ExpireHours < 0 || r.ExpireHours > maxRuleExpireHour {
		return fmt.Errorf("directory: dlp expire_hours must be between 0 and %d", maxRuleExpireHour)
	}
	if err := validateActionAddresses("notify_emails", r.NotifyEmails); err != nil {
		return err
	}
	return validateActionAddresses("moderators", r.Moderators)
}

// CreateDLPRule validates and inserts a new DLP rule, returning its ID.
func (d *SQLDirectory) CreateDLPRule(r DLPRule) (int64, error) {
	if err := ValidateDLPRule(r); err != nil {
		return 0, err
	}
	r = NormalizeDLPRule(r)
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return 0, err
	}
	detJSON, excJSON, err := marshalDLPPayloads(r)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO dlp_rules
		   (name, scope_type, scope_id, priority, enabled, direction, stop_processing,
		    detectors_json, exceptions_json, action, reject_reason, policy_tip,
		    allow_override, notify_admins, notify_emails, moderators, expire_hours,
		    apply_sensitivity_label, require_encryption, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled),
		r.Direction, boolToInt(r.StopProcessing), detJSON, excJSON, r.Action,
		r.RejectReason, r.PolicyTip, boolToInt(r.AllowOverride), boolToInt(r.NotifyAdmins),
		strings.Join(r.NotifyEmails, moderationSep), strings.Join(r.Moderators, moderationSep),
		r.ExpireHours, strings.ToLower(strings.TrimSpace(r.ApplySensitivityLabel)), boolToInt(r.RequireEncryption), now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateDLPRule validates and updates an existing DLP rule by ID.
func (d *SQLDirectory) UpdateDLPRule(r DLPRule) (bool, error) {
	if r.ID <= 0 {
		return false, errors.New("directory: dlp rule id must be positive")
	}
	if err := ValidateDLPRule(r); err != nil {
		return false, err
	}
	r = NormalizeDLPRule(r)
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return false, err
	}
	detJSON, excJSON, err := marshalDLPPayloads(r)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE dlp_rules
		    SET name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
		        direction = ?, stop_processing = ?, detectors_json = ?, exceptions_json = ?,
		        action = ?, reject_reason = ?, policy_tip = ?, allow_override = ?,
		        notify_admins = ?, notify_emails = ?, moderators = ?, expire_hours = ?,
		        apply_sensitivity_label = ?, require_encryption = ?, updated_at = ?
		  WHERE id = ?`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled),
		r.Direction, boolToInt(r.StopProcessing), detJSON, excJSON, r.Action,
		r.RejectReason, r.PolicyTip, boolToInt(r.AllowOverride), boolToInt(r.NotifyAdmins),
		strings.Join(r.NotifyEmails, moderationSep), strings.Join(r.Moderators, moderationSep),
		r.ExpireHours, strings.ToLower(strings.TrimSpace(r.ApplySensitivityLabel)), boolToInt(r.RequireEncryption), now, r.ID)
	if err != nil {
		return false, err
	}
	return d.confirmDLPRuleUpdated(res, r.ID)
}

func (d *SQLDirectory) confirmDLPRuleUpdated(res sql.Result, id int64) (bool, error) {
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows > 0 {
		return true, nil
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM dlp_rules WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteDLPRule deletes a DLP rule by ID.
func (d *SQLDirectory) DeleteDLPRule(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM dlp_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetDLPRule fetches a single DLP rule by ID.
func (d *SQLDirectory) GetDLPRule(id int64) (DLPRule, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, scope_type, scope_id, priority, enabled, direction, stop_processing,
		        detectors_json, exceptions_json, action, reject_reason, policy_tip,
		        allow_override, notify_admins, notify_emails, moderators, expire_hours,
		        apply_sensitivity_label, require_encryption, created_at, updated_at
		   FROM dlp_rules WHERE id = ?`, id)
	r, err := scanDLPRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DLPRule{}, false, nil
	}
	if err != nil {
		return DLPRule{}, false, err
	}
	return r, true, nil
}

// ListDLPRules returns all DLP rules sorted globally -> org -> domain, priority ASC, id ASC.
func (d *SQLDirectory) ListDLPRules() ([]DLPRule, error) {
	return d.queryDLPRules(`WHERE 1=1`, nil)
}

// ListActiveDLPRules returns enabled DLP rules sorted for evaluation.
func (d *SQLDirectory) ListActiveDLPRules() ([]DLPRule, error) {
	return d.queryDLPRules(`WHERE enabled = 1`, nil)
}

// ListDLPRulesForScopes returns DLP rules visible in the caller's scopes.
func (d *SQLDirectory) ListDLPRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]DLPRule, error) {
	if all {
		return d.ListDLPRules()
	}
	clause, args := buildScopeFilter("scope_type", "scope_id", orgIDs, domainIDs)
	if clause == "" {
		return nil, nil
	}
	return d.queryDLPRules(`WHERE `+clause, args)
}

func (d *SQLDirectory) queryDLPRules(whereClause string, args []any) (out []DLPRule, err error) {
	// #nosec G202 -- whereClause is built internally from static literals; values are parameterized
	q := `SELECT id, name, scope_type, scope_id, priority, enabled, direction, stop_processing,
	             detectors_json, exceptions_json, action, reject_reason, policy_tip,
	             allow_override, notify_admins, notify_emails, moderators, expire_hours,
	             apply_sensitivity_label, require_encryption, created_at, updated_at
	        FROM dlp_rules ` + whereClause +
		` ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'org' THEN 1 ELSE 2 END, priority ASC, id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, scanErr := scanDLPRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortDLPRules(out)
	return out, nil
}

func scanDLPRule(s rowScanner) (DLPRule, error) {
	var r DLPRule
	var enabled, stopProc, allowOverride, notifyAdmins, reqEnc int
	var detRaw, excRaw, notifyRaw, modRaw string
	err := s.Scan(
		&r.ID, &r.Name, &r.ScopeType, &r.ScopeID, &r.Priority,
		&enabled, &r.Direction, &stopProc, &detRaw, &excRaw, &r.Action,
		&r.RejectReason, &r.PolicyTip, &allowOverride, &notifyAdmins,
		&notifyRaw, &modRaw, &r.ExpireHours, &r.ApplySensitivityLabel, &reqEnc, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return DLPRule{}, err
	}
	r.RequireEncryption = reqEnc != 0
	r.Enabled = enabled != 0
	r.StopProcessing = stopProc != 0
	r.AllowOverride = allowOverride != 0
	r.NotifyAdmins = notifyAdmins != 0
	if notifyRaw != "" {
		r.NotifyEmails = strings.Split(notifyRaw, moderationSep)
	}
	if modRaw != "" {
		r.Moderators = strings.Split(modRaw, moderationSep)
	}
	if err := unmarshalDLPRulePayloads(r.ID, detRaw, excRaw, &r); err != nil {
		return DLPRule{}, err
	}
	return r, nil
}

func unmarshalDLPRulePayloads(id int64, detRaw, excRaw string, r *DLPRule) error {
	if detRaw != "" {
		if err := json.Unmarshal([]byte(detRaw), &r.Detectors); err != nil {
			return fmt.Errorf("directory: dlp rule %d detectors: %w", id, err)
		}
	}
	if excRaw != "" {
		if err := json.Unmarshal([]byte(excRaw), &r.Exceptions); err != nil {
			return fmt.Errorf("directory: dlp rule %d exceptions: %w", id, err)
		}
	}
	return nil
}

func marshalDLPPayloads(r DLPRule) (string, string, error) {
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

func sortDLPRules(rules []DLPRule) {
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

// RecordDLPIncident inserts a masked DLP incident record and returns its ID.
func (d *SQLDirectory) RecordDLPIncident(inc DLPIncident) (int64, error) {
	matchesB, err := json.Marshal(inc.Matches)
	if err != nil {
		return 0, err
	}
	createdAt := inc.CreatedAt
	if createdAt <= 0 {
		createdAt = time.Now().Unix()
	}
	res, err := d.db.Exec(
		`INSERT INTO dlp_incidents
		   (rule_id, rule_name, scope_type, scope_id, domain_id, org_id, direction,
		    action, sender, recipients, subject, matches_json, total_matches,
		    override_reason, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.RuleID, capString(inc.RuleName, 128), inc.ScopeType, inc.ScopeID,
		inc.DomainID, inc.OrgID, inc.Direction, capString(inc.Action, 16),
		capString(inc.Sender, 320), strings.Join(inc.Recipients, moderationSep),
		capString(inc.Subject, 255), string(matchesB), inc.TotalMatches,
		capString(inc.OverrideReason, 512), createdAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDLPViolation,
		DomainID:   inc.DomainID,
		Actor:      inc.Sender,
		Subject:    inc.Subject,
		OccurredAt: createdAt,
		Data: map[string]any{
			"incident_id":     id,
			"rule_id":         inc.RuleID,
			"rule_name":       inc.RuleName,
			"direction":       inc.Direction,
			"action":          inc.Action,
			"sender":          inc.Sender,
			"recipient_count": len(inc.Recipients),
			"total_matches":   inc.TotalMatches,
			"matches":         inc.Matches,
		},
	})
	return id, nil
}

// GetDLPIncident fetches one DLP incident record by ID.
func (d *SQLDirectory) GetDLPIncident(id int64) (DLPIncident, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, rule_id, rule_name, scope_type, scope_id, domain_id, org_id,
		        direction, action, sender, recipients, subject, matches_json,
		        total_matches, override_reason, created_at
		   FROM dlp_incidents WHERE id = ?`, id)
	inc, err := scanDLPIncident(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DLPIncident{}, false, nil
	}
	if err != nil {
		return DLPIncident{}, false, err
	}
	return inc, true, nil
}

// ListDLPIncidents returns masked DLP incidents filtered optionally by action
// and caller administrative scopes, newest first.
func (d *SQLDirectory) ListDLPIncidents(action string, all bool, orgIDs, domainIDs []int64, limit int) (out []DLPIncident, err error) {
	if limit <= 0 {
		limit = 200
	}
	where, args := buildDLPIncidentWhere(action, all, orgIDs, domainIDs)
	if where == "NONE" {
		return nil, nil
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	q := `SELECT id, rule_id, rule_name, scope_type, scope_id, domain_id, org_id,
	             direction, action, sender, recipients, subject, matches_json,
	             total_matches, override_reason, created_at
	        FROM dlp_incidents` + where + ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		inc, scanErr := scanDLPIncident(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

func buildDLPIncidentWhere(action string, all bool, orgIDs, domainIDs []int64) (string, []any) {
	var conds []string
	var args []any
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "" {
		conds = append(conds, "action = ?")
		args = append(args, action)
	}
	if !all {
		sc, sArgs := buildModerationScopeFilter(orgIDs, domainIDs)
		if sc == "" {
			return "NONE", nil
		}
		conds = append(conds, sc)
		args = append(args, sArgs...)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// PurgeDLPIncidents deletes DLP incident records older than beforeUnix and
// returns the number of removed rows.
func (d *SQLDirectory) PurgeDLPIncidents(beforeUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM dlp_incidents WHERE created_at < ?`, beforeUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanDLPIncident(s rowScanner) (DLPIncident, error) {
	var inc DLPIncident
	var rcptRaw, matchesRaw string
	err := s.Scan(
		&inc.ID, &inc.RuleID, &inc.RuleName, &inc.ScopeType, &inc.ScopeID,
		&inc.DomainID, &inc.OrgID, &inc.Direction, &inc.Action, &inc.Sender,
		&rcptRaw, &inc.Subject, &matchesRaw, &inc.TotalMatches,
		&inc.OverrideReason, &inc.CreatedAt,
	)
	if err != nil {
		return DLPIncident{}, err
	}
	if rcptRaw != "" {
		inc.Recipients = strings.Split(rcptRaw, moderationSep)
	}
	if matchesRaw != "" && matchesRaw != "null" {
		if err := json.Unmarshal([]byte(matchesRaw), &inc.Matches); err != nil {
			return DLPIncident{}, fmt.Errorf("directory: dlp incident %d matches: %w", inc.ID, err)
		}
	}
	return inc, nil
}
