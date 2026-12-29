package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Transport rule scope tiers. Evaluation always runs global -> org -> domain,
// then priority ASC, id ASC within each tier.
const (
	RuleScopeGlobal = "global"
	RuleScopeOrg    = "org"
	RuleScopeDomain = "domain"
)

// Transport rule traffic directions evaluated per recipient.
const (
	RuleDirAny      = "any"
	RuleDirInbound  = "inbound"
	RuleDirOutbound = "outbound"
	RuleDirInternal = "internal"
)

const (
	maxRuleNameLen       = 128
	maxRuleRegexLen      = 1024
	maxRuleHeaderLen     = 2048
	maxRuleReasonLen     = 255
	maxRuleExpireHour    = 8760 // 365 days
	maxDisclaimerHTMLLen = 32768
	maxDisclaimerTextLen = 16384
)

// Disclaimer placement and unmodifiable-message fallback constants.
const (
	DisclaimerAppend  = "append"
	DisclaimerPrepend = "prepend"

	DisclaimerFallbackIgnore = "ignore"
	DisclaimerFallbackWrap   = "wrap"
	DisclaimerFallbackReject = "reject"
)

// HeaderMatch matches one RFC 5322 header field by substring or RE2 regex.
type HeaderMatch struct {
	Name    string `json:"name" yaml:"name"`
	Pattern string `json:"pattern" yaml:"pattern"`
	Regex   bool   `json:"regex,omitempty" yaml:"regex,omitempty"`
}

// TransportRuleConditions holds the predicates checked against a message and
// one recipient candidate. All populated predicates are AND-combined.
type TransportRuleConditions struct {
	Senders              []string      `json:"senders,omitempty" yaml:"senders,omitempty"`
	SenderDomains        []string      `json:"sender_domains,omitempty" yaml:"sender_domains,omitempty"`
	Recipients           []string      `json:"recipients,omitempty" yaml:"recipients,omitempty"`
	RecipientDomains     []string      `json:"recipient_domains,omitempty" yaml:"recipient_domains,omitempty"`
	SubjectContains      []string      `json:"subject_contains,omitempty" yaml:"subject_contains,omitempty"`
	SubjectRegex         string        `json:"subject_regex,omitempty" yaml:"subject_regex,omitempty"`
	BodyRegex            string        `json:"body_regex,omitempty" yaml:"body_regex,omitempty"`
	Headers              []HeaderMatch `json:"headers,omitempty" yaml:"headers,omitempty"`
	AttachmentExtensions []string      `json:"attachment_extensions,omitempty" yaml:"attachment_extensions,omitempty"`
	AttachmentTypes      []string      `json:"attachment_types,omitempty" yaml:"attachment_types,omitempty"`
	AttachmentNameRegex  string        `json:"attachment_name_regex,omitempty" yaml:"attachment_name_regex,omitempty"`
	MinSizeBytes         int64         `json:"min_size_bytes,omitempty" yaml:"min_size_bytes,omitempty"`
	MaxSizeBytes         int64         `json:"max_size_bytes,omitempty" yaml:"max_size_bytes,omitempty"`
	MinSensitivityLevel  *int          `json:"min_sensitivity_level,omitempty" yaml:"min_sensitivity_level,omitempty"`
	SensitivityLabels    []string      `json:"sensitivity_labels,omitempty" yaml:"sensitivity_labels,omitempty"`
}

// HeaderOp adds a header field to matched messages per RFC 5293.
type HeaderOp struct {
	Name  string `json:"name" yaml:"name"`
	Value string `json:"value" yaml:"value"`
}

// DisclaimerOp defines an HTML/text disclaimer injected into matched messages.
type DisclaimerOp struct {
	Location       string `json:"location,omitempty" yaml:"location,omitempty"`
	HTML           string `json:"html" yaml:"html"`
	Text           string `json:"text,omitempty" yaml:"text,omitempty"`
	FallbackAction string `json:"fallback_action,omitempty" yaml:"fallback_action,omitempty"`
}

// AppliedDisclaimer records a matched rule's disclaimer for deferred enforcement
// (such as moderation approval release) and per-rule deduplication.
type AppliedDisclaimer struct {
	RuleID   int64        `json:"rule_id"`
	RuleName string       `json:"rule_name"`
	Op       DisclaimerOp `json:"op"`
}

// TransportRuleActions defines the enforcement actions applied when a rule matches.
type TransportRuleActions struct {
	Block                 bool          `json:"block,omitempty" yaml:"block,omitempty"`
	RejectReason          string        `json:"reject_reason,omitempty" yaml:"reject_reason,omitempty"`
	Drop                  bool          `json:"drop,omitempty" yaml:"drop,omitempty"`
	RedirectTo            []string      `json:"redirect_to,omitempty" yaml:"redirect_to,omitempty"`
	BccTo                 []string      `json:"bcc_to,omitempty" yaml:"bcc_to,omitempty"`
	AddHeaders            []HeaderOp    `json:"add_headers,omitempty" yaml:"add_headers,omitempty"`
	Disclaimer            *DisclaimerOp `json:"disclaimer,omitempty" yaml:"disclaimer,omitempty"`
	Moderate              bool          `json:"moderate,omitempty" yaml:"moderate,omitempty"`
	Moderators            []string      `json:"moderators,omitempty" yaml:"moderators,omitempty"`
	ExpireHours           *int          `json:"expire_hours,omitempty" yaml:"expire_hours,omitempty"`
	SetMTPriority         *int          `json:"set_mt_priority,omitempty" yaml:"set_mt_priority,omitempty"`
	ApplyIRMTemplate      string        `json:"apply_irm_template,omitempty" yaml:"apply_irm_template,omitempty"`
	ApplySensitivityLabel string        `json:"apply_sensitivity_label,omitempty" yaml:"apply_sensitivity_label,omitempty"`
	RequireEncryption     bool          `json:"require_encryption,omitempty" yaml:"require_encryption,omitempty"`
}

// TransportRule is one persisted mail flow rule.
type TransportRule struct {
	ID             int64                   `json:"id"`
	Name           string                  `json:"name"`
	ScopeType      string                  `json:"scope_type"`
	ScopeID        int64                   `json:"scope_id"`
	Priority       int                     `json:"priority"`
	Enabled        bool                    `json:"enabled"`
	Direction      string                  `json:"direction"`
	StopProcessing bool                    `json:"stop_processing"`
	Conditions     TransportRuleConditions `json:"conditions"`
	Exceptions     TransportRuleConditions `json:"exceptions"`
	Actions        TransportRuleActions    `json:"actions"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
}

// NormalizeTransportRule trims and canonicalizes string fields without dropping data.
func NormalizeTransportRule(r TransportRule) TransportRule {
	r.Name = strings.TrimSpace(r.Name)
	r.ScopeType = strings.ToLower(strings.TrimSpace(r.ScopeType))
	if r.ScopeType == "" {
		r.ScopeType = RuleScopeGlobal
	}
	r.Direction = strings.ToLower(strings.TrimSpace(r.Direction))
	if r.Direction == "" {
		r.Direction = RuleDirAny
	}
	r.Conditions = normalizeConditions(r.Conditions)
	r.Exceptions = normalizeConditions(r.Exceptions)
	r.Actions = normalizeActions(r.Actions)
	return r
}

func normalizeConditions(c TransportRuleConditions) TransportRuleConditions {
	c.Senders = normalizeLowerList(c.Senders)
	c.SenderDomains = normalizeLowerList(c.SenderDomains)
	c.Recipients = normalizeLowerList(c.Recipients)
	c.RecipientDomains = normalizeLowerList(c.RecipientDomains)
	c.SubjectContains = normalizeTrimList(c.SubjectContains)
	c.SubjectRegex = strings.TrimSpace(c.SubjectRegex)
	c.BodyRegex = strings.TrimSpace(c.BodyRegex)
	c.AttachmentExtensions = normalizeExtensions(c.AttachmentExtensions)
	c.AttachmentTypes = normalizeLowerList(c.AttachmentTypes)
	c.AttachmentNameRegex = strings.TrimSpace(c.AttachmentNameRegex)
	headers := make([]HeaderMatch, 0, len(c.Headers))
	for i := range c.Headers {
		h := HeaderMatch{
			Name:    strings.TrimSpace(c.Headers[i].Name),
			Pattern: strings.TrimSpace(c.Headers[i].Pattern),
			Regex:   c.Headers[i].Regex,
		}
		if h.Name != "" || h.Pattern != "" {
			headers = append(headers, h)
		}
	}
	c.Headers = headers
	return c
}

func normalizeActions(a TransportRuleActions) TransportRuleActions {
	a.RejectReason = strings.TrimSpace(a.RejectReason)
	a.ApplyIRMTemplate = strings.TrimSpace(a.ApplyIRMTemplate)
	a.RedirectTo = normalizeAddrList(a.RedirectTo)
	a.BccTo = normalizeAddrList(a.BccTo)
	a.Moderators = normalizeAddrList(a.Moderators)
	ops := make([]HeaderOp, 0, len(a.AddHeaders))
	for i := range a.AddHeaders {
		op := HeaderOp{
			Name:  strings.TrimSpace(a.AddHeaders[i].Name),
			Value: strings.TrimSpace(a.AddHeaders[i].Value),
		}
		if op.Name != "" || op.Value != "" {
			ops = append(ops, op)
		}
	}
	a.AddHeaders = ops
	if a.Disclaimer != nil {
		d := *a.Disclaimer
		d.Location = strings.ToLower(strings.TrimSpace(d.Location))
		if d.Location == "" {
			d.Location = DisclaimerAppend
		}
		d.HTML = strings.TrimSpace(d.HTML)
		d.Text = strings.TrimSpace(d.Text)
		d.FallbackAction = strings.ToLower(strings.TrimSpace(d.FallbackAction))
		if d.FallbackAction == "" {
			d.FallbackAction = DisclaimerFallbackIgnore
		}
		a.Disclaimer = &d
	}
	return a
}

func normalizeLowerList(in []string) []string {
	var out []string
	for i := range in {
		v := strings.ToLower(strings.TrimSpace(in[i]))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func normalizeTrimList(in []string) []string {
	var out []string
	for i := range in {
		v := strings.TrimSpace(in[i])
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func normalizeExtensions(in []string) []string {
	var out []string
	for i := range in {
		v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in[i])), ".")
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func normalizeAddrList(in []string) []string {
	seen := map[string]bool{}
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

// ValidateTransportRule enforces syntactic, RFC 5322 header, RE2 regex, and
// mutually exclusive action invariants on r.
func ValidateTransportRule(r TransportRule) error {
	r = NormalizeTransportRule(r)
	if r.Name == "" || len([]rune(r.Name)) > maxRuleNameLen {
		return fmt.Errorf("directory: rule name must be 1..%d characters", maxRuleNameLen)
	}
	if err := validateRuleScope(r.ScopeType, r.ScopeID); err != nil {
		return err
	}
	if err := validateRuleDirection(r.Direction); err != nil {
		return err
	}
	if err := validateRuleConditions("conditions", r.Conditions); err != nil {
		return err
	}
	if err := validateRuleConditions("exceptions", r.Exceptions); err != nil {
		return err
	}
	return validateRuleActions(r.Actions)
}

func validateRuleScope(scopeType string, scopeID int64) error {
	switch scopeType {
	case RuleScopeGlobal:
		if scopeID != 0 {
			return errors.New("directory: global rule scope_id must be 0")
		}
		return nil
	case RuleScopeOrg, RuleScopeDomain:
		if scopeID <= 0 {
			return fmt.Errorf("directory: %s rule requires positive scope_id", scopeType)
		}
		return nil
	default:
		return fmt.Errorf("directory: unknown rule scope_type %q", scopeType)
	}
}

func validateRuleDirection(dir string) error {
	switch dir {
	case RuleDirAny, RuleDirInbound, RuleDirOutbound, RuleDirInternal:
		return nil
	default:
		return fmt.Errorf("directory: unknown rule direction %q", dir)
	}
}

func validateRuleConditions(label string, c TransportRuleConditions) error {
	if err := validateRegexField(label+".subject_regex", c.SubjectRegex); err != nil {
		return err
	}
	if err := validateRegexField(label+".body_regex", c.BodyRegex); err != nil {
		return err
	}
	if err := validateRegexField(label+".attachment_name_regex", c.AttachmentNameRegex); err != nil {
		return err
	}
	for i := range c.Headers {
		if err := validateHeaderMatch(label, c.Headers[i]); err != nil {
			return err
		}
	}
	if c.MinSensitivityLevel != nil && (*c.MinSensitivityLevel < 0 || *c.MinSensitivityLevel > 10) {
		return fmt.Errorf("directory: %s min_sensitivity_level must be between 0 and 10", label)
	}
	return validateSizeBounds(label, c.MinSizeBytes, c.MaxSizeBytes)
}

func validateHeaderMatch(label string, h HeaderMatch) error {
	if !isValidHeaderFieldName(h.Name) {
		return fmt.Errorf("directory: %s header name %q is not valid RFC 5322 field-name", label, h.Name)
	}
	if containsControlBreak(h.Pattern) {
		return fmt.Errorf("directory: %s header pattern must not contain CR, LF, or NUL", label)
	}
	if h.Regex {
		return validateRegexField(label+".header", h.Pattern)
	}
	return nil
}

func validateSizeBounds(label string, minB, maxB int64) error {
	if minB < 0 || maxB < 0 {
		return fmt.Errorf("directory: %s size bounds must be non-negative", label)
	}
	if minB > 0 && maxB > 0 && minB > maxB {
		return fmt.Errorf("directory: %s min_size_bytes (%d) exceeds max_size_bytes (%d)", label, minB, maxB)
	}
	return nil
}

func validateRegexField(field, pattern string) error {
	if pattern == "" {
		return nil
	}
	if len(pattern) > maxRuleRegexLen {
		return fmt.Errorf("directory: %s exceeds %d bytes", field, maxRuleRegexLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("directory: invalid regex in %s (%v): %w", field, re, err)
	}
	return nil
}

func validateRuleActions(a TransportRuleActions) error {
	if err := validateActionCombinations(a); err != nil {
		return err
	}
	if err := validateRejectAndExpire(a); err != nil {
		return err
	}
	pairs := []struct {
		field string
		addrs []string
	}{
		{"redirect_to", a.RedirectTo},
		{"bcc_to", a.BccTo},
		{"moderators", a.Moderators},
	}
	for i := range pairs {
		if err := validateActionAddresses(pairs[i].field, pairs[i].addrs); err != nil {
			return err
		}
	}
	for i := range a.AddHeaders {
		if err := validateHeaderOp(a.AddHeaders[i]); err != nil {
			return err
		}
	}
	return validateDisclaimerOp(a.Disclaimer)
}

func validateRejectAndExpire(a TransportRuleActions) error {
	if containsControlBreak(a.RejectReason) || len(a.RejectReason) > maxRuleReasonLen {
		return fmt.Errorf("directory: reject_reason must be <= %d bytes without CR/LF/NUL", maxRuleReasonLen)
	}
	if a.ExpireHours != nil && (*a.ExpireHours < 0 || *a.ExpireHours > maxRuleExpireHour) {
		return fmt.Errorf("directory: expire_hours must be between 0 and %d", maxRuleExpireHour)
	}
	return validatePriorityAndIRM(a)
}

func validatePriorityAndIRM(a TransportRuleActions) error {
	if a.SetMTPriority != nil && (*a.SetMTPriority < -9 || *a.SetMTPriority > 9) {
		return fmt.Errorf("directory: set_mt_priority must be between -9 and 9")
	}
	if a.ApplyIRMTemplate != "" && !validIRMUUID(a.ApplyIRMTemplate) {
		return fmt.Errorf("directory: invalid apply_irm_template UUID %q", a.ApplyIRMTemplate)
	}
	return nil
}

func validateActionCombinations(a TransportRuleActions) error {
	terminals := countTerminalActions(a)
	if terminals > 1 {
		return errors.New("directory: block, drop, and moderate actions are mutually exclusive")
	}
	hasDeliveryMod := hasDeliveryActionMod(a)
	if (a.Block || a.Drop) && hasDeliveryMod {
		return errors.New("directory: block or drop cannot be combined with redirect_to, bcc_to, or add_headers")
	}
	if terminals == 0 && !hasDeliveryMod {
		return errors.New("directory: rule must define at least one action")
	}
	return nil
}

func countTerminalActions(a TransportRuleActions) int {
	n := 0
	if a.Block {
		n++
	}
	if a.Drop {
		n++
	}
	if a.Moderate {
		n++
	}
	return n
}

func hasDeliveryActionMod(a TransportRuleActions) bool {
	return len(a.RedirectTo) > 0 || len(a.BccTo) > 0 || len(a.AddHeaders) > 0 || a.Disclaimer != nil || a.SetMTPriority != nil || a.ApplyIRMTemplate != ""
}

func validateDisclaimerOp(d *DisclaimerOp) error {
	if d == nil {
		return nil
	}
	if err := validateDisclaimerMode(d.Location, d.FallbackAction); err != nil {
		return err
	}
	return validateDisclaimerBodies(d.HTML, d.Text)
}

func validateDisclaimerMode(loc, fallback string) error {
	if loc != DisclaimerAppend && loc != DisclaimerPrepend {
		return fmt.Errorf("directory: unknown disclaimer location %q", loc)
	}
	switch fallback {
	case DisclaimerFallbackIgnore, DisclaimerFallbackWrap, DisclaimerFallbackReject:
		return nil
	default:
		return fmt.Errorf("directory: unknown disclaimer fallback_action %q", fallback)
	}
}

func validateDisclaimerBodies(htmlBody, textBody string) error {
	if htmlBody == "" || len(htmlBody) > maxDisclaimerHTMLLen || strings.ContainsRune(htmlBody, '\x00') {
		return fmt.Errorf("directory: disclaimer html must be 1..%d bytes without NUL", maxDisclaimerHTMLLen)
	}
	if hasUnsafeDisclaimerHTML(htmlBody) {
		return errors.New("directory: disclaimer html must not contain active script or embedded tags")
	}
	if len(textBody) > maxDisclaimerTextLen || strings.ContainsRune(textBody, '\x00') {
		return fmt.Errorf("directory: disclaimer text must be <= %d bytes without NUL", maxDisclaimerTextLen)
	}
	return nil
}

func hasUnsafeDisclaimerHTML(s string) bool {
	low := strings.ToLower(s)
	blocked := []string{"<script", "<iframe", "<object", "<embed", "javascript:"}
	for i := range blocked {
		if strings.Contains(low, blocked[i]) {
			return true
		}
	}
	return false
}

func validateActionAddresses(field string, addrs []string) error {
	for i := range addrs {
		if err := ValidateAddress(addrs[i]); err != nil {
			return fmt.Errorf("directory: invalid address %q in %s: %w", addrs[i], field, err)
		}
	}
	return nil
}

func validateHeaderOp(op HeaderOp) error {
	if !isValidHeaderFieldName(op.Name) {
		return fmt.Errorf("directory: header name %q is not valid RFC 5322 field-name", op.Name)
	}
	if isProtectedHeaderName(op.Name) {
		return fmt.Errorf("directory: modifying protected header %q is forbidden", op.Name)
	}
	if containsControlBreak(op.Value) || len(op.Value) > maxRuleHeaderLen {
		return fmt.Errorf("directory: header %q value must be <= %d bytes without CR/LF/NUL", op.Name, maxRuleHeaderLen)
	}
	return nil
}

// isValidHeaderFieldName checks RFC 5322 section 2.2 / 3.6.8: field-name = 1*ftext
// where ftext is printable US-ASCII characters (%d33-57 / %d59-126, excluding ':').
func isValidHeaderFieldName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := range len(name) {
		b := name[i]
		if b < 33 || b > 126 || b == ':' {
			return false
		}
	}
	return true
}

func containsControlBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// isProtectedHeaderName rejects transport/authentication/MIME trace headers whose
// mutation violates RFC 5321 §3.7.2, RFC 5293 §6, or DKIM/ARC/MIME integrity.
func isProtectedHeaderName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(low, "arc-") || strings.HasPrefix(low, "x-hermex-transport-") {
		return true
	}
	switch low {
	case "received", "return-path", "auto-submitted", "dkim-signature",
		"authentication-results", "from", "sender", "date", "message-id",
		"mime-version", "content-type", "content-transfer-encoding":
		return true
	}
	return false
}

// CreateTransportRule validates and inserts a new transport rule, returning its ID.
func (d *SQLDirectory) CreateTransportRule(r TransportRule) (int64, error) {
	r = NormalizeTransportRule(r)
	if err := ValidateTransportRule(r); err != nil {
		return 0, err
	}
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return 0, err
	}
	condJSON, excJSON, actJSON, err := marshalRulePayloads(r)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO transport_rules
		   (name, scope_type, scope_id, priority, enabled, direction, stop_processing,
		    conditions_json, exceptions_json, actions_json, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled), r.Direction,
		boolToInt(r.StopProcessing), condJSON, excJSON, actJSON, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateTransportRule validates and updates an existing transport rule.
func (d *SQLDirectory) UpdateTransportRule(r TransportRule) (bool, error) {
	if r.ID <= 0 {
		return false, errors.New("directory: rule id must be positive")
	}
	r = NormalizeTransportRule(r)
	if err := ValidateTransportRule(r); err != nil {
		return false, err
	}
	if err := d.ensureRuleScopeExists(r.ScopeType, r.ScopeID); err != nil {
		return false, err
	}
	condJSON, excJSON, actJSON, err := marshalRulePayloads(r)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE transport_rules
		    SET name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
		        direction = ?, stop_processing = ?, conditions_json = ?,
		        exceptions_json = ?, actions_json = ?, updated_at = ?
		  WHERE id = ?`,
		r.Name, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled), r.Direction,
		boolToInt(r.StopProcessing), condJSON, excJSON, actJSON, now, r.ID)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows > 0 {
		return true, nil
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM transport_rules WHERE id = ?`, r.ID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteTransportRule removes a rule by ID, returning true when a row was deleted.
func (d *SQLDirectory) DeleteTransportRule(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM transport_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetTransportRule fetches one rule by ID.
func (d *SQLDirectory) GetTransportRule(id int64) (TransportRule, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, scope_type, scope_id, priority, enabled, direction, stop_processing,
		        conditions_json, exceptions_json, actions_json, created_at, updated_at
		   FROM transport_rules WHERE id = ?`, id)
	r, err := scanTransportRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TransportRule{}, false, nil
	}
	if err != nil {
		return TransportRule{}, false, err
	}
	return r, true, nil
}

// ListTransportRules returns every configured transport rule ordered globally
// -> org -> domain, priority ASC, id ASC.
func (d *SQLDirectory) ListTransportRules() ([]TransportRule, error) {
	return d.queryTransportRules(`WHERE 1=1`, nil)
}

// ListActiveTransportRules returns enabled transport rules ordered globally ->
// org -> domain, priority ASC, id ASC for evaluation by delivery paths.
func (d *SQLDirectory) ListActiveTransportRules() ([]TransportRule, error) {
	return d.queryTransportRules(`WHERE enabled = 1`, nil)
}

// ListTransportRulesForScopes returns rules visible to the given admin scopes.
// With all=true every rule is returned; otherwise only rules matching orgIDs or domainIDs.
func (d *SQLDirectory) ListTransportRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]TransportRule, error) {
	if all {
		return d.ListTransportRules()
	}
	clause, args := buildScopeFilter("scope_type", "scope_id", orgIDs, domainIDs)
	if clause == "" {
		return nil, nil
	}
	return d.queryTransportRules(`WHERE `+clause, args)
}

// DomainScope resolves a hosted domain name to its domain_id and org_id.
func (d *SQLDirectory) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return 0, 0, false, nil
	}
	err = d.db.QueryRow(`SELECT id, org_id FROM domains WHERE domainname = ?`, dom).Scan(&domainID, &orgID)
	if err == nil {
		return domainID, orgID, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, err
	}
	err = d.db.QueryRow(
		`SELECT d.id, d.org_id
		   FROM domain_aliases da
		   JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.alias_domain = ? AND da.status = 0 AND d.domain_status = 0`, dom).Scan(&domainID, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	return domainID, orgID, true, nil
}

// OrgDomainIDs returns the domain IDs attached to orgID.
func (d *SQLDirectory) OrgDomainIDs(orgID int64) (out []int64, err error) {
	if orgID <= 0 {
		return nil, nil
	}
	rows, err := d.db.Query(`SELECT id FROM domains WHERE org_id = ? ORDER BY id`, orgID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) ensureRuleScopeExists(scopeType string, scopeID int64) error {
	var table, label string
	switch scopeType {
	case RuleScopeGlobal:
		return nil
	case RuleScopeOrg:
		table, label = "orgs", "organization"
	case RuleScopeDomain:
		table, label = "domains", "domain"
	default:
		return fmt.Errorf("directory: unknown scope_type %q", scopeType)
	}
	var one int
	// #nosec G201 G202 -- table is selected from an explicit two-entry switch above
	err := d.db.QueryRow("SELECT 1 FROM "+table+" WHERE id = ?", scopeID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: %s %d not found", label, scopeID)
	}
	return err
}

func marshalRulePayloads(r TransportRule) (condJSON, excJSON, actJSON string, err error) {
	cb, err := json.Marshal(r.Conditions)
	if err != nil {
		return "", "", "", err
	}
	eb, err := json.Marshal(r.Exceptions)
	if err != nil {
		return "", "", "", err
	}
	ab, err := json.Marshal(r.Actions)
	if err != nil {
		return "", "", "", err
	}
	return string(cb), string(eb), string(ab), nil
}

func (d *SQLDirectory) queryTransportRules(whereClause string, args []any) (out []TransportRule, err error) {
	// #nosec G202 -- whereClause is built internally from static literals; values are parameterized
	q := `SELECT id, name, scope_type, scope_id, priority, enabled, direction, stop_processing,
	             conditions_json, exceptions_json, actions_json, created_at, updated_at
	        FROM transport_rules ` + whereClause +
		` ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'org' THEN 1 ELSE 2 END, priority ASC, id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, scanErr := scanTransportRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortTransportRules(out)
	return out, nil
}

func scanTransportRule(s rowScanner) (TransportRule, error) {
	var r TransportRule
	var enabled, stopProc int
	var condRaw, excRaw, actRaw string
	err := s.Scan(
		&r.ID, &r.Name, &r.ScopeType, &r.ScopeID, &r.Priority,
		&enabled, &r.Direction, &stopProc,
		&condRaw, &excRaw, &actRaw, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return TransportRule{}, err
	}
	r.Enabled = enabled != 0
	r.StopProcessing = stopProc != 0
	if condRaw != "" {
		if err := json.Unmarshal([]byte(condRaw), &r.Conditions); err != nil {
			return TransportRule{}, fmt.Errorf("directory: rule %d conditions: %w", r.ID, err)
		}
	}
	if excRaw != "" {
		if err := json.Unmarshal([]byte(excRaw), &r.Exceptions); err != nil {
			return TransportRule{}, fmt.Errorf("directory: rule %d exceptions: %w", r.ID, err)
		}
	}
	if actRaw != "" {
		if err := json.Unmarshal([]byte(actRaw), &r.Actions); err != nil {
			return TransportRule{}, fmt.Errorf("directory: rule %d actions: %w", r.ID, err)
		}
	}
	return r, nil
}

func scopeRank(scopeType string) int {
	switch scopeType {
	case RuleScopeGlobal:
		return 0
	case RuleScopeOrg:
		return 1
	case RuleScopeDomain:
		return 2
	default:
		return 3
	}
}

func sortTransportRules(rules []TransportRule) {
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

func buildScopeFilter(typeCol, idCol string, orgIDs, domainIDs []int64) (string, []any) {
	var parts []string
	var args []any
	if len(orgIDs) > 0 {
		ph, pArgs := intPlaceholders(orgIDs)
		parts = append(parts, "("+typeCol+" = 'org' AND "+idCol+" IN ("+ph+"))")
		args = append(args, pArgs...)
	}
	if len(domainIDs) > 0 {
		ph, pArgs := intPlaceholders(domainIDs)
		parts = append(parts, "("+typeCol+" = 'domain' AND "+idCol+" IN ("+ph+"))")
		args = append(args, pArgs...)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

func intPlaceholders(ids []int64) (string, []any) {
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		ph[i] = "?"
		args[i] = ids[i]
	}
	return strings.Join(ph, ","), args
}
