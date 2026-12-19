package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Anti-BEC scopes, actions, and validation bounds.
const (
	AntiBECScopeGlobal = "global"
	AntiBECScopeOrg    = "org"
	AntiBECScopeDomain = "domain"

	AntiBECActionTag        = "tag"
	AntiBECActionJunk       = "junk"
	AntiBECActionQuarantine = "quarantine"
	AntiBECActionReject     = "reject"

	MaxAntiBECAllowlistEntries  = 200
	MaxAntiBECSubjectPrefixLen  = 64
	MaxAntiBECProtectedDomains  = 200
	MinAntiBECLookalikeDistance = 1
	MaxAntiBECLookalikeDistance = 2
	defaultAntiBECEventsLimit   = 100
	maxAntiBECEventsLimit       = 500
)

// ErrInvalidAntiBECPolicy reports an invalid Anti-BEC policy or VIP payload.
var ErrInvalidAntiBECPolicy = errors.New("directory: invalid anti-bec policy")

// AntiBECPolicy configures external sender tagging/banners and Anti-BEC protection
// for global, organization, or domain scope.
type AntiBECPolicy struct {
	ID                    int64    `json:"id"`
	ScopeType             string   `json:"scope_type"`
	ScopeID               int64    `json:"scope_id"`
	ExternalTagEnabled    bool     `json:"external_tag_enabled"`
	ExternalBannerEnabled bool     `json:"external_banner_enabled"`
	ExternalBannerHTML    string   `json:"external_banner_html"`
	ExternalBannerText    string   `json:"external_banner_text"`
	ExternalSubjectPrefix string   `json:"external_subject_prefix"`
	Allowlist             []string `json:"allowlist"`
	BECEnabled            bool     `json:"bec_enabled"`
	AutoProtectDirectory  bool     `json:"auto_protect_directory"`
	ProtectOwnDomains     bool     `json:"protect_own_domains"`
	ProtectedDomains      []string `json:"protected_domains"`
	LookalikeMaxDistance  int      `json:"lookalike_max_distance"`
	VIPAction             string   `json:"vip_action"`
	LookalikeAction       string   `json:"lookalike_action"`
	UpdatedAt             int64    `json:"updated_at"`
}

// AntiBECVIP protects one executive or critical contact display name.
type AntiBECVIP struct {
	ID          int64    `json:"id"`
	ScopeType   string   `json:"scope_type"`
	ScopeID     int64    `json:"scope_id"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email"`
	Aliases     []string `json:"aliases"`
	CreatedBy   string   `json:"created_by"`
	CreatedAt   int64    `json:"created_at"`
}

// AntiBECEvent records one Anti-BEC detection decision.
type AntiBECEvent struct {
	ID            int64  `json:"id"`
	DomainID      int64  `json:"domain_id"`
	Recipient     string `json:"recipient"`
	SenderEmail   string `json:"sender_email"`
	SenderName    string `json:"sender_name"`
	Subject       string `json:"subject"`
	MessageID     string `json:"message_id"`
	MatchType     string `json:"match_type"`
	MatchedTarget string `json:"matched_target"`
	Reason        string `json:"reason"`
	ActionTaken   string `json:"action_taken"`
	QuarantineID  int64  `json:"quarantine_id,omitempty"`
	OccurredAt    int64  `json:"occurred_at"`
}

// AntiBECEventFilter scopes Anti-BEC event queries (fail-closed).
type AntiBECEventFilter struct {
	AllScopes bool
	DomainIDs []int64
	MatchType string
	Action    string
	Limit     int
	Offset    int
}

// DefaultAntiBECPolicy returns the baseline global Anti-BEC policy.
func DefaultAntiBECPolicy() AntiBECPolicy {
	return AntiBECPolicy{
		ScopeType:            AntiBECScopeGlobal,
		ScopeID:              0,
		ExternalTagEnabled:   true,
		BECEnabled:           true,
		AutoProtectDirectory: true,
		ProtectOwnDomains:    true,
		Allowlist:            []string{},
		ProtectedDomains:     []string{},
		LookalikeMaxDistance: MinAntiBECLookalikeDistance,
		VIPAction:            AntiBECActionTag,
		LookalikeAction:      AntiBECActionTag,
	}
}

// ValidAntiBECScope reports whether scopeType and scopeID form a valid scope pair.
func ValidAntiBECScope(scopeType string, scopeID int64) bool {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case AntiBECScopeGlobal:
		return scopeID == 0
	case AntiBECScopeOrg, AntiBECScopeDomain:
		return scopeID > 0
	default:
		return false
	}
}

// ValidAntiBECAction reports whether action is a supported Anti-BEC action.
func ValidAntiBECAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case AntiBECActionTag, AntiBECActionJunk, AntiBECActionQuarantine, AntiBECActionReject:
		return true
	default:
		return false
	}
}

// NormalizeAndValidateAntiBECPolicy normalizes fields and validates operator constraints.
func NormalizeAndValidateAntiBECPolicy(p AntiBECPolicy) (AntiBECPolicy, error) {
	p.ScopeType = strings.ToLower(strings.TrimSpace(p.ScopeType))
	if !ValidAntiBECScope(p.ScopeType, p.ScopeID) {
		return p, fmt.Errorf("%w: invalid scope %q/%d", ErrInvalidAntiBECPolicy, p.ScopeType, p.ScopeID)
	}
	p.VIPAction = strings.ToLower(strings.TrimSpace(p.VIPAction))
	p.LookalikeAction = strings.ToLower(strings.TrimSpace(p.LookalikeAction))
	if !ValidAntiBECAction(p.VIPAction) || !ValidAntiBECAction(p.LookalikeAction) {
		return p, fmt.Errorf("%w: actions must be tag, junk, quarantine, or reject", ErrInvalidAntiBECPolicy)
	}
	if p.LookalikeMaxDistance < MinAntiBECLookalikeDistance || p.LookalikeMaxDistance > MaxAntiBECLookalikeDistance {
		return p, fmt.Errorf("%w: lookalike_max_distance must be %d or %d", ErrInvalidAntiBECPolicy, MinAntiBECLookalikeDistance, MaxAntiBECLookalikeDistance)
	}
	if err := validateAntiBECPrefix(p.ExternalSubjectPrefix); err != nil {
		return p, err
	}
	p.ExternalSubjectPrefix = strings.TrimSpace(p.ExternalSubjectPrefix)
	allow, err := normalizeAntiBECAllowlist(p.Allowlist)
	if err != nil {
		return p, err
	}
	p.Allowlist = allow
	doms, err := normalizeAntiBECDomains(p.ProtectedDomains)
	if err != nil {
		return p, err
	}
	p.ProtectedDomains = doms
	return p, nil
}

func validateAntiBECPrefix(prefix string) error {
	if strings.ContainsAny(prefix, "\r\n") {
		return fmt.Errorf("%w: subject prefix must not contain CR/LF", ErrInvalidAntiBECPolicy)
	}
	if len(strings.TrimSpace(prefix)) > MaxAntiBECSubjectPrefixLen {
		return fmt.Errorf("%w: subject prefix exceeds %d bytes", ErrInvalidAntiBECPolicy, MaxAntiBECSubjectPrefixLen)
	}
	return nil
}

func normalizeAntiBECAllowlist(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for i := range entries {
		v := strings.ToLower(strings.TrimSpace(entries[i]))
		if v == "" {
			continue
		}
		if !validAllowlistEntry(v) {
			return nil, fmt.Errorf("%w: invalid allowlist entry %q", ErrInvalidAntiBECPolicy, v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > MaxAntiBECAllowlistEntries {
		return nil, fmt.Errorf("%w: allowlist exceeds %d entries", ErrInvalidAntiBECPolicy, MaxAntiBECAllowlistEntries)
	}
	return out, nil
}

func validAllowlistEntry(v string) bool {
	if strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	if after, ok := strings.CutPrefix(v, "*."); ok {
		return after != "" && strings.Contains(after, ".") && !strings.Contains(after, "@")
	}
	if strings.Contains(v, "@") {
		local, dom, ok := strings.Cut(v, "@")
		return ok && local != "" && dom != "" && strings.Contains(dom, ".") && !strings.Contains(dom, "@")
	}
	return strings.Contains(v, ".")
}

func normalizeAntiBECDomains(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for i := range entries {
		v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entries[i])), ".")
		if v == "" {
			continue
		}
		if strings.ContainsAny(v, " \t\r\n/@") || !strings.Contains(v, ".") {
			return nil, fmt.Errorf("%w: invalid protected domain %q", ErrInvalidAntiBECPolicy, v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > MaxAntiBECProtectedDomains {
		return nil, fmt.Errorf("%w: protected_domains exceeds %d entries", ErrInvalidAntiBECPolicy, MaxAntiBECProtectedDomains)
	}
	return out, nil
}

// GetAntiBECPolicy fetches the exact policy stored for (scopeType, scopeID).
func (d *SQLDirectory) GetAntiBECPolicy(scopeType string, scopeID int64) (AntiBECPolicy, bool, error) {
	var p AntiBECPolicy
	var extTag, extBanner, becEn, autoDir, ownDom int
	var allowRaw, domsRaw string
	err := d.db.QueryRow(`SELECT id, scope_type, scope_id, external_tag_enabled, external_banner_enabled,
		external_banner_html, external_banner_text, external_subject_prefix, allowlist_json,
		bec_enabled, auto_protect_directory, protect_own_domains, protected_domains_json,
		lookalike_max_distance, vip_action, lookalike_action, updated_at
		FROM antibec_policies WHERE scope_type = ? AND scope_id = ?`,
		strings.ToLower(strings.TrimSpace(scopeType)), scopeID,
	).Scan(
		&p.ID, &p.ScopeType, &p.ScopeID, &extTag, &extBanner,
		&p.ExternalBannerHTML, &p.ExternalBannerText, &p.ExternalSubjectPrefix, &allowRaw,
		&becEn, &autoDir, &ownDom, &domsRaw,
		&p.LookalikeMaxDistance, &p.VIPAction, &p.LookalikeAction, &p.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AntiBECPolicy{}, false, nil
	}
	if err != nil {
		return AntiBECPolicy{}, false, err
	}
	p.ExternalTagEnabled = extTag != 0
	p.ExternalBannerEnabled = extBanner != 0
	p.BECEnabled = becEn != 0
	p.AutoProtectDirectory = autoDir != 0
	p.ProtectOwnDomains = ownDom != 0
	p.Allowlist = decodeStringList(allowRaw)
	p.ProtectedDomains = decodeStringList(domsRaw)
	return p, true, nil
}

// EffectiveAntiBECPolicy resolves domain -> org -> global -> built-in default.
func (d *SQLDirectory) EffectiveAntiBECPolicy(domainID, orgID int64) (AntiBECPolicy, error) {
	if domainID > 0 {
		if p, found, err := d.GetAntiBECPolicy(AntiBECScopeDomain, domainID); err != nil {
			return AntiBECPolicy{}, err
		} else if found {
			return p, nil
		}
	}
	if orgID > 0 {
		if p, found, err := d.GetAntiBECPolicy(AntiBECScopeOrg, orgID); err != nil {
			return AntiBECPolicy{}, err
		} else if found {
			return p, nil
		}
	}
	p, found, err := d.GetAntiBECPolicy(AntiBECScopeGlobal, 0)
	if err != nil {
		return AntiBECPolicy{}, err
	}
	if found {
		return p, nil
	}
	return DefaultAntiBECPolicy(), nil
}

// SetAntiBECPolicy validates and upserts one scoped Anti-BEC policy.
func (d *SQLDirectory) SetAntiBECPolicy(in AntiBECPolicy) (AntiBECPolicy, error) {
	p, err := NormalizeAndValidateAntiBECPolicy(in)
	if err != nil {
		return AntiBECPolicy{}, err
	}
	allowJSON := encodeStringList(p.Allowlist)
	domsJSON := encodeStringList(p.ProtectedDomains)
	now := time.Now().Unix()
	res, err := d.db.Exec(`INSERT INTO antibec_policies (
		scope_type, scope_id, external_tag_enabled, external_banner_enabled,
		external_banner_html, external_banner_text, external_subject_prefix, allowlist_json,
		bec_enabled, auto_protect_directory, protect_own_domains, protected_domains_json,
		lookalike_max_distance, vip_action, lookalike_action, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON DUPLICATE KEY UPDATE
		external_tag_enabled = VALUES(external_tag_enabled),
		external_banner_enabled = VALUES(external_banner_enabled),
		external_banner_html = VALUES(external_banner_html),
		external_banner_text = VALUES(external_banner_text),
		external_subject_prefix = VALUES(external_subject_prefix),
		allowlist_json = VALUES(allowlist_json),
		bec_enabled = VALUES(bec_enabled),
		auto_protect_directory = VALUES(auto_protect_directory),
		protect_own_domains = VALUES(protect_own_domains),
		protected_domains_json = VALUES(protected_domains_json),
		lookalike_max_distance = VALUES(lookalike_max_distance),
		vip_action = VALUES(vip_action),
		lookalike_action = VALUES(lookalike_action),
		updated_at = VALUES(updated_at)`,
		p.ScopeType, p.ScopeID, boolToInt(p.ExternalTagEnabled), boolToInt(p.ExternalBannerEnabled),
		p.ExternalBannerHTML, p.ExternalBannerText, p.ExternalSubjectPrefix, allowJSON,
		boolToInt(p.BECEnabled), boolToInt(p.AutoProtectDirectory), boolToInt(p.ProtectOwnDomains), domsJSON,
		p.LookalikeMaxDistance, p.VIPAction, p.LookalikeAction, now,
	)
	if err != nil {
		return AntiBECPolicy{}, err
	}
	if cErr := checkExecResult(res); cErr != nil {
		return AntiBECPolicy{}, cErr
	}
	saved, found, gErr := d.GetAntiBECPolicy(p.ScopeType, p.ScopeID)
	if gErr != nil {
		return AntiBECPolicy{}, gErr
	}
	if !found {
		return AntiBECPolicy{}, sql.ErrNoRows
	}
	return saved, nil
}

// DeleteAntiBECPolicy removes a domain or organization policy override. Global cannot be deleted.
func (d *SQLDirectory) DeleteAntiBECPolicy(scopeType string, scopeID int64) (bool, error) {
	st := strings.ToLower(strings.TrimSpace(scopeType))
	if st == AntiBECScopeGlobal {
		return false, fmt.Errorf("%w: global policy cannot be deleted", ErrInvalidAntiBECPolicy)
	}
	if !ValidAntiBECScope(st, scopeID) {
		return false, fmt.Errorf("%w: invalid scope %q/%d", ErrInvalidAntiBECPolicy, scopeType, scopeID)
	}
	res, err := d.db.Exec(`DELETE FROM antibec_policies WHERE scope_type = ? AND scope_id = ?`, st, scopeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListAntiBECPolicies returns stored Anti-BEC policies ordered by scope.
func (d *SQLDirectory) ListAntiBECPolicies() (out []AntiBECPolicy, err error) {
	rows, err := d.db.Query(`SELECT id, scope_type, scope_id, external_tag_enabled, external_banner_enabled,
		external_banner_html, external_banner_text, external_subject_prefix, allowlist_json,
		bec_enabled, auto_protect_directory, protect_own_domains, protected_domains_json,
		lookalike_max_distance, vip_action, lookalike_action, updated_at
		FROM antibec_policies ORDER BY FIELD(scope_type, 'global', 'org', 'domain'), scope_id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := scanAntiBECPolicyRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanAntiBECPolicyRow(rows *sql.Rows) (AntiBECPolicy, error) {
	var p AntiBECPolicy
	var extTag, extBanner, becEn, autoDir, ownDom int
	var allowRaw, domsRaw string
	err := rows.Scan(
		&p.ID, &p.ScopeType, &p.ScopeID, &extTag, &extBanner,
		&p.ExternalBannerHTML, &p.ExternalBannerText, &p.ExternalSubjectPrefix, &allowRaw,
		&becEn, &autoDir, &ownDom, &domsRaw,
		&p.LookalikeMaxDistance, &p.VIPAction, &p.LookalikeAction, &p.UpdatedAt,
	)
	if err != nil {
		return AntiBECPolicy{}, err
	}
	p.ExternalTagEnabled = extTag != 0
	p.ExternalBannerEnabled = extBanner != 0
	p.BECEnabled = becEn != 0
	p.AutoProtectDirectory = autoDir != 0
	p.ProtectOwnDomains = ownDom != 0
	p.Allowlist = decodeStringList(allowRaw)
	p.ProtectedDomains = decodeStringList(domsRaw)
	return p, nil
}

// CreateAntiBECVIP adds a protected executive/VIP display name record.
func (d *SQLDirectory) CreateAntiBECVIP(in AntiBECVIP) (int64, error) {
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if !ValidAntiBECScope(in.ScopeType, in.ScopeID) {
		return 0, fmt.Errorf("%w: invalid VIP scope %q/%d", ErrInvalidAntiBECPolicy, in.ScopeType, in.ScopeID)
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DisplayName == "" {
		return 0, fmt.Errorf("%w: display_name is required", ErrInvalidAntiBECPolicy)
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Aliases = normalizeSimpleList(in.Aliases, true)
	if in.CreatedAt <= 0 {
		in.CreatedAt = time.Now().Unix()
	}
	res, err := d.db.Exec(`INSERT INTO antibec_vips (scope_type, scope_id, display_name, email, aliases_json, created_by, created_at)
		VALUES (?,?,?,?,?,?,?)`,
		in.ScopeType, in.ScopeID, capString(in.DisplayName, 255), capString(in.Email, 320),
		encodeStringList(in.Aliases), capString(in.CreatedBy, 320), in.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetAntiBECVIP fetches one VIP record by ID.
func (d *SQLDirectory) GetAntiBECVIP(id int64) (AntiBECVIP, bool, error) {
	var v AntiBECVIP
	var aliasesRaw string
	err := d.db.QueryRow(`SELECT id, scope_type, scope_id, display_name, email, aliases_json, created_by, created_at
		FROM antibec_vips WHERE id = ?`, id,
	).Scan(&v.ID, &v.ScopeType, &v.ScopeID, &v.DisplayName, &v.Email, &aliasesRaw, &v.CreatedBy, &v.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AntiBECVIP{}, false, nil
	}
	if err != nil {
		return AntiBECVIP{}, false, err
	}
	v.Aliases = decodeStringList(aliasesRaw)
	return v, true, nil
}

// DeleteAntiBECVIP removes one VIP record by ID.
func (d *SQLDirectory) DeleteAntiBECVIP(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM antibec_vips WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListAntiBECVIPs lists VIP entries filtered by scope when scopeType is non-empty.
func (d *SQLDirectory) ListAntiBECVIPs(scopeType string, scopeID int64) (out []AntiBECVIP, err error) {
	st := strings.ToLower(strings.TrimSpace(scopeType))
	var rows *sql.Rows
	if st == "" {
		rows, err = d.db.Query(`SELECT id, scope_type, scope_id, display_name, email, aliases_json, created_by, created_at
			FROM antibec_vips ORDER BY id DESC`)
	} else {
		rows, err = d.db.Query(`SELECT id, scope_type, scope_id, display_name, email, aliases_json, created_by, created_at
			FROM antibec_vips WHERE scope_type = ? AND scope_id = ? ORDER BY id DESC`, st, scopeID)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanAntiBECVIPRows(rows)
}

// EffectiveAntiBECVIPs returns the union of global, org, and domain VIPs for a recipient domain.
func (d *SQLDirectory) EffectiveAntiBECVIPs(domainID, orgID int64) (out []AntiBECVIP, err error) {
	rows, err := d.db.Query(`SELECT id, scope_type, scope_id, display_name, email, aliases_json, created_by, created_at
		FROM antibec_vips
		WHERE (scope_type = 'global' AND scope_id = 0)
		   OR (scope_type = 'org' AND scope_id = ?)
		   OR (scope_type = 'domain' AND scope_id = ?)
		ORDER BY id ASC`, orgID, domainID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanAntiBECVIPRows(rows)
}

// ListAntiBECDirectoryVIPs returns active directory users' display names in the
// given domain (and organization when orgID > 0) for automatic spoofing detection.
func (d *SQLDirectory) ListAntiBECDirectoryVIPs(domainID, orgID int64) (out []AntiBECVIP, err error) {
	rows, err := d.db.Query(`SELECT u.username, dn.propval_str
		FROM users u
		JOIN domains d ON u.domain_id = d.id
		JOIN user_properties dn ON dn.user_id = u.id AND dn.proptag = ? AND dn.order_id = 1
		WHERE d.domain_status = 0
		  AND u.display_type = ?
		  AND (u.address_status & ?) IN (?, ?)
		  AND (u.address_status & ?) = 0
		  AND (d.id = ? OR (? > 0 AND d.org_id = ?))
		  AND dn.propval_str <> ''`,
		prDisplayName, dtMailuser, afUserMask, afUserNormal, afUserSharedMbox, afDomainMask,
		domainID, orgID, orgID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var username, displayName string
		if scanErr := rows.Scan(&username, &displayName); scanErr != nil {
			return nil, scanErr
		}
		displayName = strings.TrimSpace(displayName)
		if displayName == "" {
			continue
		}
		out = append(out, AntiBECVIP{
			ScopeType:   AntiBECScopeDomain,
			ScopeID:     domainID,
			DisplayName: displayName,
			Email:       strings.ToLower(strings.TrimSpace(username)),
		})
	}
	return out, rows.Err()
}

func scanAntiBECVIPRows(rows *sql.Rows) ([]AntiBECVIP, error) {
	var out []AntiBECVIP
	for rows.Next() {
		var v AntiBECVIP
		var aliasesRaw string
		if err := rows.Scan(&v.ID, &v.ScopeType, &v.ScopeID, &v.DisplayName, &v.Email, &aliasesRaw, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		v.Aliases = decodeStringList(aliasesRaw)
		out = append(out, v)
	}
	return out, rows.Err()
}

// RecordAntiBECEvent persists one Anti-BEC detection event.
func (d *SQLDirectory) RecordAntiBECEvent(ev AntiBECEvent) (int64, error) {
	if ev.OccurredAt <= 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	res, err := d.db.Exec(`INSERT INTO antibec_events (
		domain_id, recipient, sender_email, sender_name, subject, message_id,
		match_type, matched_target, reason, action_taken, quarantine_id, occurred_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.DomainID, capString(ev.Recipient, 320), capString(ev.SenderEmail, 320),
		capString(ev.SenderName, 255), capString(ev.Subject, 255), capString(ev.MessageID, 512),
		capString(ev.MatchType, 32), capString(ev.MatchedTarget, 320), capString(ev.Reason, 512),
		capString(ev.ActionTaken, 16), ev.QuarantineID, ev.OccurredAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAntiBECEvents returns Anti-BEC detection events newest first within caller scope (fail-closed).
func (d *SQLDirectory) ListAntiBECEvents(f AntiBECEventFilter) (out []AntiBECEvent, err error) {
	where, args, empty := buildAntiBECEventWhere(f)
	if empty {
		return []AntiBECEvent{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultAntiBECEventsLimit
	}
	if limit > maxAntiBECEventsLimit {
		limit = maxAntiBECEventsLimit
	}
	offset := max(f.Offset, 0)
	// #nosec G202 -- predicates are fixed literals with ? placeholders
	q := `SELECT id, domain_id, recipient, sender_email, sender_name, subject, message_id,
		match_type, matched_target, reason, action_taken, quarantine_id, occurred_at
		FROM antibec_events` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ev AntiBECEvent
		if err := rows.Scan(
			&ev.ID, &ev.DomainID, &ev.Recipient, &ev.SenderEmail, &ev.SenderName, &ev.Subject, &ev.MessageID,
			&ev.MatchType, &ev.MatchedTarget, &ev.Reason, &ev.ActionTaken, &ev.QuarantineID, &ev.OccurredAt,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func buildAntiBECEventWhere(f AntiBECEventFilter) (string, []any, bool) {
	var clauses []string
	var args []any
	if !f.AllScopes {
		if len(f.DomainIDs) == 0 {
			return "", nil, true
		}
		ph := make([]string, len(f.DomainIDs))
		for i := range f.DomainIDs {
			ph[i] = "?"
			args = append(args, f.DomainIDs[i])
		}
		clauses = append(clauses, "domain_id IN ("+strings.Join(ph, ",")+")")
	}
	if mt := strings.TrimSpace(f.MatchType); mt != "" {
		clauses = append(clauses, "match_type = ?")
		args = append(args, mt)
	}
	if act := strings.TrimSpace(f.Action); act != "" {
		clauses = append(clauses, "action_taken = ?")
		args = append(args, act)
	}
	if len(clauses) == 0 {
		return "", args, false
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, false
}

func normalizeSimpleList(in []string, lower bool) []string {
	out := make([]string, 0, len(in))
	for i := range in {
		v := strings.TrimSpace(in[i])
		if lower {
			v = strings.ToLower(v)
		}
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func encodeStringList(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func decodeStringList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}
