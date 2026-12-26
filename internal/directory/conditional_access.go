package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"hermex/internal/geoip"
)

const (
	// ConditionalAccessScopeOrg applies a policy to every user in an organization.
	ConditionalAccessScopeOrg = "org"
	// ConditionalAccessScopeDomain applies a policy to every user in a domain.
	ConditionalAccessScopeDomain = "domain"
	// ConditionalAccessScopeGroup applies a policy to members of one mailing list/group.
	ConditionalAccessScopeGroup = "group"

	// MaxConditionalAccessPolicies bounds total conditional access rules.
	MaxConditionalAccessPolicies = 500
	maxCAPolicyListItems         = 200
)

// ErrInvalidConditionalAccessPolicy reports an invalid scope, CIDR, country, protocol, or priority.
var ErrInvalidConditionalAccessPolicy = errors.New("directory: invalid conditional access policy")

// ErrTooManyConditionalAccessPolicies reports that MaxConditionalAccessPolicies already exist.
var ErrTooManyConditionalAccessPolicies = errors.New("directory: too many conditional access policies")

var allCAProtocols = []string{
	"webmail", "admin", "imap", "pop3", "smtp", "eas", "ews", "mapi", "dav", "jmap", "sieve", "ldap",
}

var clientCAProtocols = []string{
	"imap", "pop3", "smtp", "eas", "ews", "mapi", "dav", "jmap", "sieve", "ldap",
}

// ConditionalAccessPolicy defines one org-, domain-, or group-scoped access rule.
type ConditionalAccessPolicy struct {
	ID                  int64    `json:"id"`
	Name                string   `json:"name"`
	ScopeType           string   `json:"scope_type"`
	ScopeID             int64    `json:"scope_id"`
	ScopeName           string   `json:"scope_name"`
	ScopeDomainID       int64    `json:"scope_domain_id"`
	Priority            int      `json:"priority"`
	Enabled             bool     `json:"enabled"`
	Protocols           []string `json:"protocols"`
	AllowedCIDRs        []string `json:"allowed_cidrs"`
	BlockedCIDRs        []string `json:"blocked_cidrs"`
	AllowedCountries    []string `json:"allowed_countries"`
	BlockedCountries    []string `json:"blocked_countries"`
	Require2FA          bool     `json:"require_2fa"`
	RequirePasskey      bool     `json:"require_passkey"`
	RequireOAuth2       bool     `json:"require_oauth2"`
	BlockBasicAuth      bool     `json:"block_basic_auth"`
	BlockBasicProtocols []string `json:"block_basic_protocols"`
	ExemptSystemAdmin   bool     `json:"exempt_system_admin"`
	CreatedBy           string   `json:"created_by"`
	CreatedAt           int64    `json:"created_at"`
	UpdatedAt           int64    `json:"updated_at"`
}

// ConditionalAccessInput describes one login attempt evaluated against matching policies.
type ConditionalAccessInput struct {
	User       string `json:"user"`
	Protocol   string `json:"protocol"`
	AuthMethod string `json:"auth_method"` // password, app_password, oauth2, totp, passkey, sso
	ClientIP   string `json:"client_ip"`
	Stage      string `json:"stage,omitempty"` // "", "password_precheck", "sso_precheck"
}

// ConditionalAccessDecision reports the result of evaluating matching policies.
type ConditionalAccessDecision struct {
	Allowed         bool   `json:"allowed"`
	PolicyID        int64  `json:"policy_id,omitempty"`
	PolicyName      string `json:"policy_name,omitempty"`
	Reason          string `json:"reason,omitempty"`
	CountryCode     string `json:"country_code,omitempty"`
	RequireStepUp   string `json:"require_step_up,omitempty"` // "", "2fa", "passkey"
	GeoIPFailOpened bool   `json:"geoip_fail_opened,omitempty"`
}

// ConditionalAccessEvaluator is the optional directory capability evaluating access rules.
type ConditionalAccessEvaluator interface {
	EvaluateConditionalAccess(in ConditionalAccessInput) (ConditionalAccessDecision, error)
}

// ValidConditionalAccessScope reports whether scope is org, domain, or group.
func ValidConditionalAccessScope(scope string) bool {
	return scope == ConditionalAccessScopeOrg ||
		scope == ConditionalAccessScopeDomain ||
		scope == ConditionalAccessScopeGroup
}

// IsValidCAProtocol reports whether proto is one of the 11 supported login surfaces.
func IsValidCAProtocol(proto string) bool {
	return slices.Contains(allCAProtocols, strings.ToLower(strings.TrimSpace(proto)))
}

// CheckConditionalAccess evaluates policies when auth implements ConditionalAccessEvaluator.
// Directories without the capability allow logins unchanged.
func CheckConditionalAccess(auth any, in ConditionalAccessInput) ConditionalAccessDecision {
	ev, ok := auth.(ConditionalAccessEvaluator)
	if !ok {
		return ConditionalAccessDecision{Allowed: true}
	}
	dec, err := ev.EvaluateConditionalAccess(in)
	if err != nil {
		// Fail closed on policy read errors so outages cannot silently bypass access rules.
		return ConditionalAccessDecision{Allowed: false, Reason: "policy_unavailable"}
	}
	return dec
}

// GroupDomainID returns the owning domain ID of a mailing list/group.
func (d *SQLDirectory) GroupDomainID(listID int64) (int64, bool, error) {
	var domID int64
	err := d.db.QueryRow(`SELECT domain_id FROM mlists WHERE id = ?`, listID).Scan(&domID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return domID, true, nil
}

// CreateConditionalAccessPolicy validates and stores a new conditional access rule.
func (d *SQLDirectory) CreateConditionalAccessPolicy(p ConditionalAccessPolicy) (ConditionalAccessPolicy, error) {
	norm, err := d.normalizeCAPolicy(p)
	if err != nil {
		return ConditionalAccessPolicy{}, err
	}
	id, err := d.insertCAPolicy(norm)
	if err != nil {
		return ConditionalAccessPolicy{}, err
	}
	out, _, err := d.GetConditionalAccessPolicy(id)
	return out, err
}

func (d *SQLDirectory) normalizeCAPolicy(p ConditionalAccessPolicy) (ConditionalAccessPolicy, error) {
	p.Name = capString(strings.TrimSpace(p.Name), 128)
	if p.Name == "" {
		return p, fmt.Errorf("%w: name is required", ErrInvalidConditionalAccessPolicy)
	}
	p.ScopeType = strings.ToLower(strings.TrimSpace(p.ScopeType))
	if !ValidConditionalAccessScope(p.ScopeType) || p.ScopeID <= 0 {
		return p, fmt.Errorf("%w: valid scope_type and positive scope_id are required", ErrInvalidConditionalAccessPolicy)
	}
	if p.Priority < -1000 || p.Priority > 1000 {
		return p, fmt.Errorf("%w: priority must be -1000..1000", ErrInvalidConditionalAccessPolicy)
	}
	if err := d.verifyCAScopeExists(p.ScopeType, p.ScopeID); err != nil {
		return p, err
	}
	var err error
	if p, err = normalizeCAPolicyLists(p); err != nil {
		return p, err
	}
	p.CreatedBy = capString(strings.ToLower(strings.TrimSpace(p.CreatedBy)), 320)
	return p, nil
}

func normalizeCAPolicyLists(p ConditionalAccessPolicy) (ConditionalAccessPolicy, error) {
	var err error
	if p.Protocols, err = normalizeCAProtocols(p.Protocols, allCAProtocols); err != nil {
		return p, err
	}
	if p.BlockBasicProtocols, err = normalizeCAProtocols(p.BlockBasicProtocols, clientCAProtocols); err != nil {
		return p, err
	}
	if p.AllowedCIDRs, err = normalizeCACIDRs(p.AllowedCIDRs); err != nil {
		return p, err
	}
	if p.BlockedCIDRs, err = normalizeCACIDRs(p.BlockedCIDRs); err != nil {
		return p, err
	}
	if p.AllowedCountries, err = normalizeCACountries(p.AllowedCountries); err != nil {
		return p, err
	}
	if p.BlockedCountries, err = normalizeCACountries(p.BlockedCountries); err != nil {
		return p, err
	}
	return p, nil
}

func (d *SQLDirectory) verifyCAScopeExists(scopeType string, scopeID int64) error {
	query := `SELECT 1 FROM domains WHERE id = ?`
	switch scopeType {
	case ConditionalAccessScopeOrg:
		query = `SELECT 1 FROM orgs WHERE id = ?`
	case ConditionalAccessScopeGroup:
		query = `SELECT 1 FROM mlists WHERE id = ?`
	}
	var one int
	if err := d.db.QueryRow(query, scopeID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s %d not found", ErrInvalidConditionalAccessPolicy, scopeType, scopeID)
		}
		return err
	}
	return nil
}

func normalizeCAProtocols(raw, allowed []string) ([]string, error) {
	if len(raw) > maxCAPolicyListItems {
		return nil, fmt.Errorf("%w: too many protocols", ErrInvalidConditionalAccessPolicy)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		v := strings.ToLower(strings.TrimSpace(r))
		if v == "" {
			continue
		}
		if !slices.Contains(allowed, v) {
			return nil, fmt.Errorf("%w: invalid protocol %q", ErrInvalidConditionalAccessPolicy, r)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, nil
}

func normalizeCACIDRs(raw []string) ([]string, error) {
	if len(raw) > maxCAPolicyListItems {
		return nil, fmt.Errorf("%w: too many CIDRs", ErrInvalidConditionalAccessPolicy)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s := strings.TrimSpace(r)
		if s == "" {
			continue
		}
		norm, err := parseCanonicalCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid CIDR %q", ErrInvalidConditionalAccessPolicy, s)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func parseCanonicalCIDR(s string) (string, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", err
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	addr = addr.Unmap()
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits).String(), nil
}

func normalizeCACountries(raw []string) ([]string, error) {
	if len(raw) > maxCAPolicyListItems {
		return nil, fmt.Errorf("%w: too many countries", ErrInvalidConditionalAccessPolicy)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		cc := strings.ToUpper(strings.TrimSpace(r))
		if cc == "" {
			continue
		}
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return nil, fmt.Errorf("%w: invalid ISO country code %q", ErrInvalidConditionalAccessPolicy, r)
		}
		if !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	return out, nil
}

func marshalCAStringSlice(s []string) (string, error) {
	if s == nil {
		s = []string{}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (d *SQLDirectory) insertCAPolicy(p ConditionalAccessPolicy) (id int64, err error) {
	protosJ, allowCJ, blockCJ, allowGJ, blockGJ, bbJ, err := encodeCAPolicyLists(p)
	if err != nil {
		return 0, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM conditional_access_policies`).Scan(&count); err != nil {
		return 0, err
	}
	if count >= MaxConditionalAccessPolicies {
		return 0, ErrTooManyConditionalAccessPolicies
	}
	now := time.Now().Unix()
	res, err := tx.Exec(
		`INSERT INTO conditional_access_policies (
			name, scope_type, scope_id, priority, enabled,
			protocols_json, allowed_cidrs_json, blocked_cidrs_json,
			allowed_countries_json, blocked_countries_json,
			require_2fa, require_passkey, require_oauth2, block_basic_auth,
			block_basic_protos_json, exempt_system_admin, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.ScopeType, p.ScopeID, p.Priority, boolInt(p.Enabled),
		protosJ, allowCJ, blockCJ, allowGJ, blockGJ,
		boolInt(p.Require2FA), boolInt(p.RequirePasskey), boolInt(p.RequireOAuth2), boolInt(p.BlockBasicAuth),
		bbJ, boolInt(p.ExemptSystemAdmin), p.CreatedBy, now, now,
	)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func encodeCAPolicyLists(p ConditionalAccessPolicy) (protosJ, allowCJ, blockCJ, allowGJ, blockGJ, bbJ string, err error) {
	parts := [][]string{p.Protocols, p.AllowedCIDRs, p.BlockedCIDRs, p.AllowedCountries, p.BlockedCountries, p.BlockBasicProtocols}
	dst := []*string{&protosJ, &allowCJ, &blockCJ, &allowGJ, &blockGJ, &bbJ}
	for i := range parts {
		*dst[i], err = marshalCAStringSlice(parts[i])
		if err != nil {
			return "", "", "", "", "", "", err
		}
	}
	return protosJ, allowCJ, blockCJ, allowGJ, blockGJ, bbJ, nil
}

const caPolicySelectSQL = `
SELECT p.id, p.name, p.scope_type, p.scope_id,
       CASE
         WHEN p.scope_type = 'domain' THEN COALESCE(dm.domainname, '')
         WHEN p.scope_type = 'org' THEN COALESCE(og.name, '')
         ELSE COALESCE(ml.listname, '')
       END,
       CASE
         WHEN p.scope_type = 'domain' THEN p.scope_id
         WHEN p.scope_type = 'group' THEN COALESCE(ml.domain_id, 0)
         ELSE 0
       END,
       p.priority, p.enabled,
       p.protocols_json, p.allowed_cidrs_json, p.blocked_cidrs_json,
       p.allowed_countries_json, p.blocked_countries_json,
       p.require_2fa, p.require_passkey, p.require_oauth2, p.block_basic_auth,
       p.block_basic_protos_json, p.exempt_system_admin, p.created_by, p.created_at, p.updated_at
  FROM conditional_access_policies p
  LEFT JOIN domains dm ON p.scope_type = 'domain' AND dm.id = p.scope_id
  LEFT JOIN orgs og ON p.scope_type = 'org' AND og.id = p.scope_id
  LEFT JOIN mlists ml ON p.scope_type = 'group' AND ml.id = p.scope_id`

func scanCAPolicy(scan func(dest ...any) error) (ConditionalAccessPolicy, error) {
	var p ConditionalAccessPolicy
	var enabled, r2fa, rpk, roauth, bb, exempt int
	var protosJ, allowCJ, blockCJ, allowGJ, blockGJ, bbJ string
	err := scan(
		&p.ID, &p.Name, &p.ScopeType, &p.ScopeID, &p.ScopeName, &p.ScopeDomainID,
		&p.Priority, &enabled,
		&protosJ, &allowCJ, &blockCJ, &allowGJ, &blockGJ,
		&r2fa, &rpk, &roauth, &bb, &bbJ, &exempt,
		&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return ConditionalAccessPolicy{}, err
	}
	p.Enabled = enabled != 0
	p.Require2FA = r2fa != 0
	p.RequirePasskey = rpk != 0
	p.RequireOAuth2 = roauth != 0
	p.BlockBasicAuth = bb != 0
	p.ExemptSystemAdmin = exempt != 0
	p.Protocols = decodeAllowedSenders(protosJ)
	p.AllowedCIDRs = decodeAllowedSenders(allowCJ)
	p.BlockedCIDRs = decodeAllowedSenders(blockCJ)
	p.AllowedCountries = decodeAllowedSenders(allowGJ)
	p.BlockedCountries = decodeAllowedSenders(blockGJ)
	p.BlockBasicProtocols = decodeAllowedSenders(bbJ)
	return p, nil
}

// ListConditionalAccessPolicies returns all conditional access policies in evaluation order.
func (d *SQLDirectory) ListConditionalAccessPolicies() (out []ConditionalAccessPolicy, err error) {
	out = make([]ConditionalAccessPolicy, 0)
	rows, err := d.db.Query(caPolicySelectSQL + ` ORDER BY p.priority ASC, p.id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := scanCAPolicy(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetConditionalAccessPolicy returns one conditional access policy by ID.
func (d *SQLDirectory) GetConditionalAccessPolicy(id int64) (ConditionalAccessPolicy, bool, error) {
	p, err := scanCAPolicy(d.db.QueryRow(caPolicySelectSQL+` WHERE p.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ConditionalAccessPolicy{}, false, nil
	}
	if err != nil {
		return ConditionalAccessPolicy{}, false, err
	}
	return p, true, nil
}

// UpdateConditionalAccessPolicy replaces a conditional access policy's configuration.
func (d *SQLDirectory) UpdateConditionalAccessPolicy(p ConditionalAccessPolicy) (ConditionalAccessPolicy, bool, error) {
	cur, found, err := d.GetConditionalAccessPolicy(p.ID)
	if err != nil || !found {
		return ConditionalAccessPolicy{}, found, err
	}
	p.CreatedBy = cur.CreatedBy
	p.CreatedAt = cur.CreatedAt
	norm, err := d.normalizeCAPolicy(p)
	if err != nil {
		return ConditionalAccessPolicy{}, true, err
	}
	protosJ, allowCJ, blockCJ, allowGJ, blockGJ, bbJ, err := encodeCAPolicyLists(norm)
	if err != nil {
		return ConditionalAccessPolicy{}, true, err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE conditional_access_policies SET
			name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
			protocols_json = ?, allowed_cidrs_json = ?, blocked_cidrs_json = ?,
			allowed_countries_json = ?, blocked_countries_json = ?,
			require_2fa = ?, require_passkey = ?, require_oauth2 = ?, block_basic_auth = ?,
			block_basic_protos_json = ?, exempt_system_admin = ?, updated_at = ?
		  WHERE id = ?`,
		norm.Name, norm.ScopeType, norm.ScopeID, norm.Priority, boolInt(norm.Enabled),
		protosJ, allowCJ, blockCJ, allowGJ, blockGJ,
		boolInt(norm.Require2FA), boolInt(norm.RequirePasskey), boolInt(norm.RequireOAuth2), boolInt(norm.BlockBasicAuth),
		bbJ, boolInt(norm.ExemptSystemAdmin), now, norm.ID,
	); err != nil {
		return ConditionalAccessPolicy{}, true, err
	}
	updated, ok, err := d.GetConditionalAccessPolicy(norm.ID)
	return updated, ok, err
}

// SetConditionalAccessPolicyEnabled toggles whether a policy is enforced.
func (d *SQLDirectory) SetConditionalAccessPolicyEnabled(id int64, enabled bool) (bool, error) {
	res, err := d.db.Exec(`UPDATE conditional_access_policies SET enabled = ?, updated_at = ? WHERE id = ?`, boolInt(enabled), time.Now().Unix(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteConditionalAccessPolicy removes a policy permanently.
func (d *SQLDirectory) DeleteConditionalAccessPolicy(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM conditional_access_policies WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type caEvalContext struct {
	userID     int64
	username   string
	protocol   string
	authMethod string
	stage      string
	addr       netip.Addr
	hasAddr    bool
	country    string
	isLocalIP  bool
	geoFail    bool
	hasTOTP    bool
	hasPasskey bool
	sfLoaded   bool
	isSysAdmin bool
	admLoaded  bool
}

// EvaluateConditionalAccess checks all matching enabled org/domain/group policies
// using AND (most-restrictive-wins) semantics.
func (d *SQLDirectory) EvaluateConditionalAccess(in ConditionalAccessInput) (ConditionalAccessDecision, error) {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if !IsValidCAProtocol(proto) {
		return ConditionalAccessDecision{Allowed: false, Reason: "invalid_protocol"}, nil
	}
	row, found, err := d.resolve(strings.ToLower(strings.TrimSpace(in.User)))
	if err != nil {
		return ConditionalAccessDecision{}, err
	}
	if !found {
		return ConditionalAccessDecision{Allowed: true}, nil
	}
	canonUser, err := d.usernameByID(row.id)
	if err != nil {
		return ConditionalAccessDecision{}, err
	}
	policies, err := d.loadMatchingCAPolicies(canonUser, row.domainID, row.orgID)
	if err != nil {
		return ConditionalAccessDecision{}, err
	}
	if len(policies) == 0 {
		return ConditionalAccessDecision{Allowed: true}, nil
	}
	ec := d.buildCAEvalContext(row.id, canonUser, proto, in)
	return d.evaluatePolicyList(policies, &ec)
}

func (d *SQLDirectory) usernameByID(id int64) (string, error) {
	var username string
	err := d.db.QueryRow(`SELECT username FROM users WHERE id = ?`, id).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return strings.ToLower(strings.TrimSpace(username)), err
}

func (d *SQLDirectory) loadMatchingCAPolicies(username string, domainID, orgID int64) (out []ConditionalAccessPolicy, err error) {
	rows, err := d.db.Query(
		caPolicySelectSQL+`
		  WHERE p.enabled = 1
		    AND (
		      (p.scope_type = 'org' AND p.scope_id = ? AND ? > 0)
		      OR (p.scope_type = 'domain' AND p.scope_id = ?)
		      OR (p.scope_type = 'group' AND p.scope_id IN (SELECT list_id FROM associations WHERE LOWER(username) = LOWER(?)))
		    )
		  ORDER BY p.priority ASC, p.id ASC`,
		orgID, orgID, domainID, username,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := scanCAPolicy(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) buildCAEvalContext(uid int64, username, proto string, in ConditionalAccessInput) caEvalContext {
	ec := caEvalContext{
		userID:     uid,
		username:   username,
		protocol:   proto,
		authMethod: strings.ToLower(strings.TrimSpace(in.AuthMethod)),
		stage:      strings.ToLower(strings.TrimSpace(in.Stage)),
	}
	if addr, ok := parseCAAddr(in.ClientIP); ok {
		ec.addr = addr
		ec.hasAddr = true
		ec.isLocalIP = isLocalCAAddr(addr)
	}
	if !ec.isLocalIP && ec.hasAddr {
		ec.country, ec.geoFail = d.resolveCACountry(ec.addr.String())
	}
	return ec
}

func isLocalCAAddr(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}

func (d *SQLDirectory) resolveCACountry(ipStr string) (country string, failOpened bool) {
	cfg, found, err := d.GetSecurityCenterSettings()
	if err != nil || !found || strings.TrimSpace(cfg.GeoIPMMDBPath) == "" {
		return "", true
	}
	loc, gErr := geoip.Lookup(cfg.GeoIPMMDBPath, ipStr)
	if gErr != nil || loc.CountryCode == "" {
		return "", true
	}
	return strings.ToUpper(loc.CountryCode), false
}

func parseCAAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (d *SQLDirectory) evaluatePolicyList(policies []ConditionalAccessPolicy, ec *caEvalContext) (ConditionalAccessDecision, error) {
	stepUp := ""
	for i := range policies {
		p := policies[i]
		if !d.policyAppliesToContext(p, ec) {
			continue
		}
		dec, err := d.evalSingleCAPolicy(p, ec)
		if err != nil {
			return ConditionalAccessDecision{}, err
		}
		if !dec.Allowed {
			dec.CountryCode = ec.country
			dec.GeoIPFailOpened = ec.geoFail
			return dec, nil
		}
		stepUp = mergeCAStepUp(stepUp, dec.RequireStepUp)
	}
	return ConditionalAccessDecision{Allowed: true, CountryCode: ec.country, RequireStepUp: stepUp, GeoIPFailOpened: ec.geoFail}, nil
}

func (d *SQLDirectory) policyAppliesToContext(p ConditionalAccessPolicy, ec *caEvalContext) bool {
	if len(p.Protocols) > 0 && !slices.Contains(p.Protocols, ec.protocol) {
		return false
	}
	return !p.ExemptSystemAdmin || !d.isCASysAdmin(ec)
}

func mergeCAStepUp(cur, next string) string {
	if next == "passkey" || (next == "2fa" && cur == "") {
		return next
	}
	return cur
}

func (d *SQLDirectory) isCASysAdmin(ec *caEvalContext) bool {
	if ec.admLoaded {
		return ec.isSysAdmin
	}
	ec.admLoaded = true
	perms, err := d.EffectivePermissions(ec.userID)
	if err != nil {
		return false
	}
	for _, p := range perms {
		if p.Name == PermSystemAdmin && p.Params == "" {
			ec.isSysAdmin = true
			return true
		}
	}
	return false
}

func (d *SQLDirectory) evalSingleCAPolicy(p ConditionalAccessPolicy, ec *caEvalContext) (ConditionalAccessDecision, error) {
	if reason := evalCANetwork(p, ec); reason != "" {
		return denyCA(p, reason), nil
	}
	if reason := evalCAOAuthAndBasic(p, ec); reason != "" {
		return denyCA(p, reason), nil
	}
	return d.evalCASecondFactor(p, ec)
}

func denyCA(p ConditionalAccessPolicy, reason string) ConditionalAccessDecision {
	return ConditionalAccessDecision{Allowed: false, PolicyID: p.ID, PolicyName: p.Name, Reason: reason}
}

func evalCANetwork(p ConditionalAccessPolicy, ec *caEvalContext) string {
	if reason := evalCACIDR(p, ec); reason != "" {
		return reason
	}
	return evalCAGeoIP(p, ec)
}

func evalCACIDR(p ConditionalAccessPolicy, ec *caEvalContext) string {
	if len(p.BlockedCIDRs) > 0 && ec.hasAddr && matchesAnyCIDR(p.BlockedCIDRs, ec.addr) {
		return "ip_blocked"
	}
	if len(p.AllowedCIDRs) > 0 && (!ec.hasAddr || !matchesAnyCIDR(p.AllowedCIDRs, ec.addr)) {
		return "ip_not_allowed"
	}
	return ""
}

func evalCAGeoIP(p ConditionalAccessPolicy, ec *caEvalContext) string {
	if ec.isLocalIP || ec.geoFail || ec.country == "" {
		return ""
	}
	if len(p.BlockedCountries) > 0 && slices.Contains(p.BlockedCountries, ec.country) {
		return "country_blocked"
	}
	if len(p.AllowedCountries) > 0 && !slices.Contains(p.AllowedCountries, ec.country) {
		return "country_not_allowed"
	}
	return ""
}

func matchesAnyCIDR(cidrs []string, addr netip.Addr) bool {
	for _, c := range cidrs {
		if pref, err := netip.ParsePrefix(c); err == nil && pref.Contains(addr) {
			return true
		}
	}
	return false
}

func evalCAOAuthAndBasic(p ConditionalAccessPolicy, ec *caEvalContext) string {
	isWebOrAdmin := ec.protocol == "webmail" || ec.protocol == "admin"
	if p.RequireOAuth2 && !hasCARequiredOAuth(isWebOrAdmin, ec.authMethod) {
		return "oauth2_required"
	}
	if !isWebOrAdmin && isCABasicBlocked(p, ec.protocol) && ec.authMethod != "oauth2" {
		return "basic_auth_blocked"
	}
	return ""
}

func hasCARequiredOAuth(isWebOrAdmin bool, method string) bool {
	return method == "oauth2" || (isWebOrAdmin && method == "sso")
}

func isCABasicBlocked(p ConditionalAccessPolicy, proto string) bool {
	return p.BlockBasicAuth || slices.Contains(p.BlockBasicProtocols, proto)
}

func (d *SQLDirectory) evalCASecondFactor(p ConditionalAccessPolicy, ec *caEvalContext) (ConditionalAccessDecision, error) {
	if !p.RequirePasskey && !p.Require2FA {
		return ConditionalAccessDecision{Allowed: true}, nil
	}
	if ec.protocol != "webmail" && ec.protocol != "admin" {
		return evalCAMailSecondFactor(p, ec.authMethod), nil
	}
	if err := d.ensureCASFStatus(ec); err != nil {
		return ConditionalAccessDecision{}, err
	}
	return evalCAWebSecondFactor(p, ec), nil
}

func evalCAMailSecondFactor(p ConditionalAccessPolicy, method string) ConditionalAccessDecision {
	if p.RequirePasskey && method != "oauth2" {
		return denyCA(p, "passkey_or_oauth2_required")
	}
	if p.Require2FA && method != "app_password" && method != "oauth2" {
		return denyCA(p, "2fa_or_app_password_required")
	}
	return ConditionalAccessDecision{Allowed: true}
}

func (d *SQLDirectory) ensureCASFStatus(ec *caEvalContext) error {
	if ec.sfLoaded {
		return nil
	}
	t, w, err := SecondFactorKinds(d, ec.username)
	if err != nil {
		return err
	}
	ec.hasTOTP = t
	ec.hasPasskey = w
	ec.sfLoaded = true
	return nil
}

func evalCAWebSecondFactor(p ConditionalAccessPolicy, ec *caEvalContext) ConditionalAccessDecision {
	precheck := ec.stage == "password_precheck" || ec.stage == "sso_precheck"
	if p.RequirePasskey {
		return evalCAPasskeyStep(p, ec.hasPasskey, precheck, ec.authMethod)
	}
	return evalCA2FAStep(p, ec.hasTOTP || ec.hasPasskey, precheck, ec.authMethod)
}

func evalCAPasskeyStep(p ConditionalAccessPolicy, enrolled, precheck bool, method string) ConditionalAccessDecision {
	if !enrolled {
		return denyCA(p, "passkey_required")
	}
	if precheck {
		return ConditionalAccessDecision{Allowed: true, RequireStepUp: "passkey"}
	}
	if method != "passkey" {
		return denyCA(p, "passkey_required")
	}
	return ConditionalAccessDecision{Allowed: true}
}

func evalCA2FAStep(p ConditionalAccessPolicy, enrolled, precheck bool, method string) ConditionalAccessDecision {
	if !enrolled {
		return denyCA(p, "2fa_required")
	}
	if precheck {
		return ConditionalAccessDecision{Allowed: true, RequireStepUp: "2fa"}
	}
	if method != "totp" && method != "passkey" {
		return denyCA(p, "2fa_required")
	}
	return ConditionalAccessDecision{Allowed: true}
}
