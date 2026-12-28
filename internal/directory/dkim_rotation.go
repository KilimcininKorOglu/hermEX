package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DKIM key lifecycle states stored in dkim_keys.status.
const (
	DKIMStatusPendingDNS = "pending_dns"
	DKIMStatusActive     = "active"
	DKIMStatusRetiring   = "retiring"
	DKIMStatusRetired    = "retired"
)

// DKIM revocation modes applied to expired retiring selectors after grace period.
const (
	DKIMRevokeDelete = "delete"
	DKIMRevokeEmptyP = "empty_p"
)

// Default schedule bounds and values for DKIM key rotation.
const (
	DefaultDKIMRotationIntervalDays   = 90
	DefaultDKIMRotationGraceDays      = 14
	DefaultDKIMRotationSelectorPrefix = "hermex"
	DefaultDKIMRotationCheckMinutes   = 5
)

// DKIMRotationDefaults holds global default settings for scheduled DKIM key rotation.
type DKIMRotationDefaults struct {
	Enabled                 bool   `json:"enabled"`
	IntervalDays            int    `json:"interval_days"`
	GracePeriodDays         int    `json:"grace_period_days"`
	KeyType                 string `json:"key_type"`
	SelectorPrefix          string `json:"selector_prefix"`
	AutoPublishDNS          bool   `json:"auto_publish_dns"`
	RevokeMode              string `json:"revoke_mode"`
	DNSCheckIntervalMinutes int    `json:"dns_check_interval_minutes"`
	UpdatedAt               int64  `json:"updated_at"`
}

// DKIMRotationPolicy holds per-domain overrides and live rotation state.
type DKIMRotationPolicy struct {
	Domain          string `json:"domain"`
	SigningMode     string `json:"signing_mode,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	IntervalDays    *int   `json:"interval_days,omitempty"`
	GracePeriodDays *int   `json:"grace_period_days,omitempty"`
	KeyType         string `json:"key_type,omitempty"`
	SelectorPrefix  string `json:"selector_prefix,omitempty"`
	AutoPublishDNS  *bool  `json:"auto_publish_dns,omitempty"`
	RevokeMode      string `json:"revoke_mode,omitempty"`
	DNSProviderID   *int64 `json:"dns_provider_id,omitempty"`
	LastRotatedAt   int64  `json:"last_rotated_at"`
	LastCheckedAt   int64  `json:"last_checked_at"`
	LastError       string `json:"last_error"`
	UpdatedAt       int64  `json:"updated_at"`
}

// EffectiveDKIMRotationPolicy is the resolved policy for a domain combining defaults and overrides.
type EffectiveDKIMRotationPolicy struct {
	Domain          string `json:"domain"`
	SigningMode     string `json:"signing_mode"`
	Enabled         bool   `json:"enabled"`
	IntervalDays    int    `json:"interval_days"`
	GracePeriodDays int    `json:"grace_period_days"`
	KeyType         string `json:"key_type"`
	SelectorPrefix  string `json:"selector_prefix"`
	AutoPublishDNS  bool   `json:"auto_publish_dns"`
	RevokeMode      string `json:"revoke_mode"`
	DNSProviderID   *int64 `json:"dns_provider_id,omitempty"`
	LastRotatedAt   int64  `json:"last_rotated_at"`
	LastCheckedAt   int64  `json:"last_checked_at"`
	LastError       string `json:"last_error"`
	HasOverride     bool   `json:"has_override"`
}

func defaultDKIMRotationDefaults() DKIMRotationDefaults {
	return DKIMRotationDefaults{
		Enabled:                 false,
		IntervalDays:            DefaultDKIMRotationIntervalDays,
		GracePeriodDays:         DefaultDKIMRotationGraceDays,
		KeyType:                 "rsa",
		SelectorPrefix:          DefaultDKIMRotationSelectorPrefix,
		AutoPublishDNS:          true,
		RevokeMode:              DKIMRevokeDelete,
		DNSCheckIntervalMinutes: DefaultDKIMRotationCheckMinutes,
	}
}

func normalizeAndValidateDKIMDefaults(in DKIMRotationDefaults) (DKIMRotationDefaults, error) {
	out := in
	if out.IntervalDays == 0 {
		out.IntervalDays = DefaultDKIMRotationIntervalDays
	}
	if out.GracePeriodDays == 0 {
		out.GracePeriodDays = DefaultDKIMRotationGraceDays
	}
	if out.DNSCheckIntervalMinutes == 0 {
		out.DNSCheckIntervalMinutes = DefaultDKIMRotationCheckMinutes
	}
	if strings.TrimSpace(out.SelectorPrefix) == "" {
		out.SelectorPrefix = DefaultDKIMRotationSelectorPrefix
	}
	var err error
	if out.KeyType, err = validateDKIMRotationKeyType(out.KeyType, true); err != nil {
		return DKIMRotationDefaults{}, err
	}
	if out.RevokeMode, err = validateDKIMRevokeMode(out.RevokeMode, true); err != nil {
		return DKIMRotationDefaults{}, err
	}
	if out.SelectorPrefix, err = validateDKIMSelectorPrefix(out.SelectorPrefix); err != nil {
		return DKIMRotationDefaults{}, err
	}
	if err := validateDKIMTimings(out.IntervalDays, out.GracePeriodDays, out.DNSCheckIntervalMinutes); err != nil {
		return DKIMRotationDefaults{}, err
	}
	return out, nil
}

func validateDKIMTimings(intervalDays, graceDays, checkMinutes int) error {
	if intervalDays < 7 || intervalDays > 3650 {
		return errors.New("directory: dkim interval_days must be between 7 and 3650")
	}
	if graceDays < 1 || graceDays > 365 {
		return errors.New("directory: dkim grace_period_days must be between 1 and 365")
	}
	if checkMinutes < 1 || checkMinutes > 1440 {
		return errors.New("directory: dkim dns_check_interval_minutes must be between 1 and 1440")
	}
	return nil
}

func validateDKIMRotationKeyType(raw string, fillDefault bool) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		if fillDefault {
			return "rsa", nil
		}
		return "", nil
	}
	if v != "rsa" && v != "ed25519" && v != DKIMKeyTypeDual {
		return "", fmt.Errorf("directory: invalid dkim key_type %q", raw)
	}
	return v, nil
}

func validateDKIMSigningMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	if v != DKIMSigningModeSingle && v != DKIMSigningModeDual {
		return "", fmt.Errorf("directory: invalid dkim signing_mode %q", raw)
	}
	return v, nil
}

func validateDKIMRevokeMode(raw string, fillDefault bool) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		if fillDefault {
			return DKIMRevokeDelete, nil
		}
		return "", nil
	}
	if v != DKIMRevokeDelete && v != DKIMRevokeEmptyP {
		return "", fmt.Errorf("directory: invalid dkim revoke_mode %q", raw)
	}
	return v, nil
}

func validateDKIMSelectorPrefix(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "", nil
	}
	if len(p) > 32 {
		return "", errors.New("directory: selector_prefix must be at most 32 characters")
	}
	if !isDKIMLabelAlnum(p[0]) || !isDKIMLabelAlnum(p[len(p)-1]) {
		return "", errors.New("directory: selector_prefix must start and end with alphanumeric characters")
	}
	for i := 1; i < len(p)-1; i++ {
		if !isDKIMLabelAlnum(p[i]) && p[i] != '-' {
			return "", fmt.Errorf("directory: invalid character in selector_prefix %q", p)
		}
	}
	return p, nil
}

func isDKIMLabelAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func normalizeAndValidateDKIMPolicy(in DKIMRotationPolicy) (DKIMRotationPolicy, error) {
	out := in
	out.Domain = strings.ToLower(strings.TrimSpace(out.Domain))
	if err := ValidateDomain(out.Domain); err != nil {
		return DKIMRotationPolicy{}, err
	}
	if err := validateDKIMPolicyBounds(out); err != nil {
		return DKIMRotationPolicy{}, err
	}
	if err := normalizeDKIMPolicyStrings(&out); err != nil {
		return DKIMRotationPolicy{}, err
	}
	if out.DNSProviderID != nil && *out.DNSProviderID <= 0 {
		out.DNSProviderID = nil
	}
	return out, nil
}

func validateDKIMPolicyBounds(pol DKIMRotationPolicy) error {
	if pol.IntervalDays != nil && (*pol.IntervalDays < 7 || *pol.IntervalDays > 3650) {
		return errors.New("directory: dkim interval_days must be between 7 and 3650")
	}
	if pol.GracePeriodDays != nil && (*pol.GracePeriodDays < 1 || *pol.GracePeriodDays > 365) {
		return errors.New("directory: dkim grace_period_days must be between 1 and 365")
	}
	return nil
}

func normalizeDKIMPolicyStrings(pol *DKIMRotationPolicy) error {
	var err error
	if pol.SigningMode, err = validateDKIMSigningMode(pol.SigningMode); err != nil {
		return err
	}
	if pol.KeyType, err = validateDKIMRotationKeyType(pol.KeyType, false); err != nil {
		return err
	}
	if pol.RevokeMode, err = validateDKIMRevokeMode(pol.RevokeMode, false); err != nil {
		return err
	}
	if pol.SelectorPrefix, err = validateDKIMSelectorPrefix(pol.SelectorPrefix); err != nil {
		return err
	}
	return nil
}

// GetDKIMRotationDefaults reads global DKIM rotation defaults (or built-in safe defaults).
func (d *SQLDirectory) GetDKIMRotationDefaults() (DKIMRotationDefaults, bool, error) {
	var out DKIMRotationDefaults
	var enabled, autoPub int
	err := d.db.QueryRow(
		`SELECT enabled, interval_days, grace_period_days, key_type, selector_prefix,
		        auto_publish_dns, revoke_mode, dns_check_interval_minutes, updated_at
		   FROM dkim_rotation_defaults WHERE id = 1`).
		Scan(
			&enabled, &out.IntervalDays, &out.GracePeriodDays, &out.KeyType,
			&out.SelectorPrefix, &autoPub, &out.RevokeMode, &out.DNSCheckIntervalMinutes,
			&out.UpdatedAt,
		)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultDKIMRotationDefaults(), false, nil
	}
	if err != nil {
		return DKIMRotationDefaults{}, false, err
	}
	out.Enabled = enabled != 0
	out.AutoPublishDNS = autoPub != 0
	norm, nErr := normalizeAndValidateDKIMDefaults(out)
	if nErr != nil {
		return defaultDKIMRotationDefaults(), true, nil
	}
	norm.UpdatedAt = out.UpdatedAt
	return norm, true, nil
}

// SetDKIMRotationDefaults validates and persists global DKIM rotation defaults.
func (d *SQLDirectory) SetDKIMRotationDefaults(in DKIMRotationDefaults) error {
	norm, err := normalizeAndValidateDKIMDefaults(in)
	if err != nil {
		return err
	}
	nowMs := time.Now().UnixMilli()
	_, err = d.db.Exec(
		`INSERT INTO dkim_rotation_defaults
		   (id, enabled, interval_days, grace_period_days, key_type, selector_prefix, auto_publish_dns, revoke_mode, dns_check_interval_minutes, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled), interval_days = VALUES(interval_days),
		   grace_period_days = VALUES(grace_period_days), key_type = VALUES(key_type),
		   selector_prefix = VALUES(selector_prefix), auto_publish_dns = VALUES(auto_publish_dns),
		   revoke_mode = VALUES(revoke_mode), dns_check_interval_minutes = VALUES(dns_check_interval_minutes),
		   updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled), norm.IntervalDays, norm.GracePeriodDays, norm.KeyType,
		norm.SelectorPrefix, boolToInt(norm.AutoPublishDNS), norm.RevokeMode,
		norm.DNSCheckIntervalMinutes, nowMs,
	)
	return err
}

func scanDKIMPolicyRow(scan func(...any) error) (DKIMRotationPolicy, error) {
	var p DKIMRotationPolicy
	var enabled, intervalDays, graceDays, autoPub, dnsProvID sql.NullInt64
	var signingMode, keyType, selPrefix, revokeMode sql.NullString
	err := scan(
		&p.Domain, &signingMode, &enabled, &intervalDays, &graceDays, &keyType, &selPrefix,
		&autoPub, &revokeMode, &dnsProvID, &p.LastRotatedAt, &p.LastCheckedAt,
		&p.LastError, &p.UpdatedAt,
	)
	if err != nil {
		return DKIMRotationPolicy{}, err
	}
	p.SigningMode = strings.ToLower(strings.TrimSpace(signingMode.String))
	p.Enabled = nullableBoolPtr(enabled)
	p.IntervalDays = nullableIntPtr(intervalDays)
	p.GracePeriodDays = nullableIntPtr(graceDays)
	p.AutoPublishDNS = nullableBoolPtr(autoPub)
	p.DNSProviderID = nullableInt64Ptr(dnsProvID)
	p.KeyType = strings.TrimSpace(keyType.String)
	p.SelectorPrefix = strings.TrimSpace(selPrefix.String)
	p.RevokeMode = strings.TrimSpace(revokeMode.String)
	return p, nil
}

func nullableIntPtr(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

func nullableStringArg(s string) sql.NullString {
	if strings.TrimSpace(s) == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func nullableIntArg(v *int) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func nullableBoolArg(v *bool) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(boolToInt(*v)), Valid: true}
}

func nullableInt64Arg(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}

const dkimPolicySelectCols = `domain, signing_mode, enabled, interval_days, grace_period_days, key_type, selector_prefix, auto_publish_dns, revoke_mode, dns_provider_id, last_rotated_at, last_checked_at, last_error, updated_at`

// GetDKIMRotationPolicy reads the stored override and runtime state for a domain.
func (d *SQLDirectory) GetDKIMRotationPolicy(domain string) (DKIMRotationPolicy, bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	p, err := scanDKIMPolicyRow(d.db.QueryRow(
		`SELECT `+dkimPolicySelectCols+` FROM dkim_rotation_policies WHERE domain = ?`, dom,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DKIMRotationPolicy{Domain: dom}, false, nil
	}
	if err != nil {
		return DKIMRotationPolicy{}, false, err
	}
	return p, true, nil
}

// ListDKIMRotationPolicies returns all stored per-domain DKIM rotation policies.
func (d *SQLDirectory) ListDKIMRotationPolicies() ([]DKIMRotationPolicy, error) {
	rows, err := d.db.Query(`SELECT ` + dkimPolicySelectCols + ` FROM dkim_rotation_policies ORDER BY domain ASC`)
	if err != nil {
		return nil, err
	}
	var out []DKIMRotationPolicy
	for rows.Next() {
		p, sErr := scanDKIMPolicyRow(rows.Scan)
		if sErr != nil {
			return nil, errors.Join(sErr, rows.Close())
		}
		out = append(out, p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// SetDKIMRotationPolicy validates and persists per-domain DKIM rotation overrides.
func (d *SQLDirectory) SetDKIMRotationPolicy(in DKIMRotationPolicy) error {
	norm, err := normalizeAndValidateDKIMPolicy(in)
	if err != nil {
		return err
	}
	if norm.DNSProviderID != nil {
		_, found, gErr := d.GetACMEDNSProvider(*norm.DNSProviderID)
		if gErr != nil {
			return gErr
		}
		if !found {
			return fmt.Errorf("directory: acme dns provider %d not found", *norm.DNSProviderID)
		}
	}
	nowMs := time.Now().UnixMilli()
	_, err = d.db.Exec(
		`INSERT INTO dkim_rotation_policies
		   (domain, signing_mode, enabled, interval_days, grace_period_days, key_type, selector_prefix, auto_publish_dns, revoke_mode, dns_provider_id, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   signing_mode = COALESCE(VALUES(signing_mode), signing_mode),
		   enabled = VALUES(enabled), interval_days = VALUES(interval_days),
		   grace_period_days = VALUES(grace_period_days), key_type = VALUES(key_type),
		   selector_prefix = VALUES(selector_prefix), auto_publish_dns = VALUES(auto_publish_dns),
		   revoke_mode = VALUES(revoke_mode), dns_provider_id = VALUES(dns_provider_id),
		   updated_at = VALUES(updated_at)`,
		norm.Domain, nullableStringArg(norm.SigningMode), nullableBoolArg(norm.Enabled), nullableIntArg(norm.IntervalDays),
		nullableIntArg(norm.GracePeriodDays), nullableStringArg(norm.KeyType),
		nullableStringArg(norm.SelectorPrefix), nullableBoolArg(norm.AutoPublishDNS),
		nullableStringArg(norm.RevokeMode), nullableInt64Arg(norm.DNSProviderID), nowMs,
	)
	return err
}

// DeleteDKIMRotationPolicy deletes the domain's stored rotation override row.
func (d *SQLDirectory) DeleteDKIMRotationPolicy(domain string) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM dkim_rotation_policies WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// EffectiveDKIMRotationPolicy resolves global defaults merged with any per-domain overrides.
func (d *SQLDirectory) EffectiveDKIMRotationPolicy(domain string) (EffectiveDKIMRotationPolicy, error) {
	defs, _, err := d.GetDKIMRotationDefaults()
	if err != nil {
		return EffectiveDKIMRotationPolicy{}, err
	}
	pol, found, err := d.GetDKIMRotationPolicy(domain)
	if err != nil {
		return EffectiveDKIMRotationPolicy{}, err
	}
	return mergeDKIMRotationPolicy(pol, found, defs), nil
}

func mergeDKIMRotationPolicy(pol DKIMRotationPolicy, hasRow bool, defs DKIMRotationDefaults) EffectiveDKIMRotationPolicy {
	eff := EffectiveDKIMRotationPolicy{
		Domain:          pol.Domain,
		Enabled:         defs.Enabled,
		IntervalDays:    defs.IntervalDays,
		GracePeriodDays: defs.GracePeriodDays,
		KeyType:         defs.KeyType,
		SelectorPrefix:  defs.SelectorPrefix,
		AutoPublishDNS:  defs.AutoPublishDNS,
		RevokeMode:      defs.RevokeMode,
		DNSProviderID:   pol.DNSProviderID,
		LastRotatedAt:   pol.LastRotatedAt,
		LastCheckedAt:   pol.LastCheckedAt,
		LastError:       pol.LastError,
		HasOverride:     hasRow && policyHasExplicitOverride(pol),
	}
	applyDKIMOverrides(&eff, pol)
	if eff.SigningMode == "" {
		if eff.KeyType == DKIMKeyTypeDual {
			eff.SigningMode = DKIMSigningModeDual
		} else {
			eff.SigningMode = DKIMSigningModeSingle
		}
	}
	return eff
}

func policyHasExplicitOverride(pol DKIMRotationPolicy) bool {
	return pol.SigningMode != "" || pol.Enabled != nil || pol.IntervalDays != nil ||
		pol.GracePeriodDays != nil || pol.KeyType != "" || pol.SelectorPrefix != "" ||
		pol.AutoPublishDNS != nil || pol.RevokeMode != "" || pol.DNSProviderID != nil
}

func applyDKIMOverrides(eff *EffectiveDKIMRotationPolicy, pol DKIMRotationPolicy) {
	if pol.SigningMode != "" {
		eff.SigningMode = pol.SigningMode
	}
	if pol.Enabled != nil {
		eff.Enabled = *pol.Enabled
	}
	if pol.IntervalDays != nil {
		eff.IntervalDays = *pol.IntervalDays
	}
	if pol.GracePeriodDays != nil {
		eff.GracePeriodDays = *pol.GracePeriodDays
	}
	if pol.KeyType != "" {
		eff.KeyType = pol.KeyType
	}
	if pol.SelectorPrefix != "" {
		eff.SelectorPrefix = pol.SelectorPrefix
	}
	if pol.AutoPublishDNS != nil {
		eff.AutoPublishDNS = *pol.AutoPublishDNS
	}
	if pol.RevokeMode != "" {
		eff.RevokeMode = pol.RevokeMode
	}
}

// StageDKIMKey stores a new pending_dns selector without interrupting active signing.
// Refuses to reuse an existing or previously retired selector (RFC 6376 section 3.1).
func (d *SQLDirectory) StageDKIMKey(domain, selector, keyType string, privPEM []byte, publicTXT string) (err error) {
	kt, err := validateDKIMRotationKeyType(keyType, true)
	if err != nil {
		return err
	}
	if kt == DKIMKeyTypeDual {
		return errors.New("directory: staged dkim key_type must be rsa or ed25519")
	}
	sealed, err := d.wrapKey(wrapDKIM, string(privPEM))
	if err != nil {
		return err
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM dkim_keys WHERE domain = ? AND selector = ? FOR UPDATE`, dom, selector).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return fmt.Errorf("directory: dkim selector %q already exists for %s", selector, dom)
	}
	_, err = tx.Exec(
		`INSERT INTO dkim_keys (domain, selector, private_key, public_txt, enabled, active, status, key_type, created_at)
		 VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?)`,
		dom, selector, sealed, publicTXT, DKIMStatusPendingDNS, kt, time.Now().UnixMilli(),
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// MarkDKIMKeyDNSPublished records that the staged TXT record was published to DNS.
func (d *SQLDirectory) MarkDKIMKeyDNSPublished(domain, selector string) error {
	_, err := d.db.Exec(
		`UPDATE dkim_keys SET dns_published = 1 WHERE domain = ? AND selector = ?`,
		strings.ToLower(strings.TrimSpace(domain)), selector,
	)
	return err
}

// MarkDKIMKeyDNSVerified records the timestamp when DNS TXT propagation succeeded.
func (d *SQLDirectory) MarkDKIMKeyDNSVerified(domain, selector string, verifiedAtMs int64) error {
	if verifiedAtMs <= 0 {
		verifiedAtMs = time.Now().UnixMilli()
	}
	_, err := d.db.Exec(
		`UPDATE dkim_keys SET dns_verified_at = ? WHERE domain = ? AND selector = ? AND dns_verified_at = 0`,
		verifiedAtMs, strings.ToLower(strings.TrimSpace(domain)), selector,
	)
	return err
}

// PromoteDKIMKey atomically transitions signing to selector, clearing private keys on
// superseded active keys and placing them into retiring grace period. In dual mode,
// only superseded keys with the same key_type are retired.
func (d *SQLDirectory) PromoteDKIMKey(domain, selector string, graceDays int, nowMs int64) (err error) {
	if graceDays < 1 {
		graceDays = DefaultDKIMRotationGraceDays
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	keyType, err := ensurePromotableDKIMRow(tx, dom, selector)
	if err != nil {
		return err
	}
	dual, err := isDualDKIMModeTx(tx, dom)
	if err != nil {
		return err
	}
	retireAfterMs := nowMs + int64(graceDays)*int64(24*time.Hour/time.Millisecond)
	if err := retireSupersededDKIM(tx, dom, selector, keyType, retireAfterMs, dual); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE dkim_keys
		    SET active = 1, enabled = 1, status = ?, activated_at = ?, retire_after = 0, retired_at = 0
		  WHERE domain = ? AND selector = ?`,
		DKIMStatusActive, nowMs, dom, selector,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func retireSupersededDKIM(tx *sql.Tx, dom, selector, keyType string, retireAfterMs int64, dual bool) error {
	if dual {
		_, err := tx.Exec(
			`UPDATE dkim_keys
			    SET active = 0, enabled = 0, status = ?, private_key = '', retire_after = ?
			  WHERE domain = ? AND selector <> ? AND key_type = ? AND (active = 1 OR status = ?)`,
			DKIMStatusRetiring, retireAfterMs, dom, selector, keyType, DKIMStatusActive,
		)
		return err
	}
	_, err := tx.Exec(
		`UPDATE dkim_keys
		    SET active = 0, enabled = 0, status = ?, private_key = '', retire_after = ?
		  WHERE domain = ? AND selector <> ? AND (active = 1 OR status = ?)`,
		DKIMStatusRetiring, retireAfterMs, dom, selector, DKIMStatusActive,
	)
	return err
}

func ensurePromotableDKIMRow(tx *sql.Tx, domain, selector string) (string, error) {
	var curStatus, priv, kt, pub string
	err := tx.QueryRow(
		`SELECT status, private_key, key_type, public_txt FROM dkim_keys WHERE domain = ? AND selector = ? FOR UPDATE`,
		domain, selector,
	).Scan(&curStatus, &priv, &kt, &pub)
	if err != nil {
		return "", err
	}
	if curStatus == DKIMStatusRetired || strings.TrimSpace(priv) == "" {
		return "", fmt.Errorf("directory: cannot promote retired dkim selector %q", selector)
	}
	return normalizeStoredDKIMKeyType(kt, pub), nil
}

// RetireDKIMKey marks a selector permanently retired and ensures its private key is empty.
func (d *SQLDirectory) RetireDKIMKey(domain, selector string, nowMs int64) error {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	res, err := d.db.Exec(
		`UPDATE dkim_keys
		    SET active = 0, enabled = 0, status = ?, private_key = '', retired_at = ?
		  WHERE domain = ? AND selector = ?`,
		DKIMStatusRetired, nowMs, strings.ToLower(strings.TrimSpace(domain)), selector,
	)
	if err != nil {
		return err
	}
	n, rErr := res.RowsAffected()
	if rErr == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateDKIMRotationState updates last check/rotation timestamps and diagnostic error for domain.
func (d *SQLDirectory) UpdateDKIMRotationState(domain string, lastRotatedAtMs, lastCheckedAtMs int64, lastError string) error {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if err := ValidateDomain(dom); err != nil {
		return err
	}
	if len(lastError) > 512 {
		lastError = lastError[:512]
	}
	nowMs := time.Now().UnixMilli()
	_, err := d.db.Exec(
		`INSERT INTO dkim_rotation_policies (domain, last_rotated_at, last_checked_at, last_error, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   last_rotated_at = CASE WHEN VALUES(last_rotated_at) > 0 THEN VALUES(last_rotated_at) ELSE last_rotated_at END,
		   last_checked_at = CASE WHEN VALUES(last_checked_at) > 0 THEN VALUES(last_checked_at) ELSE last_checked_at END,
		   last_error = VALUES(last_error),
		   updated_at = VALUES(updated_at)`,
		dom, lastRotatedAtMs, lastCheckedAtMs, lastError, nowMs,
	)
	return err
}
