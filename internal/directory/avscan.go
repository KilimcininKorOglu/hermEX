package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// GetDomainAVScan reports whether antivirus scanning is enabled for a domain's
// inbound and outbound mail. A domain with no row returns (false, false): AV is
// opt-in per tenant.
func (d *SQLDirectory) GetDomainAVScan(domain string) (inbound, outbound bool, err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	err = d.db.QueryRow(
		`SELECT av_scan_inbound, av_scan_outbound FROM domains WHERE domainname = ?`,
		dom).Scan(&inbound, &outbound)
	if errors.Is(err, sql.ErrNoRows) {
		canon, ok, cErr := d.resolveCanonicalDomain(dom)
		if cErr != nil || !ok || strings.EqualFold(canon, dom) {
			return false, false, cErr
		}
		err = d.db.QueryRow(
			`SELECT av_scan_inbound, av_scan_outbound FROM domains WHERE domainname = ?`,
			canon).Scan(&inbound, &outbound)
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, nil
		}
	}
	return inbound, outbound, err
}

// SetDomainAVScan sets a domain's inbound and outbound antivirus scanning toggles.
func (d *SQLDirectory) SetDomainAVScan(domain string, inbound, outbound bool) error {
	_, err := d.db.Exec(
		`UPDATE domains SET av_scan_inbound = ?, av_scan_outbound = ? WHERE domainname = ?`,
		inbound, outbound, strings.ToLower(strings.TrimSpace(domain)))
	return err
}

// GetDomainAVUserPolicy returns the domain's raw av_user_policy override
// ("" inherits the global av_quarantine_settings.user_av_policy).
func (d *SQLDirectory) GetDomainAVUserPolicy(domain string) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	var pol string
	err := d.db.QueryRow(
		`SELECT av_user_policy FROM domains WHERE domainname = ?`,
		dom,
	).Scan(&pol)
	if errors.Is(err, sql.ErrNoRows) {
		canon, ok, cErr := d.resolveCanonicalDomain(dom)
		if cErr != nil || !ok || strings.EqualFold(canon, dom) {
			return "", cErr
		}
		err = d.db.QueryRow(
			`SELECT av_user_policy FROM domains WHERE domainname = ?`,
			canon,
		).Scan(&pol)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
	}
	return pol, err
}

// SetDomainAVUserPolicy validates and stores the domain's av_user_policy
// ("" to inherit global, "admin_only", or "request_release").
func (d *SQLDirectory) SetDomainAVUserPolicy(domain, policy string) error {
	if !ValidAVUserPolicy(policy, true) {
		return fmt.Errorf("directory: invalid domain av_user_policy %q", policy)
	}
	_, err := d.db.Exec(
		`UPDATE domains SET av_user_policy = ? WHERE domainname = ?`,
		policy, strings.ToLower(strings.TrimSpace(domain)))
	return err
}

// EffectiveDomainAVUserPolicy resolves the active end-user AV quarantine
// policy for domain (domain override if set, else global setting).
func (d *SQLDirectory) EffectiveDomainAVUserPolicy(domain string) (string, error) {
	override, err := d.GetDomainAVUserPolicy(domain)
	if err != nil {
		return "", err
	}
	if ValidAVUserPolicy(override, false) {
		return override, nil
	}
	cfg, err := d.GetAVQuarantineSettings()
	if err != nil {
		return AVUserPolicyRequestRelease, err
	}
	return cfg.UserAVPolicy, nil
}

// DomainID resolves a domain name to its numeric id (ok=false when unknown). The
// antivirus scoping keys quarantine rows on this id.
func (d *SQLDirectory) DomainID(domain string) (id int64, ok bool, err error) {
	err = d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`,
		strings.ToLower(strings.TrimSpace(domain))).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}
