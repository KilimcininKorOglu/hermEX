package directory

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"sort"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/ssrfguard"
)

// Supported ACME DNS-01 provider kinds.
const (
	ACMEDNSProviderCloudflare   = "cloudflare"
	ACMEDNSProviderRoute53      = "route53"
	ACMEDNSProviderHetzner      = "hetzner"
	ACMEDNSProviderDigitalOcean = "digitalocean"
	ACMEDNSProviderPowerDNS     = "powerdns"
	ACMEDNSProviderRFC2136      = "rfc2136"
	ACMEDNSProviderAcmeDNS      = "acmedns"
	ACMEDNSProviderWebhook      = "webhook"
)

// ACMEDNSProvider stores reusable ACME DNS-01 solver configuration and wrapped credentials.
type ACMEDNSProvider struct {
	ID                        int64             `json:"id"`
	Name                      string            `json:"name"`
	Provider                  string            `json:"provider"`
	IsDefault                 bool              `json:"is_default"`
	Enabled                   bool              `json:"enabled"`
	DomainPatterns            []string          `json:"domain_patterns"`
	Config                    map[string]string `json:"config"`
	Credentials               map[string]string `json:"credentials,omitempty"`
	CredentialsSet            bool              `json:"credentials_set"`
	CredentialKeys            []string          `json:"credential_keys,omitempty"`
	OverrideDomain            string            `json:"override_domain"`
	Resolvers                 []string          `json:"resolvers"`
	TTLSeconds                int               `json:"ttl_seconds"`
	PropagationDelaySeconds   int               `json:"propagation_delay_seconds"`
	PropagationTimeoutSeconds int               `json:"propagation_timeout_seconds"`
	LastTestAt                int64             `json:"last_test_at"`
	LastTestOK                bool              `json:"last_test_ok"`
	LastTestError             string            `json:"last_test_error"`
	CreatedAt                 int64             `json:"created_at"`
	UpdatedAt                 int64             `json:"updated_at"`
}

const acmeDNSProviderCols = `id, name, provider, is_default, enabled, domain_patterns_json, config_json,
	credentials_enc, override_domain, resolvers_json, ttl_seconds, propagation_delay_seconds,
	propagation_timeout_seconds, last_test_at, last_test_ok, last_test_error, created_at, updated_at`

// ListACMEDNSProviders returns all configured ACME DNS-01 providers ordered with defaults first.
func (d *SQLDirectory) ListACMEDNSProviders() (out []ACMEDNSProvider, err error) {
	rows, err := d.db.Query(
		`SELECT ` + acmeDNSProviderCols + ` FROM acme_dns_providers ORDER BY is_default DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, sErr := d.scanACMEDNSProvider(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetACMEDNSProvider loads one ACME DNS-01 provider by ID.
func (d *SQLDirectory) GetACMEDNSProvider(id int64) (ACMEDNSProvider, bool, error) {
	row := d.db.QueryRow(`SELECT `+acmeDNSProviderCols+` FROM acme_dns_providers WHERE id = ?`, id)
	p, err := d.scanACMEDNSProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEDNSProvider{}, false, nil
	}
	if err != nil {
		return ACMEDNSProvider{}, false, err
	}
	return p, true, nil
}

// GetACMEDNSProviderByName loads one ACME DNS-01 provider by unique name.
func (d *SQLDirectory) GetACMEDNSProviderByName(name string) (ACMEDNSProvider, bool, error) {
	row := d.db.QueryRow(`SELECT `+acmeDNSProviderCols+` FROM acme_dns_providers WHERE name = ?`, strings.TrimSpace(name))
	p, err := d.scanACMEDNSProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEDNSProvider{}, false, nil
	}
	if err != nil {
		return ACMEDNSProvider{}, false, err
	}
	return p, true, nil
}

// CreateACMEDNSProvider validates and inserts a new ACME DNS-01 provider profile.
func (d *SQLDirectory) CreateACMEDNSProvider(p ACMEDNSProvider) (int64, error) {
	norm, err := normalizeAndValidateACMEDNSProvider(p)
	if err != nil {
		return 0, err
	}
	now := time.Now().UnixMilli()
	norm.CreatedAt, norm.UpdatedAt = now, now
	encCreds, err := d.marshalACMECredentials(norm.Credentials)
	if err != nil {
		return 0, err
	}
	patternsJSON, cfgJSON, resolversJSON, err := marshalACMEDNSMetadata(norm)
	if err != nil {
		return 0, err
	}
	return d.insertACMEDNSProviderTx(norm, patternsJSON, cfgJSON, encCreds, resolversJSON)
}

func (d *SQLDirectory) insertACMEDNSProviderTx(norm ACMEDNSProvider, patternsJSON, cfgJSON, encCreds, resolversJSON string) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if norm.IsDefault {
		if _, err := tx.Exec(`UPDATE acme_dns_providers SET is_default = 0 WHERE is_default <> 0`); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(
		`INSERT INTO acme_dns_providers (
			name, provider, is_default, enabled, domain_patterns_json, config_json, credentials_enc,
			override_domain, resolvers_json, ttl_seconds, propagation_delay_seconds, propagation_timeout_seconds,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		norm.Name, norm.Provider, boolToInt(norm.IsDefault), boolToInt(norm.Enabled),
		patternsJSON, cfgJSON, encCreds, norm.OverrideDomain, resolversJSON,
		norm.TTLSeconds, norm.PropagationDelaySeconds, norm.PropagationTimeoutSeconds,
		norm.CreatedAt, norm.UpdatedAt,
	)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateACMEDNSProvider updates an existing ACME DNS-01 provider profile.
// When clearCredentials is false and p.Credentials is empty, stored credentials are preserved.
func (d *SQLDirectory) UpdateACMEDNSProvider(p ACMEDNSProvider, clearCredentials bool) (bool, error) {
	cur, ok, err := d.GetACMEDNSProvider(p.ID)
	if err != nil || !ok {
		return ok, err
	}
	merged := mergeACMEDNSProvider(cur, p, clearCredentials)
	norm, err := normalizeAndValidateACMEDNSProvider(merged)
	if err != nil {
		return false, err
	}
	norm.UpdatedAt = time.Now().UnixMilli()
	encCreds, err := d.marshalACMECredentials(norm.Credentials)
	if err != nil {
		return false, err
	}
	patternsJSON, cfgJSON, resolversJSON, err := marshalACMEDNSMetadata(norm)
	if err != nil {
		return false, err
	}
	return d.updateACMEDNSProviderTx(norm, patternsJSON, cfgJSON, encCreds, resolversJSON)
}

func mergeACMEDNSProvider(cur, upd ACMEDNSProvider, clearCredentials bool) ACMEDNSProvider {
	merged := upd
	merged.ID = cur.ID
	if clearCredentials {
		merged.Credentials = map[string]string{}
	} else if len(upd.Credentials) == 0 {
		merged.Credentials = cur.Credentials
	}
	if merged.Config == nil {
		merged.Config = map[string]string{}
	}
	return merged
}

func (d *SQLDirectory) updateACMEDNSProviderTx(norm ACMEDNSProvider, patternsJSON, cfgJSON, encCreds, resolversJSON string) (ok bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if norm.IsDefault {
		if _, err := tx.Exec(`UPDATE acme_dns_providers SET is_default = 0 WHERE id <> ? AND is_default <> 0`, norm.ID); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(
		`UPDATE acme_dns_providers SET
			name = ?, provider = ?, is_default = ?, enabled = ?, domain_patterns_json = ?,
			config_json = ?, credentials_enc = ?, override_domain = ?, resolvers_json = ?,
			ttl_seconds = ?, propagation_delay_seconds = ?, propagation_timeout_seconds = ?, updated_at = ?
		 WHERE id = ?`,
		norm.Name, norm.Provider, boolToInt(norm.IsDefault), boolToInt(norm.Enabled), patternsJSON,
		cfgJSON, encCreds, norm.OverrideDomain, resolversJSON,
		norm.TTLSeconds, norm.PropagationDelaySeconds, norm.PropagationTimeoutSeconds, norm.UpdatedAt,
		norm.ID,
	); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteACMEDNSProvider removes a DNS-01 provider and detaches domain references.
func (d *SQLDirectory) DeleteACMEDNSProvider(id int64) (deleted bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`UPDATE domains SET acme_dns_provider_id = NULL WHERE acme_dns_provider_id = ?`, id); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE domain_dns_sync_policies SET provider_id = NULL WHERE provider_id = ?`, id); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM acme_dns_providers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecordACMEDNSProviderTest persists the latest live test result on a DNS-01 provider.
func (d *SQLDirectory) RecordACMEDNSProviderTest(id int64, ok bool, testErr string) error {
	msg := strings.TrimSpace(testErr)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	_, err := d.db.Exec(
		`UPDATE acme_dns_providers SET last_test_at = ?, last_test_ok = ?, last_test_error = ? WHERE id = ?`,
		time.Now().UnixMilli(), boolToInt(ok), msg, id)
	return err
}

// SetDomainACMEDNS updates per-domain ACME DNS provider binding and wildcard override.
func (d *SQLDirectory) SetDomainACMEDNS(domainID int64, providerID *int64, wildcard *bool) (bool, error) {
	var exists int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE id = ?`, domainID).Scan(&exists)
	if err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	}
	var pArg any
	if providerID != nil && *providerID > 0 {
		if _, ok, pErr := d.GetACMEDNSProvider(*providerID); pErr != nil {
			return false, pErr
		} else if !ok {
			return false, fmt.Errorf("directory: acme dns provider %d not found", *providerID)
		}
		pArg = *providerID
	}
	var wArg any
	if wildcard != nil {
		wArg = boolToInt(*wildcard)
	}
	_, err = d.db.Exec(
		`UPDATE domains SET acme_dns_provider_id = ?, acme_wildcard = ? WHERE id = ?`,
		pArg, wArg, domainID)
	return err == nil, err
}

// ACMEDNSConfigVersion returns a lightweight probe covering acme_dns_providers and domain overrides.
func (d *SQLDirectory) ACMEDNSConfigVersion() (version, count int64, err error) {
	err = d.db.QueryRow(
		`SELECT COALESCE(MAX(updated_at), 0), COUNT(*) FROM acme_dns_providers`).
		Scan(&version, &count)
	return version, count, err
}

// ResolveACMEDNSProviderForName resolves the effective enabled DNS-01 provider for hostOrDomain.
// Priority: (1) matched active domain explicit acme_dns_provider_id, (2) most specific domain_patterns match,
// (3) enabled default provider.
func (d *SQLDirectory) ResolveACMEDNSProviderForName(hostOrDomain string) (ACMEDNSProvider, bool, error) {
	target := normalizeDNSName(hostOrDomain)
	if target == "" {
		return ACMEDNSProvider{}, false, nil
	}
	providers, err := d.ListACMEDNSProviders()
	if err != nil {
		return ACMEDNSProvider{}, false, err
	}
	enabledByID := indexEnabledProviders(providers)
	if len(enabledByID) == 0 {
		return ACMEDNSProvider{}, false, nil
	}
	if p, ok, dErr := d.resolveExplicitDomainProvider(target, enabledByID); dErr != nil || ok {
		return p, ok, dErr
	}
	if p, ok := matchProviderByPattern(target, providers); ok {
		return p, true, nil
	}
	return findDefaultEnabledProvider(providers)
}

func indexEnabledProviders(providers []ACMEDNSProvider) map[int64]ACMEDNSProvider {
	enabledByID := make(map[int64]ACMEDNSProvider, len(providers))
	for i := range providers {
		if providers[i].Enabled {
			enabledByID[providers[i].ID] = providers[i]
		}
	}
	return enabledByID
}

func findDefaultEnabledProvider(providers []ACMEDNSProvider) (ACMEDNSProvider, bool, error) {
	for i := range providers {
		if providers[i].Enabled && providers[i].IsDefault {
			return providers[i], true, nil
		}
	}
	return ACMEDNSProvider{}, false, nil
}

func (d *SQLDirectory) resolveExplicitDomainProvider(target string, enabledByID map[int64]ACMEDNSProvider) (ACMEDNSProvider, bool, error) {
	domains, err := d.ListDomains()
	if err != nil {
		return ACMEDNSProvider{}, false, err
	}
	bestLen := -1
	var best ACMEDNSProvider
	found := false
	for i := range domains {
		dom := domains[i]
		if dom.Status != 0 || dom.ACMEDNSProviderID == nil {
			continue
		}
		dn := normalizeDNSName(dom.Name)
		if dn == "" || !nameMatchesDomain(target, dn) || len(dn) <= bestLen {
			continue
		}
		if p, ok := enabledByID[*dom.ACMEDNSProviderID]; ok {
			best, bestLen, found = p, len(dn), true
		}
	}
	return best, found, nil
}

func matchProviderByPattern(target string, providers []ACMEDNSProvider) (ACMEDNSProvider, bool) {
	bestScore := -1
	var best ACMEDNSProvider
	found := false
	for i := range providers {
		p := providers[i]
		if !p.Enabled {
			continue
		}
		for _, pat := range p.DomainPatterns {
			score := matchPatternScore(target, pat)
			if score > bestScore {
				bestScore = score
				best = p
				found = true
			}
		}
	}
	return best, found
}

func matchPatternScore(target, rawPattern string) int {
	pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawPattern), "."))
	if pat == "" {
		return -1
	}
	if pat == target {
		return 1000 + len(pat)
	}
	if suffix, ok := strings.CutPrefix(pat, "*."); ok {
		if target == suffix || strings.HasSuffix(target, "."+suffix) {
			return 500 + len(suffix)
		}
		return -1
	}
	if strings.HasSuffix(target, "."+pat) {
		return len(pat)
	}
	return -1
}

func nameMatchesDomain(target, domain string) bool {
	return target == domain || strings.HasSuffix(target, "."+domain)
}

func normalizeDNSName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.TrimPrefix(s, "*.")
	return strings.TrimSuffix(s, ".")
}

func (d *SQLDirectory) scanACMEDNSProvider(s rowScanner) (ACMEDNSProvider, error) {
	var p ACMEDNSProvider
	var isDef, enabled, lastTestOK int
	var patternsJSON, cfgJSON, credEnc, resolversJSON string
	err := s.Scan(
		&p.ID, &p.Name, &p.Provider, &isDef, &enabled, &patternsJSON, &cfgJSON,
		&credEnc, &p.OverrideDomain, &resolversJSON, &p.TTLSeconds, &p.PropagationDelaySeconds,
		&p.PropagationTimeoutSeconds, &p.LastTestAt, &lastTestOK, &p.LastTestError,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return ACMEDNSProvider{}, err
	}
	p.IsDefault = isDef != 0
	p.Enabled = enabled != 0
	p.LastTestOK = lastTestOK != 0
	if uErr := unmarshalStringSlice(patternsJSON, &p.DomainPatterns); uErr != nil {
		return ACMEDNSProvider{}, uErr
	}
	if uErr := unmarshalStringMap(cfgJSON, &p.Config); uErr != nil {
		return ACMEDNSProvider{}, uErr
	}
	if uErr := unmarshalStringSlice(resolversJSON, &p.Resolvers); uErr != nil {
		return ACMEDNSProvider{}, uErr
	}
	creds, wrapped, err := d.unmarshalACMECredentials(credEnc)
	if err != nil {
		return ACMEDNSProvider{}, err
	}
	p.Credentials = creds
	p.CredentialsSet = len(creds) > 0
	p.CredentialKeys = sortedMapKeys(creds)
	d.maybeRewrapACMECredentials(p.ID, creds, wrapped)
	return p, nil
}

func (d *SQLDirectory) marshalACMECredentials(creds map[string]string) (string, error) {
	if len(creds) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	return d.wrapKey(wrapACMEDNSCredentials, string(raw))
}

func (d *SQLDirectory) unmarshalACMECredentials(stored string) (map[string]string, bool, error) {
	if strings.TrimSpace(stored) == "" {
		return map[string]string{}, false, nil
	}
	u, err := d.unwrapKey(wrapACMEDNSCredentials, stored)
	if err != nil {
		return nil, u.wrapped, err
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(u.plain), &out); err != nil {
		return nil, u.wrapped, err
	}
	return out, u.wrapped, nil
}

func (d *SQLDirectory) maybeRewrapACMECredentials(id int64, creds map[string]string, wrapped bool) {
	if len(creds) == 0 || !d.rewrapNeeded(wrapped) {
		return
	}
	sealed, err := d.marshalACMECredentials(creds)
	if err != nil {
		d.warn("directory.acme_dns.rewrap_fail", err, logging.Fields{"id": id})
		return
	}
	if _, err := d.db.Exec(`UPDATE acme_dns_providers SET credentials_enc = ? WHERE id = ?`, sealed, id); err != nil {
		d.warn("directory.acme_dns.rewrap_fail", err, logging.Fields{"id": id})
	}
}

func marshalACMEDNSMetadata(p ACMEDNSProvider) (patternsJSON, cfgJSON, resolversJSON string, err error) {
	patBytes, err := json.Marshal(p.DomainPatterns)
	if err != nil {
		return "", "", "", err
	}
	cfgBytes, err := json.Marshal(p.Config)
	if err != nil {
		return "", "", "", err
	}
	resBytes, err := json.Marshal(p.Resolvers)
	if err != nil {
		return "", "", "", err
	}
	return string(patBytes), string(cfgBytes), string(resBytes), nil
}

func unmarshalStringSlice(raw string, dst *[]string) error {
	if strings.TrimSpace(raw) == "" {
		*dst = nil
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

func unmarshalStringMap(raw string, dst *map[string]string) error {
	if strings.TrimSpace(raw) == "" {
		*dst = map[string]string{}
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if strings.TrimSpace(v) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func normalizeAndValidateACMEDNSProvider(p ACMEDNSProvider) (ACMEDNSProvider, error) {
	out := p
	out.Name = strings.TrimSpace(out.Name)
	out.Provider = strings.ToLower(strings.TrimSpace(out.Provider))
	out.OverrideDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(out.OverrideDomain), "."))
	out.Config = cloneTrimmedMap(out.Config, false)
	out.Credentials = cloneTrimmedMap(out.Credentials, true)
	out.DomainPatterns = cleanNonEmptySlice(out.DomainPatterns, true)
	out.Resolvers = cleanNonEmptySlice(out.Resolvers, false)
	if err := validateACMEDNSBasics(&out); err != nil {
		return ACMEDNSProvider{}, err
	}
	if err := validateACMEDNSProviderSpecific(out); err != nil {
		return ACMEDNSProvider{}, err
	}
	return out, nil
}

func validateACMEDNSBasics(out *ACMEDNSProvider) error {
	if out.Name == "" || len(out.Name) > 128 {
		return errors.New("directory: acme dns provider name is required (max 128 chars)")
	}
	if err := validateACMEDNSTimings(out); err != nil {
		return err
	}
	if out.OverrideDomain != "" && !validACMEOverrideDomain(out.OverrideDomain) {
		return fmt.Errorf("directory: invalid override_domain %q", out.OverrideDomain)
	}
	return validateACMEDNSResolversAndPatterns(out.Resolvers, out.DomainPatterns)
}

func validateACMEDNSTimings(out *ACMEDNSProvider) error {
	if out.TTLSeconds == 0 {
		out.TTLSeconds = 120
	}
	if out.TTLSeconds < 10 || out.TTLSeconds > 86400 {
		return errors.New("directory: ttl_seconds must be between 10 and 86400")
	}
	if out.PropagationDelaySeconds < 0 || out.PropagationDelaySeconds > 600 {
		return errors.New("directory: propagation_delay_seconds must be between 0 and 600")
	}
	if out.PropagationTimeoutSeconds == 0 {
		out.PropagationTimeoutSeconds = 120
	}
	if out.PropagationTimeoutSeconds != -1 && (out.PropagationTimeoutSeconds < 10 || out.PropagationTimeoutSeconds > 1800) {
		return errors.New("directory: propagation_timeout_seconds must be -1 or between 10 and 1800")
	}
	return nil
}

func validACMEOverrideDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	last := len(labels) - 1
	for i, lbl := range labels {
		if !validACMEOverrideLabel(lbl, i == last) {
			return false
		}
	}
	return true
}

func validACMEOverrideLabel(lbl string, isTLD bool) bool {
	if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
		return false
	}
	hasAlnum := false
	for _, r := range lbl {
		if !isACMEOverrideRune(r, isTLD) {
			return false
		}
		hasAlnum = hasAlnum || isASCIIAlnum(r)
	}
	return hasAlnum
}

func isACMEOverrideRune(r rune, isTLD bool) bool {
	if isASCIIAlnum(r) || r == '-' {
		return true
	}
	return !isTLD && r == '_'
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func validateACMEDNSResolversAndPatterns(resolvers, patterns []string) error {
	for _, r := range resolvers {
		host := r
		if h, _, err := net.SplitHostPort(r); err == nil {
			host = h
		}
		if net.ParseIP(host) == nil && ValidateDomain(host) != nil {
			return fmt.Errorf("directory: invalid DNS resolver %q", r)
		}
	}
	for _, pat := range patterns {
		clean := strings.TrimPrefix(pat, "*.")
		if clean == "" || ValidateDomain(clean) != nil {
			return fmt.Errorf("directory: invalid domain pattern %q", pat)
		}
	}
	return nil
}

func validateACMEDNSProviderSpecific(p ACMEDNSProvider) error {
	allowInternal := strings.EqualFold(p.Config["allow_internal"], "true")
	switch p.Provider {
	case ACMEDNSProviderCloudflare:
		return validateRequiredKeys(p, []string{"api_token"}, "endpoint", allowInternal)
	case ACMEDNSProviderRoute53:
		return validateRequiredKeys(p, []string{"access_key_id", "secret_access_key"}, "endpoint", allowInternal)
	case ACMEDNSProviderHetzner:
		return validateHetznerProvider(p, allowInternal)
	case ACMEDNSProviderDigitalOcean:
		return validateRequiredKeys(p, []string{"api_token"}, "endpoint", allowInternal)
	case ACMEDNSProviderPowerDNS:
		return validatePowerDNSProvider(p, allowInternal)
	case ACMEDNSProviderRFC2136:
		return validateRFC2136Provider(p)
	case ACMEDNSProviderAcmeDNS:
		return validateAcmeDNSProvider(p, allowInternal)
	case ACMEDNSProviderWebhook:
		return validateWebhookProvider(p, allowInternal)
	default:
		return fmt.Errorf("directory: unsupported acme dns provider %q", p.Provider)
	}
}

func validateRequiredKeys(p ACMEDNSProvider, credKeys []string, urlCfgKey string, allowInternal bool) error {
	for _, k := range credKeys {
		if strings.TrimSpace(p.Credentials[k]) == "" {
			return fmt.Errorf("directory: provider %s requires credential %q", p.Provider, k)
		}
	}
	if ep := strings.TrimSpace(p.Config[urlCfgKey]); ep != "" {
		return ssrfguard.ValidateURL(ep, allowInternal)
	}
	return nil
}

func validateHetznerProvider(p ACMEDNSProvider, allowInternal bool) error {
	mode := strings.ToLower(strings.TrimSpace(p.Config["mode"]))
	if mode != "" && mode != "cloud" && mode != "legacy" {
		return fmt.Errorf("directory: unsupported hetzner mode %q", p.Config["mode"])
	}
	return validateRequiredKeys(p, []string{"api_token"}, "endpoint", allowInternal)
}

func validatePowerDNSProvider(p ACMEDNSProvider, allowInternal bool) error {
	if strings.TrimSpace(p.Config["server_url"]) == "" {
		return errors.New("directory: powerdns requires config server_url")
	}
	if err := ssrfguard.ValidateURL(p.Config["server_url"], allowInternal); err != nil {
		return err
	}
	if strings.TrimSpace(p.Credentials["api_key"]) == "" {
		return errors.New("directory: powerdns requires credential api_key")
	}
	return nil
}

func validateRFC2136Provider(p ACMEDNSProvider) error {
	server := strings.TrimSpace(p.Config["server"])
	if server == "" {
		return errors.New("directory: rfc2136 requires config server (host:port)")
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		return fmt.Errorf("directory: rfc2136 server must be host:port: %w", err)
	}
	if proto := strings.ToLower(strings.TrimSpace(p.Config["protocol"])); proto != "" && proto != "udp" && proto != "tcp" {
		return fmt.Errorf("directory: rfc2136 protocol must be udp or tcp")
	}
	return validateTSIGFields(p)
}

func validateTSIGFields(p ACMEDNSProvider) error {
	name := strings.TrimSpace(p.Config["tsig_key_name"])
	secret := strings.TrimSpace(p.Credentials["tsig_secret"])
	if name == "" && secret == "" {
		return nil
	}
	if name == "" || secret == "" {
		return errors.New("directory: rfc2136 TSIG requires both config tsig_key_name and credential tsig_secret")
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return fmt.Errorf("directory: invalid base64 tsig_secret: %w", err)
	}
	alg := strings.ToLower(strings.TrimSpace(p.Config["tsig_algorithm"]))
	switch alg {
	case "", "hmac-sha256", "hmac-sha512", "hmac-sha1", "hmac-md5":
		return nil
	}
	return fmt.Errorf("directory: unsupported rfc2136 tsig_algorithm %q", p.Config["tsig_algorithm"])
}

func validateAcmeDNSProvider(p ACMEDNSProvider, allowInternal bool) error {
	if strings.TrimSpace(p.Config["server_url"]) == "" {
		return errors.New("directory: acmedns requires config server_url")
	}
	if err := ssrfguard.ValidateURL(p.Config["server_url"], allowInternal); err != nil {
		return err
	}
	for _, k := range []string{"username", "password", "subdomain"} {
		if strings.TrimSpace(p.Credentials[k]) == "" {
			return fmt.Errorf("directory: acmedns requires credential %q", k)
		}
	}
	return nil
}

func validateWebhookProvider(p ACMEDNSProvider, allowInternal bool) error {
	ep := strings.TrimSpace(p.Config["endpoint"])
	if ep == "" {
		return errors.New("directory: webhook requires config endpoint")
	}
	return ssrfguard.ValidateURL(ep, allowInternal)
}

func cloneTrimmedMap(in map[string]string, dropEmpty bool) map[string]string {
	out := make(map[string]string, len(in))
	if in == nil {
		return out
	}
	maps.Copy(out, in)
	for k, v := range out {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(v)
		if tk != k {
			delete(out, k)
		}
		if tk == "" || (dropEmpty && tv == "") {
			delete(out, tk)
			continue
		}
		out[tk] = tv
	}
	return out
}

func nullableInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func nullableBoolPtr(v sql.NullInt64) *bool {
	if !v.Valid {
		return nil
	}
	out := v.Int64 != 0
	return &out
}

func cleanNonEmptySlice(in []string, lower bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range in {
		v := strings.TrimSpace(item)
		if lower {
			v = strings.ToLower(strings.TrimSuffix(v, "."))
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
