package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Domain onboarding verification record format and status constants.
const (
	OnboardingVerifyLabelPrefix = "_hermex-verify"
	OnboardingVerifyValuePrefix = "hermex-verification="

	DefaultOnboardingCheckIntervalMinutes = 5
	DefaultOnboardingTokenTTLHours        = 168

	OnboardingStatusPending    = "pending"
	OnboardingStatusActive     = "active"
	OnboardingStatusExpired    = "expired"
	OnboardingStatusCancelled  = "cancelled"
	OnboardingStatusSuperseded = "superseded"
	OnboardingStatusFailed     = "failed"

	OnboardingStepPending    = "pending"
	OnboardingStepOK         = "ok"
	OnboardingStepPendingDNS = "pending_dns"
	OnboardingStepTriggered  = "triggered"
	OnboardingStepSkipped    = "skipped"
	OnboardingStepFailed     = "failed"
)

// Sentinel errors returned by domain onboarding operations.
var (
	ErrOnboardingDomainExists = errors.New("directory: domain already exists")
	ErrOnboardingNotFound     = errors.New("directory: onboarding request not found")
	ErrOnboardingConflict     = errors.New("directory: onboarding request state conflict")
	ErrOnboardingExpired      = errors.New("directory: onboarding verification token expired")
)

// DomainOnboardingSettings stores cluster-wide configuration for self-service domain onboarding.
type DomainOnboardingSettings struct {
	Enabled              bool   `json:"enabled"`
	PublicSignupEnabled  bool   `json:"public_signup_enabled"`
	CheckIntervalMinutes int    `json:"check_interval_minutes"`
	TokenTTLHours        int    `json:"token_ttl_hours"`
	AutoDKIM             bool   `json:"auto_dkim"`
	AutoDNSSync          bool   `json:"auto_dns_sync"`
	AutoACME             bool   `json:"auto_acme"`
	DefaultDNSSyncMode   string `json:"default_dns_sync_mode"`
	UpdatedAt            int64  `json:"updated_at"`
}

// DefaultDomainOnboardingSettings returns safe initial defaults with public signup disabled.
func DefaultDomainOnboardingSettings() DomainOnboardingSettings {
	return DomainOnboardingSettings{
		Enabled:              true,
		PublicSignupEnabled:  false,
		CheckIntervalMinutes: DefaultOnboardingCheckIntervalMinutes,
		TokenTTLHours:        DefaultOnboardingTokenTTLHours,
		AutoDKIM:             true,
		AutoDNSSync:          true,
		AutoACME:             true,
		DefaultDNSSyncMode:   DNSSyncModeAutoRepair,
	}
}

// ValidateDomainOnboardingSettings rejects out-of-range intervals, TTLs, and sync modes.
func ValidateDomainOnboardingSettings(s DomainOnboardingSettings) error {
	if s.CheckIntervalMinutes < 1 || s.CheckIntervalMinutes > 1440 {
		return errors.New("directory: check_interval_minutes must be between 1 and 1440")
	}
	if s.TokenTTLHours < 1 || s.TokenTTLHours > 720 {
		return errors.New("directory: token_ttl_hours must be between 1 and 720")
	}
	mode := strings.ToLower(strings.TrimSpace(s.DefaultDNSSyncMode))
	if mode != DNSSyncModeAutoRepair && mode != DNSSyncModeDetectOnly {
		return errors.New("directory: default_dns_sync_mode must be auto_repair or detect_only")
	}
	return nil
}

// DomainOnboardingRequest tracks one pending or activated domain onboarding claim.
type DomainOnboardingRequest struct {
	ID                int64  `json:"id"`
	DomainName        string `json:"domain_name"`
	OrgID             int64  `json:"org_id"`
	CreateOrg         bool   `json:"create_org"`
	OrgName           string `json:"org_name,omitempty"`
	OrgDescription    string `json:"org_description,omitempty"`
	AdminLocalPart    string `json:"admin_local_part,omitempty"`
	DNSProviderID     *int64 `json:"dns_provider_id,omitempty"`
	VerifyRecordName  string `json:"verify_record_name"`
	VerifyToken       string `json:"verify_token"`
	VerifyRecordValue string `json:"verify_record_value"`
	Status            string `json:"status"`
	RequestedBy       string `json:"requested_by,omitempty"`
	RequestedIP       string `json:"requested_ip,omitempty"`
	ExpiresAt         int64  `json:"expires_at"`
	LastCheckedAt     int64  `json:"last_checked_at"`
	CheckCount        int    `json:"check_count"`
	VerifiedAt        int64  `json:"verified_at"`
	ActivatedAt       int64  `json:"activated_at"`
	DomainID          int64  `json:"domain_id"`
	ActivatedOrgID    int64  `json:"activated_org_id"`
	AdminUserID       int64  `json:"admin_user_id"`
	DKIMStatus        string `json:"dkim_status"`
	DKIMError         string `json:"dkim_error,omitempty"`
	DNSSyncStatus     string `json:"dns_sync_status"`
	DNSSyncError      string `json:"dns_sync_error,omitempty"`
	ACMEStatus        string `json:"acme_status"`
	ACMEError         string `json:"acme_error,omitempty"`
	LastError         string `json:"last_error,omitempty"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// DomainOnboardingCreateInput defines parameters for creating a verification claim.
type DomainOnboardingCreateInput struct {
	DomainName     string
	OrgID          int64
	CreateOrg      bool
	OrgName        string
	OrgDescription string
	AdminLocalPart string
	AdminPassword  string
	DNSProviderID  *int64
	RequestedBy    string
	RequestedIP    string
}

// DomainOnboardingFilter narrows ListDomainOnboardingRequests queries.
type DomainOnboardingFilter struct {
	Status string
	OrgID  int64
	Limit  int
}

// DomainOnboardingProvisioning captures step-by-step post-activation results.
type DomainOnboardingProvisioning struct {
	DKIMStatus    string
	DKIMError     string
	DNSSyncStatus string
	DNSSyncError  string
	ACMEStatus    string
	ACMEError     string
	LastError     string
}

// OnboardingVerifyRecordName returns _hermex-verify.<domain>.
func OnboardingVerifyRecordName(domain string) string {
	return OnboardingVerifyLabelPrefix + "." + strings.ToLower(strings.TrimSpace(domain))
}

// OnboardingVerifyRecordValue returns hermex-verification=<token>.
func OnboardingVerifyRecordValue(token string) string {
	return OnboardingVerifyValuePrefix + strings.TrimSpace(token)
}

// VerifyOnboardingTXTRecord matches expectedToken against returned TXT records in constant time.
func VerifyOnboardingTXTRecord(records []string, expectedToken string) bool {
	if expectedToken == "" {
		return false
	}
	want := []byte(OnboardingVerifyRecordValue(expectedToken))
	for i := range records {
		got := []byte(strings.Trim(strings.TrimSpace(records[i]), `"`))
		if len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1 {
			return true
		}
	}
	return false
}

// ValidateOnboardingDomain enforces strict FQDN syntax and rejects IP literals or wildcards.
func ValidateOnboardingDomain(domain string) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if err := ValidateDomain(dom); err != nil {
		return "", err
	}
	if len(dom) > 253 || !strings.Contains(dom, ".") {
		return "", fmt.Errorf("directory: domain %q must be a fully qualified domain name", dom)
	}
	if _, err := netip.ParseAddr(dom); err == nil {
		return "", fmt.Errorf("directory: domain %q cannot be an IP literal", dom)
	}
	for label := range strings.SplitSeq(dom, ".") {
		if !validOnboardingLabel(label) {
			return "", fmt.Errorf("directory: domain %q has an invalid label %q", dom, label)
		}
	}
	return dom, nil
}

func validOnboardingLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	return label[0] != '-' && label[len(label)-1] != '-'
}

func validateOnboardingCreateInput(in DomainOnboardingCreateInput) (DomainOnboardingCreateInput, error) {
	dom, err := ValidateOnboardingDomain(in.DomainName)
	if err != nil {
		return in, err
	}
	in.DomainName = dom
	if in.CreateOrg {
		name, oErr := validOrgName(in.OrgName)
		if oErr != nil {
			return in, oErr
		}
		in.OrgName = name
		in.OrgDescription = truncateRunes(strings.TrimSpace(in.OrgDescription), 255)
		in.OrgID = 0
	} else {
		in.OrgName = ""
		in.OrgDescription = ""
	}
	return validateOnboardingAdminInput(in)
}

func validateOnboardingAdminInput(in DomainOnboardingCreateInput) (DomainOnboardingCreateInput, error) {
	in.AdminLocalPart = strings.ToLower(strings.TrimSpace(in.AdminLocalPart))
	if in.AdminLocalPart == "" {
		return in, nil
	}
	if strings.Contains(in.AdminLocalPart, "@") {
		return in, errors.New("directory: admin_local_part must not include '@'")
	}
	if err := ValidateAddress(in.AdminLocalPart + "@" + in.DomainName); err != nil {
		return in, err
	}
	if in.AdminPassword == "" {
		return in, errors.New("directory: admin_password is required when admin_local_part is set")
	}
	return in, nil
}

func generateOnboardingSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hashOnboardingStatusToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// GetDomainOnboardingSettings returns stored onboarding settings or defaults when unconfigured.
func (d *SQLDirectory) GetDomainOnboardingSettings() (DomainOnboardingSettings, bool, error) {
	var st DomainOnboardingSettings
	var enabled, pub, autoDKIM, autoDNS, autoACME int
	err := d.db.QueryRow(
		`SELECT enabled, public_signup_enabled, check_interval_minutes, token_ttl_hours,
		        auto_dkim, auto_dns_sync, auto_acme, default_dns_sync_mode, updated_at
		   FROM domain_onboarding_settings WHERE id = 1`,
	).Scan(
		&enabled, &pub, &st.CheckIntervalMinutes, &st.TokenTTLHours,
		&autoDKIM, &autoDNS, &autoACME, &st.DefaultDNSSyncMode, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultDomainOnboardingSettings(), false, nil
	}
	if err != nil {
		return DomainOnboardingSettings{}, false, err
	}
	st.Enabled = enabled != 0
	st.PublicSignupEnabled = pub != 0
	st.AutoDKIM = autoDKIM != 0
	st.AutoDNSSync = autoDNS != 0
	st.AutoACME = autoACME != 0
	return st, true, nil
}

// SetDomainOnboardingSettings validates and persists singleton onboarding settings.
func (d *SQLDirectory) SetDomainOnboardingSettings(s DomainOnboardingSettings) error {
	s.DefaultDNSSyncMode = strings.ToLower(strings.TrimSpace(s.DefaultDNSSyncMode))
	if err := ValidateDomainOnboardingSettings(s); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err := d.db.Exec(
		`INSERT INTO domain_onboarding_settings
		   (id, enabled, public_signup_enabled, check_interval_minutes, token_ttl_hours,
		    auto_dkim, auto_dns_sync, auto_acme, default_dns_sync_mode, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   public_signup_enabled = VALUES(public_signup_enabled),
		   check_interval_minutes = VALUES(check_interval_minutes),
		   token_ttl_hours = VALUES(token_ttl_hours),
		   auto_dkim = VALUES(auto_dkim),
		   auto_dns_sync = VALUES(auto_dns_sync),
		   auto_acme = VALUES(auto_acme),
		   default_dns_sync_mode = VALUES(default_dns_sync_mode),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), boolToInt(s.PublicSignupEnabled), s.CheckIntervalMinutes, s.TokenTTLHours,
		boolToInt(s.AutoDKIM), boolToInt(s.AutoDNSSync), boolToInt(s.AutoACME), s.DefaultDNSSyncMode, now,
	)
	return err
}

func (d *SQLDirectory) checkOnboardingDomainAvailable(q rowQuerier, dom string) error {
	var exists int
	err := q.QueryRow(`SELECT 1 FROM domains WHERE domainname = ? LIMIT 1`, dom).Scan(&exists)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrOnboardingDomainExists, dom)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	aliasExists, aErr := domainAliasExists(q, dom)
	if aErr != nil {
		return aErr
	}
	if aliasExists {
		return fmt.Errorf("%w: %s already exists as a domain alias", ErrOnboardingDomainExists, dom)
	}
	return nil
}

// CreateDomainOnboardingRequest stores a pending DNS TXT verification claim and returns
// the created request alongside the one-time opaque public status token.
func (d *SQLDirectory) CreateDomainOnboardingRequest(in DomainOnboardingCreateInput) (DomainOnboardingRequest, string, error) {
	in, err := validateOnboardingCreateInput(in)
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	if err := d.checkOnboardingDomainAvailable(d.db, in.DomainName); err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	if !in.CreateOrg && in.OrgID > 0 {
		if _, found, oErr := d.GetOrg(in.OrgID); oErr != nil {
			return DomainOnboardingRequest{}, "", oErr
		} else if !found {
			return DomainOnboardingRequest{}, "", fmt.Errorf("directory: organization %d not found", in.OrgID)
		}
	}
	pwHash, ntHash, err := d.prepareOnboardingCredentials(in)
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	return d.insertOnboardingRow(in, pwHash, ntHash)
}

func (d *SQLDirectory) prepareOnboardingCredentials(in DomainOnboardingCreateInput) (string, string, error) {
	if in.AdminLocalPart == "" {
		return "", "", nil
	}
	if err := d.checkNewPassword(in.AdminPassword); err != nil {
		return "", "", err
	}
	return d.hashUserCredentials(in.AdminPassword)
}

func (d *SQLDirectory) insertOnboardingRow(in DomainOnboardingCreateInput, pwHash, ntHash string) (DomainOnboardingRequest, string, error) {
	st, _, err := d.GetDomainOnboardingSettings()
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	verifyTok, err := generateOnboardingSecret()
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	statusTok, err := generateOnboardingSecret()
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	now := time.Now().UnixMilli()
	expiresAt := now + int64(st.TokenTTLHours)*int64(time.Hour/time.Millisecond)
	recName := OnboardingVerifyRecordName(in.DomainName)
	var provID sql.NullInt64
	if in.DNSProviderID != nil && *in.DNSProviderID > 0 {
		provID = sql.NullInt64{Int64: *in.DNSProviderID, Valid: true}
	}
	res, err := d.db.Exec(
		`INSERT INTO domain_onboarding_requests
		   (domain_name, org_id, create_org, org_name, org_description,
		    admin_local_part, admin_password_hash, admin_nt_hash, dns_provider_id,
		    verify_record_name, verify_token, status_token_hash, status,
		    requested_by, requested_ip, expires_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.DomainName, in.OrgID, boolToInt(in.CreateOrg), in.OrgName, in.OrgDescription,
		in.AdminLocalPart, pwHash, ntHash, provID,
		recName, verifyTok, hashOnboardingStatusToken(statusTok), OnboardingStatusPending,
		truncateRunes(strings.TrimSpace(in.RequestedBy), 320), truncateRunes(strings.TrimSpace(in.RequestedIP), 64),
		expiresAt, now, now,
	)
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	req, found, err := d.GetDomainOnboardingRequest(id)
	if err != nil {
		return DomainOnboardingRequest{}, "", err
	}
	if !found {
		return DomainOnboardingRequest{}, "", ErrOnboardingNotFound
	}
	return req, statusTok, nil
}

const onboardingSelectCols = `id, domain_name, org_id, create_org, org_name, org_description,
	admin_local_part, dns_provider_id, verify_record_name, verify_token, status,
	requested_by, requested_ip, expires_at, last_checked_at, check_count,
	verified_at, activated_at, domain_id, activated_org_id, admin_user_id,
	dkim_status, dkim_error, dns_sync_status, dns_sync_error, acme_status, acme_error,
	last_error, created_at, updated_at`

func scanDomainOnboardingRequest(scan func(...any) error) (DomainOnboardingRequest, error) {
	var r DomainOnboardingRequest
	var createOrg int
	var provID sql.NullInt64
	err := scan(
		&r.ID, &r.DomainName, &r.OrgID, &createOrg, &r.OrgName, &r.OrgDescription,
		&r.AdminLocalPart, &provID, &r.VerifyRecordName, &r.VerifyToken, &r.Status,
		&r.RequestedBy, &r.RequestedIP, &r.ExpiresAt, &r.LastCheckedAt, &r.CheckCount,
		&r.VerifiedAt, &r.ActivatedAt, &r.DomainID, &r.ActivatedOrgID, &r.AdminUserID,
		&r.DKIMStatus, &r.DKIMError, &r.DNSSyncStatus, &r.DNSSyncError, &r.ACMEStatus, &r.ACMEError,
		&r.LastError, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return DomainOnboardingRequest{}, err
	}
	r.CreateOrg = createOrg != 0
	r.DNSProviderID = nullableInt64Ptr(provID)
	r.VerifyRecordValue = OnboardingVerifyRecordValue(r.VerifyToken)
	return r, nil
}

// GetDomainOnboardingRequest reads one onboarding request by numeric ID.
func (d *SQLDirectory) GetDomainOnboardingRequest(id int64) (DomainOnboardingRequest, bool, error) {
	row := d.db.QueryRow(`SELECT `+onboardingSelectCols+` FROM domain_onboarding_requests WHERE id = ?`, id)
	r, err := scanDomainOnboardingRequest(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainOnboardingRequest{}, false, nil
	}
	if err != nil {
		return DomainOnboardingRequest{}, false, err
	}
	return r, true, nil
}

// GetDomainOnboardingRequestByStatusToken looks up a public request using its SHA-256 token hash.
func (d *SQLDirectory) GetDomainOnboardingRequestByStatusToken(statusToken string) (DomainOnboardingRequest, bool, error) {
	tok := strings.TrimSpace(statusToken)
	if tok == "" {
		return DomainOnboardingRequest{}, false, nil
	}
	row := d.db.QueryRow(
		`SELECT `+onboardingSelectCols+` FROM domain_onboarding_requests WHERE status_token_hash = ?`,
		hashOnboardingStatusToken(tok),
	)
	r, err := scanDomainOnboardingRequest(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainOnboardingRequest{}, false, nil
	}
	if err != nil {
		return DomainOnboardingRequest{}, false, err
	}
	return r, true, nil
}

func scanDomainOnboardingRow(rows *sql.Rows) (DomainOnboardingRequest, error) {
	return scanDomainOnboardingRequest(rows.Scan)
}

// ListDomainOnboardingRequests lists onboarding claims filtered by status and optional org scope.
func (d *SQLDirectory) ListDomainOnboardingRequests(flt DomainOnboardingFilter) ([]DomainOnboardingRequest, error) {
	where, args := buildOnboardingWhere(flt)
	limit := flt.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	query := `SELECT ` + onboardingSelectCols + ` FROM domain_onboarding_requests` + where + ` ORDER BY id DESC LIMIT ?`
	return queryRows(d.db, query, args, scanDomainOnboardingRow)
}

func buildOnboardingWhere(flt DomainOnboardingFilter) (string, []any) {
	var clauses []string
	var args []any
	if s := strings.ToLower(strings.TrimSpace(flt.Status)); s != "" {
		clauses = append(clauses, `status = ?`)
		args = append(args, s)
	}
	if flt.OrgID > 0 {
		clauses = append(clauses, `org_id = ?`)
		args = append(args, flt.OrgID)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// ListPendingDomainOnboardingDue returns pending, non-expired claims whose check interval elapsed.
func (d *SQLDirectory) ListPendingDomainOnboardingDue(nowMs int64, intervalMin, limit int) ([]DomainOnboardingRequest, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	cutoff := nowMs - int64(intervalMin)*60_000
	query := `SELECT ` + onboardingSelectCols + ` FROM domain_onboarding_requests
		WHERE status = ? AND expires_at > ? AND (last_checked_at = 0 OR last_checked_at <= ?)
		ORDER BY last_checked_at ASC, id ASC LIMIT ?`
	return queryRows(d.db, query, []any{OnboardingStatusPending, nowMs, cutoff, limit}, scanDomainOnboardingRow)
}

// ExpireStaleDomainOnboardingRequests marks expired pending rows as expired.
func (d *SQLDirectory) ExpireStaleDomainOnboardingRequests(nowMs int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE domain_onboarding_requests
		    SET status = ?, last_error = 'verification token expired', updated_at = ?
		  WHERE status = ? AND expires_at <= ?`,
		OnboardingStatusExpired, nowMs, OnboardingStatusPending, nowMs,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RecordDomainOnboardingCheck increments check_count and records the latest DNS lookup outcome.
func (d *SQLDirectory) RecordDomainOnboardingCheck(id int64, checkedAtMs int64, lastErr string) error {
	_, err := d.db.Exec(
		`UPDATE domain_onboarding_requests
		    SET last_checked_at = ?, check_count = check_count + 1, last_error = ?, updated_at = ?
		  WHERE id = ?`,
		checkedAtMs, truncateRunes(lastErr, 512), checkedAtMs, id,
	)
	return err
}

// CancelDomainOnboardingRequest cancels a pending claim.
func (d *SQLDirectory) CancelDomainOnboardingRequest(id int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE domain_onboarding_requests SET status = ?, updated_at = ? WHERE id = ? AND status = ?`,
		OnboardingStatusCancelled, time.Now().UnixMilli(), id, OnboardingStatusPending,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	_, found, gErr := d.GetDomainOnboardingRequest(id)
	if gErr != nil {
		return false, gErr
	}
	if !found {
		return false, nil
	}
	return false, ErrOnboardingConflict
}

// UpdateDomainOnboardingProvisioning updates step statuses and errors after activation.
func (d *SQLDirectory) UpdateDomainOnboardingProvisioning(id int64, p DomainOnboardingProvisioning) error {
	_, err := d.db.Exec(
		`UPDATE domain_onboarding_requests
		    SET dkim_status = ?, dkim_error = ?,
		        dns_sync_status = ?, dns_sync_error = ?,
		        acme_status = ?, acme_error = ?,
		        last_error = ?, updated_at = ?
		  WHERE id = ?`,
		p.DKIMStatus, truncateRunes(p.DKIMError, 512),
		p.DNSSyncStatus, truncateRunes(p.DNSSyncError, 512),
		p.ACMEStatus, truncateRunes(p.ACMEError, 512),
		truncateRunes(p.LastError, 512), time.Now().UnixMilli(), id,
	)
	return err
}

// MarkDomainOnboardingActivationFailed records verification success with a failed activation error.
func (d *SQLDirectory) MarkDomainOnboardingActivationFailed(id, verifiedAtMs int64, msg string) error {
	now := time.Now().UnixMilli()
	_, err := d.db.Exec(
		`UPDATE domain_onboarding_requests
		    SET status = ?, verified_at = IF(verified_at = 0, ?, verified_at), last_error = ?, updated_at = ?
		  WHERE id = ?`,
		OnboardingStatusFailed, verifiedAtMs, truncateRunes(msg, 512), now, id,
	)
	return err
}

type onboardingActivateRow struct {
	domainName     string
	orgID          int64
	createOrg      bool
	orgName        string
	orgDesc        string
	adminLocal     string
	adminPWHash    string
	adminNTHash    string
	status         string
	expiresAt      int64
	verifiedAt     int64
	activatedOrgID int64
}

// ActivateDomainOnboardingRequest atomically creates/attaches the organization, domain,
// and optional initial administrator account after TXT ownership has been verified.
func (d *SQLDirectory) ActivateDomainOnboardingRequest(id int64, homedir string, maildirFor func(email string) string) (req DomainOnboardingRequest, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return DomainOnboardingRequest{}, err
	}
	defer rollbackTx(tx, &err)

	row, err := lockOnboardingActivateRow(tx, id)
	if err != nil {
		return DomainOnboardingRequest{}, err
	}
	now := time.Now().UnixMilli()
	if err := checkActivationEligible(row, now); err != nil {
		return DomainOnboardingRequest{}, err
	}
	if err := d.checkOnboardingDomainAvailable(tx, row.domainName); err != nil {
		return DomainOnboardingRequest{}, err
	}
	domID, orgID, adminID, hs, err := d.createOnboardingEntitiesTx(tx, row, homedir, maildirFor)
	if err != nil {
		return DomainOnboardingRequest{}, err
	}
	if err := finalizeOnboardingActivationTx(tx, id, row.domainName, domID, orgID, adminID, row.verifiedAt, now); err != nil {
		return DomainOnboardingRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return DomainOnboardingRequest{}, err
	}
	d.emitOnboardingActivatedEvents(domID, row, adminID, hs)
	updated, found, gErr := d.GetDomainOnboardingRequest(id)
	if gErr != nil {
		return DomainOnboardingRequest{}, gErr
	}
	if !found {
		return DomainOnboardingRequest{}, ErrOnboardingNotFound
	}
	return updated, nil
}

func lockOnboardingActivateRow(tx *sql.Tx, id int64) (onboardingActivateRow, error) {
	var r onboardingActivateRow
	var createOrg int
	err := tx.QueryRow(
		`SELECT domain_name, org_id, create_org, org_name, org_description,
		        admin_local_part, admin_password_hash, admin_nt_hash,
		        status, expires_at, verified_at, activated_org_id
		   FROM domain_onboarding_requests WHERE id = ? FOR UPDATE`, id,
	).Scan(
		&r.domainName, &r.orgID, &createOrg, &r.orgName, &r.orgDesc,
		&r.adminLocal, &r.adminPWHash, &r.adminNTHash,
		&r.status, &r.expiresAt, &r.verifiedAt, &r.activatedOrgID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrOnboardingNotFound
	}
	r.createOrg = createOrg != 0
	return r, err
}

func checkActivationEligible(row onboardingActivateRow, now int64) error {
	if row.status == OnboardingStatusPending {
		if row.expiresAt > 0 && row.expiresAt <= now {
			return ErrOnboardingExpired
		}
		return nil
	}
	if row.status == OnboardingStatusFailed && row.verifiedAt > 0 {
		return nil
	}
	return ErrOnboardingConflict
}

func (d *SQLDirectory) createOnboardingEntitiesTx(tx *sql.Tx, row onboardingActivateRow, homedir string, maildirFor func(string) string) (domID, orgID, adminID int64, hs int, err error) {
	orgID, err = resolveOnboardingOrgTx(tx, row)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	hs, err = d.DefaultHomeserver()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	domRes, err := tx.Exec(
		`INSERT INTO domains (domainname, homedir, org_id, homeserver, domain_status) VALUES (?, ?, 0, ?, 0)`,
		row.domainName, homedir, hs,
	)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	domID, err = domRes.LastInsertId()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if err := attachOnboardingOrgTx(tx, domID, orgID); err != nil {
		return 0, 0, 0, 0, err
	}
	if homedir != "" {
		if err := os.MkdirAll(homedir, 0o700); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	adminID, err = d.createOnboardingAdminTx(tx, row, domID, orgID, hs, maildirFor)
	return domID, orgID, adminID, hs, err
}

func attachOnboardingOrgTx(tx *sql.Tx, domID, orgID int64) error {
	if orgID <= 0 {
		return nil
	}
	if err := checkOrgDomainAttachTx(tx, domID, orgID); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE domains SET org_id = ? WHERE id = ?`, orgID, domID)
	return err
}

func resolveOnboardingOrgTx(tx *sql.Tx, row onboardingActivateRow) (int64, error) {
	if !row.createOrg {
		return row.orgID, nil
	}
	if row.activatedOrgID > 0 {
		return row.activatedOrgID, nil
	}
	res, err := tx.Exec(`INSERT INTO orgs (name, description) VALUES (?, ?)`, row.orgName, row.orgDesc)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *SQLDirectory) createOnboardingAdminTx(tx *sql.Tx, row onboardingActivateRow, domID, orgID int64, hs int, maildirFor func(string) string) (int64, error) {
	if row.adminLocal == "" || maildirFor == nil {
		return 0, nil
	}
	email := row.adminLocal + "@" + row.domainName
	if err := checkAddressUnclaimed(tx, email); err != nil {
		return 0, err
	}
	if err := checkOrgUserSeatTx(tx, domID, 1, 0); err != nil {
		return 0, err
	}
	maildir := maildirFor(email)
	res, err := tx.Exec(
		`INSERT INTO users
		   (username, password, nt_hash, domain_id, homeserver, maildir, lang, timezone, privilege_bits, address_status, display_type, valid_since)
		 VALUES (?, ?, ?, ?, ?, ?, '', '', ?, 0, 0, ?)`,
		email, row.adminPWHash, row.adminNTHash, domID, hs, maildir, privIMAPPOP3|privSMTP, time.Now().Unix(),
	)
	if err != nil {
		return 0, err
	}
	uid, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	role, scopeID := onboardingAdminRole(row.createOrg, domID, orgID)
	if _, err := tx.Exec(`INSERT INTO admin_roles (user_id, role, scope_id) VALUES (?, ?, ?)`, uid, role, scopeID); err != nil {
		return 0, err
	}
	return uid, d.provisionForNode(hs, maildir)
}

func onboardingAdminRole(createOrg bool, domID, orgID int64) (string, int64) {
	if createOrg && orgID > 0 {
		return "org", orgID
	}
	return "domain", domID
}

func finalizeOnboardingActivationTx(tx *sql.Tx, id int64, domainName string, domID, orgID, adminID, prevVerifiedAt, now int64) error {
	verifiedAt := prevVerifiedAt
	if verifiedAt == 0 {
		verifiedAt = now
	}
	if _, err := tx.Exec(
		`UPDATE domain_onboarding_requests
		    SET status = ?, verified_at = ?, activated_at = ?, domain_id = ?, activated_org_id = ?, admin_user_id = ?,
		        last_error = '', updated_at = ?
		  WHERE id = ?`,
		OnboardingStatusActive, verifiedAt, now, domID, orgID, adminID, now, id,
	); err != nil {
		return err
	}
	_, err := tx.Exec(
		`UPDATE domain_onboarding_requests
		    SET status = ?, last_error = 'another claim verified this domain first', updated_at = ?
		  WHERE domain_name = ? AND id <> ? AND status = ?`,
		OnboardingStatusSuperseded, now, domainName, id, OnboardingStatusPending,
	)
	return err
}

func (d *SQLDirectory) emitOnboardingActivatedEvents(domID int64, row onboardingActivateRow, adminID int64, hs int) {
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainCreated,
		DomainID:   domID,
		DomainName: row.domainName,
		Actor:      "onboarding",
		Data:       map[string]any{"domain_id": domID, "domain": row.domainName, "onboarding": true},
	})
	if adminID > 0 && row.adminLocal != "" {
		d.EmitWebhookEvent(WebhookEvent{
			EventType:  WebhookEventDirectoryUserCreated,
			DomainID:   domID,
			DomainName: row.domainName,
			Actor:      "onboarding",
			Data:       map[string]any{"user_id": adminID, "user": row.adminLocal + "@" + row.domainName, "homeserver": hs},
		})
	}
}
