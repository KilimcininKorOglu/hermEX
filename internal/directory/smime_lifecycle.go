package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// S/MIME lifecycle and gateway encryption constants.
const (
	SMIMEProtocolACMEEmail = "acme_email"
	SMIMEProtocolEST       = "est"
	SMIMEProtocolSCEP      = "scep"

	SMIMEKeyAlgRSA2048   = "rsa2048"
	SMIMEKeyAlgECDSAP256 = "ecdsa_p256"

	SMIMEKeyUsageDual    = "dual"
	SMIMEKeyUsageSign    = "sign"
	SMIMEKeyUsageEncrypt = "encrypt"

	SMIMEESTAuthNone  = "none"
	SMIMEESTAuthBasic = "basic"
	SMIMEESTAuthMTLS  = "mtls"

	SMIMECertActive         = "active"
	SMIMECertPendingACME    = "pending_acme"
	SMIMECertPendingSCEP    = "pending_scep"
	SMIMECertRenewing       = "renewing"
	SMIMECertFailed         = "failed"
	SMIMECertRevoked        = "revoked"
	SMIMECertSkippedBrowser = "skipped_browser"

	GatewayEncModeSMIME   = "smime"
	GatewayEncModeOpenPGP = "openpgp"
	GatewayEncModeAuto    = "auto"

	GatewayEncPolicyRequire       = "require"
	GatewayEncPolicyOpportunistic = "opportunistic"

	GatewayKeyKindSMIMECert  = "smime_cert"
	GatewayKeyKindOpenPGPKey = "openpgp_key"

	GatewayEncOutcomeEncrypted = "encrypted"
	GatewayEncOutcomePlaintext = "plaintext"
	GatewayEncOutcomeRejected  = "rejected"
	GatewayEncOutcomeSkipped   = "skipped"
	GatewayEncOutcomeFailed    = "failed"
)

// SMIMEIssuerProfile configures an automated ACME email-reply-00, EST, or SCEP issuer.
type SMIMEIssuerProfile struct {
	ID                    int64  `json:"id"`
	DomainID              int64  `json:"domain_id"`
	DomainName            string `json:"domain_name,omitempty"`
	Name                  string `json:"name"`
	Protocol              string `json:"protocol"`
	Enabled               bool   `json:"enabled"`
	AutoEnroll            bool   `json:"auto_enroll"`
	AutoRenew             bool   `json:"auto_renew"`
	RenewBeforeDays       int    `json:"renew_before_days"`
	KeyAlgorithm          string `json:"key_algorithm"`
	KeyUsageMode          string `json:"key_usage_mode"`
	EndpointURL           string `json:"endpoint_url"`
	ACMEAccountEmail      string `json:"acme_account_email,omitempty"`
	ACMEAccountKeyPEM     string `json:"acme_account_key_pem,omitempty"`
	ACMEEABKID            string `json:"acme_eab_kid,omitempty"`
	ACMEEABHMACKey        string `json:"acme_eab_hmac_key,omitempty"`
	ESTAuthMode           string `json:"est_auth_mode,omitempty"`
	ESTUsername           string `json:"est_username,omitempty"`
	ESTPassword           string `json:"est_password,omitempty"`
	ESTClientCertPEM      string `json:"est_client_cert_pem,omitempty"`
	ESTClientKeyPEM       string `json:"est_client_key_pem,omitempty"`
	SCEPChallengePassword string `json:"scep_challenge_password,omitempty"`
	CARootPEM             string `json:"ca_root_pem,omitempty"`
	AllowInternal         bool   `json:"allow_internal"`
	HasACMEAccountKey     bool   `json:"has_acme_account_key"`
	HasACMEEABHMAC        bool   `json:"has_acme_eab_hmac"`
	HasESTPassword        bool   `json:"has_est_password"`
	HasESTClientCert      bool   `json:"has_est_client_cert"`
	HasESTClientKey       bool   `json:"has_est_client_key"`
	HasSCEPChallenge      bool   `json:"has_scep_challenge"`
	CreatedAt             int64  `json:"created_at"`
	UpdatedAt             int64  `json:"updated_at"`
}

// Redacted strips all secrets and private keys while keeping presence flags.
func (p SMIMEIssuerProfile) Redacted() SMIMEIssuerProfile {
	p.HasACMEAccountKey = p.HasACMEAccountKey || strings.TrimSpace(p.ACMEAccountKeyPEM) != ""
	p.HasACMEEABHMAC = p.HasACMEEABHMAC || strings.TrimSpace(p.ACMEEABHMACKey) != ""
	p.HasESTPassword = p.HasESTPassword || strings.TrimSpace(p.ESTPassword) != ""
	p.HasESTClientCert = p.HasESTClientCert || strings.TrimSpace(p.ESTClientCertPEM) != ""
	p.HasESTClientKey = p.HasESTClientKey || strings.TrimSpace(p.ESTClientKeyPEM) != ""
	p.HasSCEPChallenge = p.HasSCEPChallenge || strings.TrimSpace(p.SCEPChallengePassword) != ""
	p.ACMEAccountKeyPEM = ""
	p.ACMEEABHMACKey = ""
	p.ESTPassword = ""
	p.ESTClientKeyPEM = ""
	p.SCEPChallengePassword = ""
	return p
}

// SMIMEUserCert tracks one user's managed S/MIME certificate and pending enrollment state.
type SMIMEUserCert struct {
	ID                   int64  `json:"id"`
	DomainID             int64  `json:"domain_id"`
	DomainName           string `json:"domain_name,omitempty"`
	Username             string `json:"username"`
	ProfileID            int64  `json:"profile_id"`
	Status               string `json:"status"`
	Subject              string `json:"subject,omitempty"`
	Issuer               string `json:"issuer,omitempty"`
	SerialNumber         string `json:"serial_number,omitempty"`
	FingerprintSHA256    string `json:"fingerprint_sha256,omitempty"`
	NotBefore            int64  `json:"not_before"`
	NotAfter             int64  `json:"not_after"`
	CertPEM              string `json:"cert_pem,omitempty"`
	PendingOrderURL      string `json:"pending_order_url,omitempty"`
	PendingAuthzURL      string `json:"pending_authz_url,omitempty"`
	PendingChallengeURL  string `json:"pending_challenge_url,omitempty"`
	PendingChallengeFrom string `json:"pending_challenge_from,omitempty"`
	PendingTokenPart2    string `json:"pending_token_part2,omitempty"`
	PendingCSRDERB64     string `json:"pending_csr_der_b64,omitempty"`
	PendingKeyPEM        string `json:"pending_key_pem,omitempty"`
	PendingTxID          string `json:"pending_tx_id,omitempty"`
	LastError            string `json:"last_error,omitempty"`
	LastAttemptAt        int64  `json:"last_attempt_at"`
	RenewedAt            int64  `json:"renewed_at"`
	CreatedAt            int64  `json:"created_at"`
	UpdatedAt            int64  `json:"updated_at"`
}

// Redacted strips pending private key material and ACME challenge token before returning over APIs.
func (c SMIMEUserCert) Redacted() SMIMEUserCert {
	c.PendingKeyPEM = ""
	c.PendingTokenPart2 = ""
	c.PendingCSRDERB64 = ""
	return c
}

// GatewayEncryptionRule defines automatic outbound encryption policy for partner domains or addresses.
type GatewayEncryptionRule struct {
	ID                  int64  `json:"id"`
	DomainID            int64  `json:"domain_id"`
	DomainName          string `json:"domain_name,omitempty"`
	Name                string `json:"name"`
	PartnerDomain       string `json:"partner_domain,omitempty"`
	PartnerEmail        string `json:"partner_email,omitempty"`
	Enabled             bool   `json:"enabled"`
	Priority            int    `json:"priority"`
	Mode                string `json:"mode"`
	Policy              string `json:"policy"`
	AutoSign            bool   `json:"auto_sign"`
	EncryptSentCopy     bool   `json:"encrypt_sent_copy"`
	LookupDNSSMIMEA     bool   `json:"lookup_dns_smimea"`
	LookupDNSOpenPGPKey bool   `json:"lookup_dns_openpgpkey"`
	LookupWKD           bool   `json:"lookup_wkd"`
	SMIMECipher         string `json:"smime_cipher"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// GatewayPartnerKey stores an administrator-pinned partner S/MIME certificate or OpenPGP public key.
type GatewayPartnerKey struct {
	ID            int64  `json:"id"`
	DomainID      int64  `json:"domain_id"`
	DomainName    string `json:"domain_name,omitempty"`
	PartnerDomain string `json:"partner_domain,omitempty"`
	PartnerEmail  string `json:"partner_email,omitempty"`
	Kind          string `json:"kind"`
	Label         string `json:"label,omitempty"`
	Fingerprint   string `json:"fingerprint"`
	Subject       string `json:"subject,omitempty"`
	NotAfter      int64  `json:"not_after"`
	KeyData       string `json:"key_data"`
	Enabled       bool   `json:"enabled"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// GatewayEncryptionEvent records one outbound gateway encryption decision.
type GatewayEncryptionEvent struct {
	ID        int64  `json:"id"`
	DomainID  int64  `json:"domain_id"`
	RuleID    int64  `json:"rule_id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Protocol  string `json:"protocol"`
	Signed    bool   `json:"signed"`
	Outcome   string `json:"outcome"`
	KeySource string `json:"key_source"`
	ErrorMsg  string `json:"error_msg,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// NormalizeSMIMEIssuerProfile applies defaults and canonical lowercase formatting.
func NormalizeSMIMEIssuerProfile(p SMIMEIssuerProfile) SMIMEIssuerProfile {
	p.Name = strings.TrimSpace(p.Name)
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	p.KeyAlgorithm = normalizeChoice(p.KeyAlgorithm, SMIMEKeyAlgECDSAP256)
	p.KeyUsageMode = normalizeChoice(p.KeyUsageMode, SMIMEKeyUsageDual)
	p.ESTAuthMode = normalizeChoice(p.ESTAuthMode, SMIMEESTAuthNone)
	p.EndpointURL = strings.TrimRight(strings.TrimSpace(p.EndpointURL), "/")
	p.ACMEAccountEmail = strings.ToLower(strings.TrimSpace(p.ACMEAccountEmail))
	p.ACMEEABKID = strings.TrimSpace(p.ACMEEABKID)
	p.ESTUsername = strings.TrimSpace(p.ESTUsername)
	if p.RenewBeforeDays <= 0 {
		p.RenewBeforeDays = 30
	}
	return p
}

// ValidateSMIMEIssuerProfile validates protocol, endpoint URL, key options, and bounds.
func ValidateSMIMEIssuerProfile(p SMIMEIssuerProfile) error {
	if p.Name == "" {
		return errors.New("issuer profile name is required")
	}
	if err := validateSMIMEIssuerProtocol(p.Protocol); err != nil {
		return err
	}
	if err := validateSMIMEIssuerEnums(p); err != nil {
		return err
	}
	if p.RenewBeforeDays < 1 || p.RenewBeforeDays > 180 {
		return errors.New("renew_before_days must be between 1 and 180")
	}
	return validateSMIMEIssuerURL(p.EndpointURL)
}

func validateSMIMEIssuerProtocol(proto string) error {
	if proto != SMIMEProtocolACMEEmail && proto != SMIMEProtocolEST && proto != SMIMEProtocolSCEP {
		return errors.New("protocol must be acme_email, est, or scep")
	}
	return nil
}

func validateSMIMEIssuerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid endpoint_url %q", raw)
	}
	return nil
}

func validateSMIMEIssuerEnums(p SMIMEIssuerProfile) error {
	if p.KeyAlgorithm != SMIMEKeyAlgRSA2048 && p.KeyAlgorithm != SMIMEKeyAlgECDSAP256 {
		return errors.New("key_algorithm must be rsa2048 or ecdsa_p256")
	}
	if p.KeyUsageMode != SMIMEKeyUsageDual && p.KeyUsageMode != SMIMEKeyUsageSign && p.KeyUsageMode != SMIMEKeyUsageEncrypt {
		return errors.New("key_usage_mode must be dual, sign, or encrypt")
	}
	if p.ESTAuthMode != SMIMEESTAuthNone && p.ESTAuthMode != SMIMEESTAuthBasic && p.ESTAuthMode != SMIMEESTAuthMTLS {
		return errors.New("est_auth_mode must be none, basic, or mtls")
	}
	return nil
}

// NormalizeGatewayEncryptionRule fills defaults and lowercases partner matchers.
func NormalizeGatewayEncryptionRule(r GatewayEncryptionRule) GatewayEncryptionRule {
	r.Name = strings.TrimSpace(r.Name)
	r.PartnerDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.PartnerDomain), "@"))
	r.PartnerEmail = strings.ToLower(strings.TrimSpace(r.PartnerEmail))
	r.Mode = normalizeChoice(r.Mode, GatewayEncModeAuto)
	r.Policy = normalizeChoice(r.Policy, GatewayEncPolicyOpportunistic)
	r.SMIMECipher = normalizeChoice(r.SMIMECipher, SMIMECipherAES256GCM)
	if r.Priority <= 0 {
		r.Priority = 100
	}
	return r
}

// ValidateGatewayEncryptionRule checks partner matcher, mode, policy, and cipher.
func ValidateGatewayEncryptionRule(r GatewayEncryptionRule) error {
	if r.Name == "" {
		return errors.New("rule name is required")
	}
	if r.PartnerDomain == "" && r.PartnerEmail == "" {
		return errors.New("partner_domain or partner_email is required")
	}
	if r.Mode != GatewayEncModeSMIME && r.Mode != GatewayEncModeOpenPGP && r.Mode != GatewayEncModeAuto {
		return errors.New("mode must be smime, openpgp, or auto")
	}
	if r.Policy != GatewayEncPolicyRequire && r.Policy != GatewayEncPolicyOpportunistic {
		return errors.New("policy must be require or opportunistic")
	}
	return ValidSMIMECipher(r.SMIMECipher)
}

// ValidateGatewayPartnerKey checks key kind, matcher, fingerprint, and key payload.
func ValidateGatewayPartnerKey(k GatewayPartnerKey) error {
	if k.Kind != GatewayKeyKindSMIMECert && k.Kind != GatewayKeyKindOpenPGPKey {
		return errors.New("kind must be smime_cert or openpgp_key")
	}
	if strings.TrimSpace(k.PartnerDomain) == "" && strings.TrimSpace(k.PartnerEmail) == "" {
		return errors.New("partner_domain or partner_email is required")
	}
	if strings.TrimSpace(k.Fingerprint) == "" || strings.TrimSpace(k.KeyData) == "" {
		return errors.New("fingerprint and key_data are required")
	}
	return nil
}

// CreateSMIMEIssuerProfile persists a new issuer profile with encrypted secrets.
func (d *SQLDirectory) CreateSMIMEIssuerProfile(p SMIMEIssuerProfile) (SMIMEIssuerProfile, error) {
	p = NormalizeSMIMEIssuerProfile(p)
	if err := ValidateSMIMEIssuerProfile(p); err != nil {
		return SMIMEIssuerProfile{}, err
	}
	wrapped, err := d.wrapIssuerSecrets(p)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(`
		INSERT INTO smime_issuer_profiles (
			domain_id, name, protocol, enabled, auto_enroll, auto_renew, renew_before_days,
			key_algorithm, key_usage_mode, endpoint_url, acme_account_email, acme_account_key_pem,
			acme_eab_kid, acme_eab_hmac_key, est_auth_mode, est_username, est_password,
			est_client_cert_pem, est_client_key_pem, scep_challenge_password, ca_root_pem,
			allow_internal, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.DomainID, p.Name, p.Protocol, boolToInt(p.Enabled), boolToInt(p.AutoEnroll), boolToInt(p.AutoRenew), p.RenewBeforeDays,
		p.KeyAlgorithm, p.KeyUsageMode, p.EndpointURL, p.ACMEAccountEmail, wrapped.acmeKey,
		p.ACMEEABKID, wrapped.eabHMAC, p.ESTAuthMode, p.ESTUsername, wrapped.estPass,
		p.ESTClientCertPEM, wrapped.estKey, wrapped.scepPass, p.CARootPEM,
		boolToInt(p.AllowInternal), now, now,
	)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	saved, _, gerr := d.GetSMIMEIssuerProfile(id)
	return saved, gerr
}

// UpdateSMIMEIssuerProfile updates an existing issuer profile while preserving omitted secrets.
func (d *SQLDirectory) UpdateSMIMEIssuerProfile(p SMIMEIssuerProfile) (SMIMEIssuerProfile, bool, error) {
	p = NormalizeSMIMEIssuerProfile(p)
	if err := ValidateSMIMEIssuerProfile(p); err != nil {
		return SMIMEIssuerProfile{}, false, err
	}
	cur, found, err := d.GetSMIMEIssuerProfile(p.ID)
	if err != nil || !found {
		return SMIMEIssuerProfile{}, found, err
	}
	p = mergeIssuerSecrets(p, cur)
	wrapped, err := d.wrapIssuerSecrets(p)
	if err != nil {
		return SMIMEIssuerProfile{}, false, err
	}
	_, err = d.db.Exec(`
		UPDATE smime_issuer_profiles SET
			domain_id=?, name=?, protocol=?, enabled=?, auto_enroll=?, auto_renew=?, renew_before_days=?,
			key_algorithm=?, key_usage_mode=?, endpoint_url=?, acme_account_email=?, acme_account_key_pem=?,
			acme_eab_kid=?, acme_eab_hmac_key=?, est_auth_mode=?, est_username=?, est_password=?,
			est_client_cert_pem=?, est_client_key_pem=?, scep_challenge_password=?, ca_root_pem=?,
			allow_internal=?, updated_at=?
		WHERE id=?`,
		p.DomainID, p.Name, p.Protocol, boolToInt(p.Enabled), boolToInt(p.AutoEnroll), boolToInt(p.AutoRenew), p.RenewBeforeDays,
		p.KeyAlgorithm, p.KeyUsageMode, p.EndpointURL, p.ACMEAccountEmail, wrapped.acmeKey,
		p.ACMEEABKID, wrapped.eabHMAC, p.ESTAuthMode, p.ESTUsername, wrapped.estPass,
		p.ESTClientCertPEM, wrapped.estKey, wrapped.scepPass, p.CARootPEM,
		boolToInt(p.AllowInternal), time.Now().Unix(), p.ID,
	)
	if err != nil {
		return SMIMEIssuerProfile{}, false, err
	}
	saved, _, gerr := d.GetSMIMEIssuerProfile(p.ID)
	return saved, true, gerr
}

type wrappedIssuerSecrets struct {
	acmeKey  string
	eabHMAC  string
	estPass  string
	estKey   string
	scepPass string
}

func (d *SQLDirectory) wrapIssuerSecrets(p SMIMEIssuerProfile) (wrappedIssuerSecrets, error) {
	var w wrappedIssuerSecrets
	var err error
	if w.acmeKey, err = d.wrapKey(wrapSMIMEACMEAccountKey, p.ACMEAccountKeyPEM); err != nil {
		return w, err
	}
	if w.eabHMAC, err = d.wrapKey(wrapSMIMEACMEEABHMAC, p.ACMEEABHMACKey); err != nil {
		return w, err
	}
	if w.estPass, err = d.wrapKey(wrapSMIMEESTPassword, p.ESTPassword); err != nil {
		return w, err
	}
	if w.estKey, err = d.wrapKey(wrapSMIMEESTClientKey, p.ESTClientKeyPEM); err != nil {
		return w, err
	}
	w.scepPass, err = d.wrapKey(wrapSMIMESCEPChallenge, p.SCEPChallengePassword)
	return w, err
}

func mergeIssuerSecrets(next, cur SMIMEIssuerProfile) SMIMEIssuerProfile {
	next.ACMEAccountKeyPEM = resolveSecretField(next.ACMEAccountKeyPEM, cur.ACMEAccountKeyPEM, false)
	next.ACMEEABHMACKey = resolveSecretField(next.ACMEEABHMACKey, cur.ACMEEABHMACKey, false)
	next.ESTPassword = resolveSecretField(next.ESTPassword, cur.ESTPassword, false)
	next.ESTClientCertPEM = resolveSecretField(next.ESTClientCertPEM, cur.ESTClientCertPEM, false)
	next.ESTClientKeyPEM = resolveSecretField(next.ESTClientKeyPEM, cur.ESTClientKeyPEM, false)
	next.SCEPChallengePassword = resolveSecretField(next.SCEPChallengePassword, cur.SCEPChallengePassword, false)
	next.CARootPEM = resolveSecretField(next.CARootPEM, cur.CARootPEM, false)
	return next
}

const smimeIssuerSelect = `
	SELECT p.id, p.domain_id, COALESCE(d.domainname, ''), p.name, p.protocol, p.enabled,
		p.auto_enroll, p.auto_renew, p.renew_before_days, p.key_algorithm, p.key_usage_mode,
		p.endpoint_url, p.acme_account_email, p.acme_account_key_pem, p.acme_eab_kid,
		p.acme_eab_hmac_key, p.est_auth_mode, p.est_username, p.est_password,
		p.est_client_cert_pem, p.est_client_key_pem, p.scep_challenge_password,
		p.ca_root_pem, p.allow_internal, p.created_at, p.updated_at
	FROM smime_issuer_profiles p
	LEFT JOIN domains d ON d.id = p.domain_id`

func (d *SQLDirectory) scanSMIMEIssuer(s mobilePushScanner) (SMIMEIssuerProfile, error) {
	var p SMIMEIssuerProfile
	var en, autoEn, autoRe, allowInt int
	var rawACMEKey, rawEAB, rawESTPass, rawESTKey, rawSCEP string
	err := s.Scan(
		&p.ID, &p.DomainID, &p.DomainName, &p.Name, &p.Protocol, &en,
		&autoEn, &autoRe, &p.RenewBeforeDays, &p.KeyAlgorithm, &p.KeyUsageMode,
		&p.EndpointURL, &p.ACMEAccountEmail, &rawACMEKey, &p.ACMEEABKID,
		&rawEAB, &p.ESTAuthMode, &p.ESTUsername, &rawESTPass,
		&p.ESTClientCertPEM, &rawESTKey, &rawSCEP,
		&p.CARootPEM, &allowInt, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	p.Enabled = en != 0
	p.AutoEnroll = autoEn != 0
	p.AutoRenew = autoRe != 0
	p.AllowInternal = allowInt != 0
	return d.unwrapIssuerSecrets(p, rawACMEKey, rawEAB, rawESTPass, rawESTKey, rawSCEP)
}

func (d *SQLDirectory) unwrapIssuerSecrets(p SMIMEIssuerProfile, acmeKey, eab, estPass, estKey, scep string) (SMIMEIssuerProfile, error) {
	k1, err := d.unwrapKey(wrapSMIMEACMEAccountKey, acmeKey)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	k2, err := d.unwrapKey(wrapSMIMEACMEEABHMAC, eab)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	k3, err := d.unwrapKey(wrapSMIMEESTPassword, estPass)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	k4, err := d.unwrapKey(wrapSMIMEESTClientKey, estKey)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	k5, err := d.unwrapKey(wrapSMIMESCEPChallenge, scep)
	if err != nil {
		return SMIMEIssuerProfile{}, err
	}
	p.ACMEAccountKeyPEM = k1.plain
	p.ACMEEABHMACKey = k2.plain
	p.ESTPassword = k3.plain
	p.ESTClientKeyPEM = k4.plain
	p.SCEPChallengePassword = k5.plain
	p.HasACMEAccountKey = p.ACMEAccountKeyPEM != ""
	p.HasACMEEABHMAC = p.ACMEEABHMACKey != ""
	p.HasESTPassword = p.ESTPassword != ""
	p.HasESTClientCert = strings.TrimSpace(p.ESTClientCertPEM) != ""
	p.HasESTClientKey = p.ESTClientKeyPEM != ""
	p.HasSCEPChallenge = p.SCEPChallengePassword != ""
	return p, nil
}

// GetSMIMEIssuerProfile loads one issuer profile by ID.
func (d *SQLDirectory) GetSMIMEIssuerProfile(id int64) (SMIMEIssuerProfile, bool, error) {
	p, err := d.scanSMIMEIssuer(d.db.QueryRow(smimeIssuerSelect+` WHERE p.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return SMIMEIssuerProfile{}, false, nil
	}
	if err != nil {
		return SMIMEIssuerProfile{}, false, err
	}
	return p, true, nil
}

// ListSMIMEIssuerProfiles returns issuer profiles (domainID=0 returns all).
func (d *SQLDirectory) ListSMIMEIssuerProfiles(domainID int64) (out []SMIMEIssuerProfile, err error) {
	q := smimeIssuerSelect
	var args []any
	if domainID > 0 {
		q += ` WHERE p.domain_id IN (0, ?)`
		args = append(args, domainID)
	}
	q += ` ORDER BY p.domain_id DESC, p.id DESC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := d.scanSMIMEIssuer(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ResolveEffectiveSMIMEIssuer picks the enabled issuer for domainID, falling back to global (0).
func (d *SQLDirectory) ResolveEffectiveSMIMEIssuer(domainID int64) (SMIMEIssuerProfile, bool, error) {
	p, err := d.scanSMIMEIssuer(d.db.QueryRow(
		smimeIssuerSelect+` WHERE p.enabled = 1 AND p.domain_id IN (?, 0) ORDER BY (p.domain_id = ?) DESC, p.id DESC LIMIT 1`,
		domainID, domainID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return SMIMEIssuerProfile{}, false, nil
	}
	if err != nil {
		return SMIMEIssuerProfile{}, false, err
	}
	return p, true, nil
}

// DeleteSMIMEIssuerProfile removes an issuer profile by ID.
func (d *SQLDirectory) DeleteSMIMEIssuerProfile(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM smime_issuer_profiles WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpsertSMIMEUserCert creates or updates one user's S/MIME lifecycle record.
func (d *SQLDirectory) UpsertSMIMEUserCert(c SMIMEUserCert) (SMIMEUserCert, error) {
	c.Username = strings.ToLower(strings.TrimSpace(c.Username))
	if c.Username == "" {
		return SMIMEUserCert{}, errors.New("username is required")
	}
	if c.DomainID <= 0 {
		domID, found, err := d.userDomainID(c.Username)
		if err != nil {
			return SMIMEUserCert{}, err
		}
		if found {
			c.DomainID = domID
		}
	}
	wrappedKey, err := d.wrapKey(wrapSMIMEPendingPrivKey, c.PendingKeyPEM)
	if err != nil {
		return SMIMEUserCert{}, err
	}
	now := time.Now().Unix()
	if err := d.execUpsertSMIMEUserCert(c, wrappedKey, now); err != nil {
		return SMIMEUserCert{}, err
	}
	saved, _, gerr := d.GetSMIMEUserCertByUsername(c.Username)
	return saved, gerr
}

func (d *SQLDirectory) execUpsertSMIMEUserCert(c SMIMEUserCert, wrappedKey string, now int64) error {
	_, err := d.db.Exec(`
		INSERT INTO smime_user_certs (
			domain_id, username, profile_id, status, subject, issuer, serial_number,
			fingerprint_sha256, not_before, not_after, cert_pem,
			pending_order_url, pending_authz_url, pending_challenge_url, pending_challenge_from,
			pending_token_part2, pending_csr_der_b64, pending_key_pem, pending_tx_id,
			last_error, last_attempt_at, renewed_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			domain_id=VALUES(domain_id), profile_id=VALUES(profile_id), status=VALUES(status),
			subject=VALUES(subject), issuer=VALUES(issuer), serial_number=VALUES(serial_number),
			fingerprint_sha256=VALUES(fingerprint_sha256), not_before=VALUES(not_before),
			not_after=VALUES(not_after), cert_pem=VALUES(cert_pem),
			pending_order_url=VALUES(pending_order_url), pending_authz_url=VALUES(pending_authz_url),
			pending_challenge_url=VALUES(pending_challenge_url), pending_challenge_from=VALUES(pending_challenge_from),
			pending_token_part2=VALUES(pending_token_part2), pending_csr_der_b64=VALUES(pending_csr_der_b64),
			pending_key_pem=VALUES(pending_key_pem), pending_tx_id=VALUES(pending_tx_id),
			last_error=VALUES(last_error), last_attempt_at=VALUES(last_attempt_at),
			renewed_at=VALUES(renewed_at), updated_at=VALUES(updated_at)`,
		c.DomainID, c.Username, c.ProfileID, c.Status, truncatePushStr(c.Subject, 512), truncatePushStr(c.Issuer, 512),
		truncatePushStr(c.SerialNumber, 128), c.FingerprintSHA256, c.NotBefore, c.NotAfter, c.CertPEM,
		c.PendingOrderURL, c.PendingAuthzURL, c.PendingChallengeURL, strings.ToLower(strings.TrimSpace(c.PendingChallengeFrom)),
		c.PendingTokenPart2, c.PendingCSRDERB64, wrappedKey, c.PendingTxID,
		truncatePushStr(c.LastError, 512), c.LastAttemptAt, c.RenewedAt, now, now,
	)
	return err
}

const smimeUserCertSelect = `
	SELECT c.id, c.domain_id, COALESCE(d.domainname, ''), c.username, c.profile_id, c.status,
		c.subject, c.issuer, c.serial_number, c.fingerprint_sha256, c.not_before, c.not_after,
		c.cert_pem, c.pending_order_url, c.pending_authz_url, c.pending_challenge_url,
		c.pending_challenge_from, c.pending_token_part2, c.pending_csr_der_b64, c.pending_key_pem,
		c.pending_tx_id, c.last_error, c.last_attempt_at, c.renewed_at, c.created_at, c.updated_at
	FROM smime_user_certs c
	LEFT JOIN domains d ON d.id = c.domain_id`

func (d *SQLDirectory) scanSMIMEUserCert(s mobilePushScanner) (SMIMEUserCert, error) {
	var c SMIMEUserCert
	var rawKey string
	err := s.Scan(
		&c.ID, &c.DomainID, &c.DomainName, &c.Username, &c.ProfileID, &c.Status,
		&c.Subject, &c.Issuer, &c.SerialNumber, &c.FingerprintSHA256, &c.NotBefore, &c.NotAfter,
		&c.CertPEM, &c.PendingOrderURL, &c.PendingAuthzURL, &c.PendingChallengeURL,
		&c.PendingChallengeFrom, &c.PendingTokenPart2, &c.PendingCSRDERB64, &rawKey,
		&c.PendingTxID, &c.LastError, &c.LastAttemptAt, &c.RenewedAt, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return SMIMEUserCert{}, err
	}
	uKey, uerr := d.unwrapKey(wrapSMIMEPendingPrivKey, rawKey)
	if uerr != nil {
		return SMIMEUserCert{}, uerr
	}
	c.PendingKeyPEM = uKey.plain
	return c, nil
}

// GetSMIMEUserCertByUsername loads one user's S/MIME lifecycle record.
func (d *SQLDirectory) GetSMIMEUserCertByUsername(username string) (SMIMEUserCert, bool, error) {
	c, err := d.scanSMIMEUserCert(d.db.QueryRow(smimeUserCertSelect+` WHERE c.username = ?`, strings.ToLower(strings.TrimSpace(username))))
	if errors.Is(err, sql.ErrNoRows) {
		return SMIMEUserCert{}, false, nil
	}
	if err != nil {
		return SMIMEUserCert{}, false, err
	}
	return c, true, nil
}

// ListSMIMEUserCerts lists managed user certificates optionally scoped to domainID.
func (d *SQLDirectory) ListSMIMEUserCerts(domainID int64, status string, limit int) (out []SMIMEUserCert, err error) {
	var clauses []string
	var args []any
	if domainID > 0 {
		clauses = append(clauses, "c.domain_id = ?")
		args = append(args, domainID)
	}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" {
		clauses = append(clauses, "c.status = ?")
		args = append(args, st)
	}
	q := smimeUserCertSelect
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY c.updated_at DESC, c.id DESC LIMIT ?"
	args = append(args, clampPushLimit(limit, 100, 500))
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := d.scanSMIMEUserCert(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// FindPendingACMEChallenge finds an active RFC 8823 pending order for rcpt and challenge sender.
func (d *SQLDirectory) FindPendingACMEChallenge(username, challengeFrom string) (SMIMEUserCert, bool, error) {
	u := strings.ToLower(strings.TrimSpace(username))
	from := strings.ToLower(strings.TrimSpace(challengeFrom))
	c, err := d.scanSMIMEUserCert(d.db.QueryRow(
		smimeUserCertSelect+` WHERE c.username = ? AND c.status = ? AND c.pending_challenge_from = ? LIMIT 1`,
		u, SMIMECertPendingACME, from,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return SMIMEUserCert{}, false, nil
	}
	if err != nil {
		return SMIMEUserCert{}, false, err
	}
	return c, true, nil
}

// ListDueSMIMERenewals returns active certificates nearing expiry under auto_renew profiles.
func (d *SQLDirectory) ListDueSMIMERenewals(now int64, limit int) (out []SMIMEUserCert, err error) {
	rows, err := d.db.Query(smimeUserCertSelect+`
		JOIN smime_issuer_profiles p ON p.id = c.profile_id
		WHERE p.enabled = 1 AND p.auto_renew = 1 AND c.status = 'active'
		  AND c.not_after <= ? + (p.renew_before_days * 86400)
		ORDER BY c.not_after ASC LIMIT ?`, now, clampPushLimit(limit, 50, 200))
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := d.scanSMIMEUserCert(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CreateGatewayEncryptionRule inserts a new outbound partner encryption rule.
func (d *SQLDirectory) CreateGatewayEncryptionRule(r GatewayEncryptionRule) (GatewayEncryptionRule, error) {
	r = NormalizeGatewayEncryptionRule(r)
	if err := ValidateGatewayEncryptionRule(r); err != nil {
		return GatewayEncryptionRule{}, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(`
		INSERT INTO gateway_encryption_rules (
			domain_id, name, partner_domain, partner_email, enabled, priority, mode, policy,
			auto_sign, encrypt_sent_copy, lookup_dns_smimea, lookup_dns_openpgpkey, lookup_wkd,
			smime_cipher, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.DomainID, r.Name, r.PartnerDomain, r.PartnerEmail, boolToInt(r.Enabled), r.Priority, r.Mode, r.Policy,
		boolToInt(r.AutoSign), boolToInt(r.EncryptSentCopy), boolToInt(r.LookupDNSSMIMEA), boolToInt(r.LookupDNSOpenPGPKey), boolToInt(r.LookupWKD),
		r.SMIMECipher, now, now,
	)
	if err != nil {
		return GatewayEncryptionRule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return GatewayEncryptionRule{}, err
	}
	saved, _, gerr := d.GetGatewayEncryptionRule(id)
	return saved, gerr
}

// UpdateGatewayEncryptionRule updates an existing encryption rule.
func (d *SQLDirectory) UpdateGatewayEncryptionRule(r GatewayEncryptionRule) (GatewayEncryptionRule, bool, error) {
	r = NormalizeGatewayEncryptionRule(r)
	if err := ValidateGatewayEncryptionRule(r); err != nil {
		return GatewayEncryptionRule{}, false, err
	}
	res, err := d.db.Exec(`
		UPDATE gateway_encryption_rules SET
			domain_id=?, name=?, partner_domain=?, partner_email=?, enabled=?, priority=?, mode=?, policy=?,
			auto_sign=?, encrypt_sent_copy=?, lookup_dns_smimea=?, lookup_dns_openpgpkey=?, lookup_wkd=?,
			smime_cipher=?, updated_at=?
		WHERE id=?`,
		r.DomainID, r.Name, r.PartnerDomain, r.PartnerEmail, boolToInt(r.Enabled), r.Priority, r.Mode, r.Policy,
		boolToInt(r.AutoSign), boolToInt(r.EncryptSentCopy), boolToInt(r.LookupDNSSMIMEA), boolToInt(r.LookupDNSOpenPGPKey), boolToInt(r.LookupWKD),
		r.SMIMECipher, time.Now().Unix(), r.ID,
	)
	if err != nil {
		return GatewayEncryptionRule{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return GatewayEncryptionRule{}, false, err
	}
	saved, found, gerr := d.GetGatewayEncryptionRule(r.ID)
	return saved, found, gerr
}

const gatewayRuleSelect = `
	SELECT r.id, r.domain_id, COALESCE(d.domainname, ''), r.name, r.partner_domain, r.partner_email,
		r.enabled, r.priority, r.mode, r.policy, r.auto_sign, r.encrypt_sent_copy,
		r.lookup_dns_smimea, r.lookup_dns_openpgpkey, r.lookup_wkd, r.smime_cipher,
		r.created_at, r.updated_at
	FROM gateway_encryption_rules r
	LEFT JOIN domains d ON d.id = r.domain_id`

func scanGatewayRule(s mobilePushScanner) (GatewayEncryptionRule, error) {
	var r GatewayEncryptionRule
	var en, sign, sent, smimea, pgpkey, wkd int
	err := s.Scan(
		&r.ID, &r.DomainID, &r.DomainName, &r.Name, &r.PartnerDomain, &r.PartnerEmail,
		&en, &r.Priority, &r.Mode, &r.Policy, &sign, &sent,
		&smimea, &pgpkey, &wkd, &r.SMIMECipher,
		&r.CreatedAt, &r.UpdatedAt,
	)
	r.Enabled = en != 0
	r.AutoSign = sign != 0
	r.EncryptSentCopy = sent != 0
	r.LookupDNSSMIMEA = smimea != 0
	r.LookupDNSOpenPGPKey = pgpkey != 0
	r.LookupWKD = wkd != 0
	return r, err
}

// GetGatewayEncryptionRule returns one rule by ID.
func (d *SQLDirectory) GetGatewayEncryptionRule(id int64) (GatewayEncryptionRule, bool, error) {
	r, err := scanGatewayRule(d.db.QueryRow(gatewayRuleSelect+` WHERE r.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return GatewayEncryptionRule{}, false, nil
	}
	if err != nil {
		return GatewayEncryptionRule{}, false, err
	}
	return r, true, nil
}

// ListGatewayEncryptionRules returns encryption rules ordered by priority.
func (d *SQLDirectory) ListGatewayEncryptionRules(domainID int64) (out []GatewayEncryptionRule, err error) {
	q := gatewayRuleSelect
	var args []any
	if domainID > 0 {
		q += ` WHERE r.domain_id IN (0, ?)`
		args = append(args, domainID)
	}
	q += ` ORDER BY r.priority ASC, r.id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanGatewayRule(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// MatchGatewayEncryptionRule returns the highest-priority enabled rule matching sender domain and recipient.
func (d *SQLDirectory) MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (GatewayEncryptionRule, bool, error) {
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	parts := strings.SplitN(rcpt, "@", 2)
	if len(parts) != 2 {
		return GatewayEncryptionRule{}, false, nil
	}
	rcptDom := parts[1]
	r, err := scanGatewayRule(d.db.QueryRow(
		gatewayRuleSelect+`
		WHERE r.enabled = 1 AND r.domain_id IN (?, 0)
		  AND (r.partner_email = ? OR (r.partner_email = '' AND r.partner_domain = ?))
		ORDER BY (r.partner_email = ?) DESC, (r.domain_id = ?) DESC, r.priority ASC, r.id ASC
		LIMIT 1`,
		senderDomainID, rcpt, rcptDom, rcpt, senderDomainID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return GatewayEncryptionRule{}, false, nil
	}
	if err != nil {
		return GatewayEncryptionRule{}, false, err
	}
	return r, true, nil
}

// DeleteGatewayEncryptionRule removes a rule by ID.
func (d *SQLDirectory) DeleteGatewayEncryptionRule(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM gateway_encryption_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpsertGatewayPartnerKey stores or updates a pinned partner S/MIME certificate or OpenPGP key.
func (d *SQLDirectory) UpsertGatewayPartnerKey(k GatewayPartnerKey) (GatewayPartnerKey, error) {
	k.PartnerDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(k.PartnerDomain), "@"))
	k.PartnerEmail = strings.ToLower(strings.TrimSpace(k.PartnerEmail))
	k.Kind = strings.ToLower(strings.TrimSpace(k.Kind))
	k.Fingerprint = strings.ToLower(strings.TrimSpace(k.Fingerprint))
	k.Label = truncatePushStr(k.Label, 128)
	if err := ValidateGatewayPartnerKey(k); err != nil {
		return GatewayPartnerKey{}, err
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(`
		INSERT INTO gateway_partner_keys (
			domain_id, partner_domain, partner_email, kind, label, fingerprint,
			subject, not_after, key_data, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			label=VALUES(label), subject=VALUES(subject), not_after=VALUES(not_after),
			key_data=VALUES(key_data), enabled=VALUES(enabled), updated_at=VALUES(updated_at)`,
		k.DomainID, k.PartnerDomain, k.PartnerEmail, k.Kind, k.Label, k.Fingerprint,
		truncatePushStr(k.Subject, 512), k.NotAfter, k.KeyData, boolToInt(k.Enabled), now, now,
	)
	if err != nil {
		return GatewayPartnerKey{}, err
	}
	var id int64
	err = d.db.QueryRow(
		`SELECT id FROM gateway_partner_keys WHERE domain_id=? AND partner_domain=? AND partner_email=? AND kind=? AND fingerprint=?`,
		k.DomainID, k.PartnerDomain, k.PartnerEmail, k.Kind, k.Fingerprint,
	).Scan(&id)
	if err != nil {
		return GatewayPartnerKey{}, err
	}
	saved, _, gerr := d.GetGatewayPartnerKey(id)
	return saved, gerr
}

const gatewayPartnerKeySelect = `
	SELECT k.id, k.domain_id, COALESCE(d.domainname, ''), k.partner_domain, k.partner_email,
		k.kind, k.label, k.fingerprint, k.subject, k.not_after, k.key_data, k.enabled,
		k.created_at, k.updated_at
	FROM gateway_partner_keys k
	LEFT JOIN domains d ON d.id = k.domain_id`

func scanGatewayPartnerKey(s mobilePushScanner) (GatewayPartnerKey, error) {
	var k GatewayPartnerKey
	var en int
	err := s.Scan(
		&k.ID, &k.DomainID, &k.DomainName, &k.PartnerDomain, &k.PartnerEmail,
		&k.Kind, &k.Label, &k.Fingerprint, &k.Subject, &k.NotAfter, &k.KeyData, &en,
		&k.CreatedAt, &k.UpdatedAt,
	)
	k.Enabled = en != 0
	return k, err
}

// GetGatewayPartnerKey returns one partner key by ID.
func (d *SQLDirectory) GetGatewayPartnerKey(id int64) (GatewayPartnerKey, bool, error) {
	k, err := scanGatewayPartnerKey(d.db.QueryRow(gatewayPartnerKeySelect+` WHERE k.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return GatewayPartnerKey{}, false, nil
	}
	if err != nil {
		return GatewayPartnerKey{}, false, err
	}
	return k, true, nil
}

// ListGatewayPartnerKeys lists partner keys optionally scoped by domainID and kind.
func (d *SQLDirectory) ListGatewayPartnerKeys(domainID int64, kind string) (out []GatewayPartnerKey, err error) {
	var clauses []string
	var args []any
	if domainID > 0 {
		clauses = append(clauses, "k.domain_id IN (0, ?)")
		args = append(args, domainID)
	}
	if kd := strings.ToLower(strings.TrimSpace(kind)); kd != "" {
		clauses = append(clauses, "k.kind = ?")
		args = append(args, kd)
	}
	q := gatewayPartnerKeySelect
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY k.id DESC"
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanGatewayPartnerKey(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ResolveGatewayPartnerKeys finds enabled pinned keys matching sender domain and recipient.
func (d *SQLDirectory) ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) (out []GatewayPartnerKey, err error) {
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	parts := strings.SplitN(rcpt, "@", 2)
	if len(parts) != 2 {
		return nil, nil
	}
	rows, err := d.db.Query(
		gatewayPartnerKeySelect+`
		WHERE k.enabled = 1 AND k.kind = ? AND k.domain_id IN (?, 0)
		  AND (k.partner_email = ? OR (k.partner_email = '' AND k.partner_domain = ?))
		ORDER BY (k.partner_email = ?) DESC, (k.domain_id = ?) DESC, k.id DESC`,
		kind, senderDomainID, rcpt, parts[1], rcpt, senderDomainID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanGatewayPartnerKey(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteGatewayPartnerKey deletes a partner key by ID.
func (d *SQLDirectory) DeleteGatewayPartnerKey(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM gateway_partner_keys WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RecordGatewayEncryptionEvent appends an outbound gateway encryption audit event.
func (d *SQLDirectory) RecordGatewayEncryptionEvent(ev GatewayEncryptionEvent) error {
	if ev.CreatedAt <= 0 {
		ev.CreatedAt = time.Now().Unix()
	}
	_, err := d.db.Exec(`
		INSERT INTO gateway_encryption_events (
			domain_id, rule_id, sender, recipient, protocol, signed, outcome, key_source, error_msg, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.DomainID, ev.RuleID, strings.ToLower(strings.TrimSpace(ev.Sender)),
		strings.ToLower(strings.TrimSpace(ev.Recipient)), ev.Protocol, boolToInt(ev.Signed),
		ev.Outcome, ev.KeySource, truncatePushStr(ev.ErrorMsg, 512), ev.CreatedAt,
	)
	return err
}

// ListGatewayEncryptionEvents returns newest encryption events optionally filtered by domainID.
func (d *SQLDirectory) ListGatewayEncryptionEvents(domainID int64, limit int) (out []GatewayEncryptionEvent, err error) {
	q := `SELECT id, domain_id, rule_id, sender, recipient, protocol, signed, outcome, key_source, error_msg, created_at
		FROM gateway_encryption_events`
	var args []any
	if domainID > 0 {
		q += ` WHERE domain_id = ?`
		args = append(args, domainID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, clampPushLimit(limit, 100, 500))
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ev GatewayEncryptionEvent
		var signed int
		if serr := rows.Scan(&ev.ID, &ev.DomainID, &ev.RuleID, &ev.Sender, &ev.Recipient, &ev.Protocol, &signed, &ev.Outcome, &ev.KeySource, &ev.ErrorMsg, &ev.CreatedAt); serr != nil {
			return nil, serr
		}
		ev.Signed = signed != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}
