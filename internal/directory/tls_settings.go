package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"
)

// TLSSettings is the operator's choice of how the front door obtains its serving
// certificate. Mode is "manual" (operator-uploaded certs in tls_certs, the Phase-2
// default) or "acme" (the gateway obtains and renews Let's Encrypt certificates
// automatically). The ACME fields are read only in "acme" mode: ACMEEmail is the
// account contact, ACMECAURL overrides the CA directory (empty = the CertMagic
// default; a staging or pebble URL in non-production), ACMEAgreed records that
// the operator accepted the CA's terms of service, ACMEChallenge selects
// "tls-alpn-01", "dns-01", or "auto", and ACMEWildcard requests *.domain.tld
// certificates where DNS-01 applies.
const (
	// SMIMECipherAES256GCM selects RFC 8551 / RFC 5083 AuthEnvelopedData for outbound S/MIME encryption.
	SMIMECipherAES256GCM = "aes-256-gcm"
	// SMIMECipherAES256CBC selects RFC 5652 EnvelopedData AES-256-CBC for legacy S/MIME compatibility.
	SMIMECipherAES256CBC = "aes-256-cbc"

	// ACMEChallengeTLSALPN01 uses TLS-ALPN-01 (RFC 8737) on port 443.
	ACMEChallengeTLSALPN01 = "tls-alpn-01"
	// ACMEChallengeDNS01 uses DNS-01 TXT records (RFC 8555 section 8.4), supporting wildcards and closed port 443.
	ACMEChallengeDNS01 = "dns-01"
	// ACMEChallengeAuto uses DNS-01 for wildcards and domains matched by a DNS provider, and TLS-ALPN-01 elsewhere.
	ACMEChallengeAuto = "auto"
)

type TLSSettings struct {
	Mode                     string
	ACMEEmail                string
	ACMECAURL                string
	ACMEAgreed               bool
	ACMEChallenge            string
	ACMEWildcard             bool
	ACMEReconcileRequestedAt int64
	ACMELastReconcileAt      int64
	ACMELastError            string
	SMIMECipher              string
	PQCEnabled               bool
}

// GetTLSSettings returns the stored TLS-mode settings and whether a row exists. When
// none has been saved, found is false and the caller treats it as manual mode, the
// safe default that needs no ACME account, so an upgrade never silently starts
// reaching out to a CA.
func (d *SQLDirectory) GetTLSSettings() (TLSSettings, bool, error) {
	var s TLSSettings
	var agreed, wildcard, pqc int
	err := d.db.QueryRow(
		`SELECT mode, acme_email, acme_ca_url, acme_agreed, acme_challenge, acme_wildcard,
		        acme_reconcile_requested_at, acme_last_reconcile_at, acme_last_error, smime_cipher, pqc_enabled
		   FROM tls_settings WHERE id = 1`).
		Scan(
			&s.Mode, &s.ACMEEmail, &s.ACMECAURL, &agreed,
			&s.ACMEChallenge, &wildcard,
			&s.ACMEReconcileRequestedAt, &s.ACMELastReconcileAt, &s.ACMELastError,
			&s.SMIMECipher, &pqc,
		)
	if errors.Is(err, sql.ErrNoRows) {
		return TLSSettings{
			Mode:          "manual",
			ACMEChallenge: ACMEChallengeTLSALPN01,
			SMIMECipher:   SMIMECipherAES256GCM,
			PQCEnabled:    true,
		}, false, nil
	}
	if err != nil {
		return TLSSettings{}, false, err
	}
	s.ACMEAgreed = agreed != 0
	s.ACMEWildcard = wildcard != 0
	s.PQCEnabled = pqc != 0
	if s.ACMEChallenge == "" {
		s.ACMEChallenge = ACMEChallengeTLSALPN01
	}
	if s.SMIMECipher == "" {
		s.SMIMECipher = SMIMECipherAES256GCM
	}
	return s, true, nil
}

// SetTLSSettings persists the TLS-mode settings, upserting the single row.
func (d *SQLDirectory) SetTLSSettings(s TLSSettings) error {
	if s.SMIMECipher == "" {
		s.SMIMECipher = SMIMECipherAES256GCM
	}
	if strings.TrimSpace(s.ACMEChallenge) == "" {
		s.ACMEChallenge = ACMEChallengeTLSALPN01
	} else {
		s.ACMEChallenge = strings.ToLower(strings.TrimSpace(s.ACMEChallenge))
	}
	if err := validTLSSettings(s); err != nil {
		return err
	}
	agreed := boolToInt(s.ACMEAgreed)
	wildcard := boolToInt(s.ACMEWildcard)
	pqc := boolToInt(s.PQCEnabled)
	_, err := d.db.Exec(
		`INSERT INTO tls_settings (id, mode, acme_email, acme_ca_url, acme_agreed, acme_challenge, acme_wildcard, smime_cipher, pqc_enabled, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE mode = VALUES(mode), acme_email = VALUES(acme_email),
		   acme_ca_url = VALUES(acme_ca_url), acme_agreed = VALUES(acme_agreed),
		   acme_challenge = VALUES(acme_challenge), acme_wildcard = VALUES(acme_wildcard),
		   smime_cipher = VALUES(smime_cipher), pqc_enabled = VALUES(pqc_enabled), updated_at = VALUES(updated_at)`,
		s.Mode, s.ACMEEmail, s.ACMECAURL, agreed, s.ACMEChallenge, wildcard, s.SMIMECipher, pqc, time.Now().UnixMilli())
	return err
}

// TriggerACMEReconcile records an immediate ACME reconciliation request so the
// running gateway reloads settings/providers and re-runs certificate obtainment.
func (d *SQLDirectory) TriggerACMEReconcile() (int64, error) {
	ts := time.Now().UnixMilli()
	_, err := d.db.Exec(
		`INSERT INTO tls_settings (id, mode, acme_challenge, smime_cipher, acme_reconcile_requested_at, updated_at)
		 VALUES (1, 'manual', 'tls-alpn-01', 'aes-256-gcm', ?, ?)
		 ON DUPLICATE KEY UPDATE acme_reconcile_requested_at = VALUES(acme_reconcile_requested_at), updated_at = VALUES(updated_at)`,
		ts, ts)
	if err != nil {
		return 0, err
	}
	return ts, nil
}

// RecordACMEReconcileResult stores the gateway's latest ACME reconcile timestamp and outcome.
func (d *SQLDirectory) RecordACMEReconcileResult(reconciledAt int64, lastErr string) error {
	msg := strings.TrimSpace(lastErr)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	_, err := d.db.Exec(
		`UPDATE tls_settings SET acme_last_reconcile_at = ?, acme_last_error = ? WHERE id = 1`,
		reconciledAt, msg)
	return err
}

// ValidACMEChallenge validates the configured ACME validation challenge method.
func ValidACMEChallenge(ch string) error {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "", ACMEChallengeTLSALPN01, ACMEChallengeDNS01, ACMEChallengeAuto:
		return nil
	}
	return fmt.Errorf("directory: unsupported ACME challenge %q", ch)
}

// validTLSSettings refuses a mode the gateway does not know, an unsupported S/MIME
// cipher, an invalid ACME challenge/wildcard combination, and an ACME mode without
// the contact address and accepted terms a CA account needs.
func validTLSSettings(s TLSSettings) error {
	if err := ValidSMIMECipher(s.SMIMECipher); err != nil {
		return err
	}
	if err := ValidACMEChallenge(s.ACMEChallenge); err != nil {
		return err
	}
	switch s.Mode {
	case "manual":
		return nil
	case "acme":
		if s.ACMEEmail == "" || !s.ACMEAgreed {
			return errors.New("directory: ACME mode needs a contact email and the accepted terms")
		}
		if s.ACMEWildcard && (s.ACMEChallenge == "" || s.ACMEChallenge == ACMEChallengeTLSALPN01) {
			return errors.New("directory: wildcard ACME certificates require dns-01 or auto challenge mode")
		}
		return validACMEAccount(s)
	}
	return errors.New("directory: the TLS mode must be manual or acme")
}

// ValidSMIMECipher validates the configured outbound S/MIME content encryption cipher.
func ValidSMIMECipher(cipher string) error {
	switch cipher {
	case "", SMIMECipherAES256GCM, SMIMECipherAES256CBC:
		return nil
	}
	return fmt.Errorf("directory: unsupported S/MIME cipher %q", cipher)
}

// validACMEAccount refuses a contact that is not one bare addr-spec (RFC 8555
// section 7.3 sends it as a mailto: URL) and a directory URL that is not HTTPS
// with a host (section 6.1: every ACME request is HTTPS). An empty URL is the
// issuer's default CA.
func validACMEAccount(s TLSSettings) error {
	if a, err := mail.ParseAddress(s.ACMEEmail); err != nil || a.Name != "" || a.Address != s.ACMEEmail {
		return fmt.Errorf("directory: ACME contact %q is not one email address", s.ACMEEmail)
	}
	if s.ACMECAURL == "" {
		return nil
	}
	if u, err := url.Parse(s.ACMECAURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("directory: ACME directory URL %q is not an https URL", s.ACMECAURL)
	}
	return nil
}
