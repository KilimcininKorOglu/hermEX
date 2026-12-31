package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/securitytxt"
)

// ErrInvalidSecurityTxtPolicy reports invalid RFC 9116 security.txt configuration values.
var ErrInvalidSecurityTxtPolicy = errors.New("directory: invalid security.txt policy")

// SecurityTxtPolicy stores global (DomainID=0) or per-domain (DomainID>0) RFC 9116 settings.
// Private signing keys and passphrases are never exposed on this struct.
type SecurityTxtPolicy struct {
	DomainID             int64                  `json:"domain_id"`
	Enabled              bool                   `json:"enabled"`
	SignMode             string                 `json:"sign_mode"`
	Contacts             []string               `json:"contacts"`
	ExpiresAt            int64                  `json:"expires_at"`
	AutoCanonical        bool                   `json:"auto_canonical"`
	CanonicalURLs        []string               `json:"canonical_urls"`
	PublishEncryptionURL bool                   `json:"publish_encryption_url"`
	EncryptionURLs       []string               `json:"encryption_urls"`
	AcknowledgmentsURLs  []string               `json:"acknowledgments_urls"`
	HiringURLs           []string               `json:"hiring_urls"`
	PolicyURLs           []string               `json:"policy_urls"`
	PreferredLanguages   string                 `json:"preferred_languages"`
	Comments             []string               `json:"comments"`
	ExtFields            []securitytxt.ExtField `json:"ext_fields"`
	PresignedBody        string                 `json:"presigned_body"`
	PGPPublicKey         string                 `json:"pgp_public_key"`
	PGPFingerprint       string                 `json:"pgp_fingerprint"`
	PGPKeyID             string                 `json:"pgp_key_id"`
	PGPAlgorithm         string                 `json:"pgp_algorithm"`
	PGPExpiresAt         int64                  `json:"pgp_expires_at"`
	HasSigningKey        bool                   `json:"has_signing_key"`
	UpdatedAt            int64                  `json:"updated_at"`
}

// SecurityTxtSigningSecrets holds decrypted OpenPGP key material for server-side clearsigning.
type SecurityTxtSigningSecrets struct {
	PublicKeyArmor  string
	PrivateKeyArmor string
	Passphrase      string
	Fingerprint     string
}

// DefaultSecurityTxtPolicy returns safe disabled defaults for domainID.
func DefaultSecurityTxtPolicy(domainID int64) SecurityTxtPolicy {
	return SecurityTxtPolicy{
		DomainID:             domainID,
		Enabled:              false,
		SignMode:             securitytxt.SignModeUnsigned,
		Contacts:             []string{},
		AutoCanonical:        true,
		CanonicalURLs:        []string{},
		PublishEncryptionURL: true,
		EncryptionURLs:       []string{},
		AcknowledgmentsURLs:  []string{},
		HiringURLs:           []string{},
		PolicyURLs:           []string{},
		Comments:             []string{},
		ExtFields:            []securitytxt.ExtField{},
	}
}

// ToDocument converts the persisted policy into a securitytxt.Document.
func (p SecurityTxtPolicy) ToDocument() securitytxt.Document {
	return securitytxt.Document{
		Enabled:              p.Enabled,
		SignMode:             p.SignMode,
		Contacts:             p.Contacts,
		ExpiresAt:            p.ExpiresAt,
		AutoCanonical:        p.AutoCanonical,
		CanonicalURLs:        p.CanonicalURLs,
		PublishEncryptionURL: p.PublishEncryptionURL,
		EncryptionURLs:       p.EncryptionURLs,
		AcknowledgmentsURLs:  p.AcknowledgmentsURLs,
		HiringURLs:           p.HiringURLs,
		PolicyURLs:           p.PolicyURLs,
		PreferredLanguages:   p.PreferredLanguages,
		Comments:             p.Comments,
		ExtFields:            p.ExtFields,
		PresignedBody:        p.PresignedBody,
		PublicKeyArmor:       p.PGPPublicKey,
	}
}

// GetSecurityTxtPolicy loads the policy for domainID (0 = global) or defaults when absent.
func (d *SQLDirectory) GetSecurityTxtPolicy(domainID int64) (SecurityTxtPolicy, bool, error) {
	row := d.db.QueryRow(
		`SELECT domain_id, enabled, sign_mode, contacts_json, expires_at,
		        auto_canonical, canonical_urls_json, publish_encryption_url,
		        encryption_urls_json, acknowledgments_json, hiring_urls_json,
		        policy_urls_json, preferred_languages, comments_text, ext_fields_json,
		        presigned_body, pgp_public_key, (pgp_private_key_enc <> ''),
		        pgp_fingerprint, pgp_key_id, pgp_algorithm, pgp_expires_at, updated_at
		   FROM security_txt_policies WHERE domain_id = ?`, domainID)
	p, err := scanSecurityTxtPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSecurityTxtPolicy(domainID), false, nil
	}
	if err != nil {
		return SecurityTxtPolicy{}, false, err
	}
	return p, true, nil
}

// ListSecurityTxtOverrides lists all per-domain overrides (domain_id > 0), returning non-nil [].
func (d *SQLDirectory) ListSecurityTxtOverrides() (out []SecurityTxtPolicy, err error) {
	rows, err := d.db.Query(
		`SELECT domain_id, enabled, sign_mode, contacts_json, expires_at,
		        auto_canonical, canonical_urls_json, publish_encryption_url,
		        encryption_urls_json, acknowledgments_json, hiring_urls_json,
		        policy_urls_json, preferred_languages, comments_text, ext_fields_json,
		        presigned_body, pgp_public_key, (pgp_private_key_enc <> ''),
		        pgp_fingerprint, pgp_key_id, pgp_algorithm, pgp_expires_at, updated_at
		   FROM security_txt_policies WHERE domain_id > 0 ORDER BY domain_id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SecurityTxtPolicy{}
	for rows.Next() {
		p, sErr := scanSecurityTxtPolicy(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetSecurityTxtPolicy validates and persists RFC 9116 fields without overwriting stored key material.
func (d *SQLDirectory) SetSecurityTxtPolicy(p SecurityTxtPolicy) error {
	if p.DomainID < 0 {
		return fmt.Errorf("%w: invalid domain_id", ErrInvalidSecurityTxtPolicy)
	}
	existing, found, err := d.GetSecurityTxtPolicy(p.DomainID)
	if err != nil {
		return err
	}
	doc := p.ToDocument()
	if found && doc.PublicKeyArmor == "" {
		doc.PublicKeyArmor = existing.PGPPublicKey
	}
	norm, err := securitytxt.NormalizeAndValidate(doc, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSecurityTxtPolicy, err)
	}
	if norm.Enabled && norm.SignMode == securitytxt.SignModeManaged && !existing.HasSigningKey {
		return fmt.Errorf("%w: generate or import a signing key before enabling managed mode", ErrInvalidSecurityTxtPolicy)
	}
	return d.upsertSecurityTxtFields(p.DomainID, norm, existing.PGPPublicKey)
}

func (d *SQLDirectory) upsertSecurityTxtFields(domainID int64, norm securitytxt.Document, existingPub string) error {
	encoded, err := encodeSecurityTxtJSON(norm)
	if err != nil {
		return err
	}
	pubKey := strings.TrimSpace(norm.PublicKeyArmor)
	if pubKey == "" {
		pubKey = existingPub
	}
	now := time.Now().UnixMilli()
	_, err = d.db.Exec(
		`INSERT INTO security_txt_policies
		   (domain_id, enabled, sign_mode, contacts_json, expires_at, auto_canonical,
		    canonical_urls_json, publish_encryption_url, encryption_urls_json,
		    acknowledgments_json, hiring_urls_json, policy_urls_json,
		    preferred_languages, comments_text, ext_fields_json, presigned_body,
		    pgp_public_key, pgp_private_key_enc, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
		 ON DUPLICATE KEY UPDATE
		   enabled=VALUES(enabled),
		   sign_mode=VALUES(sign_mode),
		   contacts_json=VALUES(contacts_json),
		   expires_at=VALUES(expires_at),
		   auto_canonical=VALUES(auto_canonical),
		   canonical_urls_json=VALUES(canonical_urls_json),
		   publish_encryption_url=VALUES(publish_encryption_url),
		   encryption_urls_json=VALUES(encryption_urls_json),
		   acknowledgments_json=VALUES(acknowledgments_json),
		   hiring_urls_json=VALUES(hiring_urls_json),
		   policy_urls_json=VALUES(policy_urls_json),
		   preferred_languages=VALUES(preferred_languages),
		   comments_text=VALUES(comments_text),
		   ext_fields_json=VALUES(ext_fields_json),
		   presigned_body=VALUES(presigned_body),
		   pgp_public_key=VALUES(pgp_public_key),
		   updated_at=VALUES(updated_at)`,
		domainID, boolInt(norm.Enabled), norm.SignMode, encoded.contacts, norm.ExpiresAt,
		boolInt(norm.AutoCanonical), encoded.canonical, boolInt(norm.PublishEncryptionURL),
		encoded.encryption, encoded.acks, encoded.hiring, encoded.policy,
		norm.PreferredLanguages, strings.Join(norm.Comments, "\n"), encoded.ext,
		norm.PresignedBody, pubKey, now,
	)
	return err
}

// DeleteSecurityTxtPolicy removes a per-domain override (domainID > 0 only).
func (d *SQLDirectory) DeleteSecurityTxtPolicy(domainID int64) (bool, error) {
	if domainID <= 0 {
		return false, fmt.Errorf("%w: global security.txt policy cannot be deleted", ErrInvalidSecurityTxtPolicy)
	}
	res, err := d.db.Exec(`DELETE FROM security_txt_policies WHERE domain_id = ?`, domainID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetSecurityTxtKey stores an encrypted OpenPGP signing keypair on domainID's policy row.
func (d *SQLDirectory) SetSecurityTxtKey(domainID int64, pubArmor, privArmor, passphrase, fingerprint, keyID, algo string, expiresAt int64) error {
	if domainID < 0 {
		return fmt.Errorf("%w: invalid domain_id", ErrInvalidSecurityTxtPolicy)
	}
	privEnc, err := d.wrapKey(wrapSecurityTxtPrivKey, privArmor)
	if err != nil {
		return err
	}
	passEnc, err := d.wrapKey(wrapSecurityTxtKeyPass, passphrase)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err = d.db.Exec(
		`INSERT INTO security_txt_policies
		   (domain_id, enabled, sign_mode, contacts_json, expires_at, auto_canonical,
		    canonical_urls_json, publish_encryption_url, encryption_urls_json,
		    acknowledgments_json, hiring_urls_json, policy_urls_json,
		    preferred_languages, comments_text, ext_fields_json, presigned_body,
		    pgp_public_key, pgp_private_key_enc, pgp_passphrase_enc,
		    pgp_fingerprint, pgp_key_id, pgp_algorithm, pgp_expires_at, updated_at)
		 VALUES (?, 0, ?, '[]', 0, 1, '[]', 1, '[]', '[]', '[]', '[]', '', '', '[]', '', ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   pgp_public_key=VALUES(pgp_public_key),
		   pgp_private_key_enc=VALUES(pgp_private_key_enc),
		   pgp_passphrase_enc=VALUES(pgp_passphrase_enc),
		   pgp_fingerprint=VALUES(pgp_fingerprint),
		   pgp_key_id=VALUES(pgp_key_id),
		   pgp_algorithm=VALUES(pgp_algorithm),
		   pgp_expires_at=VALUES(pgp_expires_at),
		   updated_at=VALUES(updated_at)`,
		domainID, securitytxt.SignModeManaged, pubArmor, privEnc, passEnc,
		fingerprint, keyID, algo, expiresAt, now,
	)
	return err
}

// GetSecurityTxtSigningSecrets loads and decrypts the signing keypair for domainID.
func (d *SQLDirectory) GetSecurityTxtSigningSecrets(domainID int64) (SecurityTxtSigningSecrets, bool, error) {
	var pub, privEnc, passEnc, fp string
	err := d.db.QueryRow(
		`SELECT pgp_public_key, pgp_private_key_enc, pgp_passphrase_enc, pgp_fingerprint
		   FROM security_txt_policies WHERE domain_id = ?`, domainID,
	).Scan(&pub, &privEnc, &passEnc, &fp)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityTxtSigningSecrets{}, false, nil
	}
	if err != nil {
		return SecurityTxtSigningSecrets{}, false, err
	}
	if privEnc == "" {
		return SecurityTxtSigningSecrets{PublicKeyArmor: pub, Fingerprint: fp}, false, nil
	}
	priv, err := d.unwrapKey(wrapSecurityTxtPrivKey, privEnc)
	if err != nil {
		return SecurityTxtSigningSecrets{}, false, err
	}
	pass, err := d.unwrapKey(wrapSecurityTxtKeyPass, passEnc)
	if err != nil {
		return SecurityTxtSigningSecrets{}, false, err
	}
	return SecurityTxtSigningSecrets{
		PublicKeyArmor:  pub,
		PrivateKeyArmor: priv.plain,
		Passphrase:      pass.plain,
		Fingerprint:     fp,
	}, true, nil
}

// DeleteSecurityTxtKey removes stored OpenPGP signing key material and downgrades managed mode to unsigned.
func (d *SQLDirectory) DeleteSecurityTxtKey(domainID int64) (bool, error) {
	now := time.Now().UnixMilli()
	res, err := d.db.Exec(
		`UPDATE security_txt_policies
		    SET pgp_public_key = '',
		        pgp_private_key_enc = '',
		        pgp_passphrase_enc = '',
		        pgp_fingerprint = '',
		        pgp_key_id = '',
		        pgp_algorithm = '',
		        pgp_expires_at = 0,
		        sign_mode = CASE WHEN sign_mode = 'managed' THEN 'unsigned' ELSE sign_mode END,
		        updated_at = ?
		  WHERE domain_id = ?`, now, domainID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type securityTxtJSONCols struct {
	contacts   string
	canonical  string
	encryption string
	acks       string
	hiring     string
	policy     string
	ext        string
}

func encodeSecurityTxtJSON(doc securitytxt.Document) (securityTxtJSONCols, error) {
	var cols securityTxtJSONCols
	var err error
	if cols.contacts, err = marshalJSONSlice(doc.Contacts); err != nil {
		return cols, err
	}
	if cols.canonical, err = marshalJSONSlice(doc.CanonicalURLs); err != nil {
		return cols, err
	}
	if cols.encryption, err = marshalJSONSlice(doc.EncryptionURLs); err != nil {
		return cols, err
	}
	if cols.acks, err = marshalJSONSlice(doc.AcknowledgmentsURLs); err != nil {
		return cols, err
	}
	if cols.hiring, err = marshalJSONSlice(doc.HiringURLs); err != nil {
		return cols, err
	}
	if cols.policy, err = marshalJSONSlice(doc.PolicyURLs); err != nil {
		return cols, err
	}
	extBytes, err := json.Marshal(doc.ExtFields)
	if err != nil {
		return cols, err
	}
	cols.ext = string(extBytes)
	return cols, nil
}

func marshalJSONSlice(in []string) (string, error) {
	if in == nil {
		in = []string{}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func scanSecurityTxtPolicy(sc interface{ Scan(...any) error }) (SecurityTxtPolicy, error) {
	var p SecurityTxtPolicy
	var enabled, autoCan, pubEnc, hasKey int
	var contactsJ, canJ, encJ, ackJ, hireJ, polJ, commentsTxt, extJ string
	err := sc.Scan(
		&p.DomainID, &enabled, &p.SignMode, &contactsJ, &p.ExpiresAt,
		&autoCan, &canJ, &pubEnc, &encJ, &ackJ, &hireJ, &polJ,
		&p.PreferredLanguages, &commentsTxt, &extJ, &p.PresignedBody,
		&p.PGPPublicKey, &hasKey, &p.PGPFingerprint, &p.PGPKeyID,
		&p.PGPAlgorithm, &p.PGPExpiresAt, &p.UpdatedAt,
	)
	if err != nil {
		return SecurityTxtPolicy{}, err
	}
	p.Enabled = enabled != 0
	p.AutoCanonical = autoCan != 0
	p.PublishEncryptionURL = pubEnc != 0
	p.HasSigningKey = hasKey != 0
	return decodeSecurityTxtJSON(p, contactsJ, canJ, encJ, ackJ, hireJ, polJ, commentsTxt, extJ)
}

func decodeSecurityTxtJSON(p SecurityTxtPolicy, contactsJ, canJ, encJ, ackJ, hireJ, polJ, commentsTxt, extJ string) (SecurityTxtPolicy, error) {
	p.Contacts = decodeStringSlice(contactsJ)
	p.CanonicalURLs = decodeStringSlice(canJ)
	p.EncryptionURLs = decodeStringSlice(encJ)
	p.AcknowledgmentsURLs = decodeStringSlice(ackJ)
	p.HiringURLs = decodeStringSlice(hireJ)
	p.PolicyURLs = decodeStringSlice(polJ)
	p.Comments = splitNonEmptyLines(commentsTxt)
	p.ExtFields = []securitytxt.ExtField{}
	if strings.TrimSpace(extJ) != "" {
		if err := json.Unmarshal([]byte(extJ), &p.ExtFields); err != nil {
			return p, err
		}
		if p.ExtFields == nil {
			p.ExtFields = []securitytxt.ExtField{}
		}
	}
	return p, nil
}

func decodeStringSlice(raw string) []string {
	out := []string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func splitNonEmptyLines(raw string) []string {
	out := []string{}
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}
