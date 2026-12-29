package directory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Federation target types, auth modes, and Free/Busy sharing detail levels.
const (
	FederationTargetLocal       = "local"
	FederationTargetHermex      = "hermex"
	FederationTargetExchangeEWS = "exchange_ews"

	FederationAuthHMAC      = "hmac"
	FederationAuthEd25519   = "ed25519"
	FederationAuthEWSBasic  = "ews_basic"
	FederationAuthEWSBearer = "ews_bearer"

	FederationDetailNone             = "none"
	FederationDetailAvailabilityOnly = "availability_only"
	FederationDetailLimitedDetails   = "limited_details"
)

// FederationSettings holds global Free/Busy federation parameters and the local
// Ed25519 signing key pair advertised at /.well-known/hermex-federation.
type FederationSettings struct {
	Enabled          bool   `json:"enabled"`
	TokenTTLSeconds  int    `json:"token_ttl_seconds"`
	ClockSkewSeconds int    `json:"clock_skew_seconds"`
	MaxWindowDays    int    `json:"max_window_days"`
	AllowInternal    bool   `json:"allow_internal"`
	Ed25519KID       string `json:"ed25519_kid"`
	Ed25519PublicPEM string `json:"ed25519_public_pem"`
	Ed25519PrivPEM   string `json:"-"`
	HasSigningKey    bool   `json:"has_signing_key"`
	UpdatedAt        int64  `json:"updated_at"`
}

// FederationRelationship defines a domain-to-domain availability sharing trust.
type FederationRelationship struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	SourceOrgID         int64  `json:"source_org_id"`
	SourceDomain        string `json:"source_domain"`
	PartnerDomain       string `json:"partner_domain"`
	Enabled             bool   `json:"enabled"`
	TargetType          string `json:"target_type"`
	TargetEndpoint      string `json:"target_endpoint"`
	AuthMode            string `json:"auth_mode"`
	OutboundDetail      string `json:"outbound_detail"`
	InboundDetail       string `json:"inbound_detail"`
	SharedSecret        string `json:"-"`
	PrevSharedSecret    string `json:"-"`
	HasSharedSecret     bool   `json:"has_shared_secret"`
	HasPrevSharedSecret bool   `json:"has_prev_shared_secret"`
	PartnerJWKSURL      string `json:"partner_jwks_url"`
	PartnerPublicKeyPEM string `json:"partner_public_key_pem"`
	EWSAuthUser         string `json:"ews_auth_user"`
	EWSCredential       string `json:"-"`
	HasEWSCredential    bool   `json:"has_ews_credential"`
	Note                string `json:"note"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// FederationRelationshipInput carries writable fields for creating or updating
// a partner relationship. Secret fields left nil preserve existing stored values.
type FederationRelationshipInput struct {
	Name                string  `json:"name"`
	SourceOrgID         int64   `json:"source_org_id"`
	SourceDomain        string  `json:"source_domain"`
	PartnerDomain       string  `json:"partner_domain"`
	Enabled             bool    `json:"enabled"`
	TargetType          string  `json:"target_type"`
	TargetEndpoint      string  `json:"target_endpoint"`
	AuthMode            string  `json:"auth_mode"`
	OutboundDetail      string  `json:"outbound_detail"`
	InboundDetail       string  `json:"inbound_detail"`
	SharedSecret        *string `json:"shared_secret,omitempty"`
	PartnerJWKSURL      string  `json:"partner_jwks_url"`
	PartnerPublicKeyPEM string  `json:"partner_public_key_pem"`
	EWSAuthUser         string  `json:"ews_auth_user"`
	EWSCredential       *string `json:"ews_credential,omitempty"`
	Note                string  `json:"note"`
}

// FederationLog records one inbound, outbound, or diagnostic Free/Busy query.
type FederationLog struct {
	ID             int64  `json:"id"`
	RelationshipID int64  `json:"relationship_id"`
	Direction      string `json:"direction"`
	Protocol       string `json:"protocol"`
	Caller         string `json:"caller"`
	Target         string `json:"target"`
	SourceDomain   string `json:"source_domain"`
	PartnerDomain  string `json:"partner_domain"`
	DetailLevel    string `json:"detail_level"`
	Outcome        string `json:"outcome"`
	Reason         string `json:"reason"`
	CreatedAt      int64  `json:"created_at"`
}

// DefaultFederationSettings returns fail-closed defaults with federation off.
func DefaultFederationSettings() FederationSettings {
	return FederationSettings{
		Enabled:          false,
		TokenTTLSeconds:  120,
		ClockSkewSeconds: 60,
		MaxWindowDays:    42,
		AllowInternal:    false,
	}
}

// ValidateFederationSettings checks global federation bounds.
func ValidateFederationSettings(s FederationSettings) error {
	if s.TokenTTLSeconds < 15 || s.TokenTTLSeconds > 600 {
		return errors.New("token_ttl_seconds must be between 15 and 600")
	}
	if s.ClockSkewSeconds < 0 || s.ClockSkewSeconds > 300 {
		return errors.New("clock_skew_seconds must be between 0 and 300")
	}
	if s.MaxWindowDays < 1 || s.MaxWindowDays > 180 {
		return errors.New("max_window_days must be between 1 and 180")
	}
	return nil
}

// ValidateFederationDetailLevel reports whether raw is a supported sharing detail level.
func ValidateFederationDetailLevel(raw string) bool {
	switch raw {
	case FederationDetailNone, FederationDetailAvailabilityOnly, FederationDetailLimitedDetails:
		return true
	default:
		return false
	}
}

// ValidateFederationRelationship validates and normalizes input fields.
func ValidateFederationRelationship(in *FederationRelationshipInput, allowInternal bool) error {
	in.Name = strings.TrimSpace(in.Name)
	in.SourceDomain = normalizeFedDomain(in.SourceDomain)
	in.PartnerDomain = normalizeFedDomain(in.PartnerDomain)
	in.TargetType = strings.ToLower(strings.TrimSpace(in.TargetType))
	in.AuthMode = strings.ToLower(strings.TrimSpace(in.AuthMode))
	in.OutboundDetail = strings.ToLower(strings.TrimSpace(in.OutboundDetail))
	in.InboundDetail = strings.ToLower(strings.TrimSpace(in.InboundDetail))
	in.TargetEndpoint = strings.TrimSpace(in.TargetEndpoint)
	in.PartnerJWKSURL = strings.TrimSpace(in.PartnerJWKSURL)
	in.PartnerPublicKeyPEM = strings.TrimSpace(in.PartnerPublicKeyPEM)
	in.EWSAuthUser = strings.TrimSpace(in.EWSAuthUser)
	in.Note = strings.TrimSpace(in.Note)
	if err := validateFedCoreFields(*in); err != nil {
		return err
	}
	return validateFedTargetFields(*in, allowInternal)
}

func validateFedCoreFields(in FederationRelationshipInput) error {
	if in.Name == "" || len(in.Name) > 128 {
		return errors.New("name must be 1..128 characters")
	}
	if in.SourceDomain == "" || in.PartnerDomain == "" {
		return errors.New("source_domain and partner_domain are required")
	}
	if in.SourceDomain == in.PartnerDomain {
		return errors.New("source_domain and partner_domain must differ")
	}
	if !ValidateFederationDetailLevel(in.OutboundDetail) || !ValidateFederationDetailLevel(in.InboundDetail) {
		return errors.New("invalid detail level (use none, availability_only, or limited_details)")
	}
	if len(in.Note) > 512 {
		return errors.New("note must be at most 512 characters")
	}
	return nil
}

func validateFedTargetFields(in FederationRelationshipInput, allowInternal bool) error {
	switch in.TargetType {
	case FederationTargetLocal:
		return validateFedAuthMode(in.AuthMode, FederationAuthHMAC, FederationAuthEd25519)
	case FederationTargetHermex:
		if err := validateFedAuthMode(in.AuthMode, FederationAuthHMAC, FederationAuthEd25519); err != nil {
			return err
		}
		return validateFedEndpoint(in.TargetEndpoint, in.PartnerJWKSURL, allowInternal)
	case FederationTargetExchangeEWS:
		if err := validateFedAuthMode(in.AuthMode, FederationAuthEWSBasic, FederationAuthEWSBearer); err != nil {
			return err
		}
		return validateFedEndpoint(in.TargetEndpoint, "", allowInternal)
	default:
		return errors.New("target_type must be local, hermex, or exchange_ews")
	}
}

func validateFedAuthMode(mode, a, b string) error {
	if mode == a || mode == b {
		return nil
	}
	return fmt.Errorf("auth_mode must be %s or %s for this target_type", a, b)
}

func validateFedEndpoint(endpoint, jwksURL string, allowInternal bool) error {
	if err := checkFedURL(endpoint, "target_endpoint", allowInternal); err != nil {
		return err
	}
	if jwksURL != "" {
		return checkFedURL(jwksURL, "partner_jwks_url", allowInternal)
	}
	return nil
}

func checkFedURL(raw, field string, allowInternal bool) error {
	if raw == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid %s", field)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowInternal || scheme != "http") {
		return fmt.Errorf("%s must use https", field)
	}
	return nil
}

func normalizeFedDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "@")
	return strings.TrimSuffix(d, ".")
}

// GetFederationSettings loads global Free/Busy federation settings and decrypts
// the local Ed25519 signing key when present.
func (d *SQLDirectory) GetFederationSettings() (FederationSettings, error) {
	st := DefaultFederationSettings()
	var enabled, allowInternal int
	var pubPEM, privEnc sql.NullString
	err := d.db.QueryRow(
		`SELECT enabled, token_ttl_seconds, clock_skew_seconds, max_window_days, allow_internal,
		        ed25519_kid, ed25519_public_pem, ed25519_priv_enc, updated_at
		   FROM freebusy_federation_settings WHERE id = 1`,
	).Scan(&enabled, &st.TokenTTLSeconds, &st.ClockSkewSeconds, &st.MaxWindowDays, &allowInternal,
		&st.Ed25519KID, &pubPEM, &privEnc, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Enabled = enabled != 0
	st.AllowInternal = allowInternal != 0
	st.Ed25519PublicPEM = pubPEM.String
	if privEnc.Valid && privEnc.String != "" {
		unw, uErr := d.unwrapKey(wrapFederationEd25519Priv, privEnc.String)
		if uErr != nil {
			return st, uErr
		}
		st.Ed25519PrivPEM = unw.plain
		st.HasSigningKey = st.Ed25519PrivPEM != "" && st.Ed25519PublicPEM != ""
	}
	return st, nil
}

// SetFederationSettings saves global federation settings without erasing the
// existing Ed25519 key pair.
func (d *SQLDirectory) SetFederationSettings(s FederationSettings) error {
	if err := ValidateFederationSettings(s); err != nil {
		return err
	}
	cur, err := d.GetFederationSettings()
	if err != nil {
		return err
	}
	privEnc, err := d.wrapKey(wrapFederationEd25519Priv, cur.Ed25519PrivPEM)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO freebusy_federation_settings
		 (id, enabled, token_ttl_seconds, clock_skew_seconds, max_window_days, allow_internal,
		  ed25519_kid, ed25519_public_pem, ed25519_priv_enc, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		  enabled = VALUES(enabled),
		  token_ttl_seconds = VALUES(token_ttl_seconds),
		  clock_skew_seconds = VALUES(clock_skew_seconds),
		  max_window_days = VALUES(max_window_days),
		  allow_internal = VALUES(allow_internal),
		  updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), s.TokenTTLSeconds, s.ClockSkewSeconds, s.MaxWindowDays, boolToInt(s.AllowInternal),
		cur.Ed25519KID, cur.Ed25519PublicPEM, privEnc, now,
	)
	if err != nil {
		return err
	}
	if _, rErr := res.RowsAffected(); rErr != nil {
		return rErr
	}
	return nil
}

// RotateFederationSigningKey generates and stores a new Ed25519 key pair.
func (d *SQLDirectory) RotateFederationSigningKey() (FederationSettings, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return FederationSettings{}, err
	}
	kidBytes := make([]byte, 8)
	if _, err := rand.Read(kidBytes); err != nil {
		return FederationSettings{}, err
	}
	kid := "fed-" + hex.EncodeToString(kidBytes)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return FederationSettings{}, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return FederationSettings{}, err
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	privEnc, err := d.wrapKey(wrapFederationEd25519Priv, privPEM)
	if err != nil {
		return FederationSettings{}, err
	}
	cur, err := d.GetFederationSettings()
	if err != nil {
		return FederationSettings{}, err
	}
	now := time.Now().UTC().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO freebusy_federation_settings
		 (id, enabled, token_ttl_seconds, clock_skew_seconds, max_window_days, allow_internal,
		  ed25519_kid, ed25519_public_pem, ed25519_priv_enc, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		  ed25519_kid = VALUES(ed25519_kid),
		  ed25519_public_pem = VALUES(ed25519_public_pem),
		  ed25519_priv_enc = VALUES(ed25519_priv_enc),
		  updated_at = VALUES(updated_at)`,
		boolToInt(cur.Enabled), cur.TokenTTLSeconds, cur.ClockSkewSeconds, cur.MaxWindowDays, boolToInt(cur.AllowInternal),
		kid, pubPEM, privEnc, now,
	); err != nil {
		return FederationSettings{}, err
	}
	cur.Ed25519KID = kid
	cur.Ed25519PublicPEM = pubPEM
	cur.Ed25519PrivPEM = privPEM
	cur.HasSigningKey = true
	cur.UpdatedAt = now
	return cur, nil
}

// CreateFederationRelationship inserts a new partner trust relationship.
func (d *SQLDirectory) CreateFederationRelationship(in FederationRelationshipInput) (int64, error) {
	st, err := d.GetFederationSettings()
	if err != nil {
		return 0, err
	}
	if err := ValidateFederationRelationship(&in, st.AllowInternal); err != nil {
		return 0, err
	}
	shared := ""
	if in.SharedSecret != nil {
		shared = *in.SharedSecret
	}
	ewsCred := ""
	if in.EWSCredential != nil {
		ewsCred = *in.EWSCredential
	}
	sharedEnc, err := d.wrapKey(wrapFederationSecret, shared)
	if err != nil {
		return 0, err
	}
	ewsEnc, err := d.wrapKey(wrapFederationEWSCred, ewsCred)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO freebusy_federation_relationships
		 (name, source_org_id, source_domain, partner_domain, enabled, target_type, target_endpoint,
		  auth_mode, outbound_detail, inbound_detail, shared_secret_enc, prev_shared_secret_enc,
		  partner_jwks_url, partner_public_key_pem, ews_auth_user, ews_cred_enc, note, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.SourceOrgID, in.SourceDomain, in.PartnerDomain, boolToInt(in.Enabled),
		in.TargetType, in.TargetEndpoint, in.AuthMode, in.OutboundDetail, in.InboundDetail,
		sharedEnc, in.PartnerJWKSURL, in.PartnerPublicKeyPEM, in.EWSAuthUser, ewsEnc, in.Note, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateFederationRelationship updates an existing relationship, keeping stored
// secrets when input pointers are nil.
func (d *SQLDirectory) UpdateFederationRelationship(id int64, in FederationRelationshipInput) (bool, error) {
	st, err := d.GetFederationSettings()
	if err != nil {
		return false, err
	}
	if err := ValidateFederationRelationship(&in, st.AllowInternal); err != nil {
		return false, err
	}
	cur, found, err := d.GetFederationRelationship(id)
	if err != nil || !found {
		return found, err
	}
	sharedEnc, prevEnc, ewsEnc, err := d.wrapUpdatedFedSecrets(cur, in)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`UPDATE freebusy_federation_relationships
		 SET name = ?, source_org_id = ?, source_domain = ?, partner_domain = ?, enabled = ?,
		     target_type = ?, target_endpoint = ?, auth_mode = ?, outbound_detail = ?, inbound_detail = ?,
		     shared_secret_enc = ?, prev_shared_secret_enc = ?, partner_jwks_url = ?, partner_public_key_pem = ?,
		     ews_auth_user = ?, ews_cred_enc = ?, note = ?, updated_at = ?
		 WHERE id = ?`,
		in.Name, in.SourceOrgID, in.SourceDomain, in.PartnerDomain, boolToInt(in.Enabled),
		in.TargetType, in.TargetEndpoint, in.AuthMode, in.OutboundDetail, in.InboundDetail,
		sharedEnc, prevEnc, in.PartnerJWKSURL, in.PartnerPublicKeyPEM, in.EWSAuthUser, ewsEnc, in.Note, now, id,
	)
	if err != nil {
		return false, err
	}
	if _, rErr := res.RowsAffected(); rErr != nil {
		return false, rErr
	}
	return true, nil
}

func (d *SQLDirectory) wrapUpdatedFedSecrets(cur FederationRelationship, in FederationRelationshipInput) (string, string, string, error) {
	shared, prev := cur.SharedSecret, cur.PrevSharedSecret
	if in.SharedSecret != nil && *in.SharedSecret != "" {
		prev = cur.SharedSecret
		shared = *in.SharedSecret
	}
	ewsCred := cur.EWSCredential
	if in.EWSCredential != nil {
		ewsCred = *in.EWSCredential
	}
	return d.wrapFedSecrets(shared, prev, ewsCred)
}

func (d *SQLDirectory) wrapFedSecrets(shared, prev, ewsCred string) (string, string, string, error) {
	sharedEnc, err := d.wrapKey(wrapFederationSecret, shared)
	if err != nil {
		return "", "", "", err
	}
	prevEnc, err := d.wrapKey(wrapFederationPrevSecret, prev)
	if err != nil {
		return "", "", "", err
	}
	ewsEnc, err := d.wrapKey(wrapFederationEWSCred, ewsCred)
	if err != nil {
		return "", "", "", err
	}
	return sharedEnc, prevEnc, ewsEnc, nil
}

// RotateFederationRelationshipSecret moves the current shared secret to
// prev_shared_secret_enc and stores a newly generated random secret.
func (d *SQLDirectory) RotateFederationRelationshipSecret(id int64) (string, bool, error) {
	cur, found, err := d.GetFederationRelationship(id)
	if err != nil || !found {
		return "", found, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false, err
	}
	nextSecret := hex.EncodeToString(raw)
	sharedEnc, prevEnc, _, err := d.wrapFedSecrets(nextSecret, cur.SharedSecret, cur.EWSCredential)
	if err != nil {
		return "", false, err
	}
	now := time.Now().UTC().Unix()
	if _, err := d.db.Exec(
		`UPDATE freebusy_federation_relationships SET shared_secret_enc = ?, prev_shared_secret_enc = ?, updated_at = ? WHERE id = ?`,
		sharedEnc, prevEnc, now, id,
	); err != nil {
		return "", false, err
	}
	return nextSecret, true, nil
}

// DeleteFederationRelationship removes a partner relationship by ID.
func (d *SQLDirectory) DeleteFederationRelationship(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM freebusy_federation_relationships WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetFederationRelationship fetches one relationship by ID with decrypted secrets.
func (d *SQLDirectory) GetFederationRelationship(id int64) (FederationRelationship, bool, error) {
	row := d.db.QueryRow(fedRelSelect+` WHERE id = ?`, id)
	rel, err := d.scanFederationRelationship(row)
	if errors.Is(err, sql.ErrNoRows) {
		return FederationRelationship{}, false, nil
	}
	if err != nil {
		return FederationRelationship{}, false, err
	}
	return rel, true, nil
}

const fedRelSelect = `SELECT id, name, source_org_id, source_domain, partner_domain, enabled,
	target_type, target_endpoint, auth_mode, outbound_detail, inbound_detail,
	shared_secret_enc, prev_shared_secret_enc, partner_jwks_url, partner_public_key_pem,
	ews_auth_user, ews_cred_enc, note, created_at, updated_at
	FROM freebusy_federation_relationships`

type fedScanner interface {
	Scan(dest ...any) error
}

func (d *SQLDirectory) scanFederationRelationship(sc fedScanner) (FederationRelationship, error) {
	var r FederationRelationship
	var enabled int
	var sharedEnc, prevEnc, jwksURL, pubPEM, ewsCredEnc sql.NullString
	err := sc.Scan(
		&r.ID, &r.Name, &r.SourceOrgID, &r.SourceDomain, &r.PartnerDomain, &enabled,
		&r.TargetType, &r.TargetEndpoint, &r.AuthMode, &r.OutboundDetail, &r.InboundDetail,
		&sharedEnc, &prevEnc, &jwksURL, &pubPEM,
		&r.EWSAuthUser, &ewsCredEnc, &r.Note, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return FederationRelationship{}, err
	}
	r.Enabled = enabled != 0
	r.PartnerJWKSURL = jwksURL.String
	r.PartnerPublicKeyPEM = pubPEM.String
	if err := d.decodeFedSecrets(&r, sharedEnc.String, prevEnc.String, ewsCredEnc.String); err != nil {
		return FederationRelationship{}, err
	}
	return r, nil
}

func (d *SQLDirectory) decodeFedSecrets(r *FederationRelationship, sharedEnc, prevEnc, ewsEnc string) error {
	if sharedEnc != "" {
		u, err := d.unwrapKey(wrapFederationSecret, sharedEnc)
		if err != nil {
			return err
		}
		r.SharedSecret = u.plain
		r.HasSharedSecret = u.plain != ""
	}
	if prevEnc != "" {
		u, err := d.unwrapKey(wrapFederationPrevSecret, prevEnc)
		if err != nil {
			return err
		}
		r.PrevSharedSecret = u.plain
		r.HasPrevSharedSecret = u.plain != ""
	}
	if ewsEnc != "" {
		u, err := d.unwrapKey(wrapFederationEWSCred, ewsEnc)
		if err != nil {
			return err
		}
		r.EWSCredential = u.plain
		r.HasEWSCredential = u.plain != ""
	}
	return nil
}

// ListFederationRelationships returns all relationships visible to the given scope.
func (d *SQLDirectory) ListFederationRelationships(allScopes bool, domainIDs []int64) (out []FederationRelationship, err error) {
	q := fedRelSelect + ` ORDER BY source_domain, partner_domain`
	var rows *sql.Rows
	if allScopes {
		rows, err = d.db.Query(q)
	} else {
		rows, err = d.queryScopedFedRelationships(domainIDs)
	}
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return []FederationRelationship{}, nil
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		rel, sErr := d.scanFederationRelationship(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, rel)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) queryScopedFedRelationships(domainIDs []int64) (*sql.Rows, error) {
	if len(domainIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(domainIDs))
	args := make([]any, len(domainIDs))
	for i := range domainIDs {
		placeholders[i] = "?"
		args[i] = domainIDs[i]
	}
	// #nosec G202 -- static SQL clause assembly with "?" placeholders
	q := fedRelSelect + ` WHERE source_domain IN (SELECT LOWER(domainname) FROM domains WHERE id IN (` +
		strings.Join(placeholders, ",") + `)) ORDER BY source_domain, partner_domain`
	return d.db.Query(q, args...)
}

// MatchOutboundFederation looks up an enabled relationship allowing sourceDomain
// to query partnerDomain.
func (d *SQLDirectory) MatchOutboundFederation(sourceDomain, partnerDomain string) (FederationRelationship, bool, error) {
	return d.matchFederationPair(sourceDomain, partnerDomain)
}

// MatchInboundFederation looks up an enabled relationship allowing partnerDomain
// to query targetDomain (stored as source_domain).
func (d *SQLDirectory) MatchInboundFederation(targetDomain, partnerDomain string) (FederationRelationship, bool, error) {
	return d.matchFederationPair(targetDomain, partnerDomain)
}

func (d *SQLDirectory) matchFederationPair(sourceDomain, partnerDomain string) (FederationRelationship, bool, error) {
	src := normalizeFedDomain(sourceDomain)
	dst := normalizeFedDomain(partnerDomain)
	if src == "" || dst == "" {
		return FederationRelationship{}, false, nil
	}
	row := d.db.QueryRow(fedRelSelect+` WHERE source_domain = ? AND partner_domain = ? AND enabled = 1`, src, dst)
	rel, err := d.scanFederationRelationship(row)
	if errors.Is(err, sql.ErrNoRows) {
		return FederationRelationship{}, false, nil
	}
	if err != nil {
		return FederationRelationship{}, false, err
	}
	return rel, true, nil
}

// RecordFederationLog appends one Free/Busy federation audit row.
func (d *SQLDirectory) RecordFederationLog(entry FederationLog) error {
	now := entry.CreatedAt
	if now <= 0 {
		now = time.Now().UTC().Unix()
	}
	_, err := d.db.Exec(
		`INSERT INTO freebusy_federation_logs
		 (relationship_id, direction, protocol, caller, target, source_domain, partner_domain, detail_level, outcome, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.RelationshipID, entry.Direction, entry.Protocol, entry.Caller, entry.Target,
		normalizeFedDomain(entry.SourceDomain), normalizeFedDomain(entry.PartnerDomain),
		entry.DetailLevel, entry.Outcome, trimFedReason(entry.Reason), now,
	)
	return err
}

func trimFedReason(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 255 {
		return s[:255]
	}
	return s
}

// ListFederationLogs returns the most recent federation query logs.
func (d *SQLDirectory) ListFederationLogs(relID int64, limit int) (out []FederationLog, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var rows *sql.Rows
	if relID > 0 {
		rows, err = d.db.Query(
			`SELECT id, relationship_id, direction, protocol, caller, target, source_domain, partner_domain, detail_level, outcome, reason, created_at
			 FROM freebusy_federation_logs WHERE relationship_id = ? ORDER BY id DESC LIMIT ?`, relID, limit)
	} else {
		rows, err = d.db.Query(
			`SELECT id, relationship_id, direction, protocol, caller, target, source_domain, partner_domain, detail_level, outcome, reason, created_at
			 FROM freebusy_federation_logs ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var item FederationLog
		if sErr := rows.Scan(
			&item.ID, &item.RelationshipID, &item.Direction, &item.Protocol, &item.Caller, &item.Target,
			&item.SourceDomain, &item.PartnerDomain, &item.DetailLevel, &item.Outcome, &item.Reason, &item.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
