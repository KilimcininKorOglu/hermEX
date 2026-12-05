package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	challengeBytes  = 32
	userHandleBytes = 32
	minAuthDataLen  = 37
	maxCredIDLen    = 1023

	flagUP byte = 0x01
	flagUV byte = 0x04
	flagBE byte = 0x08
	flagBS byte = 0x10
	flagAT byte = 0x40
)

// ErrVerification indicates that a WebAuthn registration or assertion response
// failed cryptographic or policy checks.
var ErrVerification = errors.New("webauthn: verification failed")

// ErrSignCountRegression indicates a possible cloned authenticator because the
// reported signature counter did not advance.
var ErrSignCountRegression = errors.New("webauthn: signature counter did not advance")

// NewChallenge generates a base64url-encoded 256-bit challenge.
func NewChallenge() (string, error) {
	b := make([]byte, challengeBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NewUserHandle generates a random opaque user handle that contains no PII.
func NewUserHandle() ([]byte, error) {
	b := make([]byte, userHandleBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// CreationOptions represents PublicKeyCredentialCreationOptions JSON for browsers.
type CreationOptions struct {
	Challenge              string                 `json:"challenge"`
	RP                     RPEntity               `json:"rp"`
	User                   UserEntity             `json:"user"`
	PubKeyCredParams       []CredParam            `json:"pubKeyCredParams"`
	Timeout                int                    `json:"timeout"`
	Attestation            string                 `json:"attestation"`
	ExcludeCredentials     []CredentialDescriptor `json:"excludeCredentials,omitempty"`
	AuthenticatorSelection AuthSelection          `json:"authenticatorSelection"`
}

// RequestOptions represents PublicKeyCredentialRequestOptions JSON for browsers.
type RequestOptions struct {
	Challenge        string                 `json:"challenge"`
	Timeout          int                    `json:"timeout"`
	RPID             string                 `json:"rpId"`
	AllowCredentials []CredentialDescriptor `json:"allowCredentials,omitempty"`
	UserVerification string                 `json:"userVerification"`
}

// RPEntity identifies the Relying Party in creation options.
type RPEntity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// UserEntity identifies the user in creation options.
type UserEntity struct {
	ID          string `json:"id"` // base64url
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

// CredParam advertises a supported COSE algorithm.
type CredParam struct {
	Type string `json:"type"`
	Alg  int64  `json:"alg"`
}

// AuthSelection configures authenticator preferences.
type AuthSelection struct {
	ResidentKey      string `json:"residentKey,omitempty"`
	RequireResKey    bool   `json:"requireResidentKey,omitempty"`
	UserVerification string `json:"userVerification,omitempty"`
}

// CredentialDescriptor identifies an existing credential in allow/exclude lists.
type CredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"` // base64url
	Transports []string `json:"transports,omitempty"`
}

// RegistrationResponse carries the browser's PublicKeyCredential registration payload.
type RegistrationResponse struct {
	ID         string   `json:"id"`
	RawID      string   `json:"rawId"`
	Type       string   `json:"type"`
	Transports []string `json:"transports,omitempty"`
	Response   struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports,omitempty"`
	} `json:"response"`
}

// AssertionResponse carries the browser's PublicKeyCredential authentication payload.
type AssertionResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle,omitempty"`
	} `json:"response"`
}

// StoredCredential is the minimum stored state required to verify an assertion.
type StoredCredential struct {
	CredentialID []byte
	PublicKey    []byte
	Alg          int64
	SignCount    uint32
}

// VerifiedCredential is returned after validating a registration ceremony.
type VerifiedCredential struct {
	CredentialID   []byte
	PublicKey      []byte
	Alg            int64
	AAGUID         [16]byte
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
	Transports     []string
}

// VerifiedAssertion is returned after validating an authentication ceremony.
type VerifiedAssertion struct {
	SignCount      uint32
	UserVerified   bool
	BackupEligible bool
	BackupState    bool
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

type parsedAuthData struct {
	rpIDHash     [32]byte
	flags        byte
	signCount    uint32
	aaguid       [16]byte
	credentialID []byte
	publicKey    PublicKey
	raw          []byte
}

// BuildCreationOptions builds browser PublicKeyCredentialCreationOptions.
func BuildCreationOptions(rp RPConfig, userHandle []byte, username, displayName, challenge string, excludeIDs [][]byte) CreationOptions {
	if strings.TrimSpace(displayName) == "" {
		displayName = username
	}
	params := make([]CredParam, 0, len(SupportedCOSEAlgorithms))
	for _, alg := range SupportedCOSEAlgorithms {
		params = append(params, CredParam{Type: "public-key", Alg: alg})
	}
	excludes := make([]CredentialDescriptor, 0, len(excludeIDs))
	for _, id := range excludeIDs {
		excludes = append(excludes, CredentialDescriptor{
			Type: "public-key",
			ID:   base64.RawURLEncoding.EncodeToString(id),
		})
	}
	return CreationOptions{
		Challenge: challenge,
		RP:        RPEntity{ID: rp.ID, Name: rp.Name},
		User: UserEntity{
			ID:          base64.RawURLEncoding.EncodeToString(userHandle),
			Name:        username,
			DisplayName: displayName,
		},
		PubKeyCredParams:   params,
		Timeout:            60000,
		Attestation:        "none",
		ExcludeCredentials: excludes,
		AuthenticatorSelection: AuthSelection{
			ResidentKey:      "preferred",
			UserVerification: "preferred",
		},
	}
}

// BuildRequestOptions builds browser PublicKeyCredentialRequestOptions.
func BuildRequestOptions(rpID, challenge string, allowIDs [][]byte, requireUV bool) RequestOptions {
	uv := "preferred"
	if requireUV {
		uv = "required"
	}
	allows := make([]CredentialDescriptor, 0, len(allowIDs))
	for _, id := range allowIDs {
		allows = append(allows, CredentialDescriptor{
			Type: "public-key",
			ID:   base64.RawURLEncoding.EncodeToString(id),
		})
	}
	return RequestOptions{
		Challenge:        challenge,
		Timeout:          60000,
		RPID:             rpID,
		AllowCredentials: allows,
		UserVerification: uv,
	}
}

// VerifyRegistration verifies an attestation response against the expected
// challenge, RP ID, and expected origin.
func VerifyRegistration(resp RegistrationResponse, expectedChallenge, expectedRPID, expectedOrigin string, requireUV bool) (VerifiedCredential, error) {
	if err := checkCredentialType(resp.Type); err != nil {
		return VerifiedCredential{}, err
	}
	clientRaw, err := verifyClientData(resp.Response.ClientDataJSON, "webauthn.create", expectedChallenge, expectedRPID, expectedOrigin)
	if err != nil {
		return VerifiedCredential{}, err
	}
	attRaw, err := decodeB64URL(resp.Response.AttestationObject, "attestationObject")
	if err != nil {
		return VerifiedCredential{}, err
	}
	attFmt, attStmt, ad, err := parseAttestationObject(attRaw)
	if err != nil {
		return VerifiedCredential{}, err
	}
	if err := checkAuthDataAndRawID(ad, resp.RawID, expectedRPID, requireUV); err != nil {
		return VerifiedCredential{}, err
	}
	clientHash := sha256.Sum256(clientRaw)
	if err := verifyAttestationStatement(attFmt, attStmt, ad, clientHash[:]); err != nil {
		return VerifiedCredential{}, err
	}
	return verifiedCredentialFromAuthData(ad, resp), nil
}

func checkCredentialType(typ string) error {
	if typ != "" && typ != "public-key" {
		return fmt.Errorf("%w: credential type %q", ErrVerification, typ)
	}
	return nil
}

func checkAuthDataAndRawID(ad parsedAuthData, rawIDB64, expectedRPID string, requireUV bool) error {
	if err := checkAuthDataFlags(ad, expectedRPID, true, requireUV); err != nil {
		return err
	}
	if rawIDB64 != "" {
		rawID, err := decodeB64URL(rawIDB64, "rawId")
		if err != nil || !bytes.Equal(rawID, ad.credentialID) {
			return fmt.Errorf("%w: rawId mismatch", ErrVerification)
		}
	}
	return nil
}

func verifiedCredentialFromAuthData(ad parsedAuthData, resp RegistrationResponse) VerifiedCredential {
	return VerifiedCredential{
		CredentialID:   ad.credentialID,
		PublicKey:      ad.publicKey.Raw,
		Alg:            ad.publicKey.Alg,
		AAGUID:         ad.aaguid,
		SignCount:      ad.signCount,
		BackupEligible: ad.flags&flagBE != 0,
		BackupState:    ad.flags&flagBS != 0,
		Transports:     mergeTransports(resp.Transports, resp.Response.Transports),
	}
}

// VerifyAssertion verifies an assertion response against the stored credential
// and expected challenge/RP/origin.
func VerifyAssertion(resp AssertionResponse, cred StoredCredential, expectedChallenge, expectedRPID, expectedOrigin string, requireUV bool) (VerifiedAssertion, error) {
	if err := checkCredentialType(resp.Type); err != nil {
		return VerifiedAssertion{}, err
	}
	if err := checkCredentialIDMatch(resp.RawID, cred.CredentialID); err != nil {
		return VerifiedAssertion{}, err
	}
	clientRaw, err := verifyClientData(resp.Response.ClientDataJSON, "webauthn.get", expectedChallenge, expectedRPID, expectedOrigin)
	if err != nil {
		return VerifiedAssertion{}, err
	}
	adRaw, sig, ad, err := decodeAssertionFields(resp, expectedRPID, requireUV)
	if err != nil {
		return VerifiedAssertion{}, err
	}
	if err := verifyAssertionSignature(cred, adRaw, clientRaw, sig); err != nil {
		return VerifiedAssertion{}, err
	}
	if err := checkSignCount(cred.SignCount, ad.signCount); err != nil {
		return VerifiedAssertion{}, err
	}
	return VerifiedAssertion{
		SignCount:      ad.signCount,
		UserVerified:   ad.flags&flagUV != 0,
		BackupEligible: ad.flags&flagBE != 0,
		BackupState:    ad.flags&flagBS != 0,
	}, nil
}

func checkCredentialIDMatch(rawIDB64 string, want []byte) error {
	rawID, err := decodeB64URL(rawIDB64, "rawId")
	if err != nil || !bytes.Equal(rawID, want) {
		return fmt.Errorf("%w: credential ID mismatch", ErrVerification)
	}
	return nil
}

func decodeAssertionFields(resp AssertionResponse, expectedRPID string, requireUV bool) ([]byte, []byte, parsedAuthData, error) {
	adRaw, err := decodeB64URL(resp.Response.AuthenticatorData, "authenticatorData")
	if err != nil {
		return nil, nil, parsedAuthData{}, err
	}
	sig, err := decodeB64URL(resp.Response.Signature, "signature")
	if err != nil {
		return nil, nil, parsedAuthData{}, err
	}
	ad, err := parseAuthData(adRaw, false)
	if err != nil {
		return nil, nil, parsedAuthData{}, err
	}
	if err := checkAuthDataFlags(ad, expectedRPID, false, requireUV); err != nil {
		return nil, nil, parsedAuthData{}, err
	}
	return adRaw, sig, ad, nil
}

func verifyAssertionSignature(cred StoredCredential, adRaw, clientRaw, sig []byte) error {
	pub, err := ParseCOSEPublicKey(cred.PublicKey)
	if err != nil {
		return err
	}
	clientHash := sha256.Sum256(clientRaw)
	signed := make([]byte, 0, len(adRaw)+len(clientHash))
	signed = append(signed, adRaw...)
	signed = append(signed, clientHash[:]...)
	if err := pub.Verify(signed, sig); err != nil {
		return fmt.Errorf("%w: %v", ErrVerification, err)
	}
	return nil
}

func verifyClientData(b64, wantType, wantChallenge, wantRPID, wantOrigin string) ([]byte, error) {
	raw, err := decodeB64URL(b64, "clientDataJSON")
	if err != nil {
		return nil, err
	}
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, fmt.Errorf("%w: clientDataJSON parse error", ErrVerification)
	}
	if cd.Type != wantType {
		return nil, fmt.Errorf("%w: unexpected clientData type %q", ErrVerification, cd.Type)
	}
	if cd.CrossOrigin {
		return nil, fmt.Errorf("%w: crossOrigin disallowed", ErrVerification)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return nil, fmt.Errorf("%w: challenge mismatch", ErrVerification)
	}
	if !OriginMatchesRP(cd.Origin, wantOrigin, wantRPID) {
		return nil, fmt.Errorf("%w: origin mismatch %q", ErrVerification, cd.Origin)
	}
	return raw, nil
}

func parseAttestationObject(raw []byte) (string, map[any]any, parsedAuthData, error) {
	item, err := DecodeCBOR(raw)
	if err != nil {
		return "", nil, parsedAuthData{}, fmt.Errorf("%w: attestation CBOR: %v", ErrVerification, err)
	}
	m, ok := item.(map[any]any)
	if !ok {
		return "", nil, parsedAuthData{}, fmt.Errorf("%w: attestationObject not a map", ErrVerification)
	}
	fmtName, okFmt := m["fmt"].(string)
	adBytes, okAD := m["authData"].([]byte)
	attStmt, okStmt := m["attStmt"].(map[any]any)
	if !okFmt || !okAD || !okStmt {
		return "", nil, parsedAuthData{}, fmt.Errorf("%w: attestationObject missing required fields", ErrVerification)
	}
	ad, err := parseAuthData(adBytes, true)
	if err != nil {
		return "", nil, parsedAuthData{}, err
	}
	return fmtName, attStmt, ad, nil
}

func parseAuthData(raw []byte, expectAttested bool) (parsedAuthData, error) {
	if len(raw) < minAuthDataLen {
		return parsedAuthData{}, fmt.Errorf("%w: authenticatorData too short", ErrVerification)
	}
	var ad parsedAuthData
	copy(ad.rpIDHash[:], raw[:32])
	ad.flags = raw[32]
	ad.signCount = binary.BigEndian.Uint32(raw[33:37])
	ad.raw = raw
	if !expectAttested {
		return ad, nil
	}
	return parseAttestedCredentialData(ad, raw[37:])
}

func parseAttestedCredentialData(ad parsedAuthData, rest []byte) (parsedAuthData, error) {
	if len(rest) < 18 {
		return parsedAuthData{}, fmt.Errorf("%w: missing attestedCredentialData", ErrVerification)
	}
	copy(ad.aaguid[:], rest[:16])
	idLen := int(binary.BigEndian.Uint16(rest[16:18]))
	if idLen == 0 || idLen > maxCredIDLen || len(rest) < 18+idLen {
		return parsedAuthData{}, fmt.Errorf("%w: invalid credentialId length", ErrVerification)
	}
	ad.credentialID = make([]byte, idLen)
	copy(ad.credentialID, rest[18:18+idLen])
	pub, trailing, err := ParseCOSEPublicKeyPrefix(rest[18+idLen:])
	if err != nil {
		return parsedAuthData{}, fmt.Errorf("%w: invalid COSE public key: %v", ErrVerification, err)
	}
	if len(trailing) != 0 {
		// Extensions (flagED) would sit here; reject trailing bytes when ED is unset.
		if ad.flags&0x80 == 0 {
			return parsedAuthData{}, fmt.Errorf("%w: unexpected trailing bytes in authData", ErrVerification)
		}
		if _, err := DecodeCBOR(trailing); err != nil {
			return parsedAuthData{}, fmt.Errorf("%w: invalid authData extensions", ErrVerification)
		}
	}
	ad.publicKey = pub
	return ad, nil
}

func checkAuthDataFlags(ad parsedAuthData, expectedRPID string, expectAT, requireUV bool) error {
	wantHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(ad.rpIDHash[:], wantHash[:]) != 1 {
		return fmt.Errorf("%w: rpIdHash mismatch", ErrVerification)
	}
	if ad.flags&flagUP == 0 {
		return fmt.Errorf("%w: UP flag not set", ErrVerification)
	}
	if requireUV && ad.flags&flagUV == 0 {
		return fmt.Errorf("%w: UV flag required", ErrVerification)
	}
	if expectAT && ad.flags&flagAT == 0 {
		return fmt.Errorf("%w: AT flag not set", ErrVerification)
	}
	if ad.flags&flagBS != 0 && ad.flags&flagBE == 0 {
		return fmt.Errorf("%w: BS set without BE", ErrVerification)
	}
	return nil
}

func checkSignCount(stored, current uint32) error {
	// Per WebAuthn §7.2 step 21: if stored == 0 and current == 0, authenticators
	// (such as synced passkeys) do not implement counters. Otherwise current must
	// strictly exceed stored to detect credential cloning.
	if stored == 0 && current == 0 {
		return nil
	}
	if current <= stored {
		return ErrSignCountRegression
	}
	return nil
}

func verifyAttestationStatement(attFmt string, attStmt map[any]any, ad parsedAuthData, clientHash []byte) error {
	switch attFmt {
	case "none":
		if len(attStmt) != 0 {
			return fmt.Errorf("%w: non-empty none attStmt", ErrVerification)
		}
		return nil
	case "packed":
		return verifyPackedAttestation(attStmt, ad, clientHash)
	case "fido-u2f":
		return verifyU2FAttestation(attStmt, ad, clientHash)
	default:
		return fmt.Errorf("%w: unsupported attestation format %q", ErrVerification, attFmt)
	}
}

func verifyPackedAttestation(attStmt map[any]any, ad parsedAuthData, clientHash []byte) error {
	alg, okAlg := cborInt(attStmt["alg"])
	sig, okSig := attStmt["sig"].([]byte)
	if !okAlg || !okSig {
		return fmt.Errorf("%w: packed attStmt missing alg or sig", ErrVerification)
	}
	signed := make([]byte, 0, len(ad.raw)+len(clientHash))
	signed = append(signed, ad.raw...)
	signed = append(signed, clientHash...)
	if x5cAny, hasX5C := attStmt["x5c"]; hasX5C {
		return verifyPackedX5C(x5cAny, alg, signed, sig)
	}
	// Self attestation: signed by the credential key itself.
	if alg != ad.publicKey.Alg {
		return fmt.Errorf("%w: packed self-attestation alg mismatch", ErrVerification)
	}
	if err := ad.publicKey.Verify(signed, sig); err != nil {
		return fmt.Errorf("%w: packed self-attestation invalid: %v", ErrVerification, err)
	}
	return nil
}

func verifyPackedX5C(x5cAny any, alg int64, signed, sig []byte) error {
	x5c, ok := x5cAny.([]any)
	if !ok || len(x5c) == 0 {
		return fmt.Errorf("%w: invalid packed x5c", ErrVerification)
	}
	certDER, ok := x5c[0].([]byte)
	if !ok {
		return fmt.Errorf("%w: invalid packed leaf cert bytes", ErrVerification)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("%w: parse packed cert: %v", ErrVerification, err)
	}
	pub := PublicKey{Alg: alg, Key: cert.PublicKey}
	if err := pub.Verify(signed, sig); err != nil {
		return fmt.Errorf("%w: packed x5c signature invalid: %v", ErrVerification, err)
	}
	return nil
}

func verifyU2FAttestation(attStmt map[any]any, ad parsedAuthData, clientHash []byte) error {
	ecPub, err := u2fCredentialECKey(ad.publicKey)
	if err != nil {
		return err
	}
	attEC, sig, err := u2fAttestationCertAndSig(attStmt)
	if err != nil {
		return err
	}
	u2fPub, err := ecPub.Bytes()
	if err != nil || len(u2fPub) != 65 {
		return fmt.Errorf("%w: fido-u2f invalid public key encoding", ErrVerification)
	}
	verData := make([]byte, 0, 1+32+32+len(ad.credentialID)+len(u2fPub))
	verData = append(verData, 0x00)
	verData = append(verData, ad.rpIDHash[:]...)
	verData = append(verData, clientHash...)
	verData = append(verData, ad.credentialID...)
	verData = append(verData, u2fPub...)
	sum := sha256.Sum256(verData)
	if !ecdsa.VerifyASN1(attEC, sum[:], sig) {
		return fmt.Errorf("%w: fido-u2f signature invalid", ErrVerification)
	}
	return nil
}

func u2fCredentialECKey(pub PublicKey) (*ecdsa.PublicKey, error) {
	if pub.Alg != AlgES256 {
		return nil, fmt.Errorf("%w: fido-u2f requires ES256 credential key", ErrVerification)
	}
	ecPub, ok := pub.Key.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: fido-u2f requires P-256 key", ErrVerification)
	}
	return ecPub, nil
}

func u2fAttestationCertAndSig(attStmt map[any]any) (*ecdsa.PublicKey, []byte, error) {
	x5c, okX5C := attStmt["x5c"].([]any)
	sig, okSig := attStmt["sig"].([]byte)
	if !okX5C || !okSig || len(x5c) != 1 {
		return nil, nil, fmt.Errorf("%w: invalid fido-u2f attStmt", ErrVerification)
	}
	certDER, okCert := x5c[0].([]byte)
	if !okCert {
		return nil, nil, fmt.Errorf("%w: invalid fido-u2f cert", ErrVerification)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: parse fido-u2f cert: %v", ErrVerification, err)
	}
	attEC, okEC := cert.PublicKey.(*ecdsa.PublicKey)
	if !okEC || attEC.Curve != elliptic.P256() {
		return nil, nil, fmt.Errorf("%w: fido-u2f cert key must be P-256", ErrVerification)
	}
	return attEC, sig, nil
}

func decodeB64URL(s, field string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("%w: empty %s", ErrVerification, field)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url in %s", ErrVerification, field)
	}
	return b, nil
}

func mergeTransports(a, b []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			t := strings.ToLower(strings.TrimSpace(item))
			if t == "" || seen[t] {
				continue
			}
			switch t {
			case "usb", "nfc", "ble", "hybrid", "internal":
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}
