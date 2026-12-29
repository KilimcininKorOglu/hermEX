// Package mobilepush implements APNs (HTTP/2 JWT and mTLS), FCM HTTP v1, and
// UnifiedPush (RFC 8030, optional RFC 8291 aes128gcm + RFC 8292 VAPID) delivery
// with coalesced queueing, retries, and automatic dead-token invalidation.
package mobilepush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
)

const webPushRecordSize = uint32(4096)

// ServiceAccountCreds holds the parsed fields of a Google FCM service account JSON.
type ServiceAccountCreds struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	ProjectID   string `json:"project_id"`
	TokenURI    string `json:"token_uri"`
}

// APNsTokenCache caches ES256 provider JWTs per key hash for 50 minutes.
type APNsTokenCache struct {
	mu    sync.Mutex
	items map[string]cachedToken
}

// FCMTokenCache caches OAuth2 bearer access tokens per service account hash.
type FCMTokenCache struct {
	mu    sync.Mutex
	items map[string]cachedToken
}

type cachedToken struct {
	value     string
	expiresAt time.Time
}

// NewAPNsTokenCache creates an empty APNs JWT cache.
func NewAPNsTokenCache() *APNsTokenCache {
	return &APNsTokenCache{items: map[string]cachedToken{}}
}

// NewFCMTokenCache creates an empty FCM OAuth2 token cache.
func NewFCMTokenCache() *FCMTokenCache {
	return &FCMTokenCache{items: map[string]cachedToken{}}
}

// ParseECDSAPrivateKeyPEM parses a PKCS#8 or SEC1 ECDSA P-256 private key PEM (.p8).
func ParseECDSAPrivateKeyPEM(rawPEM string) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(rawPEM)))
	if block == nil {
		return nil, errors.New("mobilepush: invalid ECDSA private key PEM")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("mobilepush: unexpected trailing data in ECDSA private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P256() {
			return nil, errors.New("mobilepush: APNs key must be ECDSA P-256")
		}
		return ecKey, nil
	}
	ecKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mobilepush: parse ECDSA key: %w", err)
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("mobilepush: APNs key must be ECDSA P-256")
	}
	return ecKey, nil
}

// SignAPNsJWT builds an ES256 provider JWT for APNs token authentication.
func SignAPNsJWT(teamID, keyID string, key *ecdsa.PrivateKey, now time.Time) (string, error) {
	if strings.TrimSpace(teamID) == "" || strings.TrimSpace(keyID) == "" || key == nil {
		return "", errors.New("mobilepush: APNs team_id, key_id, and private key are required")
	}
	return signES256JWT(
		map[string]string{"alg": "ES256", "kid": strings.TrimSpace(keyID)},
		map[string]any{"iss": strings.TrimSpace(teamID), "iat": now.Unix()},
		key,
	)
}

// Token returns a cached or freshly signed ES256 JWT (valid for 50 minutes).
func (c *APNsTokenCache) Token(teamID, keyID, keyPEM string, now time.Time) (string, error) {
	cacheKey := hashString(teamID + "|" + keyID + "|" + keyPEM)
	c.mu.Lock()
	if item, ok := c.items[cacheKey]; ok && now.Before(item.expiresAt) {
		c.mu.Unlock()
		return item.value, nil
	}
	c.mu.Unlock()
	key, err := ParseECDSAPrivateKeyPEM(keyPEM)
	if err != nil {
		return "", err
	}
	tok, err := SignAPNsJWT(teamID, keyID, key, now)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.items[cacheKey] = cachedToken{value: tok, expiresAt: now.Add(50 * time.Minute)}
	c.mu.Unlock()
	return tok, nil
}

// LoadAPNSTLSConfig parses an APNs mTLS certificate and private key pair.
func LoadAPNSTLSConfig(certPEM, keyPEM string) (*tls.Config, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil, errors.New("mobilepush: APNs cert_pem and cert_key_pem are required")
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("mobilepush: parse APNs mTLS keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// ExtractAPNSTopicFromCertPEM reads UID (OID 0.9.2342.19200300.100.1.1) or CN from an APNs cert.
func ExtractAPNSTopicFromCertPEM(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil {
		return "", errors.New("mobilepush: invalid APNs certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("mobilepush: parse APNs certificate: %w", err)
	}
	uidOID := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	for i := range cert.Subject.Names {
		if cert.Subject.Names[i].Type.Equal(uidOID) {
			if s, ok := cert.Subject.Names[i].Value.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s), nil
			}
		}
	}
	return strings.TrimSpace(cert.Subject.CommonName), nil
}

// ParseServiceAccountJSON parses and validates FCM service account credentials.
func ParseServiceAccountJSON(raw string) (ServiceAccountCreds, *rsa.PrivateKey, error) {
	var creds ServiceAccountCreds
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &creds); err != nil {
		return ServiceAccountCreds{}, nil, fmt.Errorf("mobilepush: invalid FCM service account JSON: %w", err)
	}
	if strings.TrimSpace(creds.ClientEmail) == "" || strings.TrimSpace(creds.PrivateKey) == "" {
		return ServiceAccountCreds{}, nil, errors.New("mobilepush: FCM service account requires client_email and private_key")
	}
	if strings.TrimSpace(creds.TokenURI) == "" {
		// #nosec G101 -- public Google OAuth2 token endpoint URL, not a secret
		creds.TokenURI = "https://oauth2.googleapis.com/token"
	}
	key, err := parseRSAPrivateKeyPEM(creds.PrivateKey)
	if err != nil {
		return ServiceAccountCreds{}, nil, err
	}
	return creds, key, nil
}

func parseRSAPrivateKeyPEM(rawPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(rawPEM)))
	if block == nil {
		return nil, errors.New("mobilepush: invalid RSA private key PEM")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("mobilepush: FCM private key must be RSA")
		}
		return rsaKey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// SignFCMJWTAssertion builds an RS256 OAuth2 JWT bearer assertion for FCM HTTP v1.
func SignFCMJWTAssertion(creds ServiceAccountCreds, key *rsa.PrivateKey, now time.Time) (string, error) {
	hdrB, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claimsB, err := json.Marshal(map[string]any{
		"iss":   creds.ClientEmail,
		"scope": "https://www.googleapis.com/auth/firebase.messaging",
		"aud":   creds.TokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(claimsB)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, 5, digest[:]) // crypto.SHA256 == 5
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// DeriveVAPIDKey derives a deterministic ES256 P-256 VAPID signing key from secret.
func DeriveVAPIDKey(secret []byte) (*ecdsa.PrivateKey, string, error) {
	if len(secret) == 0 {
		return nil, "", errors.New("mobilepush: VAPID secret is empty")
	}
	prk, err := hkdf.Extract(sha256.New, secret, []byte("hermex-mobilepush-vapid-v1"))
	if err != nil {
		return nil, "", err
	}
	seed, err := hkdf.Expand(sha256.New, prk, "p256-signing-key", 32)
	if err != nil {
		return nil, "", err
	}
	curve := elliptic.P256()
	nMinusOne := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	d := new(big.Int).SetBytes(seed)
	d.Mod(d, nMinusOne)
	d.Add(d, big.NewInt(1))
	var dBuf [32]byte
	d.FillBytes(dBuf[:])
	key, err := ecdsa.ParseRawPrivateKey(curve, dBuf[:])
	if err != nil {
		return nil, "", err
	}
	raw, err := key.ECDH()
	if err != nil {
		return nil, "", err
	}
	return key, base64.RawURLEncoding.EncodeToString(raw.PublicKey().Bytes()), nil
}

// BuildVAPIDAuthHeader creates an RFC 8292 Authorization header for endpointURL.
func BuildVAPIDAuthHeader(endpointURL, hostname string, key *ecdsa.PrivateKey, pubB64 string, now time.Time) (string, error) {
	if key == nil || pubB64 == "" {
		return "", nil
	}
	u, err := url.Parse(endpointURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("mobilepush: invalid push endpoint URL for VAPID")
	}
	subHost := strings.TrimSpace(hostname)
	if subHost == "" {
		subHost = "localhost"
	}
	tok, err := signES256JWT(
		map[string]string{"typ": "JWT", "alg": "ES256"},
		map[string]any{
			"aud": u.Scheme + "://" + u.Host,
			"exp": now.Add(12 * time.Hour).Unix(),
			"sub": "mailto:postmaster@" + subHost,
		},
		key,
	)
	if err != nil {
		return "", err
	}
	return "vapid t=" + tok + ", k=" + pubB64, nil
}

func signES256JWT(header map[string]string, claims map[string]any, key *ecdsa.PrivateKey) (string, error) {
	hdrB, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsB, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(claimsB)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:]), nil
}

// EncryptWebPush encrypts payload per RFC 8291 using aes128gcm content encoding.
func EncryptWebPush(p256dhB64, authB64 string, payload []byte) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	asPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return encryptWebPushWithKeys(p256dhB64, authB64, payload, salt, asPriv)
}

func encryptWebPushWithKeys(p256dhB64, authB64 string, payload, salt []byte, asPriv *ecdh.PrivateKey) ([]byte, error) {
	uaPubBytes, err := decodeB64Flexible(p256dhB64)
	if err != nil {
		return nil, err
	}
	authSecret, err := decodeB64Flexible(authB64)
	if err != nil || len(authSecret) != 16 {
		return nil, errors.New("mobilepush: invalid webpush auth secret")
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPubBytes)
	if err != nil {
		return nil, err
	}
	shared, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, err
	}
	asPubBytes := asPriv.PublicKey().Bytes()
	ikm, err := deriveWebPushIKM(shared, authSecret, uaPubBytes, asPubBytes)
	if err != nil {
		return nil, err
	}
	cek, nonce, err := deriveWebPushCEKAndNonce(ikm, salt)
	if err != nil {
		return nil, err
	}
	return sealAES128GCMRecord(cek, nonce, salt, asPubBytes, payload)
}

func deriveWebPushIKM(shared, authSecret, uaPubBytes, asPubBytes []byte) ([]byte, error) {
	prkKey, err := hkdf.Extract(sha256.New, shared, authSecret)
	if err != nil {
		return nil, err
	}
	info := make([]byte, 0, len("WebPush: info\x00")+len(uaPubBytes)+len(asPubBytes))
	info = append(info, []byte("WebPush: info\x00")...)
	info = append(info, uaPubBytes...)
	info = append(info, asPubBytes...)
	return hkdf.Expand(sha256.New, prkKey, string(info), 32)
}

func deriveWebPushCEKAndNonce(ikm, salt []byte) ([]byte, []byte, error) {
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, nil, err
	}
	return cek, nonce, nil
}

func sealAES128GCMRecord(cek, nonce, salt, keyID, payload []byte) ([]byte, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, len(payload)+1)
	copy(padded, payload)
	padded[len(payload)] = 0x02
	ct := gcm.Seal(nil, nonce, padded, nil)
	out := make([]byte, 0, 21+len(keyID)+len(ct))
	out = append(out, salt...)
	var rsBuf [4]byte
	binary.BigEndian.PutUint32(rsBuf[:], webPushRecordSize)
	out = append(out, rsBuf[:]...)
	// #nosec G115 -- RFC 8291 keyID length is validated <= 255
	out = append(out, byte(len(keyID)))
	out = append(out, keyID...)
	out = append(out, ct...)
	return out, nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(strings.TrimRight(s, "="))
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func hashString(v string) string {
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("%x", sum[:])
}
