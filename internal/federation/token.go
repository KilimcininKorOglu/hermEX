package federation

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const maxReplayEntries = 10000

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	KID string `json:"kid,omitempty"`
}

// NewJTI generates a random hex token identifier for replay protection.
func NewJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SignHMAC signs claims as an HS256 compact JWT.
func SignHMAC(claims TokenClaims, secret string) (string, error) {
	if secret == "" {
		return "", errors.New("federation: shared secret is empty")
	}
	hEnc, pEnc, err := encodeJWTParts(jwtHeader{Alg: "HS256", Typ: "JWT"}, claims)
	if err != nil {
		return "", err
	}
	signingInput := hEnc + "." + pEnc
	sig := computeHMAC(signingInput, secret)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyHMAC verifies an HS256 JWT against current or previous shared secret.
func VerifyHMAC(token, currentSecret, prevSecret, expectedAud, expectedIss string, nowUnix, skewSec int64) (TokenClaims, error) {
	h, signingInput, sig, payload, err := parseJWT(token)
	if err != nil {
		return TokenClaims{}, err
	}
	if h.Alg != "HS256" {
		return TokenClaims{}, fmt.Errorf("federation: unexpected jwt alg %q", h.Alg)
	}
	valid := currentSecret != "" && hmac.Equal(sig, computeHMAC(signingInput, currentSecret))
	if !valid && prevSecret != "" && hmac.Equal(sig, computeHMAC(signingInput, prevSecret)) {
		valid = true
	}
	if !valid {
		return TokenClaims{}, errors.New("federation: invalid HMAC signature")
	}
	return decodeAndCheckClaims(payload, expectedAud, expectedIss, nowUnix, skewSec)
}

// SignEd25519 signs claims as an EdDSA compact JWT using a PKCS#8 PEM private key.
func SignEd25519(claims TokenClaims, kid, privPEM string) (string, error) {
	priv, err := parseEd25519PrivatePEM(privPEM)
	if err != nil {
		return "", err
	}
	hEnc, pEnc, err := encodeJWTParts(jwtHeader{Alg: "EdDSA", Typ: "JWT", KID: kid}, claims)
	if err != nil {
		return "", err
	}
	signingInput := hEnc + "." + pEnc
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyEd25519 verifies an EdDSA JWT against an Ed25519 public key.
func VerifyEd25519(token string, pub ed25519.PublicKey, expectedAud, expectedIss string, nowUnix, skewSec int64) (TokenClaims, error) {
	h, signingInput, sig, payload, err := parseJWT(token)
	if err != nil {
		return TokenClaims{}, err
	}
	if h.Alg != "EdDSA" {
		return TokenClaims{}, fmt.Errorf("federation: unexpected jwt alg %q", h.Alg)
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(signingInput), sig) {
		return TokenClaims{}, errors.New("federation: invalid Ed25519 signature")
	}
	return decodeAndCheckClaims(payload, expectedAud, expectedIss, nowUnix, skewSec)
}

func encodeJWTParts(h jwtHeader, c TokenClaims) (string, string, error) {
	hb, err := json.Marshal(h)
	if err != nil {
		return "", "", err
	}
	pb, err := json.Marshal(c)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(hb), base64.RawURLEncoding.EncodeToString(pb), nil
}

func parseJWT(token string) (h jwtHeader, signingInput string, sig, payload []byte, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return h, "", nil, nil, errors.New("federation: malformed jwt")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return h, "", nil, nil, errors.New("federation: invalid jwt header")
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return h, "", nil, nil, errors.New("federation: invalid jwt header json")
	}
	if h.Alg == "" || strings.EqualFold(h.Alg, "none") {
		return h, "", nil, nil, errors.New("federation: unsigned jwt rejected")
	}
	payload, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return h, "", nil, nil, errors.New("federation: invalid jwt payload")
	}
	sig, err = base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return h, "", nil, nil, errors.New("federation: invalid jwt signature")
	}
	return h, parts[0] + "." + parts[1], sig, payload, nil
}

func decodeAndCheckClaims(payload []byte, expectedAud, expectedIss string, nowUnix, skewSec int64) (TokenClaims, error) {
	var c TokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return TokenClaims{}, errors.New("federation: invalid claims json")
	}
	if !hasRequiredClaims(c) {
		return TokenClaims{}, errors.New("federation: missing required jwt claim")
	}
	if !claimsMatchExpected(c, expectedAud, expectedIss) {
		return TokenClaims{}, errors.New("federation: jwt issuer or audience mismatch")
	}
	if c.Expires < nowUnix-skewSec || c.IssuedAt > nowUnix+skewSec {
		return TokenClaims{}, errors.New("federation: jwt expired or not yet valid")
	}
	return c, nil
}

func hasRequiredClaims(c TokenClaims) bool {
	return c.JTI != "" && c.Issuer != "" && c.Audience != "" && c.Subject != "" && c.Target != ""
}

func claimsMatchExpected(c TokenClaims, expectedAud, expectedIss string) bool {
	if expectedIss != "" && !strings.EqualFold(c.Issuer, expectedIss) {
		return false
	}
	if expectedAud != "" && !strings.EqualFold(c.Audience, expectedAud) {
		return false
	}
	return true
}

func computeHMAC(signingInput, secret string) []byte {
	var padded [sha256.BlockSize]byte
	key := []byte(secret)
	if len(key) > sha256.BlockSize {
		sum := sha256.Sum256(key)
		copy(padded[:], sum[:])
	} else {
		copy(padded[:], key)
	}
	msg := []byte(signingInput)
	in := make([]byte, sha256.BlockSize+len(msg))
	for i := range padded {
		in[i] = padded[i] ^ 0x36
	}
	copy(in[sha256.BlockSize:], msg)
	inner := sha256.Sum256(in)

	var outBuf [sha256.BlockSize + sha256.Size]byte
	for i := range padded {
		outBuf[i] = padded[i] ^ 0x5c
	}
	copy(outBuf[sha256.BlockSize:], inner[:])
	outer := sha256.Sum256(outBuf[:])
	return outer[:]
}

func parseEd25519PrivatePEM(raw string) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("federation: invalid Ed25519 private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("federation: private key is not Ed25519")
	}
	return key, nil
}

// ParseEd25519PublicPEM decodes a PKIX Ed25519 public key PEM.
func ParseEd25519PublicPEM(raw string) (ed25519.PublicKey, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("federation: invalid Ed25519 public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("federation: public key is not Ed25519")
	}
	return key, nil
}

// PublicJWK formats an Ed25519 public key as a minimal RFC 8037 OKP JWK.
func PublicJWK(kid, pubPEM string) (map[string]string, error) {
	pub, err := ParseEd25519PublicPEM(pubPEM)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"use": "sig",
		"alg": "EdDSA",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(pub),
	}, nil
}

// ReplayCache tracks seen JWT jti values within their expiry window.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64
}

// NewReplayCache constructs a bounded replay protection cache.
func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[string]int64)}
}

// Claim records jti until expUnix and returns false if it was already seen.
func (c *ReplayCache) Claim(jti string, expUnix, nowUnix int64) bool {
	if c == nil || jti == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.seen {
		if exp < nowUnix {
			delete(c.seen, k)
		}
	}
	if _, exists := c.seen[jti]; exists {
		return false
	}
	if len(c.seen) >= maxReplayEntries {
		return false
	}
	if expUnix <= nowUnix {
		expUnix = nowUnix + 60
	}
	c.seen[jti] = expUnix
	return true
}

// ExtractBearer extracts a Bearer token from an Authorization header.
func ExtractBearer(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

// NowUnix returns current UTC Unix seconds.
func NowUnix() int64 {
	return time.Now().UTC().Unix()
}
