package mailprivacy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// DefaultProxyTokenTTL bounds the validity window of signed image proxy URLs.
const DefaultProxyTokenTTL = 1 * time.Hour

type proxyTokenPayload struct {
	User string `json:"u"`
	URL  string `json:"url"`
	Exp  int64  `json:"exp"`
}

// SignProxyToken returns an HMAC-SHA256 signed token scoped to user and rawURL.
func SignProxyToken(secret []byte, user, rawURL string, ttl time.Duration, now time.Time) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("mailprivacy: empty signing secret")
	}
	u := strings.ToLower(strings.TrimSpace(user))
	target := strings.TrimSpace(rawURL)
	if u == "" || target == "" {
		return "", errors.New("mailprivacy: user and url are required")
	}
	if ttl <= 0 {
		ttl = DefaultProxyTokenTTL
	}
	payload, err := json.Marshal(proxyTokenPayload{
		User: u,
		URL:  target,
		Exp:  now.Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	return enc + "." + signTokenPayload(secret, enc), nil
}

// VerifyProxyToken checks signature, expiry, and user binding and returns the target URL.
func VerifyProxyToken(secret []byte, token, expectedUser string, now time.Time) (string, error) {
	enc, err := splitAndVerifyToken(secret, token)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", errors.New("mailprivacy: invalid proxy token encoding")
	}
	var p proxyTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", errors.New("mailprivacy: invalid proxy token payload")
	}
	if err := validateProxyTokenClaims(p, expectedUser, now); err != nil {
		return "", err
	}
	return p.URL, nil
}

func splitAndVerifyToken(secret []byte, token string) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("mailprivacy: empty signing secret")
	}
	enc, sig, ok := strings.Cut(token, ".")
	if !ok || enc == "" || sig == "" {
		return "", errors.New("mailprivacy: malformed proxy token")
	}
	wantSig := signTokenPayload(secret, enc)
	if !hmac.Equal([]byte(wantSig), []byte(sig)) {
		return "", errors.New("mailprivacy: invalid proxy token signature")
	}
	return enc, nil
}

func validateProxyTokenClaims(p proxyTokenPayload, expectedUser string, now time.Time) error {
	if now.Unix() >= p.Exp {
		return errors.New("mailprivacy: proxy token expired")
	}
	if !strings.EqualFold(p.User, strings.TrimSpace(expectedUser)) {
		return errors.New("mailprivacy: proxy token user mismatch")
	}
	if p.URL == "" {
		return errors.New("mailprivacy: empty target url")
	}
	return nil
}

func signTokenPayload(secret []byte, encoded string) string {
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("hermex-image-proxy:v1:" + encoded)); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
