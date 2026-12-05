// Package cluster provides multi-node pod routing, hop loop prevention, signed
// inter-pod authentication, and transparent TCP/TLS stream splicing.
package cluster

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderHop tracks inter-pod proxy hops to break routing loops.
	HeaderHop = "X-Hermex-Hop"
	// HeaderInternalAuth carries HMAC-SHA256 authentication between pods.
	HeaderInternalAuth = "X-Hermex-Internal-Auth"
	// ProxySASLMech is the hidden internal SASL mechanism for proxied TCP sessions.
	ProxySASLMech = "X-HERMEX-PROXY"
	// MaxHops caps inter-pod forwards before failing with 508 Loop Detected.
	MaxHops = 2

	maxClockSkew = 60 * time.Second
)

var (
	// ErrHopLimitExceeded indicates the inter-pod hop bound has been reached.
	ErrHopLimitExceeded = errors.New("cluster: proxy hop limit exceeded")
	// ErrNoInternalSecret indicates cross-pod auth cannot run without internal_pod_secret.
	ErrNoInternalSecret = errors.New("cluster: internal_pod_secret is not configured")
	// ErrInvalidInternalAuth indicates a malformed, untrusted, or expired inter-pod credential.
	ErrInvalidInternalAuth = errors.New("cluster: invalid inter-pod authentication token")
)

// ProxySASLClaims carries the authenticated identity forwarded over an internal TCP proxy hop.
type ProxySASLClaims struct {
	User       string `json:"u"`
	ClientAddr string `json:"c,omitempty"`
	Hop        int    `json:"h"`
	Exp        int64  `json:"exp"`
}

func macToken(secret []byte, payload string) string {
	m := hmac.New(sha256.New, secret)
	if _, err := m.Write([]byte(payload)); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func validSkew(ts int64, now time.Time) bool {
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	return time.Duration(diff)*time.Second <= maxClockSkew
}

// SignHeader mints an HMAC-SHA256 value for HeaderInternalAuth binding hop count,
// client IP/port, and current timestamp.
func SignHeader(secret []byte, hop int, clientAddr string, now time.Time) (string, error) {
	if len(secret) == 0 {
		return "", ErrNoInternalSecret
	}
	if hop < 1 || hop > MaxHops {
		return "", fmt.Errorf("%w: hop %d", ErrHopLimitExceeded, hop)
	}
	cEnc := base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSpace(clientAddr)))
	payload := fmt.Sprintf("%d.%d.%s", hop, now.Unix(), cEnc)
	return payload + "." + macToken(secret, payload), nil
}

// VerifyHeader validates raw HeaderInternalAuth under secret within maxClockSkew.
func VerifyHeader(secret []byte, raw string, now time.Time) (hop int, clientAddr string, ok bool) {
	if len(secret) == 0 || strings.TrimSpace(raw) == "" {
		return 0, "", false
	}
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 4 {
		return 0, "", false
	}
	payload := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(macToken(secret, payload)), []byte(parts[3])) {
		return 0, "", false
	}
	return parseHeaderClaims(parts[0], parts[1], parts[2], now)
}

func parseHeaderClaims(hopStr, tsStr, clientB64 string, now time.Time) (int, string, bool) {
	hop, err := strconv.Atoi(hopStr)
	if err != nil || hop < 1 || hop > MaxHops {
		return 0, "", false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || !validSkew(ts, now) {
		return 0, "", false
	}
	addrBytes, err := base64.RawURLEncoding.DecodeString(clientB64)
	if err != nil {
		return 0, "", false
	}
	return hop, string(addrBytes), true
}

// InboundHop verifies whether r arrived from a trusted peer pod with a valid signed hop token.
func InboundHop(r *http.Request, secret []byte, now time.Time) (hop int, clientAddr string, trusted bool) {
	if r == nil || len(secret) == 0 {
		return 0, "", false
	}
	return VerifyHeader(secret, r.Header.Get(HeaderInternalAuth), now)
}

// StampOutboundHTTP attaches signed inter-pod hop headers and client address to req.
func StampOutboundHTTP(req *http.Request, secret []byte, hop int, clientAddr string, now time.Time) error {
	if len(secret) == 0 {
		return ErrNoInternalSecret
	}
	if hop < 0 {
		hop = 0
	}
	nextHop := hop + 1
	if nextHop > MaxHops {
		return ErrHopLimitExceeded
	}
	sig, err := SignHeader(secret, nextHop, clientAddr, now)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderHop, strconv.Itoa(nextHop))
	req.Header.Set(HeaderInternalAuth, sig)
	if addr := strings.TrimSpace(clientAddr); addr != "" {
		req.Header.Set("X-Forwarded-For", addr)
	}
	return nil
}

// EncodeProxySASL encodes a short-lived signed SASL initial-response token for X-HERMEX-PROXY.
func EncodeProxySASL(secret []byte, user, clientAddr string, hop int, now time.Time) (string, error) {
	if len(secret) == 0 {
		return "", ErrNoInternalSecret
	}
	if strings.TrimSpace(user) == "" {
		return "", ErrInvalidInternalAuth
	}
	if hop < 0 {
		hop = 0
	}
	nextHop := hop + 1
	if nextHop > MaxHops {
		return "", ErrHopLimitExceeded
	}
	raw, err := json.Marshal(ProxySASLClaims{
		User:       strings.TrimSpace(user),
		ClientAddr: strings.TrimSpace(clientAddr),
		Hop:        nextHop,
		Exp:        now.Add(maxClockSkew).Unix(),
	})
	if err != nil {
		return "", err
	}
	b := base64.RawURLEncoding.EncodeToString(raw)
	tok := b + "." + macToken(secret, b)
	return base64.StdEncoding.EncodeToString([]byte(tok)), nil
}

// VerifyProxySASL decodes and verifies a base64 X-HERMEX-PROXY initial response.
func VerifyProxySASL(secret []byte, b64 string, now time.Time) (ProxySASLClaims, error) {
	if len(secret) == 0 {
		return ProxySASLClaims{}, ErrNoInternalSecret
	}
	wireBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return ProxySASLClaims{}, ErrInvalidInternalAuth
	}
	payloadB64, sig, ok := strings.Cut(string(wireBytes), ".")
	if !ok || !hmac.Equal([]byte(macToken(secret, payloadB64)), []byte(sig)) {
		return ProxySASLClaims{}, ErrInvalidInternalAuth
	}
	return decodeProxySASLClaims(payloadB64, now)
}

func decodeProxySASLClaims(payloadB64 string, now time.Time) (ProxySASLClaims, error) {
	jsonBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return ProxySASLClaims{}, ErrInvalidInternalAuth
	}
	var claims ProxySASLClaims
	if err := json.Unmarshal(jsonBytes, &claims); err != nil {
		return ProxySASLClaims{}, ErrInvalidInternalAuth
	}
	maxExp := now.Unix() + int64(2*maxClockSkew/time.Second)
	if strings.TrimSpace(claims.User) == "" || claims.Hop < 1 || claims.Hop > MaxHops || now.Unix() > claims.Exp || claims.Exp > maxExp {
		return ProxySASLClaims{}, ErrInvalidInternalAuth
	}
	return claims, nil
}
