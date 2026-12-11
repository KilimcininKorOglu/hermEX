package webhooks

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// SecretPrefix identifies base64-encoded Standard Webhooks signing secrets.
const SecretPrefix = "whsec_"

// DefaultSignatureToleranceSec bounds the replay window when verifying signatures.
const DefaultSignatureToleranceSec int64 = 300

// GenerateSecret generates a new cryptographically random Standard Webhooks secret.
func GenerateSecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return SecretPrefix + base64.StdEncoding.EncodeToString(raw[:]), nil
}

// DecodeSigningSecret decodes whsec_<base64> secrets to raw bytes or returns UTF-8 bytes for plain strings.
func DecodeSigningSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, errors.New("webhooks: empty signing secret")
	}
	if b64, ok := strings.CutPrefix(trimmed, SecretPrefix); ok {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("webhooks: invalid base64 secret: %w", err)
		}
		if len(raw) == 0 {
			return nil, errors.New("webhooks: decoded secret is empty")
		}
		return raw, nil
	}
	return []byte(trimmed), nil
}

// SignStandardWebhook computes a Standard Webhooks v1 HMAC-SHA256 signature ("v1,<base64>")
// over "<msgID>.<timestamp>.<body>".
func SignStandardWebhook(secret, msgID string, ts int64, body []byte) (string, error) {
	key, err := DecodeSigningSecret(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	payloadPrefix := msgID + "." + strconv.FormatInt(ts, 10) + "."
	if _, err := mac.Write([]byte(payloadPrefix)); err != nil {
		return "", err
	}
	if _, err := mac.Write(body); err != nil {
		return "", err
	}
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// BuildSignatureHeader builds the space-delimited Standard Webhooks signature header,
// including the active rotation grace secret when non-empty and unexpired.
func BuildSignatureHeader(sub directory.WebhookSubscription, msgID string, ts int64, body []byte, now int64) (string, error) {
	primary, err := SignStandardWebhook(sub.Secret, msgID, ts, body)
	if err != nil {
		return "", err
	}
	if sub.PrevSecret == "" || sub.PrevExpiresAt <= now {
		return primary, nil
	}
	secondary, err := SignStandardWebhook(sub.PrevSecret, msgID, ts, body)
	if err != nil {
		return primary, nil
	}
	return primary + " " + secondary, nil
}

// VerifyStandardWebhook checks at least one v1 signature in sigHeader against secret within toleranceSec.
func VerifyStandardWebhook(secret, msgID string, ts int64, sigHeader string, body []byte, now, toleranceSec int64) bool {
	if toleranceSec > 0 && absInt64(now-ts) > toleranceSec {
		return false
	}
	expectedStr, err := SignStandardWebhook(secret, msgID, ts, body)
	if err != nil {
		return false
	}
	expectedB64, ok := strings.CutPrefix(expectedStr, "v1,")
	if !ok {
		return false
	}
	expectedMAC, err := base64.StdEncoding.DecodeString(expectedB64)
	if err != nil {
		return false
	}
	for token := range strings.FieldsSeq(sigHeader) {
		candB64, hasV1 := strings.CutPrefix(token, "v1,")
		if !hasV1 {
			continue
		}
		candMAC, derr := base64.StdEncoding.DecodeString(candB64)
		if derr == nil && hmac.Equal(candMAC, expectedMAC) {
			return true
		}
	}
	return false
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
