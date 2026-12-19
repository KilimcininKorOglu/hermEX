package docpreview

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/ssrfguard"
)

// SignedFetchTTL bounds the lifetime of one ONLYOFFICE download token.
const SignedFetchTTL = 5 * time.Minute

// FetchClaims identifies one attachment authorized for short-lived ONLYOFFICE retrieval.
type FetchClaims struct {
	Owner   string `json:"o,omitempty"`
	MailID  string `json:"m"`
	Index   int    `json:"i"`
	Mailbox string `json:"b"`
	Exp     int64  `json:"e"`
}

// ValidateOnlyOfficeURL verifies an operator-supplied ONLYOFFICE server URL.
func ValidateOnlyOfficeURL(raw string, allowInternal bool) error {
	return ssrfguard.ValidateURL(strings.TrimSpace(raw), allowInternal)
}

// SignHS256JWT creates a standard RFC 7519 HS256 JWT token for ONLYOFFICE config/requests.
func SignHS256JWT(payload map[string]any, secret string) (string, error) {
	if secret == "" {
		return "", errors.New("docpreview: jwt secret is required")
	}
	hdrBytes, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := computeHMACSHA256([]byte(secret), []byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyHS256JWT verifies signature equality for a compact HS256 JWT token.
func VerifyHS256JWT(token, secret string) bool {
	if secret == "" {
		return false
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return false
	}
	unsigned := parts[0] + "." + parts[1]
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	wantSig := computeHMACSHA256([]byte(secret), []byte(unsigned))
	return hmac.Equal(gotSig, wantSig)
}

// SignFetchToken signs short-lived attachment fetch claims with secret.
func SignFetchToken(claims FetchClaims, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("docpreview: signing secret is required")
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	sig := computeHMACSHA256(secret, []byte("hermex-docpreview-v1."+body))
	return body + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyFetchToken validates signature and expiry on a fetch token.
func VerifyFetchToken(token string, secret []byte, now time.Time) (FetchClaims, error) {
	if len(secret) == 0 {
		return FetchClaims{}, errors.New("docpreview: signing secret is required")
	}
	body, sigB64, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || body == "" || sigB64 == "" {
		return FetchClaims{}, errors.New("docpreview: malformed fetch token")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return FetchClaims{}, errors.New("docpreview: invalid token encoding")
	}
	wantSig := computeHMACSHA256(secret, []byte("hermex-docpreview-v1."+body))
	if !hmac.Equal(gotSig, wantSig) {
		return FetchClaims{}, errors.New("docpreview: invalid token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return FetchClaims{}, errors.New("docpreview: invalid claims encoding")
	}
	var claims FetchClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return FetchClaims{}, fmt.Errorf("docpreview: invalid claims: %w", err)
	}
	if claims.Exp <= now.Unix() {
		return FetchClaims{}, errors.New("docpreview: fetch token expired")
	}
	return claims, nil
}

// OnlyOfficeDocumentType maps a preview kind to the ONLYOFFICE documentType enum.
func OnlyOfficeDocumentType(kind string) string {
	switch kind {
	case KindDocx, KindPDF:
		return "word"
	case KindXlsx:
		return "cell"
	case KindPptx:
		return "slide"
	default:
		return ""
	}
}

// BuildOnlyOfficeConfig produces a read-only DocsAPI.DocEditor config for supported files.
func BuildOnlyOfficeConfig(serverURL, filename, kind, fetchURL, docKey, jwtSecret string) (*OnlyOfficeConfig, error) {
	docType := OnlyOfficeDocumentType(kind)
	if docType == "" || strings.TrimSpace(serverURL) == "" {
		return nil, nil
	}
	base := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	if ext == "" {
		ext = kind
	}
	cfg := map[string]any{
		"documentType": docType,
		"type":         "desktop",
		"document": map[string]any{
			"fileType": ext,
			"key":      docKey,
			"title":    filename,
			"url":      fetchURL,
			"permissions": map[string]any{
				"edit":     false,
				"download": true,
				"print":    true,
				"review":   false,
				"comment":  false,
			},
		},
		"editorConfig": map[string]any{
			"mode": "view",
			"customization": map[string]any{
				"autosave":  false,
				"forcesave": false,
			},
		},
	}
	if jwtSecret != "" {
		tok, err := SignHS256JWT(cfg, jwtSecret)
		if err != nil {
			return nil, err
		}
		cfg["token"] = tok
	}
	return &OnlyOfficeConfig{
		ServerURL: base,
		ScriptURL: base + "/web-apps/apps/api/documents/api.js",
		Config:    cfg,
	}, nil
}

func computeHMACSHA256(key, msg []byte) []byte {
	var padded [sha256.BlockSize]byte
	if len(key) > sha256.BlockSize {
		sum := sha256.Sum256(key)
		copy(padded[:], sum[:])
	} else {
		copy(padded[:], key)
	}
	innerBuf := make([]byte, sha256.BlockSize+len(msg))
	for i := range padded {
		innerBuf[i] = padded[i] ^ 0x36
	}
	copy(innerBuf[sha256.BlockSize:], msg)
	inner := sha256.Sum256(innerBuf)
	var outerBuf [sha256.BlockSize + sha256.Size]byte
	for i := range padded {
		outerBuf[i] = padded[i] ^ 0x5c
	}
	copy(outerBuf[sha256.BlockSize:], inner[:])
	outer := sha256.Sum256(outerBuf[:])
	return outer[:]
}
