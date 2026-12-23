// Package verp builds and verifies compact HMAC-signed Variable Envelope Return Path
// tokens and parses RFC 3464 Delivery Status Notifications.
package verp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

const (
	prefix           = "vrp="
	macHexLen        = 16
	maxLocalPartLen  = 64
	maxClockSkew     = 5 * time.Minute
	maxMIMEPartDepth = 4
)

// Errors returned by Format and Verify when a VERP envelope address is malformed or invalid.
var (
	ErrMissingSecret = errors.New("verp: signing secret is empty")
	ErrInvalidID     = errors.New("verp: envelope id must be positive")
	ErrInvalidDomain = errors.New("verp: domain is empty or invalid")
	ErrInvalidToken  = errors.New("verp: invalid return address token")
	ErrExpiredToken  = errors.New("verp: return address token expired")
)

// DSNStatus captures the machine-readable outcome extracted from an RFC 3464 DSN.
type DSNStatus struct {
	Action         string
	SMTPCode       int
	EnhancedStatus string
	IsHard         bool
	Diagnostic     string
	Found          bool
}

// DeriveKey derives the dedicated HMAC-SHA256 VERP signing subkey from the master key-wrap secret.
func DeriveKey(masterSecret []byte) ([]byte, error) {
	if len(masterSecret) == 0 {
		return nil, ErrMissingSecret
	}
	h := hmac.New(sha256.New, masterSecret)
	if _, err := h.Write([]byte("verp")); err != nil {
		return nil, fmt.Errorf("verp: derive key: %w", err)
	}
	return h.Sum(nil), nil
}

// IsVERP reports whether addr uses the hermEX VERP local-part prefix.
func IsVERP(addr string) bool {
	local, dom, ok := splitAddress(addr)
	return ok && dom != "" && strings.HasPrefix(strings.ToLower(local), prefix)
}

// Format builds a compact, case-insensitive HMAC-SHA256 VERP return address that
// fits RFC 5321's 64-byte local-part limit without exposing the recipient address.
func Format(id int64, domain string, secret []byte, now time.Time) (string, error) {
	if len(secret) == 0 {
		return "", ErrMissingSecret
	}
	if id <= 0 {
		return "", ErrInvalidID
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" || strings.ContainsAny(dom, "@ \t\r\n") {
		return "", ErrInvalidDomain
	}
	idStr := strconv.FormatInt(id, 10)
	tsStr := strconv.FormatInt(now.UTC().Unix(), 36)
	mac, err := computeMAC(idStr, tsStr, dom, secret)
	if err != nil {
		return "", err
	}
	local := fmt.Sprintf("%s%s=%s=%s", prefix, idStr, tsStr, mac)
	if len(local) > maxLocalPartLen {
		return "", ErrInvalidToken
	}
	return local + "@" + dom, nil
}

// Verify checks addr's syntax, domain-bound HMAC-SHA256 signature, and TTL window.
func Verify(addr string, secret []byte, now time.Time, maxAge time.Duration) (id int64, domain string, err error) {
	if len(secret) == 0 {
		return 0, "", ErrMissingSecret
	}
	parts, dom, err := parseTokenParts(addr)
	if err != nil {
		return 0, "", err
	}
	id, ts, err := parseTokenNumbers(parts[0], parts[1])
	if err != nil {
		return 0, "", err
	}
	wantMAC, err := computeMAC(parts[0], parts[1], dom, secret)
	if err != nil {
		return 0, "", err
	}
	if !hmac.Equal([]byte(parts[2]), []byte(wantMAC)) {
		return 0, "", ErrInvalidToken
	}
	if err := checkTokenWindow(ts, now.UTC(), maxAge); err != nil {
		return 0, "", err
	}
	return id, dom, nil
}

func parseTokenParts(addr string) ([]string, string, error) {
	local, dom, ok := splitAddress(addr)
	if !ok || len(local) > maxLocalPartLen || !strings.HasPrefix(strings.ToLower(local), prefix) {
		return nil, "", ErrInvalidToken
	}
	parts := strings.Split(strings.ToLower(local)[len(prefix):], "=")
	if len(parts) != 3 || len(parts[2]) != macHexLen {
		return nil, "", ErrInvalidToken
	}
	return parts, dom, nil
}

func parseTokenNumbers(idStr, tsStr string) (int64, int64, error) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return 0, 0, ErrInvalidToken
	}
	ts, err := strconv.ParseInt(tsStr, 36, 64)
	if err != nil || ts <= 0 {
		return 0, 0, ErrInvalidToken
	}
	return id, ts, nil
}

func checkTokenWindow(ts int64, now time.Time, maxAge time.Duration) error {
	issued := time.Unix(ts, 0).UTC()
	if issued.After(now.Add(maxClockSkew)) {
		return ErrInvalidToken
	}
	if maxAge > 0 && now.Sub(issued) > maxAge {
		return ErrExpiredToken
	}
	return nil
}

func computeMAC(idStr, tsStr, dom string, secret []byte) (string, error) {
	h := hmac.New(sha256.New, secret)
	if _, err := h.Write([]byte(idStr + "=" + tsStr + "=" + dom)); err != nil {
		return "", fmt.Errorf("verp: compute mac: %w", err)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:macHexLen/2]), nil
}

func splitAddress(addr string) (local, dom string, ok bool) {
	trimmed := strings.TrimSpace(addr)
	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 || at == len(trimmed)-1 {
		return "", "", false
	}
	dom = strings.ToLower(strings.TrimSpace(trimmed[at+1:]))
	if dom == "" || strings.ContainsAny(dom, " \t\r\n") {
		return "", "", false
	}
	return trimmed[:at], dom, true
}

// ParseSMTPReplyStatus parses an SMTP reply or error string for a leading 3-digit
// SMTP code and optional RFC 3463 enhanced status code.
func ParseSMTPReplyStatus(msg string) (code int, enhanced string, isHard bool) {
	for tok := range strings.FieldsSeq(strings.TrimSpace(msg)) {
		clean := strings.Trim(tok, "<>()[].,;:")
		if code == 0 {
			code = parseThreeDigitSMTPCode(clean)
		}
		if enhanced == "" && isEnhancedCode(clean) {
			enhanced = clean
		}
		if code != 0 && enhanced != "" {
			break
		}
	}
	isHard = (code >= 500 && code < 600) || strings.HasPrefix(enhanced, "5.")
	return code, enhanced, isHard
}

func parseThreeDigitSMTPCode(tok string) int {
	if len(tok) != 3 || !allDigits(tok) {
		return 0
	}
	parsed, err := strconv.Atoi(tok)
	if err != nil || parsed < 200 || parsed >= 600 {
		return 0
	}
	return parsed
}

// ParseDSNStatus inspects an RFC 3464 multipart/report message and extracts its
// machine-readable message/delivery-status fields. Unstructured messages return Found=false.
func ParseDSNStatus(raw []byte) DSNStatus {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return DSNStatus{}
	}
	ct := msg.Header.Get("Content-Type")
	body, err := io.ReadAll(msg.Body)
	if err != nil {
		return DSNStatus{}
	}
	return scanMIMEForDSN(ct, body, 0)
}

func scanMIMEForDSN(contentType string, body []byte, depth int) DSNStatus {
	if depth > maxMIMEPartDepth || strings.TrimSpace(contentType) == "" {
		return DSNStatus{}
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return DSNStatus{}
	}
	mt = strings.ToLower(mt)
	if mt == "message/delivery-status" {
		return parseDeliveryStatusPart(body)
	}
	if !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return DSNStatus{}
	}
	return scanMultipartDSN(params["boundary"], body, depth+1)
}

func scanMultipartDSN(boundary string, body []byte, depth int) DSNStatus {
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := mr.NextPart()
		if err != nil {
			return DSNStatus{}
		}
		partBody, readErr := io.ReadAll(part)
		closeErr := part.Close()
		if readErr != nil || closeErr != nil {
			continue
		}
		if st := scanMIMEForDSN(part.Header.Get("Content-Type"), partBody, depth); st.Found {
			return st
		}
	}
}

func parseDeliveryStatusPart(body []byte) DSNStatus {
	var st DSNStatus
	for line := range bytes.SplitSeq(body, []byte("\n")) {
		applyDeliveryStatusLine(strings.TrimSpace(string(line)), &st)
	}
	if !st.Found {
		return DSNStatus{}
	}
	if st.Diagnostic != "" && (st.SMTPCode == 0 || st.EnhancedStatus == "") {
		code, enh, _ := ParseSMTPReplyStatus(st.Diagnostic)
		if st.SMTPCode == 0 {
			st.SMTPCode = code
		}
		if st.EnhancedStatus == "" {
			st.EnhancedStatus = enh
		}
	}
	st.IsHard = classifyHardDSN(st)
	return st
}

func applyDeliveryStatusLine(line string, st *DSNStatus) {
	if line == "" {
		return
	}
	key, val, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "action":
		st.Action = strings.ToLower(val)
		st.Found = true
	case "status":
		if isEnhancedCode(val) {
			st.EnhancedStatus = val
			st.Found = true
		}
	case "diagnostic-code":
		st.Diagnostic = truncateDiag(val)
		st.Found = true
	}
}

func classifyHardDSN(st DSNStatus) bool {
	if st.Action != "failed" {
		return false
	}
	if strings.HasPrefix(st.EnhancedStatus, "5.") {
		return true
	}
	return st.EnhancedStatus == "" && st.SMTPCode >= 500 && st.SMTPCode < 600
}

func isEnhancedCode(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	if len(parts[0]) != 1 || parts[0][0] < '2' || parts[0][0] > '5' {
		return false
	}
	return len(parts[1]) >= 1 && len(parts[1]) <= 3 && allDigits(parts[1]) &&
		len(parts[2]) >= 1 && len(parts[2]) <= 3 && allDigits(parts[2])
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func truncateDiag(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 512 {
		return s[:512]
	}
	return s
}
