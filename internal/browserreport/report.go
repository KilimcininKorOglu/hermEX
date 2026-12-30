// Package browserreport parses and privacy-scrubs W3C Reporting API, legacy
// CSP violation reports, and Network Error Logging (NEL) payloads.
package browserreport

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

const (
	// KindCSP tags a Content-Security-Policy violation report.
	KindCSP = "csp"
	// KindNEL tags a Network Error Logging report.
	KindNEL = "nel"
	// MaxBatchReports caps accepted reports per HTTP POST to prevent flood amplification.
	MaxBatchReports = 20
	// MaxBodyBytes bounds incoming browser report POST bodies.
	MaxBodyBytes = 32 * 1024
	// MaxRawJSONBytes caps stored sanitized JSON per row.
	MaxRawJSONBytes = 4096
)

var (
	// ErrUnsupportedContentType rejects non-report MIME types.
	ErrUnsupportedContentType = errors.New("browserreport: unsupported Content-Type")
	// ErrInvalidPayload rejects malformed report JSON.
	ErrInvalidPayload = errors.New("browserreport: invalid report JSON")
)

// ParsedReport is a privacy-scrubbed CSP or NEL report ready for persistence.
type ParsedReport struct {
	Kind               string
	Host               string
	DocumentURI        string
	BlockedURI         string
	EffectiveDirective string
	Disposition        string
	NELType            string
	StatusCode         int
	UserAgent          string
	ClientPrefix       string
	RawJSON            string
}

// IsAllowedContentType checks accepted browser reporting MIME types.
func IsAllowedContentType(raw string) bool {
	ct := strings.ToLower(strings.TrimSpace(raw))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct == "application/reports+json" || ct == "application/csp-report" || ct == "application/json"
}

// Parse parses a CSP or NEL report body according to defaultKind ("csp" or "nel").
func Parse(defaultKind, contentType string, body []byte, host, userAgent, remoteAddr string) ([]ParsedReport, error) {
	if !IsAllowedContentType(contentType) {
		return nil, ErrUnsupportedContentType
	}
	if len(body) == 0 || len(body) > MaxBodyBytes {
		return nil, ErrInvalidPayload
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, ErrInvalidPayload
	}
	ua := truncate(strings.TrimSpace(userAgent), 255)
	prefix := AnonymizeClientIP(remoteAddr)
	cleanHost := normalizeHost(host)
	if strings.HasPrefix(trimmed, "[") {
		return parseBatch(defaultKind, []byte(trimmed), cleanHost, ua, prefix)
	}
	return parseSingleObject(defaultKind, []byte(trimmed), cleanHost, ua, prefix)
}

func parseBatch(defaultKind string, data []byte, host, ua, prefix string) ([]ParsedReport, error) {
	var entries []map[string]any
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, ErrInvalidPayload
	}
	if len(entries) > MaxBatchReports {
		entries = entries[:MaxBatchReports]
	}
	out := make([]ParsedReport, 0, len(entries))
	for i := range entries {
		rec, ok := normalizeBatchEntry(defaultKind, entries[i], host, ua, prefix)
		if ok {
			out = append(out, rec)
		}
	}
	return out, nil
}

func parseSingleObject(defaultKind string, data []byte, host, ua, prefix string) ([]ParsedReport, error) {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, ErrInvalidPayload
	}
	if inner, ok := obj["csp-report"].(map[string]any); ok {
		return []ParsedReport{buildCSPReport(inner, host, ua, prefix)}, nil
	}
	if _, hasType := obj["type"]; hasType {
		rec, ok := normalizeBatchEntry(defaultKind, obj, host, ua, prefix)
		if !ok {
			return nil, ErrInvalidPayload
		}
		return []ParsedReport{rec}, nil
	}
	if defaultKind == KindNEL {
		return []ParsedReport{buildNELReport(obj, "", host, ua, prefix)}, nil
	}
	return []ParsedReport{buildCSPReport(obj, host, ua, prefix)}, nil
}

func normalizeBatchEntry(defaultKind string, entry map[string]any, host, ua, prefix string) (ParsedReport, bool) {
	typ := strings.ToLower(strField(entry, "type"))
	urlStr := strField(entry, "url")
	body, hasBody := entry["body"].(map[string]any)
	if !hasBody {
		body = entry
	}
	entryUA := firstNonEmpty(truncate(strField(entry, "user_agent"), 255), ua)
	if typ == "network-error" || (typ == "" && defaultKind == KindNEL) {
		return buildNELReport(body, urlStr, host, entryUA, prefix), true
	}
	if typ == "csp-violation" || typ == "" || defaultKind == KindCSP {
		fillDocumentURL(body, urlStr)
		return buildCSPReport(body, host, entryUA, prefix), true
	}
	return ParsedReport{}, false
}

func fillDocumentURL(body map[string]any, urlStr string) {
	if strField(body, "documentURL") == "" && strField(body, "document-uri") == "" && urlStr != "" {
		body["documentURL"] = urlStr
	}
}

func buildCSPReport(body map[string]any, host, ua, prefix string) ParsedReport {
	doc := SanitizeReportURL(firstNonEmpty(strField(body, "documentURL"), strField(body, "document-uri")))
	blocked := SanitizeReportURL(firstNonEmpty(strField(body, "blockedURL"), strField(body, "blocked-uri")))
	dir := truncate(firstNonEmpty(strField(body, "effectiveDirective"), strField(body, "effective-directive"), strField(body, "violated-directive")), 128)
	disp := truncate(strField(body, "disposition"), 32)
	code := intField(body, "statusCode", "status-code")
	raw := marshalSanitized(map[string]any{
		"document_uri":        doc,
		"blocked_uri":         blocked,
		"effective_directive": dir,
		"disposition":         disp,
		"status_code":         code,
	})
	return ParsedReport{
		Kind:               KindCSP,
		Host:               host,
		DocumentURI:        doc,
		BlockedURI:         blocked,
		EffectiveDirective: dir,
		Disposition:        disp,
		StatusCode:         code,
		UserAgent:          ua,
		ClientPrefix:       prefix,
		RawJSON:            raw,
	}
}

func buildNELReport(body map[string]any, entryURL, host, ua, prefix string) ParsedReport {
	doc := SanitizeReportURL(firstNonEmpty(entryURL, strField(body, "referrer")))
	nelType := truncate(strField(body, "type"), 128)
	code := intField(body, "status_code", "statusCode")
	raw := marshalSanitized(map[string]any{
		"url":         doc,
		"type":        nelType,
		"phase":       truncate(strField(body, "phase"), 32),
		"status_code": code,
		"method":      truncate(strField(body, "method"), 16),
		"protocol":    truncate(strField(body, "protocol"), 16),
	})
	return ParsedReport{
		Kind:         KindNEL,
		Host:         host,
		DocumentURI:  doc,
		NELType:      nelType,
		StatusCode:   code,
		UserAgent:    ua,
		ClientPrefix: prefix,
		RawJSON:      raw,
	}
}

// SanitizeReportURL strips query strings, fragments, and userinfo from report
// URLs so session tokens or mail search terms are never stored.
func SanitizeReportURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch lower {
	case "inline", "eval", "data", "blob", "wasm-eval", "trusted-types-sink", "self":
		return lower
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		if q := strings.IndexAny(s, "?#"); q >= 0 {
			s = s[:q]
		}
		return truncate(s, 512)
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return truncate(u.String(), 512)
}

// AnonymizeClientIP masks IPv4 to /24 and IPv6 to /48 for privacy-preserving logs.
func AnonymizeClientIP(raw string) string {
	host := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return truncate(strings.TrimSuffix(h, "."), 255)
}

func marshalSanitized(v map[string]any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return truncate(string(raw), MaxRawJSONBytes)
}

func strField(m map[string]any, key string) string {
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return v
}

func intField(m map[string]any, keys ...string) int {
	for i := range keys {
		if f, ok := m[keys[i]].(float64); ok && f >= 0 && f <= 999 {
			return int(f)
		}
	}
	return 0
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if strings.TrimSpace(vals[i]) != "" {
			return vals[i]
		}
	}
	return ""
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
