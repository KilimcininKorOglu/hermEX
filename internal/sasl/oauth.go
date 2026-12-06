package sasl

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
)

// MaxSASLLineBytes bounds SASL continuation and AUTH lines across IMAP, POP3,
// SMTP, and ManageSieve (RFC 4954 section 4). JWT bearer access tokens regularly
// exceed the classic 512-byte SMTP command line limit and reach 4-12 KiB.
const MaxSASLLineBytes = 16 << 10 // 16 KiB

// OAuthCredentials holds the decoded identity and bearer token from a SASL
// XOAUTH2 or OAUTHBEARER initial/continuation response.
type OAuthCredentials struct {
	User      string
	Token     string
	Host      string
	Port      int
	Discovery bool // true when client sent empty auth= as an RFC 7628 discovery probe
}

// ParseXOAUTH2 parses a decoded Google/Microsoft SASL XOAUTH2 payload:
// "user=" email 0x01 "auth=Bearer " token 0x01 0x01
func ParseXOAUTH2(raw string) (OAuthCredentials, bool) {
	body, ok := strings.CutSuffix(raw, "\x01\x01")
	if !ok {
		return OAuthCredentials{}, false
	}
	var creds OAuthCredentials
	for _, p := range strings.Split(body, "\x01") {
		if !applyXOAUTH2Field(&creds, p) {
			return OAuthCredentials{}, false
		}
	}
	if creds.User == "" || creds.Token == "" {
		return OAuthCredentials{}, false
	}
	return creds, true
}

func applyXOAUTH2Field(creds *OAuthCredentials, field string) bool {
	if field == "" {
		return false
	}
	k, v, ok := strings.Cut(field, "=")
	if !ok {
		return false
	}
	switch k {
	case "user":
		if creds.User != "" || strings.TrimSpace(v) == "" {
			return false
		}
		creds.User = strings.TrimSpace(v)
	case "auth":
		tok, okTok := parseBearerValue(v)
		if !okTok {
			return false
		}
		creds.Token = tok
	}
	return true
}

// ParseOAUTHBEARER parses a decoded RFC 7628 OAUTHBEARER payload:
// gs2-header %x01 *(kvpair %x01) %x01
func ParseOAUTHBEARER(raw string) (OAuthCredentials, bool) {
	if raw == "\x01" {
		return OAuthCredentials{Discovery: true}, false
	}
	gs2, rest, ok := strings.Cut(raw, "\x01")
	if !ok {
		return OAuthCredentials{}, false
	}
	authzid, okGS2 := parseGS2Header(gs2)
	if !okGS2 {
		return OAuthCredentials{}, false
	}
	if !strings.HasSuffix(rest, "\x01\x01") {
		return OAuthCredentials{User: authzid}, false
	}
	trimmed := strings.TrimSuffix(rest, "\x01\x01")
	creds, hasAuth, valid := parseOAuthKVList(trimmed, authzid)
	if !valid || !hasAuth || creds.Token == "" {
		return creds, false
	}
	return creds, true
}

func parseOAuthKVList(body, authzid string) (OAuthCredentials, bool, bool) {
	creds := OAuthCredentials{User: authzid}
	hasAuth := false
	if body == "" {
		return creds, false, false
	}
	fields := strings.Split(body, "\x01")
	for _, f := range fields {
		if f == "" {
			return creds, hasAuth, false
		}
		k, v, ok := strings.Cut(f, "=")
		if !ok || !applyOAuthKV(&creds, &hasAuth, k, v) {
			return creds, hasAuth, false
		}
	}
	return creds, hasAuth, true
}

func applyOAuthKV(creds *OAuthCredentials, hasAuth *bool, k, v string) bool {
	switch k {
	case "auth":
		*hasAuth = true
		if v == "" {
			creds.Discovery = true
			return true
		}
		tok, okTok := parseBearerValue(v)
		if !okTok {
			return false
		}
		creds.Token = tok
	case "host":
		if strings.TrimSpace(v) == "" {
			return false
		}
		creds.Host = strings.TrimSpace(v)
	case "port":
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 65535 {
			return false
		}
		creds.Port = n
	}
	return true
}

// parseGS2Header parses RFC 5801 §4 GS2 header for SASL mechanisms without
// channel binding: "n," or "n,a=<saslname>," (also "p=...," / "y,").
func parseGS2Header(gs2 string) (string, bool) {
	trimmed, hasComma := strings.CutSuffix(gs2, ",")
	if !hasComma {
		return "", false
	}
	cbFlag, authzPart, hasSecond := strings.Cut(trimmed, ",")
	if !validGS2CBFlag(cbFlag) {
		return "", false
	}
	if !hasSecond || authzPart == "" {
		return "", true
	}
	val, ok := strings.CutPrefix(authzPart, "a=")
	if !ok || val == "" {
		return "", false
	}
	return unescapeGS2Name(val)
}

func validGS2CBFlag(flag string) bool {
	if flag == "n" || flag == "y" {
		return true
	}
	return strings.HasPrefix(flag, "p=") && len(flag) > 2
}

// unescapeGS2Name decodes RFC 5801 §4 "=2C" (comma) and "=3D" (equals) escapes.
func unescapeGS2Name(s string) (string, bool) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '=' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		switch strings.ToUpper(s[i+1 : i+3]) {
		case "2C":
			out = append(out, ',')
		case "3D":
			out = append(out, '=')
		default:
			return "", false
		}
		i += 2
	}
	return string(out), true
}

func parseBearerValue(v string) (string, bool) {
	scheme, tok, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

// DecodeBase64Response validates and decodes a SASL base64 client payload.
// Per RFC 4959 / RFC 5034, "=" represents an empty initial response.
func DecodeBase64Response(enc string) (string, bool) {
	if enc == "=" {
		return "", true
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// FormatOAUTHBEARERError builds a base64-encoded RFC 7628 §3.2.2 error JSON
// challenge payload for continuation responses.
func FormatOAUTHBEARERError(status, scope, openIDConfig string) (string, bool) {
	if status == "" {
		status = "invalid_token"
	}
	payload := struct {
		Status  string `json:"status"`
		Schemes string `json:"schemes,omitempty"`
		Scope   string `json:"scope,omitempty"`
		OpenID  string `json:"openid-configuration,omitempty"`
	}{
		Status:  status,
		Schemes: "bearer",
		Scope:   scope,
		OpenID:  openIDConfig,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(raw), true
}

// FormatXOAUTH2Error builds a base64-encoded SASL XOAUTH2 error JSON challenge.
func FormatXOAUTH2Error(status, scope string) (string, bool) {
	if status == "" {
		status = "401"
	}
	payload := struct {
		Status  string `json:"status"`
		Schemes string `json:"schemes"`
		Scope   string `json:"scope,omitempty"`
	}{
		Status:  status,
		Schemes: "Bearer",
		Scope:   scope,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(raw), true
}
