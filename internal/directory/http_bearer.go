package directory

import (
	"net/http"
	"strings"
)

// ExtractBearerToken parses an HTTP Authorization: Bearer <token> header
// case-insensitively per RFC 6750 Section 2.1.
func ExtractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 7 {
		return "", false
	}
	scheme, rest, ok := strings.Cut(hdr, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

// SetHTTPUnauthorizedChallenges writes WWW-Authenticate challenge headers for
// 401 responses: Basic first (preserving legacy clients/tests), then Bearer when
// OAuth2 is available.
func SetHTTPUnauthorizedChallenges(w http.ResponseWriter, realm string, oauthEnabled bool) {
	if realm == "" {
		realm = "hermEX"
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="`+realm+`"`)
	if oauthEnabled {
		w.Header().Add("WWW-Authenticate", `Bearer realm="`+realm+`"`)
	}
}
