package webmailapi

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/oauth2auth"
)

type oauthGrantStore interface {
	ListOAuthGrants(user string) ([]directory.OAuthGrant, error)
	RevokeOAuthGrantByID(user string, id int64) (bool, error)
}

type oauthUserIDLookup interface {
	UserID(username string) (int64, bool, error)
}

type oauthGrantJSON struct {
	ID         int64  `json:"id"`
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	Scopes     string `json:"scopes"`
	ExpiresAt  int64  `json:"expires_at"`
	LastUsedAt int64  `json:"last_used_at"`
	CreatedAt  int64  `json:"created_at"`
}

func setOAuthNoCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	setOAuthNoCache(w)
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func (s *Server) handleOAuthMetadata(w http.ResponseWriter, _ *http.Request) {
	if s.oauthSrv == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 server not configured")
		return
	}
	writeJSON(w, http.StatusOK, s.oauthSrv.DiscoveryMetadata())
}

func (s *Server) handleOAuthJWKS(w http.ResponseWriter, _ *http.Request) {
	if s.oauthSrv == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 server not configured")
		return
	}
	jwks, err := s.oauthSrv.JWKS()
	if err != nil {
		logError("oauth-jwks", err, logging.Fields{})
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to load JWKS")
		return
	}
	writeJSON(w, http.StatusOK, jwks)
}

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	setOAuthNoCache(w)
	if s.oauthSrv == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 server not configured")
		return
	}
	if _, err := s.oauthSrv.ValidateAuthorize(r.URL.Query()); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	target := "/oauth/consent"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func parseOAuthClientAuth(r *http.Request) (string, string) {
	if id, sec, ok := r.BasicAuth(); ok {
		if uID, err := url.QueryUnescape(id); err == nil {
			id = uID
		}
		if uSec, err := url.QueryUnescape(sec); err == nil {
			sec = uSec
		}
		return id, sec
	}
	return r.PostFormValue("client_id"), r.PostFormValue("client_secret")
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	setOAuthNoCache(w)
	if s.oauthSrv == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 server not configured")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	clientID, clientSecret := parseOAuthClientAuth(r)
	grantType := r.PostFormValue("grant_type")
	tok, err := s.dispatchOAuthTokenGrant(r, clientID, clientSecret, grantType)
	if err != nil {
		writeOAuthTokenErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tok)
}

func (s *Server) dispatchOAuthTokenGrant(r *http.Request, clientID, clientSecret, grantType string) (oauth2auth.TokenResponse, error) {
	switch grantType {
	case "authorization_code":
		return s.oauthSrv.ExchangeCode(
			clientID,
			clientSecret,
			r.PostFormValue("code"),
			r.PostFormValue("redirect_uri"),
			r.PostFormValue("code_verifier"),
		)
	case "refresh_token":
		return s.oauthSrv.Refresh(clientID, clientSecret, r.PostFormValue("refresh_token"))
	default:
		return oauth2auth.TokenResponse{}, errUnsupportedGrantType
	}
}

var errUnsupportedGrantType = &oauthErr{code: "unsupported_grant_type"}

type oauthErr struct{ code string }

func (e *oauthErr) Error() string { return e.code }

func writeOAuthTokenErr(w http.ResponseWriter, err error) {
	msg := err.Error()
	switch msg {
	case "unsupported_grant_type":
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	case "invalid_client":
		w.Header().Set("WWW-Authenticate", `Basic realm="hermEX OAuth2"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", msg)
	}
}

func (s *Server) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	setOAuthNoCache(w)
	if s.oauthSrv == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 server not configured")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	if err := s.oauthSrv.Revoke(r.PostFormValue("token")); err != nil {
		logError("oauth-revoke", err, logging.Fields{})
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "revocation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleOAuthUserInfo(w http.ResponseWriter, r *http.Request) {
	setOAuthNoCache(w)
	if s.oauthVerifier == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "oauth2 verifier not configured")
		return
	}
	tok, ok := directory.ExtractBearerToken(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermEX", scope="openid"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	principal, err := s.oauthVerifier.VerifyBearer(r.Context(), "", "openid", tok)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermEX", error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "token rejected")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":                principal.Email,
		"email":              principal.Email,
		"email_verified":     true,
		"preferred_username": principal.Email,
	})
}

func (s *Server) handleOAuthConsentInfo(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok || c.Pending {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.oauthSrv == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "oauth2 unavailable"})
		return
	}
	q := r.URL.Query()
	if raw := strings.TrimPrefix(q.Get("query"), "?"); raw != "" {
		parsed, err := url.ParseQuery(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid authorize query"})
			return
		}
		q = parsed
	}
	authReq, err := s.oauthSrv.ValidateAuthorize(q)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"client_id":    authReq.Client.ClientID,
		"client_name":  authReq.Client.Name,
		"redirect_uri": authReq.RedirectURI,
		"scopes":       authReq.Scopes,
		"state":        authReq.State,
		"email":        c.Email,
	})
}

func (s *Server) handleOAuthConsentSubmit(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok || c.Pending {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.oauthSrv == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "oauth2 unavailable"})
		return
	}
	var body struct {
		Query    string `json:"query"`
		Decision string `json:"decision"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	q, err := url.ParseQuery(strings.TrimPrefix(body.Query, "?"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid query"})
		return
	}
	authReq, err := s.oauthSrv.ValidateAuthorize(q)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.finishOAuthConsentDecision(w, c.Email, body.Decision, authReq)
}

func (s *Server) finishOAuthConsentDecision(w http.ResponseWriter, email, decision string, authReq oauth2auth.AuthorizeRequest) {
	if decision != "approve" {
		writeJSON(w, http.StatusOK, map[string]string{
			"redirect_url": buildOAuthRedirect(authReq.RedirectURI, map[string]string{"error": "access_denied", "state": authReq.State}),
		})
		return
	}
	lookup, ok := s.auth.(oauthUserIDLookup)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "oauth consent unavailable"})
		return
	}
	uid, found, err := lookup.UserID(email)
	if err != nil || !found {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account lookup failed"})
		return
	}
	code, err := s.oauthSrv.IssueAuthorizationCode(uid, authReq)
	if err != nil {
		logError("oauth-issue-code", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue authorization code"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"redirect_url": buildOAuthRedirect(authReq.RedirectURI, map[string]string{"code": code, "state": authReq.State}),
	})
}

func buildOAuthRedirect(base string, params map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) handleOAuthGrantList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.auth.(oauthGrantStore)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"grants": []oauthGrantJSON{}})
		return
	}
	list, err := store.ListOAuthGrants(c.Email)
	if err != nil {
		logError("oauth-grant-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]oauthGrantJSON, 0, len(list))
	for i := range list {
		g := list[i]
		out = append(out, oauthGrantJSON{
			ID:         g.ID,
			ClientID:   g.ClientID,
			ClientName: g.ClientName,
			Scopes:     g.Scopes,
			ExpiresAt:  g.ExpiresAt,
			LastUsedAt: g.LastUsedAt,
			CreatedAt:  g.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": out})
}

func (s *Server) handleOAuthGrantRevoke(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.auth.(oauthGrantStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "oauth grants unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	revoked, err := store.RevokeOAuthGrantByID(c.Email, id)
	if err != nil {
		logError("oauth-grant-revoke", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !revoked {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
