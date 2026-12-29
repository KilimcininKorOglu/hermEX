package webmailapi

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/sso"
)

const (
	sessionMarkerCookie = "hermex-webmail-authed"
	maxSAMLPostBytes    = 512 << 10
)

type ssoDirectory interface {
	ListEnabledSSOProviders(target string) ([]directory.SSOProvider, error)
	GetSSOProviderBySlug(slug string) (directory.SSOProvider, bool, error)
	GetSSOProvider(id int64) (directory.SSOProvider, bool, error)
	LookupSSODomainPolicy(addrOrDomain string) (directory.SSODomainPolicy, error)
	IsPasswordLoginDisabledForPortal(target, email string) (bool, error)
	ResolveActiveUserForSSO(address string) (directory.SSOUserResolution, bool, error)
}

type ssoSessionStore interface {
	SaveSSOSession(sess directory.SSOSession) error
	GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error)
	DeleteSSOSession(sessionJTI string) error
}

// SetSSOManager wires the Web SSO engine and directory store into the webmail server.
func (s *Server) SetSSOManager(mgr *sso.Manager, dir ssoDirectory) {
	s.ssoMgr = mgr
	s.ssoDir = dir
}

func (s *Server) isWebmailPasswordDisabled(email string) (bool, error) {
	if s.ssoDir == nil {
		return false, nil
	}
	return s.ssoDir.IsPasswordLoginDisabledForPortal(directory.SSOTargetWebmail, email)
}

func isWebmailLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || strings.HasPrefix(h, "localhost:") ||
		strings.HasPrefix(h, "127.0.0.1") || strings.HasPrefix(h, "[::1]")
}

func (s *Server) externalBaseURL(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = s.hostname
	}
	if host == "" {
		host = "localhost"
	}
	scheme := "https"
	if r.TLS == nil && !s.secure {
		fp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if fp == "https" || fp == "http" {
			scheme = fp
		} else if isWebmailLoopbackHost(host) || strings.HasSuffix(strings.ToLower(host), ".test") {
			scheme = "http"
		}
	}
	return scheme + "://" + host
}

func (s *Server) webmailSPURLs(r *http.Request, slug string) sso.SPURLSet {
	base := s.externalBaseURL(r) + "/api/v1/auth/sso/" + url.PathEscape(slug)
	return sso.SPURLSet{
		EntityID:    base + "/metadata",
		MetadataURL: base + "/metadata",
		ACSURL:      base + "/acs",
		SLOURL:      base + "/slo",
	}
}

func (s *Server) handleSSOProviders(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Slug         string `json:"slug"`
		Name         string `json:"name"`
		ProviderType string `json:"provider_type"`
		Matched      bool   `json:"matched,omitempty"`
	}
	if s.ssoDir == nil {
		writeJSON(w, http.StatusOK, map[string]any{"providers": []item{}, "password_login_disabled": false})
		return
	}
	list, err := s.ssoDir.ListEnabledSSOProviders(directory.SSOTargetWebmail)
	if err != nil {
		logError("sso-list-providers", err, logging.Fields{})
		writeJSON(w, http.StatusOK, map[string]any{"providers": []item{}, "password_login_disabled": false})
		return
	}
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	matchedID := int64(0)
	if pol, err := s.ssoDir.LookupSSODomainPolicy(email); err == nil && pol.Bound {
		matchedID = pol.ProviderID
	}
	disabled, dErr := s.ssoDir.IsPasswordLoginDisabledForPortal(directory.SSOTargetWebmail, email)
	if dErr != nil {
		disabled = false
	}
	out := make([]item, 0, len(list))
	for i := range list {
		out = append(out, item{
			Slug:         list[i].Slug,
			Name:         list[i].Name,
			ProviderType: list[i].ProviderType,
			Matched:      matchedID != 0 && list[i].ID == matchedID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers":               out,
		"password_login_disabled": disabled,
	})
}

func (s *Server) loadWebmailSSOProvider(r *http.Request) (directory.SSOProvider, bool) {
	if s.ssoMgr == nil || s.ssoDir == nil {
		return directory.SSOProvider{}, false
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	p, found, err := s.ssoDir.GetSSOProviderBySlug(slug)
	if err != nil || !found || !p.Enabled || !p.WebmailEnabled {
		return directory.SSOProvider{}, false
	}
	return p, true
}

func safeSSORedirectNext(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.Contains(trimmed, "\\") {
		return "/inbox"
	}
	return trimmed
}

func redirectSSOError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) handleSSOLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadWebmailSSOProvider(r)
	if !ok {
		redirectSSOError(w, r, "sso_unavailable")
		return
	}
	nextPath := safeSSORedirectNext(r.URL.Query().Get("next"))
	var targetURL string
	var err error
	if p.ProviderType == "saml2" {
		targetURL, err = s.ssoMgr.StartSAMLLogin(p, directory.SSOTargetWebmail, s.webmailSPURLs(r, p.Slug), nextPath)
	} else {
		redir := s.externalBaseURL(r) + "/api/v1/auth/sso/" + url.PathEscape(p.Slug) + "/callback"
		targetURL, err = s.ssoMgr.StartOIDCLogin(r.Context(), p, directory.SSOTargetWebmail, redir, nextPath)
	}
	if err != nil || targetURL == "" {
		logError("sso-start-login", err, logging.Fields{"slug": p.Slug})
		redirectSSOError(w, r, "sso_start_failed")
		return
	}
	// #nosec G710 -- targetURL is built from configured SSO provider endpoints; nextPath is validated by safeSSORedirectNext
	http.Redirect(w, r, targetURL, http.StatusFound)
}

func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadWebmailSSOProvider(r)
	if !ok || p.ProviderType == "saml2" {
		redirectSSOError(w, r, "sso_unavailable")
		return
	}
	if r.URL.Query().Get("error") != "" {
		redirectSSOError(w, r, "sso_failed")
		return
	}
	res, err := s.ssoMgr.CompleteOIDCLogin(r.Context(), p, directory.SSOTargetWebmail, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		logError("sso-oidc-callback", err, logging.Fields{"slug": p.Slug})
		redirectSSOError(w, r, "sso_failed")
		return
	}
	s.finishWebmailSSOLogin(w, r, p, res)
}

func (s *Server) handleSSOACS(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadWebmailSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		redirectSSOError(w, r, "sso_unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLPostBytes)
	if err := r.ParseForm(); err != nil {
		redirectSSOError(w, r, "sso_failed")
		return
	}
	res, err := s.ssoMgr.CompleteSAMLLogin(p, directory.SSOTargetWebmail, s.webmailSPURLs(r, p.Slug), r.PostFormValue("SAMLResponse"), r.PostFormValue("RelayState"))
	if err != nil {
		logError("sso-saml-acs", err, logging.Fields{"slug": p.Slug})
		redirectSSOError(w, r, "sso_failed")
		return
	}
	s.finishWebmailSSOLogin(w, r, p, res)
}

func (s *Server) finishWebmailSSOLogin(w http.ResponseWriter, r *http.Request, p directory.SSOProvider, res sso.LoginResult) {
	addr := serve.ClientAddr(r)
	acct, found, err := s.ssoDir.ResolveActiveUserForSSO(res.Email)
	if err != nil || !found {
		logError("sso-user-lookup", err, logging.Fields{"user": res.Email, "slug": p.Slug})
		redirectSSOError(w, r, "account_not_found")
		return
	}
	serve.SetUser(r, acct.Email)
	if !s.webLoginAllowed(acct.Email) {
		redirectSSOError(w, r, "webmail_disabled")
		return
	}
	caDec := directory.CheckConditionalAccess(s.auth, directory.ConditionalAccessInput{
		User: acct.Email, Protocol: "webmail", AuthMethod: "sso", ClientIP: addr, Stage: "sso_precheck",
	})
	if !caDec.Allowed {
		s.recordWebmailLogin(r, acct.Email, "sso", directory.LoginOutcomeFailure)
		redirectSSOError(w, r, "conditional_access_denied")
		return
	}
	s.limiter.Succeed(addr, acct.Email)
	if p.EnforceLocal2FA || caDec.RequireStepUp != "" {
		if s.tryIssuePendingSSOSession(w, r, acct, res) {
			return
		}
	}
	s.completeFullWebmailSSOSession(w, r, p, acct, res)
}

func (s *Server) tryIssuePendingSSOSession(w http.ResponseWriter, r *http.Request, acct directory.SSOUserResolution, res sso.LoginResult) bool {
	enrolled, err := s.secondFactorEnabled(acct.Email)
	if err != nil || !enrolled {
		return false
	}
	exp := time.Now().Add(pendingTTL)
	tok, err := mintToken(s.secret, sessionClaims{Email: acct.Email, Mailbox: acct.Maildir, Pending: true, Exp: exp.Unix()})
	if err != nil {
		redirectSSOError(w, r, "sso_failed")
		return true
	}
	s.setSessionCookie(w, tok, exp)
	s.setMarkerCookie(w, exp)
	nextURL := "/second-factor"
	if safeNext := safeSSORedirectNext(res.NextPath); safeNext != "/inbox" {
		nextURL += "?next=" + url.QueryEscape(safeNext)
	}
	http.Redirect(w, r, nextURL, http.StatusFound)
	return true
}

func (s *Server) completeFullWebmailSSOSession(w http.ResponseWriter, r *http.Request, p directory.SSOProvider, acct directory.SSOUserResolution, res sso.LoginResult) {
	now := time.Now()
	exp := now.Add(sessionTTL)
	jti, err := newJTI()
	if err != nil {
		redirectSSOError(w, r, "sso_failed")
		return
	}
	tok, err := mintToken(s.secret, sessionClaims{Email: acct.Email, Mailbox: acct.Maildir, Jti: jti, Exp: exp.Unix()})
	if err != nil {
		redirectSSOError(w, r, "sso_failed")
		return
	}
	if err := s.recordLoginSession(r, acct.Email, jti, now, exp); err != nil {
		logError("sso-record-session", err, logging.Fields{"user": acct.Email})
	}
	s.recordWebmailLogin(r, acct.Email, "sso", directory.LoginOutcomeSuccess)
	if store, ok := s.auth.(ssoSessionStore); ok {
		if sErr := store.SaveSSOSession(directory.SSOSession{
			SessionJTI:       jti,
			ProviderID:       p.ID,
			Target:           directory.SSOTargetWebmail,
			UserID:           acct.UserID,
			UserEmail:        acct.Email,
			SAMLNameID:       res.SAMLNameID,
			SAMLNameIDFormat: res.SAMLNameIDFormat,
			SAMLSessionIndex: res.SAMLSessionIndex,
			IDTokenHint:      res.IDTokenHint,
			ExpiresAt:        exp.Unix(),
		}); sErr != nil {
			logError("sso-save-session", sErr, logging.Fields{"user": acct.Email})
		}
	}
	s.setSessionCookie(w, tok, exp)
	s.setMarkerCookie(w, exp)
	http.Redirect(w, r, safeSSORedirectNext(res.NextPath), http.StatusFound)
}

func (s *Server) setMarkerCookie(w http.ResponseWriter, exp time.Time) {
	// #nosec G124 -- Secure matches server TLS mode; readable marker mirrors AuthContext sessionMarkerKey
	http.SetCookie(w, &http.Cookie{
		Name:     sessionMarkerCookie,
		Value:    "1",
		Path:     "/",
		HttpOnly: false,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  exp,
	})
}

func (s *Server) handleSSOMetadata(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadWebmailSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	xmlBytes, err := sso.BuildSAMLSPMetadata(p, s.webmailSPURLs(r, p.Slug))
	if err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- SAML SP XML metadata served with xml content type and nosniff
	if _, err := w.Write(xmlBytes); err != nil {
		logError("sso-write-metadata", err, logging.Fields{})
	}
}

func (s *Server) handleSSOSLO(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadWebmailSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxSAMLPostBytes)
		if err := r.ParseForm(); err != nil {
			redirectSSOError(w, r, "sso_failed")
			return
		}
	}
	res, err := s.ssoMgr.ProcessSAMLSLO(p, directory.SSOTargetWebmail, s.webmailSPURLs(r, p.Slug), r.URL.Query(), r.PostForm)
	if err != nil {
		logError("sso-slo", err, logging.Fields{"slug": p.Slug})
		redirectSSOError(w, r, "sso_failed")
		return
	}
	s.clearBrowserSessionCookies(w)
	if res.RedirectURL != "" {
		http.Redirect(w, r, res.RedirectURL, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) clearBrowserSessionCookies(w http.ResponseWriter) {
	// #nosec G124 -- Secure matches server TLS mode
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	// #nosec G124 -- Secure matches server TLS mode
	http.SetCookie(w, &http.Cookie{
		Name:     sessionMarkerCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: false,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) popSSOSession(jti string) (directory.SSOSession, bool) {
	store, ok := s.auth.(ssoSessionStore)
	if !ok {
		return directory.SSOSession{}, false
	}
	sess, found, err := store.GetSSOSession(jti)
	if err != nil || !found {
		return directory.SSOSession{}, false
	}
	if delErr := store.DeleteSSOSession(jti); delErr != nil {
		logError("sso-delete-session", delErr, logging.Fields{"jti": jti})
	}
	return sess, true
}

func (s *Server) lookupActiveSSOSession(jti string) (directory.SSOSession, directory.SSOProvider, bool) {
	if s.ssoMgr == nil || s.ssoDir == nil || jti == "" {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	sess, ok := s.popSSOSession(jti)
	if !ok {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	p, pFound, err := s.ssoDir.GetSSOProvider(sess.ProviderID)
	if err != nil || !pFound || !p.Enabled {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	return sess, p, true
}

func (s *Server) resolveSSOLogoutURL(r *http.Request, jti string) string {
	sess, p, ok := s.lookupActiveSSOSession(jti)
	if !ok {
		return ""
	}
	if p.ProviderType == "saml2" {
		sloURL, err := s.ssoMgr.StartSAMLSLO(p, directory.SSOTargetWebmail, s.webmailSPURLs(r, p.Slug), sess)
		if err != nil {
			logError("sso-start-slo", err, logging.Fields{"slug": p.Slug})
			return ""
		}
		return sloURL
	}
	return s.ssoMgr.OIDCLogoutURL(r.Context(), p, sess.IDTokenHint, s.externalBaseURL(r)+"/login")
}
