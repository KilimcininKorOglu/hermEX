package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/sso"
)

const maxAdminSAMLPostBytes = 512 << 10

type adminSSOButton struct {
	Slug         string
	Name         string
	ProviderType string
}

func isAdminLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || strings.HasPrefix(h, "localhost:") ||
		strings.HasPrefix(h, "127.0.0.1") || strings.HasPrefix(h, "[::1]")
}

func (s *Server) adminExternalBaseURL(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if host == "" && s.paths != nil {
		host = strings.TrimSpace(s.paths.ServerHostname())
	}
	if host == "" {
		host = "localhost"
	}
	scheme := "https"
	if r.TLS == nil {
		fp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if fp == "https" || fp == "http" {
			scheme = fp
		} else if isAdminLoopbackHost(host) {
			scheme = "http"
		}
	}
	return scheme + "://" + host
}

func (s *Server) adminSPURLs(r *http.Request, slug string) sso.SPURLSet {
	base := s.adminExternalBaseURL(r) + "/admin/sso/auth/" + url.PathEscape(slug)
	return sso.SPURLSet{
		EntityID:    base + "/metadata",
		MetadataURL: base + "/metadata",
		ACSURL:      base + "/acs",
		SLOURL:      base + "/slo",
	}
}

func (s *Server) webmailSPURLs(r *http.Request, slug string) sso.SPURLSet {
	base := s.adminExternalBaseURL(r) + "/api/v1/auth/sso/" + url.PathEscape(slug)
	return sso.SPURLSet{
		EntityID:    base + "/metadata",
		MetadataURL: base + "/metadata",
		ACSURL:      base + "/acs",
		SLOURL:      base + "/slo",
	}
}

func (s *Server) loadAdminSSOProvider(r *http.Request) (directory.SSOProvider, bool) {
	if s.ssoMgr == nil || s.dir == nil {
		return directory.SSOProvider{}, false
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	p, found, err := s.dir.GetSSOProviderBySlug(slug)
	if err != nil || !found || !p.Enabled || !p.AdminEnabled {
		return directory.SSOProvider{}, false
	}
	return p, true
}

func redirectAdminSSOError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/admin/ui/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}

func ssoErrorLocaleKey(code string) string {
	switch strings.TrimSpace(code) {
	case "":
		return ""
	case "account_not_found":
		return "login.ssoAccountNotFound"
	case "not_admin":
		return "login.ssoNotAdmin"
	case "sso_unavailable":
		return "login.ssoUnavailable"
	default:
		return "login.ssoFailed"
	}
}

func (s *Server) isAdminPasswordDisabled(r *http.Request) bool {
	if r.URL.Query().Get("local") == "1" || r.PostFormValue("local_bypass") == "1" {
		return false
	}
	if s.dir == nil {
		return false
	}
	disabled, err := s.dir.IsPasswordLoginDisabledForPortal(directory.SSOTargetAdmin, "")
	return err == nil && disabled
}

func (s *Server) adminLoginPageData(r *http.Request, errKey string) map[string]any {
	localBypass := r.URL.Query().Get("local") == "1" || r.PostFormValue("local_bypass") == "1"
	if errKey == "" {
		errKey = ssoErrorLocaleKey(r.URL.Query().Get("sso_error"))
	}
	data := map[string]any{
		"Error":            errKey,
		"LocalBypass":      localBypass,
		"PasswordDisabled": !localBypass && s.isAdminPasswordDisabled(r),
		"SSOProviders":     s.listEnabledAdminSSOButtons(),
		"PublicOnboarding": s.isPublicOnboardingEnabled(),
	}
	return data
}

func (s *Server) listEnabledAdminSSOButtons() []adminSSOButton {
	if s.dir == nil {
		return nil
	}
	provs, err := s.dir.ListEnabledSSOProviders(directory.SSOTargetAdmin)
	if err != nil {
		return nil
	}
	out := make([]adminSSOButton, 0, len(provs))
	for i := range provs {
		out = append(out, adminSSOButton{
			Slug:         provs[i].Slug,
			Name:         provs[i].Name,
			ProviderType: provs[i].ProviderType,
		})
	}
	return out
}

func (s *Server) handleAdminSSOLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadAdminSSOProvider(r)
	if !ok {
		redirectAdminSSOError(w, r, "sso_unavailable")
		return
	}
	var targetURL string
	var err error
	if p.ProviderType == "saml2" {
		targetURL, err = s.ssoMgr.StartSAMLLogin(p, directory.SSOTargetAdmin, s.adminSPURLs(r, p.Slug), "/admin/ui/")
	} else {
		redir := s.adminExternalBaseURL(r) + "/admin/sso/auth/" + url.PathEscape(p.Slug) + "/callback"
		targetURL, err = s.ssoMgr.StartOIDCLogin(r.Context(), p, directory.SSOTargetAdmin, redir, "/admin/ui/")
	}
	if err != nil || targetURL == "" {
		s.emitSSOWarn("auth_sso.start.fail", p.Slug, err)
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	http.Redirect(w, r, targetURL, http.StatusFound)
}

func (s *Server) handleAdminSSOCallback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadAdminSSOProvider(r)
	if !ok || p.ProviderType == "saml2" {
		redirectAdminSSOError(w, r, "sso_unavailable")
		return
	}
	if r.URL.Query().Get("error") != "" {
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	res, err := s.ssoMgr.CompleteOIDCLogin(r.Context(), p, directory.SSOTargetAdmin, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		s.emitSSOWarn("auth_sso.oidc.fail", p.Slug, err)
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	s.finishAdminSSOLogin(w, r, p, res)
}

func (s *Server) handleAdminSSOACS(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadAdminSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		redirectAdminSSOError(w, r, "sso_unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminSAMLPostBytes)
	if err := r.ParseForm(); err != nil {
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	res, err := s.ssoMgr.CompleteSAMLLogin(p, directory.SSOTargetAdmin, s.adminSPURLs(r, p.Slug), r.PostFormValue("SAMLResponse"), r.PostFormValue("RelayState"))
	if err != nil {
		s.emitSSOWarn("auth_sso.saml.fail", p.Slug, err)
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	s.finishAdminSSOLogin(w, r, p, res)
}

func (s *Server) hasPanelAuthority(userID int64) bool {
	perms, err := s.dir.EffectivePermissions(userID)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(perms, isPanelPermission)
}

func (s *Server) finishAdminSSOLogin(w http.ResponseWriter, r *http.Request, p directory.SSOProvider, res sso.LoginResult) {
	acct, found, err := s.dir.ResolveActiveUserForSSO(res.Email)
	if err != nil || !found {
		s.emitSSOWarn("auth_sso.user.missing", res.Email, err)
		redirectAdminSSOError(w, r, "account_not_found")
		return
	}
	serve.SetUser(r, acct.Email)
	setAuditActorHint(r, acct.Email, acct.UserID)
	if !s.hasPanelAuthority(acct.UserID) {
		s.recordLoginAudit(r, acct.Email, acct.UserID, "sso", "", "auth.sso_refused", directory.AuditOutcomeDenied, map[string]any{"provider": p.Slug})
		redirectAdminSSOError(w, r, "not_admin")
		return
	}
	caDec := directory.CheckConditionalAccess(s.dir, directory.ConditionalAccessInput{
		User: acct.Email, Protocol: "admin", AuthMethod: "sso", ClientIP: serve.ClientAddr(r), Stage: "sso_precheck",
	})
	if !caDec.Allowed {
		s.recordAdminLogin(r, acct.Email, "sso", directory.LoginOutcomeFailure)
		redirectAdminSSOError(w, r, "conditional_access_denied")
		return
	}
	s.limiter.Succeed(serve.ClientAddr(r), acct.Email)
	s.adoptSignInPrefs(r, acct.Email)
	if (p.EnforceLocal2FA || caDec.RequireStepUp != "") && s.tryAdminSSOPending2FA(w, r, acct, p) {
		return
	}
	s.completeAdminSSOSession(w, r, acct, p, res)
}

func (s *Server) tryAdminSSOPending2FA(w http.ResponseWriter, r *http.Request, acct directory.SSOUserResolution, p directory.SSOProvider) bool {
	req2FA, err := s.secondFactorRequired(acct.Email)
	if err != nil || !req2FA {
		return false
	}
	session, csrf := s.issuePendingSession(acct.Email, acct.UserID)
	setSessionCookies(w, session, csrf)
	s.recordLoginAudit(r, acct.Email, acct.UserID, "sso", session, "auth.sso_pending_2fa", directory.AuditOutcomeSuccess, map[string]any{"provider": p.Slug})
	http.Redirect(w, r, "/admin/ui/second-factor", http.StatusSeeOther)
	return true
}

func (s *Server) completeAdminSSOSession(w http.ResponseWriter, r *http.Request, acct directory.SSOUserResolution, p directory.SSOProvider, res sso.LoginResult) {
	session, csrf := s.issueSession(acct.Email, acct.UserID)
	s.recordAdminLogin(r, acct.Email, "sso", directory.LoginOutcomeSuccess)
	if cl, err := verifyToken(s.secret, session); err == nil && cl.Jti != "" {
		exp := time.Now().Add(sessionTTL).Unix()
		if sErr := s.dir.SaveSSOSession(directory.SSOSession{
			SessionJTI:       cl.Jti,
			ProviderID:       p.ID,
			Target:           directory.SSOTargetAdmin,
			UserID:           acct.UserID,
			UserEmail:        acct.Email,
			SAMLNameID:       res.SAMLNameID,
			SAMLNameIDFormat: res.SAMLNameIDFormat,
			SAMLSessionIndex: res.SAMLSessionIndex,
			IDTokenHint:      res.IDTokenHint,
			ExpiresAt:        exp,
		}); sErr != nil {
			s.emitSSOWarn("auth_sso.session.save_fail", p.Slug, sErr)
		}
	}
	setSessionCookies(w, session, csrf)
	s.recordLoginAudit(r, acct.Email, acct.UserID, "sso", session, "auth.sso_login", directory.AuditOutcomeSuccess, map[string]any{"provider": p.Slug})
	http.Redirect(w, r, "/admin/ui/", http.StatusSeeOther)
}

func (s *Server) handleAdminSSOMetadata(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadAdminSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	xmlBytes, err := sso.BuildSAMLSPMetadata(p, s.adminSPURLs(r, p.Slug))
	if err != nil {
		s.fail(w, "metadata error", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	if _, err := w.Write(xmlBytes); err != nil {
		s.emitSSOWarn("auth_sso.metadata.write_fail", p.Slug, err)
	}
}

func (s *Server) handleAdminSSOSLO(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadAdminSSOProvider(r)
	if !ok || p.ProviderType != "saml2" {
		http.Redirect(w, r, "/admin/ui/login", http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminSAMLPostBytes)
		if err := r.ParseForm(); err != nil {
			redirectAdminSSOError(w, r, "sso_failed")
			return
		}
	}
	res, err := s.ssoMgr.ProcessSAMLSLO(p, directory.SSOTargetAdmin, s.adminSPURLs(r, p.Slug), r.URL.Query(), r.PostForm)
	if err != nil {
		s.emitSSOWarn("auth_sso.slo.fail", p.Slug, err)
		redirectAdminSSOError(w, r, "sso_failed")
		return
	}
	clearAdminSessionCookies(w)
	if res.RedirectURL != "" {
		http.Redirect(w, r, res.RedirectURL, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
}

func clearAdminSessionCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/admin", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	// #nosec G124 -- clearing the readable CSRF cookie; it is Secure and SameSite=Strict
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Path: "/admin", MaxAge: -1, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) popAdminSSOSession(jti string) (directory.SSOSession, directory.SSOProvider, bool) {
	if s.ssoMgr == nil || s.dir == nil || jti == "" {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	sess, found, err := s.dir.GetSSOSession(jti)
	if err != nil || !found {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	if delErr := s.dir.DeleteSSOSession(jti); delErr != nil {
		s.emitSSOWarn("auth_sso.session.delete_fail", jti, delErr)
	}
	p, pFound, err := s.dir.GetSSOProvider(sess.ProviderID)
	if err != nil || !pFound || !p.Enabled {
		return directory.SSOSession{}, directory.SSOProvider{}, false
	}
	return sess, p, true
}

func (s *Server) resolveAdminSSOLogoutURL(r *http.Request, jti string) string {
	sess, p, ok := s.popAdminSSOSession(jti)
	if !ok {
		return ""
	}
	if p.ProviderType == "saml2" {
		sloURL, err := s.ssoMgr.StartSAMLSLO(p, directory.SSOTargetAdmin, s.adminSPURLs(r, p.Slug), sess)
		if err != nil {
			s.emitSSOWarn("auth_sso.slo.start_fail", p.Slug, err)
			return ""
		}
		return sloURL
	}
	postLogout := s.adminExternalBaseURL(r) + "/admin/ui/login"
	return s.ssoMgr.OIDCLogoutURL(r.Context(), p, sess.IDTokenHint, postLogout)
}

func (s *Server) emitSSOWarn(name, target string, err error) {
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	s.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.Admin,
		Name:      name,
		Fields:    logging.Fields{"target": target},
		Err:       errMsg,
	})
}
