package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

const publicOnboardingCSRFCookie = "hermex_onboarding_csrf"

func (s *Server) isPublicOnboardingEnabled() bool {
	if s.dir == nil {
		return false
	}
	st, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		return false
	}
	return st.PublicSignupEnabled
}

func (s *Server) hasAnyOrgAdmin(userID int64) bool {
	perms := s.adminPerms(userID)
	for i := range perms {
		if perms[i].Name == directory.PermOrgAdmin {
			return true
		}
	}
	return false
}

func (s *Server) canAccessOnboardingUI(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasAnyOrgAdmin(userID)
}

func (s *Server) uiOnboardingClaims(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	if !s.canAccessOnboardingUI(cl.UserID) {
		http.Error(w, "forbidden: requires a system or organization administrator", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) handleUIOnboardingPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.canAccessOnboardingUI(cl.UserID) {
		http.Error(w, "forbidden: requires a system or organization administrator", http.StatusForbidden)
		return
	}
	s.render(w, r, "onboarding.html", s.onboardingPageData(r, cl, panelNotice{}))
}

func (s *Server) onboardingPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	isSysWrite := s.isSystemAdmin(cl.UserID)
	isSysRead := s.isSystemReadAdmin(cl.UserID)
	data := map[string]any{
		"Nav":        "onboarding",
		"CSRF":       csrfCookieValue(r),
		"Notice":     notice,
		"IsSysWrite": isSysWrite,
		"IsSysRead":  isSysRead,
	}
	if isSysRead {
		if st, _, err := s.dir.GetDomainOnboardingSettings(); err != nil {
			data["SettingsError"] = s.notice("onboarding.readFailed", err)
		} else {
			data["Settings"] = st
		}
	}
	if rows, err := s.scopedOnboardingList(cl.UserID, "", 100); err != nil {
		data["RequestsError"] = s.notice("onboarding.readFailed", err)
	} else {
		data["Requests"] = rows
	}
	data["Orgs"] = s.onboardingSelectableOrgs(cl.UserID)
	data["DNSProviders"] = s.onboardingDNSProviders(isSysRead)
	return data
}

func (s *Server) onboardingSelectableOrgs(userID int64) []directory.OrgInfo {
	orgs, err := s.dir.ListOrgs()
	if err != nil {
		return nil
	}
	if s.isSystemAdmin(userID) {
		return orgs
	}
	var out []directory.OrgInfo
	for i := range orgs {
		if s.hasOrgScope(userID, orgs[i].ID) {
			out = append(out, orgs[i])
		}
	}
	return out
}

func (s *Server) onboardingDNSProviders(include bool) []directory.ACMEDNSProvider {
	if !include {
		return nil
	}
	all, err := s.dir.ListACMEDNSProviders()
	if err != nil {
		return nil
	}
	var out []directory.ACMEDNSProvider
	for i := range all {
		if all[i].Enabled && all[i].Provider != directory.ACMEDNSProviderAcmeDNS {
			out = append(out, redactACMEDNSProvider(all[i]))
		}
	}
	return out
}

func (s *Server) handleUISaveOnboardingSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	next := directory.DomainOnboardingSettings{
		Enabled:              r.FormValue("enabled") == "on",
		PublicSignupEnabled:  r.FormValue("public_signup_enabled") == "on",
		CheckIntervalMinutes: formInt(r, "check_interval_minutes"),
		TokenTTLHours:        formInt(r, "token_ttl_hours"),
		AutoDKIM:             r.FormValue("auto_dkim") == "on",
		AutoDNSSync:          r.FormValue("auto_dns_sync") == "on",
		AutoACME:             r.FormValue("auto_acme") == "on",
		DefaultDNSSyncMode:   strings.ToLower(strings.TrimSpace(r.FormValue("default_dns_sync_mode"))),
	}
	if err := s.dir.SetDomainOnboardingSettings(next); err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.saveFailed", err.Error()))))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "domain_onboarding.settings.update", logging.Fields{
		"enabled":               next.Enabled,
		"public_signup_enabled": next.PublicSignupEnabled,
	})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, okNotice("onboarding.settingsSaved")))
}

func (s *Server) handleUICreateOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiOnboardingClaims(w, r)
	if !ok {
		return
	}
	in := parseUIOnboardingCreateInput(r)
	if err := s.authorizeOnboardingCreate(cl.UserID, in); err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.createFailed", err.Error()))))
		return
	}
	req, _, err := s.dir.CreateDomainOnboardingRequest(directory.DomainOnboardingCreateInput{
		DomainName:     in.DomainName,
		OrgID:          in.OrgID,
		CreateOrg:      in.CreateOrg,
		OrgName:        in.OrgName,
		OrgDescription: in.OrgDescription,
		AdminLocalPart: in.AdminLocalPart,
		AdminPassword:  in.AdminPassword,
		DNSProviderID:  in.DNSProviderID,
		RequestedBy:    cl.Login,
		RequestedIP:    serve.ClientAddr(r),
	})
	if err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.createFailed", err.Error()))))
		return
	}
	s.auditAction(r, "domain_onboarding.create", logging.Fields{"request_id": req.ID, "domain": req.DomainName})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, okNotice("onboarding.created")))
}

func parseUIOnboardingCreateInput(r *http.Request) onboardingCreateInput {
	in := onboardingCreateInput{
		DomainName:     strings.TrimSpace(r.FormValue("domain_name")),
		OrgID:          int64(formInt(r, "org_id")),
		CreateOrg:      r.FormValue("create_org") == "on",
		OrgName:        strings.TrimSpace(r.FormValue("org_name")),
		OrgDescription: strings.TrimSpace(r.FormValue("org_description")),
		AdminLocalPart: strings.TrimSpace(r.FormValue("admin_local_part")),
		AdminPassword:  r.FormValue("admin_password"),
	}
	if pid := formInt(r, "dns_provider_id"); pid > 0 {
		v := int64(pid)
		in.DNSProviderID = &v
	}
	return in
}

func (s *Server) handleUIVerifyOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	cl, req, ok := s.uiOnboardingTargetWrite(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	_, verified, err := s.VerifyDomainOnboardingRequest(ctx, req.ID, cl.Login)
	if err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.verifyFailed", err.Error()))))
		return
	}
	notice := errorNotice("onboarding.notYetVerified")
	if verified {
		notice = okNotice("onboarding.verified")
	}
	s.auditAction(r, "domain_onboarding.verify", logging.Fields{"request_id": req.ID, "domain": req.DomainName, "verified": verified})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, notice))
}

func (s *Server) handleUIRetryOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	cl, req, ok := s.uiOnboardingTargetWrite(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if _, err := s.RetryDomainOnboardingRequest(ctx, req.ID, cl.Login); err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.retryFailed", err.Error()))))
		return
	}
	s.auditAction(r, "domain_onboarding.retry", logging.Fields{"request_id": req.ID, "domain": req.DomainName})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, okNotice("onboarding.retried")))
}

func (s *Server) handleUICancelOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	cl, req, ok := s.uiOnboardingTargetWrite(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.CancelDomainOnboardingRequest(req.ID); err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.cancelFailed", err.Error()))))
		return
	}
	s.auditAction(r, "domain_onboarding.cancel", logging.Fields{"request_id": req.ID, "domain": req.DomainName})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, okNotice("onboarding.cancelled")))
}

func (s *Server) handleUIRunOnboardingSweep(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if _, _, err := s.RunDomainOnboardingSweep(ctx, false, cl.Login); err != nil {
		s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, errorNotice(msg("onboarding.sweepFailed", err.Error()))))
		return
	}
	s.auditAction(r, "domain_onboarding.sweep", logging.Fields{"actor": cl.Login})
	s.render(w, r, "onboarding-panel", s.onboardingPageData(r, cl, okNotice("onboarding.sweepDone")))
}

func (s *Server) uiOnboardingTargetWrite(w http.ResponseWriter, r *http.Request) (claims, directory.DomainOnboardingRequest, bool) {
	cl, ok := s.uiOnboardingClaims(w, r)
	if !ok {
		return claims{}, directory.DomainOnboardingRequest{}, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid onboarding id", http.StatusBadRequest)
		return claims{}, directory.DomainOnboardingRequest{}, false
	}
	req, found, gErr := s.dir.GetDomainOnboardingRequest(id)
	if gErr != nil {
		s.fail(w, "could not read onboarding request", gErr, http.StatusInternalServerError)
		return claims{}, directory.DomainOnboardingRequest{}, false
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return claims{}, directory.DomainOnboardingRequest{}, false
	}
	if !s.canWriteOnboardingRequest(cl.UserID, req) {
		http.Error(w, "forbidden: no write access to this onboarding request", http.StatusForbidden)
		return claims{}, directory.DomainOnboardingRequest{}, false
	}
	return cl, req, true
}

func ensurePublicOnboardingCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(publicOnboardingCSRFCookie); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf)
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     publicOnboardingCSRFCookie,
		Value:    tok,
		Path:     "/admin/ui/register-domain",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	return tok
}

func validPublicOnboardingCSRF(r *http.Request) bool {
	c, err := r.Cookie(publicOnboardingCSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	got := strings.TrimSpace(r.PostFormValue("csrf"))
	return len(got) == len(c.Value) && subtle.ConstantTimeCompare([]byte(got), []byte(c.Value)) == 1
}

func (s *Server) renderPublicOnboardingDisabled(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	s.render(w, r, "onboarding_public.html", map[string]any{"Disabled": true})
}

func (s *Server) handleUIPublicOnboardingPage(w http.ResponseWriter, r *http.Request) {
	if !s.isPublicOnboardingEnabled() {
		s.renderPublicOnboardingDisabled(w, r)
		return
	}
	s.render(w, r, "onboarding_public.html", map[string]any{
		"CSRF": ensurePublicOnboardingCSRF(w, r),
	})
}

func (s *Server) handleUIPublicOnboardingCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.checkPublicOnboardingUI(w, r); !ok {
		return
	}
	addr := serve.ClientAddr(r)
	if s.limiter != nil {
		s.limiter.Fail(addr, "onboarding")
	}
	req, statusTok, err := s.dir.CreateDomainOnboardingRequest(directory.DomainOnboardingCreateInput{
		DomainName:     strings.TrimSpace(r.PostFormValue("domain_name")),
		CreateOrg:      true,
		OrgName:        strings.TrimSpace(r.PostFormValue("org_name")),
		OrgDescription: strings.TrimSpace(r.PostFormValue("org_description")),
		AdminLocalPart: strings.TrimSpace(r.PostFormValue("admin_local_part")),
		AdminPassword:  r.PostFormValue("admin_password"),
		RequestedBy:    "public-signup",
		RequestedIP:    addr,
	})
	if err != nil {
		w.WriteHeader(onboardingCreateHTTPStatus(err))
		s.render(w, r, "onboarding_public.html", map[string]any{
			"CSRF":  ensurePublicOnboardingCSRF(w, r),
			"Error": err.Error(),
		})
		return
	}
	if s.logger != nil {
		s.logger.Info(logging.Admin, "domain_onboarding.public_request", logging.Fields{"request_id": req.ID, "domain": req.DomainName})
	}
	http.Redirect(w, r, "/admin/ui/register-domain/"+statusTok, http.StatusSeeOther)
}

func (s *Server) checkPublicOnboardingUI(w http.ResponseWriter, r *http.Request) (bool, bool) {
	if !s.isPublicOnboardingEnabled() {
		s.renderPublicOnboardingDisabled(w, r)
		return false, false
	}
	if !validPublicOnboardingCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "onboarding_public.html", map[string]any{
			"CSRF":  ensurePublicOnboardingCSRF(w, r),
			"Error": "missing or invalid CSRF token",
		})
		return false, false
	}
	if s.limiter != nil && !s.limiter.Allowed(serve.ClientAddr(r), "onboarding") {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "onboarding_public.html", map[string]any{
			"CSRF":  ensurePublicOnboardingCSRF(w, r),
			"Error": "too many onboarding attempts, try again later",
		})
		return false, false
	}
	return true, true
}

func (s *Server) handleUIPublicOnboardingStatus(w http.ResponseWriter, r *http.Request) {
	if !s.isPublicOnboardingEnabled() {
		s.renderPublicOnboardingDisabled(w, r)
		return
	}
	tok := strings.TrimSpace(r.PathValue("statusToken"))
	req, found, err := s.dir.GetDomainOnboardingRequestByStatusToken(tok)
	if err != nil {
		s.fail(w, "could not read onboarding request", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return
	}
	s.render(w, r, "onboarding_public.html", map[string]any{
		"CSRF":        ensurePublicOnboardingCSRF(w, r),
		"StatusToken": tok,
		"Request":     toPublicOnboardingResponse(req, ""),
	})
}

func (s *Server) handleUIPublicOnboardingVerify(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.checkPublicOnboardingUI(w, r); !ok {
		return
	}
	tok := strings.TrimSpace(r.PathValue("statusToken"))
	req, found, err := s.dir.GetDomainOnboardingRequestByStatusToken(tok)
	if err != nil {
		s.fail(w, "could not read onboarding request", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return
	}
	addr := serve.ClientAddr(r)
	if s.limiter != nil {
		s.limiter.Fail(addr, "onboarding")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updated, verified, vErr := s.VerifyDomainOnboardingRequest(ctx, req.ID, "public-signup")
	if verified && s.limiter != nil {
		s.limiter.Succeed(addr, "onboarding")
	}
	data := map[string]any{
		"CSRF":        ensurePublicOnboardingCSRF(w, r),
		"StatusToken": tok,
		"Request":     toPublicOnboardingResponse(updated, ""),
	}
	if vErr != nil {
		data["Error"] = vErr.Error()
	} else if !verified {
		data["Error"] = "TXT verification record not found yet"
	} else {
		data["Verified"] = true
	}
	s.render(w, r, "onboarding_public.html", data)
}
