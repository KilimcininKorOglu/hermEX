package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sso"
)

type ssoPortalEndpoints struct {
	WebmailCallback string
	AdminCallback   string
	WebmailMetadata string
	WebmailACS      string
	WebmailSLO      string
	AdminMetadata   string
	AdminACS        string
	AdminSLO        string
}

func (s *Server) buildSSOPortalEndpoints(r *http.Request, slug string) ssoPortalEndpoints {
	base := s.adminExternalBaseURL(r)
	esc := url.PathEscape(slug)
	webSP := s.webmailSPURLs(r, slug)
	admSP := s.adminSPURLs(r, slug)
	return ssoPortalEndpoints{
		WebmailCallback: base + "/api/v1/auth/sso/" + esc + "/callback",
		AdminCallback:   base + "/admin/sso/" + esc + "/callback",
		WebmailMetadata: webSP.MetadataURL,
		WebmailACS:      webSP.ACSURL,
		WebmailSLO:      webSP.SLOURL,
		AdminMetadata:   admSP.MetadataURL,
		AdminACS:        admSP.ACSURL,
		AdminSLO:        admSP.SLOURL,
	}
}

func (s *Server) handleUISSO(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "sso.html", s.ssoOverviewData(r, cl, panelNotice{}))
}

func (s *Server) ssoOverviewData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	system := s.isSystemReadAdmin(cl.UserID)
	data := map[string]any{
		"Nav":         "sso",
		"CSRF":        csrfCookieValue(r),
		"System":      system,
		"CanWrite":    s.isSystemAdmin(cl.UserID),
		"Notice":      notice,
		"Providers":   []ssoProviderView{},
		"Bindings":    []ssoBindingView{},
		"FreeDomains": []directory.DomainInfo{},
	}
	s.fillSSOOverviewLists(cl, system, data)
	return data
}

func (s *Server) fillSSOOverviewLists(cl claims, system bool, data map[string]any) {
	if system {
		providers, pErr := s.dir.ListSSOProviders()
		data["ProvidersError"] = s.listFailure("what.ssoProviders", pErr)
		if pErr == nil {
			views := make([]ssoProviderView, len(providers))
			for i := range providers {
				views[i] = viewOfSSOProvider(providers[i])
			}
			data["Providers"] = views
		}
	}
	s.fillSSOBindingsAndDomains(cl, data)
}

func (s *Server) fillSSOBindingsAndDomains(cl claims, data map[string]any) {
	all, err := s.dir.ListSSODomainBindings(0)
	if err != nil {
		data["BindingsError"] = s.listFailure("what.ssoBindings", err)
		return
	}
	bound := map[int64]bool{}
	visible := make([]ssoBindingView, 0, len(all))
	for i := range all {
		bound[all[i].DomainID] = true
		allowed, aErr := s.oauthBindingAllowed(cl.UserID, all[i].DomainID, false)
		if aErr != nil {
			data["BindingsError"] = s.listFailure("what.ssoBindings", aErr)
			return
		}
		if allowed {
			visible = append(visible, viewOfSSOBinding(all[i]))
		}
	}
	data["Bindings"] = visible
	domains, dErr := s.dir.ListDomains()
	if dErr == nil {
		var free []directory.DomainInfo
		for i := range domains {
			if !bound[domains[i].ID] {
				free = append(free, domains[i])
			}
		}
		data["FreeDomains"] = free
	}
}

func ssoProviderFromForm(r *http.Request, id int64) directory.SSOProvider {
	p := ssoBasicFormFields(r, id)
	ssoEndpointFormFields(r, &p)
	ssoSAMLFormFields(r, &p)
	return p
}

func ssoBasicFormFields(r *http.Request, id int64) directory.SSOProvider {
	return directory.SSOProvider{
		ID:                   id,
		Slug:                 strings.TrimSpace(r.PostFormValue("slug")),
		Name:                 strings.TrimSpace(r.PostFormValue("name")),
		ProviderType:         strings.TrimSpace(r.PostFormValue("provider_type")),
		Enabled:              r.PostFormValue("enabled") != "",
		WebmailEnabled:       r.PostFormValue("webmail_enabled") != "",
		AdminEnabled:         r.PostFormValue("admin_enabled") != "",
		EnforceLocal2FA:      r.PostFormValue("enforce_local_2fa") != "",
		DisablePasswordLogin: r.PostFormValue("disable_password_login") != "",
	}
}

func ssoEndpointFormFields(r *http.Request, p *directory.SSOProvider) {
	p.Issuer = strings.TrimSpace(r.PostFormValue("issuer"))
	p.AuthorizationEndpoint = strings.TrimSpace(r.PostFormValue("authorization_endpoint"))
	p.TokenEndpoint = strings.TrimSpace(r.PostFormValue("token_endpoint"))
	p.UserinfoEndpoint = strings.TrimSpace(r.PostFormValue("userinfo_endpoint"))
	p.JWKSURI = strings.TrimSpace(r.PostFormValue("jwks_uri"))
	p.EndSessionEndpoint = strings.TrimSpace(r.PostFormValue("end_session_endpoint"))
	p.ClientID = strings.TrimSpace(r.PostFormValue("client_id"))
	p.ClientSecret = r.PostFormValue("client_secret")
	p.Scopes = strings.TrimSpace(r.PostFormValue("scopes"))
	p.EmailClaim = strings.TrimSpace(r.PostFormValue("email_claim"))
}

func ssoSAMLFormFields(r *http.Request, p *directory.SSOProvider) {
	p.SAMLIdPEntityID = strings.TrimSpace(r.PostFormValue("saml_idp_entity_id"))
	p.SAMLSSOURL = strings.TrimSpace(r.PostFormValue("saml_sso_url"))
	p.SAMLSLOURL = strings.TrimSpace(r.PostFormValue("saml_slo_url"))
	p.SAMLIdPCertsPEM = strings.TrimSpace(r.PostFormValue("saml_idp_certs_pem"))
	p.SAMLSPCertPEM = strings.TrimSpace(r.PostFormValue("saml_sp_cert_pem"))
	p.SAMLSPKeyPEM = r.PostFormValue("saml_sp_key_pem")
	p.SAMLNameIDFormat = strings.TrimSpace(r.PostFormValue("saml_name_id_format"))
	p.SAMLEmailAttribute = strings.TrimSpace(r.PostFormValue("saml_email_attribute"))
	p.SAMLSignRequests = r.PostFormValue("saml_sign_requests") != ""
	p.SAMLWantAssertionsSigned = r.PostFormValue("saml_want_assertions_signed") != ""
	p.SAMLMetadataURL = strings.TrimSpace(r.PostFormValue("saml_metadata_url"))
}

func (s *Server) handleUICreateSSOProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	p := ssoProviderFromForm(r, 0)
	if err := s.ensureSAMLSPKeyPair(&p); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.saveFailed", err)})
		return
	}
	if _, err := s.dir.CreateSSOProvider(p); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.ssoProviderNotice(err)})
		return
	}
	s.render(w, r, "sso-overview-panel", s.ssoOverviewData(r, cl, okNotice("sso.providerSaved")))
}

func (s *Server) handleUISSOProvider(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	p, found, err := s.dir.GetSSOProvider(id)
	if err == nil && !found {
		http.Error(w, "no such SSO provider", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	cl, okCl := s.uiClaims(r)
	if !okCl {
		return
	}
	data := map[string]any{
		"Nav":        "sso",
		"CSRF":       csrfCookieValue(r),
		"ReadFailed": failed,
		"CanWrite":   s.isSystemAdmin(cl.UserID),
		"ID":         id,
		"Endpoints":  s.buildSSOPortalEndpoints(r, p.Slug),
	}
	if s.noteRead(failed, "provider", "what.ssoProvider", err) {
		data["Provider"] = viewOfSSOProvider(p)
	}
	s.render(w, r, "sso_provider.html", data)
}

func (s *Server) handleUISaveSSOProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	s.render(w, r, "sso-status", map[string]any{"Notice": s.saveUISSOProvider(r, id)})
}

func (s *Server) saveUISSOProvider(r *http.Request, id int64) panelNotice {
	stored, found, err := s.dir.GetSSOProvider(id)
	if err != nil {
		return s.failNotice("sso.unread", err)
	}
	if !found {
		return errorNotice("sso.noSuchProvider")
	}
	p := ssoProviderFromForm(r, id)
	preserveStoredSSOSecrets(&p, stored)
	if err := s.ensureSAMLSPKeyPair(&p); err != nil {
		return s.failNotice("sso.saveFailed", err)
	}
	if _, err := s.dir.UpdateSSOProvider(p); err != nil {
		return s.ssoProviderNotice(err)
	}
	return okNotice("sso.providerSaved")
}

func preserveStoredSSOSecrets(p *directory.SSOProvider, stored directory.SSOProvider) {
	if p.ClientSecret == "" {
		p.ClientSecret = stored.ClientSecret
	}
	if p.SAMLSPCertPEM == "" {
		p.SAMLSPCertPEM = stored.SAMLSPCertPEM
	}
	if p.SAMLSPKeyPEM == "" {
		p.SAMLSPKeyPEM = stored.SAMLSPKeyPEM
	}
}

func (s *Server) handleUIImportSSOMetadata(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	p, found, err := s.dir.GetSSOProvider(id)
	if err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.unread", err)})
		return
	}
	if !found {
		s.render(w, r, "sso-status", map[string]any{"Notice": errorNotice("sso.noSuchProvider")})
		return
	}
	if err := s.importSAMLMetadataIntoProvider(r, &p, r.PostFormValue("metadata_xml"), r.PostFormValue("metadata_url")); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.metadataImportFailed", err)})
		return
	}
	w.Header().Set("HX-Refresh", "true")
	s.render(w, r, "sso-status", map[string]any{"Notice": okNotice("sso.metadataImported")})
}

func (s *Server) handleUIRotateSSOSPKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	p, found, err := s.dir.GetSSOProvider(id)
	if err != nil || !found {
		s.render(w, r, "sso-status", map[string]any{"Notice": errorNotice("sso.noSuchProvider")})
		return
	}
	cert, key, err := sso.GenerateSAMLSPKeyPair(s.webmailSPURLs(r, p.Slug).EntityID)
	if err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.saveFailed", err)})
		return
	}
	p.SAMLSPCertPEM = cert
	p.SAMLSPKeyPEM = key
	if _, err := s.dir.UpdateSSOProvider(p); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.ssoProviderNotice(err)})
		return
	}
	w.Header().Set("HX-Refresh", "true")
	s.render(w, r, "sso-status", map[string]any{"Notice": okNotice("sso.spKeyRotated")})
}

func (s *Server) handleUIDeleteSSOProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	if _, err := s.dir.DeleteSSOProvider(id); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.deleteFailed", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/sso")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) uiSSOBindingScope(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.SSODomainBinding, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return cl, directory.SSODomainBinding{}, false
	}
	if write && !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return cl, directory.SSODomainBinding{}, false
	}
	id, ok := pathID(w, r, "binding")
	if !ok {
		return cl, directory.SSODomainBinding{}, false
	}
	b, found, err := s.dir.GetSSODomainBinding(id)
	if err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.unread", err)})
		return cl, b, false
	}
	if !found {
		http.Error(w, "no such SSO domain binding", http.StatusNotFound)
		return cl, b, false
	}
	allowed, aErr := s.oauthBindingAllowed(cl.UserID, b.DomainID, write)
	if aErr != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return cl, b, false
	}
	if !allowed {
		http.Error(w, "forbidden: binding belongs to another administrative domain", http.StatusForbidden)
		return cl, b, false
	}
	return cl, b, true
}

func (s *Server) handleUIBindSSODomain(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	domainID, dErr := strconv.ParseInt(r.PostFormValue("domain_id"), 10, 64)
	providerID, pErr := strconv.ParseInt(r.PostFormValue("provider_id"), 10, 64)
	if dErr != nil || domainID <= 0 || pErr != nil || providerID <= 0 {
		s.render(w, r, "sso-status", map[string]any{"Notice": errorNotice("sso.selectDomainAndProvider")})
		return
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), domainID) {
		http.Error(w, "forbidden: requires write permission for this domain", http.StatusForbidden)
		return
	}
	b := directory.SSODomainBinding{
		DomainID:   domainID,
		ProviderID: providerID,
		EnforceSSO: r.PostFormValue("enforce_sso") != "",
		Enabled:    r.PostFormValue("enabled") != "",
	}
	if _, err := s.dir.BindSSODomain(b); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.ssoBindingNotice(err)})
		return
	}
	s.render(w, r, "sso-overview-panel", s.ssoOverviewData(r, cl, okNotice("sso.bindingSaved")))
}

func (s *Server) handleUISaveSSOBinding(w http.ResponseWriter, r *http.Request) {
	if _, b, ok := s.uiSSOBindingScope(w, r, true); ok {
		b.EnforceSSO = r.PostFormValue("enforce_sso") != ""
		b.Enabled = r.PostFormValue("enabled") != ""
		if _, err := s.dir.UpdateSSODomainBinding(b); err != nil {
			s.render(w, r, "sso-status", map[string]any{"Notice": s.ssoBindingNotice(err)})
			return
		}
		s.render(w, r, "sso-status", map[string]any{"Notice": okNotice("sso.bindingSaved")})
	}
}

func (s *Server) handleUIDeleteSSOBinding(w http.ResponseWriter, r *http.Request) {
	cl, b, ok := s.uiSSOBindingScope(w, r, true)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteSSODomainBinding(b.ID); err != nil {
		s.render(w, r, "sso-status", map[string]any{"Notice": s.failNotice("sso.deleteFailed", err)})
		return
	}
	s.render(w, r, "sso-overview-panel", s.ssoOverviewData(r, cl, okNotice("sso.bindingDeleted")))
}

func (s *Server) ssoProviderNotice(err error) panelNotice {
	switch {
	case errors.Is(err, directory.ErrSSOProviderSlug):
		return errorNotice(s.notice("sso.slugInvalid", err))
	case errors.Is(err, directory.ErrSSOProviderConfig):
		return errorNotice(s.notice("sso.configInvalid", err))
	default:
		return s.failNotice("sso.saveFailed", err)
	}
}

func (s *Server) ssoBindingNotice(err error) panelNotice {
	if errors.Is(err, directory.ErrSSODomainBound) {
		return errorNotice(s.notice("sso.domainBound", err))
	}
	return s.failNotice("sso.saveFailed", err)
}
