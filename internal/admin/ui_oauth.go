package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) handleUIOAuth(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "oauth.html", s.oauthOverviewData(r, cl, panelNotice{}))
}

func (s *Server) oauthOverviewData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	system := s.isSystemReadAdmin(cl.UserID)
	canWriteSys := s.isSystemAdmin(cl.UserID)
	data := map[string]any{
		"Nav":         "oauth",
		"CSRF":        csrfCookieValue(r),
		"System":      system,
		"CanWrite":    canWriteSys,
		"Notice":      notice,
		"Providers":   []oauthProviderView{},
		"Bindings":    []oauthBindingView{},
		"Clients":     []oauthClientView{},
		"FreeDomains": []directory.DomainInfo{},
	}
	s.fillOAuthOverviewLists(cl, system, data)
	return data
}

func (s *Server) fillOAuthOverviewLists(cl claims, system bool, data map[string]any) {
	providers, pErr := s.dir.ListOAuthProviders()
	if system {
		data["ProvidersError"] = s.listFailure("what.oauthProviders", pErr)
		if pErr == nil {
			views := make([]oauthProviderView, len(providers))
			for i := range providers {
				views[i] = viewOfOAuthProvider(providers[i])
			}
			data["Providers"] = views
		}
		clients, cErr := s.dir.ListOAuthClients()
		data["ClientsError"] = s.listFailure("what.oauthClients", cErr)
		if cErr == nil {
			cViews := make([]oauthClientView, len(clients))
			for i := range clients {
				cViews[i] = viewOfOAuthClient(clients[i])
			}
			data["Clients"] = cViews
		}
	}
	s.fillOAuthBindingsAndDomains(cl, data)
}

func (s *Server) fillOAuthBindingsAndDomains(cl claims, data map[string]any) {
	all, err := s.dir.ListOAuthDomainBindings(0)
	if err != nil {
		data["BindingsError"] = s.listFailure("what.oauthBindings", err)
		return
	}
	bound := map[int64]bool{}
	visible := make([]oauthBindingView, 0, len(all))
	for i := range all {
		bound[all[i].DomainID] = true
		allowed, aErr := s.oauthBindingAllowed(cl.UserID, all[i].DomainID, false)
		if aErr != nil {
			data["BindingsError"] = s.listFailure("what.oauthBindings", aErr)
			return
		}
		if allowed {
			visible = append(visible, viewOfOAuthBinding(all[i]))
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

func oauthProviderFromForm(r *http.Request, id int64) directory.OAuthProvider {
	return directory.OAuthProvider{
		ID:                    id,
		Name:                  strings.TrimSpace(r.PostFormValue("name")),
		ProviderType:          strings.TrimSpace(r.PostFormValue("provider_type")),
		Issuer:                strings.TrimSpace(r.PostFormValue("issuer")),
		AuthorizationEndpoint: strings.TrimSpace(r.PostFormValue("authorization_endpoint")),
		TokenEndpoint:         strings.TrimSpace(r.PostFormValue("token_endpoint")),
		JWKSURI:               strings.TrimSpace(r.PostFormValue("jwks_uri")),
		IntrospectionEndpoint: strings.TrimSpace(r.PostFormValue("introspection_endpoint")),
		ClientID:              strings.TrimSpace(r.PostFormValue("client_id")),
		ClientSecret:          r.PostFormValue("client_secret"),
		Audience:              strings.TrimSpace(r.PostFormValue("audience")),
		Scopes:                strings.TrimSpace(r.PostFormValue("scopes")),
		UsernameClaim:         strings.TrimSpace(r.PostFormValue("username_claim")),
		Enabled:               r.PostFormValue("enabled") != "",
	}
}

func oauthClientFromForm(r *http.Request, id int64) directory.OAuthClient {
	return directory.OAuthClient{
		ID:           id,
		ClientID:     strings.TrimSpace(r.PostFormValue("client_id")),
		Name:         strings.TrimSpace(r.PostFormValue("name")),
		ClientSecret: r.PostFormValue("client_secret"),
		RedirectURIs: strings.TrimSpace(r.PostFormValue("redirect_uris")),
		Scopes:       strings.TrimSpace(r.PostFormValue("scopes")),
		IsPublic:     r.PostFormValue("is_public") != "",
		Enabled:      r.PostFormValue("enabled") != "",
	}
}

func (s *Server) handleUICreateOAuthProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.CreateOAuthProvider(oauthProviderFromForm(r, 0)); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.oauthProviderNotice(err)})
		return
	}
	s.render(w, r, "oauth-overview-panel", s.oauthOverviewData(r, cl, okNotice("oauth.providerSaved")))
}

func (s *Server) handleUIOAuthProvider(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	p, found, err := s.dir.GetOAuthProvider(id)
	if err == nil && !found {
		http.Error(w, "no such OAuth provider", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	cl, okCl := s.uiClaims(r)
	if !okCl {
		return
	}
	data := map[string]any{
		"Nav":        "oauth",
		"CSRF":       csrfCookieValue(r),
		"ReadFailed": failed,
		"CanWrite":   s.isSystemAdmin(cl.UserID),
		"ID":         id,
	}
	if s.noteRead(failed, "provider", "what.oauthProvider", err) {
		data["Provider"] = viewOfOAuthProvider(p)
	}
	s.render(w, r, "oauth_provider.html", data)
}

func (s *Server) handleUISaveOAuthProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	s.render(w, r, "oauth-status", map[string]any{"Notice": s.saveUIOAuthProvider(r, id)})
}

func (s *Server) saveUIOAuthProvider(r *http.Request, id int64) panelNotice {
	stored, found, err := s.dir.GetOAuthProvider(id)
	if err != nil {
		return s.failNotice("oauth.unread", err)
	}
	if !found {
		return errorNotice("oauth.noSuchProvider")
	}
	p := oauthProviderFromForm(r, id)
	if p.ClientSecret == "" {
		p.ClientSecret = stored.ClientSecret
	}
	if _, err := s.dir.UpdateOAuthProvider(p); err != nil {
		return s.oauthProviderNotice(err)
	}
	return okNotice("oauth.providerSaved")
}

func (s *Server) handleUIDeleteOAuthProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	if _, err := s.dir.DeleteOAuthProvider(id); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.failNotice("oauth.deleteFailed", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/oauth")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUIBindOAuthDomain(w http.ResponseWriter, r *http.Request) {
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
		s.render(w, r, "oauth-status", map[string]any{"Notice": errorNotice("oauth.selectDomainAndProvider")})
		return
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), domainID) {
		http.Error(w, "forbidden: requires write permission for this domain", http.StatusForbidden)
		return
	}
	b := directory.OAuthDomainBinding{
		DomainID:     domainID,
		ProviderID:   providerID,
		UseBuiltin:   r.PostFormValue("use_builtin") != "",
		RequireOAuth: r.PostFormValue("require_oauth") != "",
		Enabled:      r.PostFormValue("enabled") != "",
	}
	if _, err := s.dir.BindOAuthDomain(b); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.oauthBindingNotice(err)})
		return
	}
	s.render(w, r, "oauth-overview-panel", s.oauthOverviewData(r, cl, okNotice("oauth.bindingSaved")))
}

func (s *Server) handleUISaveOAuthBinding(w http.ResponseWriter, r *http.Request) {
	if _, b, ok := s.uiOAuthBindingScope(w, r, true); ok {
		b.UseBuiltin = r.PostFormValue("use_builtin") != ""
		b.RequireOAuth = r.PostFormValue("require_oauth") != ""
		b.Enabled = r.PostFormValue("enabled") != ""
		if _, err := s.dir.UpdateOAuthDomainBinding(b); err != nil {
			s.render(w, r, "oauth-status", map[string]any{"Notice": s.oauthBindingNotice(err)})
			return
		}
		s.render(w, r, "oauth-status", map[string]any{"Notice": okNotice("oauth.bindingSaved")})
	}
}

func (s *Server) handleUIDeleteOAuthBinding(w http.ResponseWriter, r *http.Request) {
	cl, b, ok := s.uiOAuthBindingScope(w, r, true)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteOAuthDomainBinding(b.ID); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.failNotice("oauth.deleteFailed", err)})
		return
	}
	s.render(w, r, "oauth-overview-panel", s.oauthOverviewData(r, cl, okNotice("oauth.bindingDeleted")))
}

func (s *Server) uiOAuthBindingScope(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.OAuthDomainBinding, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return cl, directory.OAuthDomainBinding{}, false
	}
	if write && !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return cl, directory.OAuthDomainBinding{}, false
	}
	id, okID := pathID(w, r, "binding")
	if !okID {
		return cl, directory.OAuthDomainBinding{}, false
	}
	b, found, err := s.dir.GetOAuthDomainBinding(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return cl, b, false
	}
	if !found {
		http.Error(w, "no such OAuth binding", http.StatusNotFound)
		return cl, b, false
	}
	allowed, aErr := s.oauthBindingAllowed(cl.UserID, b.DomainID, write)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return cl, b, false
	}
	if !allowed {
		http.Error(w, "forbidden: requires an administrator of this domain", http.StatusForbidden)
		return cl, b, false
	}
	return cl, b, true
}

func (s *Server) handleUICreateOAuthClient(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.CreateOAuthClient(oauthClientFromForm(r, 0)); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.oauthClientNotice(err)})
		return
	}
	s.render(w, r, "oauth-overview-panel", s.oauthOverviewData(r, cl, okNotice("oauth.clientSaved")))
}

func (s *Server) handleUIOAuthClient(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, ok := pathID(w, r, "client")
	if !ok {
		return
	}
	c, found, err := s.dir.GetOAuthClient(id)
	if err == nil && !found {
		http.Error(w, "no such OAuth client", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	cl, okCl := s.uiClaims(r)
	if !okCl {
		return
	}
	data := map[string]any{
		"Nav":        "oauth",
		"CSRF":       csrfCookieValue(r),
		"ReadFailed": failed,
		"CanWrite":   s.isSystemAdmin(cl.UserID),
		"ID":         id,
	}
	if s.noteRead(failed, "client", "what.oauthClient", err) {
		data["Client"] = viewOfOAuthClient(c)
	}
	s.render(w, r, "oauth_client.html", data)
}

func (s *Server) handleUISaveOAuthClient(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "client")
	if !ok {
		return
	}
	s.render(w, r, "oauth-status", map[string]any{"Notice": s.saveUIOAuthClient(r, id)})
}

func (s *Server) saveUIOAuthClient(r *http.Request, id int64) panelNotice {
	stored, found, err := s.dir.GetOAuthClient(id)
	if err != nil {
		return s.failNotice("oauth.unread", err)
	}
	if !found {
		return errorNotice("oauth.noSuchClient")
	}
	c := oauthClientFromForm(r, id)
	if c.ClientSecret == "" && !c.IsPublic {
		c.ClientSecret = stored.ClientSecret
	}
	if _, err := s.dir.UpdateOAuthClient(c); err != nil {
		return s.oauthClientNotice(err)
	}
	return okNotice("oauth.clientSaved")
}

func (s *Server) handleUIDeleteOAuthClient(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := pathID(w, r, "client")
	if !ok {
		return
	}
	if _, err := s.dir.DeleteOAuthClient(id); err != nil {
		s.render(w, r, "oauth-status", map[string]any{"Notice": s.failNotice("oauth.deleteFailed", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/oauth")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) oauthProviderNotice(err error) panelNotice {
	switch {
	case errors.Is(err, directory.ErrOAuthProviderName):
		return errorNotice(s.notice("oauth.providerNameTaken", err))
	case errors.Is(err, directory.ErrOAuthProviderIssuer):
		return errorNotice(s.notice("oauth.invalidURL", err))
	default:
		return s.failNotice("oauth.saveFailed", err)
	}
}

func (s *Server) oauthBindingNotice(err error) panelNotice {
	if errors.Is(err, directory.ErrOAuthDomainBound) {
		return errorNotice(s.notice("oauth.domainBound", err))
	}
	return s.failNotice("oauth.saveFailed", err)
}

func (s *Server) oauthClientNotice(err error) panelNotice {
	if errors.Is(err, directory.ErrOAuthClientID) {
		return errorNotice(s.notice("oauth.clientIDTaken", err))
	}
	return s.failNotice("oauth.saveFailed", err)
}
