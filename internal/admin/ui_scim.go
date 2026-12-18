package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"hermex/internal/directory"
)

type scimTokenRow struct {
	ID                int64
	Name              string
	Prefix            string
	ScopeLabel        string
	DefaultDomainName string
	DeleteMode        string
	Enabled           bool
	Expires           stamp
	LastUsed          stamp
	CanManage         bool
}

func (s *Server) scimEndpoints(r *http.Request) (mailURL, adminURL string) {
	host := s.paths.ServerHostname()
	if host != "" {
		mailURL = "https://" + host + "/scim/v2"
	} else {
		mailURL = "/scim/v2"
	}
	if r.Host != "" {
		adminURL = "https://" + r.Host + "/scim/v2"
	} else {
		adminURL = mailURL
	}
	return mailURL, adminURL
}

func (s *Server) scimViewData(r *http.Request, cl claims, createdToken, errKey string) map[string]any {
	c := requestClock(r)
	perms := s.adminPerms(cl.UserID)
	isSys := s.isSystemAdmin(cl.UserID)
	canWrite := isSys || hasAnyDomainWrite(perms)
	domains, orgs := s.scimSelectableScopes(cl, perms, isSys)
	rows, listErr := s.loadSCIMTokenRows(perms, domains, orgs, c)
	mailURL, adminURL := s.scimEndpoints(r)
	return map[string]any{
		"Nav":           "scim",
		"CSRF":          csrfCookieValue(r),
		"System":        isSys,
		"CanWrite":      canWrite,
		"MailEndpoint":  mailURL,
		"AdminEndpoint": adminURL,
		"Domains":       domains,
		"Orgs":          orgs,
		"Tokens":        rows,
		"TokensError":   listErr,
		"CreatedToken":  createdToken,
		"Error":         errKey,
	}
}

func (s *Server) scimSelectableScopes(cl claims, perms []directory.Permission, isSys bool) ([]directory.DomainInfo, []directory.OrgInfo) {
	allDoms, err := s.dir.ListDomains()
	var domains []directory.DomainInfo
	if err == nil {
		for idx := range allDoms {
			if isSys || domainReadAllowed(perms, allDoms[idx].ID) {
				domains = append(domains, allDoms[idx])
			}
		}
	}
	var orgs []directory.OrgInfo
	if isSys {
		if list, oErr := s.dir.ListOrgs(); oErr == nil {
			orgs = list
		}
	}
	if cl.UserID == 0 {
		return domains, orgs
	}
	return domains, orgs
}

func (s *Server) loadSCIMTokenRows(perms []directory.Permission, doms []directory.DomainInfo, orgs []directory.OrgInfo, c clock) ([]scimTokenRow, string) {
	store, ok := s.scimStore()
	if !ok {
		return nil, "scim.unsupported"
	}
	items, err := store.ListSCIMTokens()
	if err != nil {
		return nil, "scim.loadFailed"
	}
	domNames := make(map[int64]string, len(doms))
	for idx := range doms {
		domNames[doms[idx].ID] = doms[idx].Name
	}
	orgNames := make(map[int64]string, len(orgs))
	for idx := range orgs {
		orgNames[orgs[idx].ID] = orgs[idx].Name
	}
	rows := make([]scimTokenRow, 0, len(items))
	for idx := range items {
		it := items[idx]
		if !s.scimTokenDomainAllowed(perms, it, false) {
			continue
		}
		rows = append(rows, buildSCIMTokenRow(it, s.scimTokenDomainAllowed(perms, it, true), domNames, orgNames, c))
	}
	return rows, ""
}

func buildSCIMTokenRow(it directory.SCIMTokenInfo, canManage bool, domNames, orgNames map[int64]string, c clock) scimTokenRow {
	var exp, used stamp
	if it.ExpiresAt > 0 {
		exp = c.at(time.Unix(it.ExpiresAt, 0))
	}
	if it.LastUsedAt > 0 {
		used = c.at(time.Unix(it.LastUsedAt, 0))
	}
	return scimTokenRow{
		ID:                it.ID,
		Name:              it.Name,
		Prefix:            it.Prefix,
		ScopeLabel:        formatSCIMScopeLabel(it, domNames, orgNames),
		DefaultDomainName: it.DefaultDomainName,
		DeleteMode:        it.DeleteMode,
		Enabled:           it.Enabled,
		Expires:           exp,
		LastUsed:          used,
		CanManage:         canManage,
	}
}

func formatSCIMScopeLabel(it directory.SCIMTokenInfo, domNames, orgNames map[int64]string) string {
	switch it.ScopeType {
	case directory.SCIMScopeSystem:
		return "system"
	case directory.SCIMScopeOrg:
		if nm := orgNames[it.ScopeID]; nm != "" {
			return "org: " + nm
		}
		return fmt.Sprintf("org:%d", it.ScopeID)
	case directory.SCIMScopeDomain:
		if nm := domNames[it.ScopeID]; nm != "" {
			return "domain: " + nm
		}
		return fmt.Sprintf("domain:%d", it.ScopeID)
	default:
		return it.ScopeType
	}
}

func (s *Server) handleUISCIMPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	perms := s.adminPerms(cl.UserID)
	if !s.isSystemReadAdmin(cl.UserID) && !hasAnyDomainRead(perms) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "scim.html", s.scimViewData(r, cl, "", ""))
}

func (s *Server) handleUICreateSCIMToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.scimStore()
	if !ok {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.unsupported"))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.badForm"))
		return
	}
	raw, errKey := s.createUISCIMTokenFromForm(r, cl, store)
	s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, raw, errKey))
}

func (s *Server) createUISCIMTokenFromForm(r *http.Request, cl claims, store SCIMStore) (string, string) {
	scopeType := r.FormValue("scope_type")
	var scopeID int64
	switch scopeType {
	case directory.SCIMScopeOrg:
		scopeID = parseFormInt64(r.FormValue("org_id"))
	case directory.SCIMScopeDomain:
		scopeID = parseFormInt64(r.FormValue("domain_id"))
	}
	req := createSCIMTokenRequest{
		Name:            r.FormValue("name"),
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		DefaultDomainID: parseFormInt64(r.FormValue("default_domain_id")),
		DeleteMode:      r.FormValue("delete_mode"),
		ExpiresDays:     int(parseFormInt64(r.FormValue("expires_days"))),
	}
	if status, msg := s.validateSCIMTokenCreateScope(cl, &req); status != 0 {
		if msg != "" && status == http.StatusForbidden {
			return "", "scim.forbidden"
		}
		return "", "scim.invalidConfig"
	}
	exp, ok := expiresAtFromDays(req.ExpiresDays)
	if !ok {
		return "", "scim.invalidConfig"
	}
	raw, info, err := store.CreateSCIMToken(directory.SCIMTokenCreateInput{
		Name:            req.Name,
		ScopeType:       req.ScopeType,
		ScopeID:         req.ScopeID,
		DefaultDomainID: req.DefaultDomainID,
		DeleteMode:      req.DeleteMode,
		CreatedBy:       cl.Login,
		ExpiresAt:       exp,
	})
	if err != nil || info.ID == 0 {
		return "", "scim.createFailed"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.create", TargetType: "scim_token", Target: strconv.FormatInt(info.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": info.Name, "scope_type": info.ScopeType, "scope_id": info.ScopeID, "delete_mode": info.DeleteMode}),
	})
	return raw, ""
}

func (s *Server) handleUIToggleSCIMToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.scimStore()
	if !ok {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.unsupported"))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.badForm"))
		return
	}
	tok, found, gErr := store.GetSCIMToken(id)
	if gErr != nil || !found || !s.scimTokenDomainAllowed(s.adminPerms(cl.UserID), tok, true) {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.forbidden"))
		return
	}
	enabled := r.FormValue("enabled") == "1"
	if _, uErr := store.SetSCIMTokenEnabled(id, enabled); uErr != nil {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.updateFailed"))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.toggle", TargetType: "scim_token", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": enabled}),
	})
	s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", ""))
}

func (s *Server) handleUIDeleteSCIMToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.scimStore()
	if !ok {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.unsupported"))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.badForm"))
		return
	}
	tok, found, gErr := store.GetSCIMToken(id)
	if gErr != nil || !found || !s.scimTokenDomainAllowed(s.adminPerms(cl.UserID), tok, true) {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.forbidden"))
		return
	}
	if _, dErr := store.DeleteSCIMToken(id); dErr != nil {
		s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", "scim.deleteFailed"))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.revoke", TargetType: "scim_token", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": tok.Name, "scope_type": tok.ScopeType, "scope_id": tok.ScopeID}),
	})
	s.render(w, r, "scim-tokens-panel", s.scimViewData(r, cl, "", ""))
}

func parseFormInt64(raw string) int64 {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
