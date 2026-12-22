package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type caPolicyRow struct {
	ID          int64
	Name        string
	ScopeLabel  string
	Priority    int
	Protocols   string
	Network     string
	Controls    string
	Enabled     bool
	ExemptAdmin bool
	CanManage   bool
}

func (s *Server) caViewData(r *http.Request, cl claims, noticeKey, errKey string, sim *directory.ConditionalAccessDecision) map[string]any {
	perms := s.adminPerms(cl.UserID)
	isSys := s.isSystemAdmin(cl.UserID)
	domains, orgs := s.scimSelectableScopes(cl, perms, isSys)
	groups := s.caSelectableGroups(perms, isSys)
	rows, listErr := s.loadCAPolicyRows(perms)
	var notice panelNotice
	if noticeKey != "" {
		notice = panelNotice{Kind: "ok", Text: noticeKey}
	}
	return map[string]any{
		"Nav":           "conditionalAccess",
		"CSRF":          csrfCookieValue(r),
		"System":        isSys,
		"CanWrite":      isSys || hasAnyDomainWrite(perms),
		"Domains":       domains,
		"Orgs":          orgs,
		"Groups":        groups,
		"Policies":      rows,
		"PoliciesError": listErr,
		"Notice":        notice,
		"Error":         errKey,
		"SimResult":     sim,
	}
}

func (s *Server) caSelectableGroups(perms []directory.Permission, isSys bool) []directory.MListInfo {
	all, err := s.dir.ListMLists()
	if err != nil {
		return nil
	}
	store, hasStore := s.caStore()
	out := make([]directory.MListInfo, 0, len(all))
	for i := range all {
		if isSys {
			out = append(out, all[i])
			continue
		}
		if hasStore {
			if domID, found, gErr := store.GroupDomainID(all[i].ID); gErr == nil && found && domainReadAllowed(perms, domID) {
				out = append(out, all[i])
			}
		}
	}
	return out
}

func (s *Server) loadCAPolicyRows(perms []directory.Permission) ([]caPolicyRow, string) {
	store, ok := s.caStore()
	if !ok {
		return nil, "ca.unsupported"
	}
	items, err := store.ListConditionalAccessPolicies()
	if err != nil {
		return nil, "ca.loadFailed"
	}
	rows := make([]caPolicyRow, 0, len(items))
	for i := range items {
		it := items[i]
		if !s.caPolicyAllowed(perms, it, false) {
			continue
		}
		rows = append(rows, buildCAPolicyRow(it, s.caPolicyAllowed(perms, it, true)))
	}
	return rows, ""
}

func buildCAPolicyRow(it directory.ConditionalAccessPolicy, canManage bool) caPolicyRow {
	scopeLabel := fmt.Sprintf("%s: %s", it.ScopeType, it.ScopeName)
	if it.ScopeName == "" {
		scopeLabel = fmt.Sprintf("%s:%d", it.ScopeType, it.ScopeID)
	}
	protos := strings.Join(it.Protocols, ", ")
	if protos == "" {
		protos = "all"
	}
	return caPolicyRow{
		ID:          it.ID,
		Name:        it.Name,
		ScopeLabel:  scopeLabel,
		Priority:    it.Priority,
		Protocols:   protos,
		Network:     summarizeCANetwork(it),
		Controls:    summarizeCAControls(it),
		Enabled:     it.Enabled,
		ExemptAdmin: it.ExemptSystemAdmin,
		CanManage:   canManage,
	}
}

func summarizeCANetwork(it directory.ConditionalAccessPolicy) string {
	var parts []string
	if len(it.AllowedCIDRs) > 0 {
		parts = append(parts, "allow:"+strings.Join(it.AllowedCIDRs, ","))
	}
	if len(it.BlockedCIDRs) > 0 {
		parts = append(parts, "block:"+strings.Join(it.BlockedCIDRs, ","))
	}
	if len(it.AllowedCountries) > 0 {
		parts = append(parts, "geo+:"+strings.Join(it.AllowedCountries, ","))
	}
	if len(it.BlockedCountries) > 0 {
		parts = append(parts, "geo-:"+strings.Join(it.BlockedCountries, ","))
	}
	return strings.Join(parts, " | ")
}

func summarizeCAControls(it directory.ConditionalAccessPolicy) string {
	var parts []string
	if it.Require2FA {
		parts = append(parts, "2FA")
	}
	if it.RequirePasskey {
		parts = append(parts, "Passkey")
	}
	if it.RequireOAuth2 {
		parts = append(parts, "OAuth2")
	}
	if it.BlockBasicAuth {
		parts = append(parts, "NoBasic(all)")
	} else if len(it.BlockBasicProtocols) > 0 {
		parts = append(parts, "NoBasic:"+strings.Join(it.BlockBasicProtocols, ","))
	}
	return strings.Join(parts, ", ")
}

func (s *Server) handleUICAPage(w http.ResponseWriter, r *http.Request) {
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
	s.render(w, r, "conditional_access.html", s.caViewData(r, cl, "", "", nil))
}

func (s *Server) handleUICreateCAPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.caStore()
	if !ok {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.unsupported", nil))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.badForm", nil))
		return
	}
	errKey := s.createUICAPolicyFromForm(r, cl, store)
	noticeKey := ""
	if errKey == "" {
		noticeKey = "ca.createdNotice"
	}
	s.render(w, r, "ca-panel", s.caViewData(r, cl, noticeKey, errKey, nil))
}

func (s *Server) createUICAPolicyFromForm(r *http.Request, cl claims, store ConditionalAccessStore) string {
	p := buildCAPolicyFromForm(r, cl.Login)
	if status, msg := s.validateCAScopeWrite(cl, store, p.ScopeType, p.ScopeID); status != 0 {
		if msg != "" && status == http.StatusForbidden {
			return "ca.forbidden"
		}
		return "ca.invalidConfig"
	}
	created, err := store.CreateConditionalAccessPolicy(p)
	if err != nil {
		if status, msg, handled := mapCAErr(err); handled && msg != "" && status > 0 {
			return "ca.invalidConfig"
		}
		return "ca.createFailed"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.create", TargetType: "conditional_access", Target: strconv.FormatInt(created.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": created.Name, "scope_type": created.ScopeType, "scope_id": created.ScopeID}),
	})
	return ""
}

func buildCAPolicyFromForm(r *http.Request, createdBy string) directory.ConditionalAccessPolicy {
	scopeType := strings.ToLower(strings.TrimSpace(r.FormValue("scope_type")))
	scopeID := parseFormInt64(r.FormValue("domain_id"))
	switch scopeType {
	case directory.ConditionalAccessScopeOrg:
		scopeID = parseFormInt64(r.FormValue("org_id"))
	case directory.ConditionalAccessScopeGroup:
		scopeID = parseFormInt64(r.FormValue("group_id"))
	}
	return directory.ConditionalAccessPolicy{
		Name:                r.FormValue("name"),
		ScopeType:           scopeType,
		ScopeID:             scopeID,
		Priority:            parseSignedFormInt(r.FormValue("priority")),
		Enabled:             true,
		Protocols:           splitCSVTrim(r.FormValue("protocols")),
		AllowedCIDRs:        splitCSVTrim(r.FormValue("allowed_cidrs")),
		BlockedCIDRs:        splitCSVTrim(r.FormValue("blocked_cidrs")),
		AllowedCountries:    splitCSVTrim(r.FormValue("allowed_countries")),
		BlockedCountries:    splitCSVTrim(r.FormValue("blocked_countries")),
		Require2FA:          r.FormValue("require_2fa") == "1",
		RequirePasskey:      r.FormValue("require_passkey") == "1",
		RequireOAuth2:       r.FormValue("require_oauth2") == "1",
		BlockBasicAuth:      r.FormValue("block_basic_auth") == "1",
		BlockBasicProtocols: splitCSVTrim(r.FormValue("block_basic_protocols")),
		ExemptSystemAdmin:   r.FormValue("exempt_system_admin") == "1",
		CreatedBy:           createdBy,
	}
}

func (s *Server) handleUIToggleCAPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.caStore()
	if !ok {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.unsupported", nil))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.badForm", nil))
		return
	}
	cur, found, gErr := store.GetConditionalAccessPolicy(id)
	if gErr != nil || !found || !s.caPolicyAllowed(s.adminPerms(cl.UserID), cur, true) {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.forbidden", nil))
		return
	}
	enabled := r.FormValue("enabled") == "1"
	if _, uErr := store.SetConditionalAccessPolicyEnabled(id, enabled); uErr != nil {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.updateFailed", nil))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.toggle", TargetType: "conditional_access", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": enabled}),
	})
	s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "", nil))
}

func (s *Server) handleUIDeleteCAPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.caStore()
	if !ok {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.unsupported", nil))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.badForm", nil))
		return
	}
	cur, found, gErr := store.GetConditionalAccessPolicy(id)
	if gErr != nil || !found || !s.caPolicyAllowed(s.adminPerms(cl.UserID), cur, true) {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.forbidden", nil))
		return
	}
	if _, dErr := store.DeleteConditionalAccessPolicy(id); dErr != nil {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.deleteFailed", nil))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.delete", TargetType: "conditional_access", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": cur.Name}),
	})
	s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "", nil))
}

func (s *Server) handleUIEvaluateCAPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.caStore()
	if !ok {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.unsupported", nil))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.badForm", nil))
		return
	}
	in := directory.ConditionalAccessInput{
		User:       r.FormValue("user"),
		Protocol:   r.FormValue("protocol"),
		AuthMethod: r.FormValue("auth_method"),
		ClientIP:   r.FormValue("client_ip"),
		Stage:      r.FormValue("stage"),
	}
	if !s.isSystemReadAdmin(cl.UserID) && !s.userReadAllowed(cl.UserID, in.User) {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.forbidden", nil))
		return
	}
	dec, err := store.EvaluateConditionalAccess(in)
	if err != nil {
		s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "ca.loadFailed", nil))
		return
	}
	s.render(w, r, "ca-panel", s.caViewData(r, cl, "", "", &dec))
}
