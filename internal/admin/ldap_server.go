package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) ldapBindScopeAllowed(userID int64, orgID, domainID int64, write bool) bool {
	if s.isSystemAdmin(userID) || (!write && s.isSystemReadAdmin(userID)) {
		return true
	}
	if domainID > 0 {
		return s.ldapDomainScopeAllowed(userID, domainID, write)
	}
	return orgID > 0 && s.hasOrgScope(userID, orgID)
}

func (s *Server) ldapDomainScopeAllowed(userID, domainID int64, write bool) bool {
	perms := s.adminPerms(userID)
	if write && domainWriteAllowed(perms, domainID) {
		return true
	}
	if !write && domainReadAllowed(perms, domainID) {
		return true
	}
	ok, err := s.orgAdminOfDomain(userID, domainID)
	return err == nil && ok
}

func (s *Server) fillLDAPServerData(cl claims, data map[string]any) {
	settings, found, err := s.dir.GetLDAPServerSettings()
	if err != nil {
		data["LDAPServerError"] = s.listFailure("what.ldapServerSettings", err)
	} else {
		if !found {
			settings = directory.DefaultLDAPServerSettings()
		}
		data["LDAPServer"] = settings
	}
	binds, berr := s.dir.ListLDAPServiceBinds(nil, nil)
	if berr != nil {
		data["LDAPServerBindsError"] = s.listFailure("what.ldapServiceBinds", berr)
		data["LDAPServerBinds"] = []directory.LDAPServiceBind{}
	} else {
		data["LDAPServerBinds"] = s.filterVisibleLDAPBinds(cl.UserID, binds)
	}
	if domains, derr := s.dir.ListDomains(); derr == nil {
		data["LDAPServerDomains"] = domains
	}
	if orgs, oerr := s.dir.ListOrgs(); oerr == nil {
		data["LDAPServerOrgs"] = orgs
	}
}

func (s *Server) filterVisibleLDAPBinds(userID int64, binds []directory.LDAPServiceBind) []directory.LDAPServiceBind {
	out := make([]directory.LDAPServiceBind, 0, len(binds))
	for i := range binds {
		if s.ldapBindScopeAllowed(userID, binds[i].OrgID, binds[i].DomainID, false) {
			out = append(out, binds[i])
		}
	}
	return out
}

func (s *Server) handleGetLDAPServerSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetLDAPServerSettings()
	if err != nil {
		s.fail(w, "could not read LDAP server settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultLDAPServerSettings()
	}
	writeJSON(w, cfg)
}

func (s *Server) handlePutLDAPServerSettings(w http.ResponseWriter, r *http.Request) {
	var cfg directory.LDAPServerSettings
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetLDAPServerSettings(cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditLDAPServer(r, "ldap_server.settings.update", "settings", "", map[string]any{
		"enabled": cfg.Enabled, "require_tls": cfg.RequireTLS,
		"allow_user_bind": cfg.AllowUserBind, "allow_anonymous": cfg.AllowAnonymous,
		"max_results": cfg.MaxResults, "max_search_seconds": cfg.MaxSearchSeconds,
	})
	writeJSON(w, cfg)
}

func (s *Server) auditLDAPServer(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "ldap_server",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) handleListLDAPServiceBinds(w http.ResponseWriter, r *http.Request) {
	orgID, err := parseOptionalDomainID(r.URL.Query().Get("org_id"))
	if err != nil {
		http.Error(w, "invalid org_id", http.StatusBadRequest)
		return
	}
	domID, err := parseOptionalDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	binds, err := s.dir.ListLDAPServiceBinds(orgID, domID)
	if err != nil {
		s.fail(w, "could not list LDAP service binds", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"binds": s.filterVisibleLDAPBinds(claimsOf(r).UserID, binds)})
}

func (s *Server) handleCreateLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	var in directory.LDAPServiceBindInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.ldapBindScopeAllowed(claimsOf(r).UserID, in.OrgID, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	created, secret, err := s.dir.CreateLDAPServiceBind(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditLDAPServer(r, "ldap_server.bind.create", "service_bind", created.BindDN, map[string]any{
		"id": created.ID, "org_id": created.OrgID, "domain_id": created.DomainID,
	})
	writeJSON(w, map[string]any{"bind": created, "password": secret})
}

func (s *Server) loadScopedLDAPBind(w http.ResponseWriter, r *http.Request, write bool) (directory.LDAPServiceBind, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid bind id", http.StatusBadRequest)
		return directory.LDAPServiceBind{}, false
	}
	bind, found, err := s.dir.GetLDAPServiceBind(id)
	if err != nil {
		s.fail(w, "could not load LDAP service bind", err, http.StatusInternalServerError)
		return directory.LDAPServiceBind{}, false
	}
	if !found {
		http.Error(w, "LDAP service bind not found", http.StatusNotFound)
		return directory.LDAPServiceBind{}, false
	}
	if !s.ldapBindScopeAllowed(claimsOf(r).UserID, bind.OrgID, bind.DomainID, write) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return directory.LDAPServiceBind{}, false
	}
	return bind, true
}

func (s *Server) handleUpdateLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadScopedLDAPBind(w, r, true)
	if !ok {
		return
	}
	var in directory.LDAPServiceBindInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	updated, found, err := s.dir.UpdateLDAPServiceBind(cur.ID, in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "LDAP service bind not found", http.StatusNotFound)
		return
	}
	s.auditLDAPServer(r, "ldap_server.bind.update", "service_bind", updated.BindDN, map[string]any{"id": updated.ID, "enabled": updated.Enabled})
	writeJSON(w, updated)
}

func (s *Server) handleRotateLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadScopedLDAPBind(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	secret, found, err := s.dir.RotateLDAPServiceBindPassword(cur.ID, req.Password)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "LDAP service bind not found", http.StatusNotFound)
		return
	}
	s.auditLDAPServer(r, "ldap_server.bind.rotate", "service_bind", cur.BindDN, map[string]any{"id": cur.ID})
	writeJSON(w, map[string]any{"id": cur.ID, "bind_dn": cur.BindDN, "password": secret})
}

func (s *Server) handleDeleteLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadScopedLDAPBind(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteLDAPServiceBind(cur.ID)
	if err != nil {
		s.fail(w, "could not delete LDAP service bind", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "LDAP service bind not found", http.StatusNotFound)
		return
	}
	s.auditLDAPServer(r, "ldap_server.bind.delete", "service_bind", cur.BindDN, map[string]any{"id": cur.ID})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUISaveLDAPServerSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cfg := directory.LDAPServerSettings{
		Enabled:          formChecked(r, "ldap_srv_enabled"),
		RequireTLS:       formChecked(r, "ldap_srv_require_tls"),
		AllowUserBind:    formChecked(r, "ldap_srv_allow_user_bind"),
		AllowAnonymous:   formChecked(r, "ldap_srv_allow_anonymous"),
		MaxResults:       formInt(r, "ldap_srv_max_results"),
		MaxSearchSeconds: formInt(r, "ldap_srv_max_search_seconds"),
	}
	data := s.ldapOverviewData(r, cl, "")
	if err := s.dir.SetLDAPServerSettings(cfg); err != nil {
		data["LDAPServerNotice"] = s.failNotice("ldap.serverSaveFailed", err)
	} else {
		data["LDAPServerNotice"] = okNotice("ldap.serverSaved")
		s.fillLDAPServerData(cl, data)
	}
	s.render(w, r, "ldap-server-panel", data)
}

func (s *Server) handleUICreateLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	domID := int64(max(0, formInt(r, "bind_domain_id")))
	orgID := int64(max(0, formInt(r, "bind_org_id")))
	if !s.ldapBindScopeAllowed(cl.UserID, orgID, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	in := directory.LDAPServiceBindInput{
		Name:            strings.TrimSpace(r.PostFormValue("bind_name")),
		OrgID:           orgID,
		DomainID:        domID,
		Description:     strings.TrimSpace(r.PostFormValue("bind_description")),
		Password:        r.PostFormValue("bind_password"),
		Enabled:         formChecked(r, "bind_enabled"),
		IncludeContacts: formChecked(r, "bind_contacts"),
		IncludeRooms:    formChecked(r, "bind_rooms"),
		IncludeGroups:   formChecked(r, "bind_groups"),
	}
	data := s.ldapOverviewData(r, cl, "")
	created, secret, err := s.dir.CreateLDAPServiceBind(in)
	if err != nil {
		data["LDAPServerNotice"] = s.failNotice("ldap.bindSaveFailed", err)
	} else {
		data["LDAPServerNotice"] = okNotice("ldap.bindCreated")
		data["LDAPCreatedBindDN"] = created.BindDN
		data["LDAPCreatedPassword"] = secret
		s.fillLDAPServerData(cl, data)
	}
	s.render(w, r, "ldap-server-panel", data)
}

func (s *Server) handleUIDeleteLDAPServiceBind(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid bind id", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetLDAPServiceBind(id)
	if err != nil || !found {
		http.Error(w, "LDAP service bind not found", http.StatusNotFound)
		return
	}
	if !s.ldapBindScopeAllowed(cl.UserID, cur.OrgID, cur.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := s.ldapOverviewData(r, cl, "")
	if _, derr := s.dir.DeleteLDAPServiceBind(id); derr != nil {
		data["LDAPServerNotice"] = s.failNotice("ldap.bindDeleteFailed", derr)
	} else {
		data["LDAPServerNotice"] = okNotice("ldap.bindDeleted")
		s.fillLDAPServerData(cl, data)
	}
	s.render(w, r, "ldap-server-panel", data)
}
