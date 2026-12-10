package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sieve"
)

func (s *Server) fillSieveGlobalScripts(data map[string]any, failed readFailures) {
	items, err := s.dir.ListSieveGlobalScripts(nil)
	if !s.noteRead(failed, "sieveGlobal", "what.sieveGlobal", err) {
		return
	}
	data["SieveGlobalScripts"] = items
	if domains, derr := s.dir.ListDomains(); derr == nil {
		data["SieveGlobalDomains"] = domains
	}
}

func (s *Server) handleListSieveGlobalScripts(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	perms := s.adminPerms(cl.UserID)
	domID, err := parseOptionalDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if domID != nil && !canReadSieveGlobal(perms, *domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	items, err := s.dir.ListSieveGlobalScripts(domID)
	if err != nil {
		s.fail(w, "could not list global Sieve scripts", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterReadableSieveGlobals(perms, items))
}

func parseOptionalDomainID(raw string) (*int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 0 {
		return nil, errInvalidDomainID
	}
	return &id, nil
}

var errInvalidDomainID = errSentinel("invalid domain_id")

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

func canReadSieveGlobal(perms []directory.Permission, domainID int64) bool {
	if domainID == 0 {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermSystemAdminRO, "")
	}
	return domainReadAllowed(perms, domainID)
}

func canWriteSieveGlobal(perms []directory.Permission, domainID int64) bool {
	if domainID == 0 {
		return hasPerm(perms, directory.PermSystemAdmin, "")
	}
	return domainWriteAllowed(perms, domainID)
}

func filterReadableSieveGlobals(perms []directory.Permission, items []directory.SieveGlobalScript) []directory.SieveGlobalScript {
	out := make([]directory.SieveGlobalScript, 0, len(items))
	for i := range items {
		if canReadSieveGlobal(perms, items[i].DomainID) {
			out = append(out, items[i])
		}
	}
	return out
}

func (s *Server) handlePutSieveGlobalScript(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	perms := s.adminPerms(cl.UserID)
	var req struct {
		DomainID int64  `json:"domain_id"`
		Name     string `json:"name"`
		Script   string `json:"script"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !canWriteSieveGlobal(perms, req.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if err := validateGlobalScriptPayload(req.Name, req.Script); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.UpsertSieveGlobalScript(req.DomainID, req.Name, req.Script); err != nil {
		s.fail(w, "could not save global Sieve script", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteSieveGlobalScript(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	perms := s.adminPerms(cl.UserID)
	domainID, name, ok := parseDeleteSieveGlobalArgs(r)
	if !ok {
		http.Error(w, "domain_id and name required", http.StatusBadRequest)
		return
	}
	if !canWriteSieveGlobal(perms, domainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteSieveGlobalScript(domainID, name)
	if err != nil {
		s.fail(w, "could not delete global Sieve script", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "global Sieve script not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseDeleteSieveGlobalArgs(r *http.Request) (int64, string, bool) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	domRaw := strings.TrimSpace(r.URL.Query().Get("domain_id"))
	if domRaw == "" {
		return 0, name, name != ""
	}
	id, err := strconv.ParseInt(domRaw, 10, 64)
	if err != nil || id < 0 || name == "" {
		return 0, "", false
	}
	return id, name, true
}

func validateGlobalScriptPayload(name, script string) error {
	if err := directory.ValidateGlobalSieveScriptName(name); err != nil {
		return err
	}
	if _, err := sieve.Parse(script); err != nil {
		return err
	}
	return nil
}

func (s *Server) handleUISaveSieveGlobalScript(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domID := int64(max(0, formInt(r, "global_domain_id")))
	name := strings.TrimSpace(r.PostFormValue("global_name"))
	script := r.PostFormValue("global_script")
	if err := validateGlobalScriptPayload(name, script); err != nil {
		s.render(w, r, "sieve-global-panel", s.limitsPageData(r, errorNotice("limits.sieveGlobalInvalid")))
		return
	}
	if err := s.dir.UpsertSieveGlobalScript(domID, name, script); err != nil {
		s.render(w, r, "sieve-global-panel", s.limitsPageData(r, s.failNotice("limits.sieveGlobalFailed", err)))
		return
	}
	s.render(w, r, "sieve-global-panel", s.limitsPageData(r, okNotice("limits.sieveGlobalSaved")))
}

func (s *Server) handleUIDeleteSieveGlobalScript(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domID := int64(max(0, formInt(r, "global_domain_id")))
	name := strings.TrimSpace(r.PostFormValue("global_name"))
	if name == "" {
		s.render(w, r, "sieve-global-panel", s.limitsPageData(r, errorNotice("limits.sieveGlobalInvalid")))
		return
	}
	if _, err := s.dir.DeleteSieveGlobalScript(domID, name); err != nil {
		s.render(w, r, "sieve-global-panel", s.limitsPageData(r, s.failNotice("limits.sieveGlobalFailed", err)))
		return
	}
	s.render(w, r, "sieve-global-panel", s.limitsPageData(r, okNotice("limits.sieveGlobalDeleted")))
}
