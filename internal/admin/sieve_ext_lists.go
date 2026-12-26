package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) fillSieveExtLists(data map[string]any, failed readFailures) {
	items, err := s.dir.ListSieveExtLists(nil)
	if !s.noteRead(failed, "sieveExtLists", "what.sieveExtLists", err) {
		return
	}
	data["SieveExtLists"] = items
	if domains, derr := s.dir.ListDomains(); derr == nil {
		data["SieveExtListDomains"] = domains
	}
}

func (s *Server) handleListSieveExtLists(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	domID, err := parseOptionalDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if domID != nil && !canReadSieveGlobal(perms, *domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	items, err := s.dir.ListSieveExtLists(domID)
	if err != nil {
		s.fail(w, "could not list Sieve external lists", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterReadableSieveExtLists(perms, items))
}

func filterReadableSieveExtLists(perms []directory.Permission, items []directory.SieveExtList) []directory.SieveExtList {
	out := make([]directory.SieveExtList, 0, len(items))
	for i := range items {
		if canReadSieveGlobal(perms, items[i].DomainID) {
			out = append(out, items[i])
		}
	}
	return out
}

func (s *Server) handleGetSieveExtList(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	domainID, name, ok := parseDeleteSieveGlobalArgs(r)
	if !ok {
		http.Error(w, "domain_id and name required", http.StatusBadRequest)
		return
	}
	if !canReadSieveGlobal(perms, domainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	item, found, err := s.dir.GetSieveExtList(domainID, name)
	if err != nil {
		s.fail(w, "could not load Sieve external list", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "sieve external list not found", http.StatusNotFound)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handlePutSieveExtList(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	var req struct {
		DomainID    int64    `json:"domain_id"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Enabled     *bool    `json:"enabled"`
		Members     []string `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !canWriteSieveGlobal(perms, req.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	saved, err := s.dir.UpsertSieveExtList(req.DomainID, req.Name, req.Description, enabled)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Members != nil {
		count, merr := s.dir.SetSieveExtListMembers(req.DomainID, saved.Name, req.Members)
		if merr != nil {
			http.Error(w, merr.Error(), http.StatusBadRequest)
			return
		}
		saved.MemberCount = count
		saved.Members = req.Members
	}
	writeJSON(w, saved)
}

func (s *Server) handleSetSieveExtListMembers(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	var req struct {
		DomainID int64    `json:"domain_id"`
		Name     string   `json:"name"`
		Members  []string `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !canWriteSieveGlobal(perms, req.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	count, err := s.dir.SetSieveExtListMembers(req.DomainID, req.Name, req.Members)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"domain_id": req.DomainID, "name": strings.ToLower(strings.TrimSpace(req.Name)), "member_count": count})
}

func (s *Server) handleDeleteSieveExtList(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	domainID, name, ok := parseDeleteSieveGlobalArgs(r)
	if !ok {
		http.Error(w, "domain_id and name required", http.StatusBadRequest)
		return
	}
	if !canWriteSieveGlobal(perms, domainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteSieveExtList(domainID, name)
	if err != nil {
		s.fail(w, "could not delete Sieve external list", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "sieve external list not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseExtListMembersText(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		for _, tok := range strings.Split(line, ",") {
			if v := strings.TrimSpace(tok); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

func (s *Server) handleUISaveSieveExtList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domID := int64(max(0, formInt(r, "extlist_domain_id")))
	name := strings.TrimSpace(r.PostFormValue("extlist_name"))
	desc := strings.TrimSpace(r.PostFormValue("extlist_description"))
	enabled := r.PostFormValue("extlist_enabled") != "0"
	saved, err := s.dir.UpsertSieveExtList(domID, name, desc, enabled)
	if err != nil {
		s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, errorNotice("limits.sieveExtListInvalid")))
		return
	}
	members := parseExtListMembersText(r.PostFormValue("extlist_members"))
	if _, merr := s.dir.SetSieveExtListMembers(domID, saved.Name, members); merr != nil {
		s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, s.failNotice("limits.sieveExtListFailed", merr)))
		return
	}
	s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, okNotice("limits.sieveExtListSaved")))
}

func (s *Server) handleUIDeleteSieveExtList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domID, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("extlist_domain_id")), 10, 64)
	if err != nil || domID < 0 {
		domID = 0
	}
	name := strings.TrimSpace(r.PostFormValue("extlist_name"))
	if name == "" {
		s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, errorNotice("limits.sieveExtListInvalid")))
		return
	}
	if _, err := s.dir.DeleteSieveExtList(domID, name); err != nil {
		s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, s.failNotice("limits.sieveExtListFailed", err)))
		return
	}
	s.render(w, r, "sieve-extlist-panel", s.limitsPageData(r, okNotice("limits.sieveExtListDeleted")))
}
