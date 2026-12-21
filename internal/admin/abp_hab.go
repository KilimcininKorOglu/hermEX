package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// ABPHABStore is the optional directory surface for Address Book Policies and
// Hierarchical Address Book management.
type ABPHABStore interface {
	CreateAddressBookPolicy(directory.AddressBookPolicyInput) (int64, error)
	UpdateAddressBookPolicy(int64, directory.AddressBookPolicyInput) (bool, error)
	DeleteAddressBookPolicy(int64) (bool, error)
	GetAddressBookPolicy(int64) (directory.AddressBookPolicy, bool, error)
	ListAddressBookPolicies(scopeType string, scopeID int64) ([]directory.AddressBookPolicy, error)
	SetDomainDefaultABP(domainID, abpID int64) error
	ClearDomainDefaultABP(domainID int64) error
	ListDomainDefaultABPs() ([]directory.ABPDomainDefault, error)
	AssignUserABP(username string, abpID int64) error
	ClearUserABP(username string) error
	ListUserABPAssignments(abpID int64) ([]directory.ABPUserAssignment, error)
	PreviewABP(id int64) (directory.ABPPreviewResult, error)
	CreateHABGroup(directory.HABGroupInput) (int64, error)
	UpdateHABGroup(int64, directory.HABGroupInput) (bool, error)
	DeleteHABGroup(int64) (bool, error)
	GetHABGroup(int64) (directory.HABGroup, bool, error)
	ListHABGroups(scopeType string, scopeID int64) ([]directory.HABGroup, error)
	SetHABGroupMembers(groupID int64, members []directory.HABMemberInput) error
	ListHABGroupMembers(groupID int64) ([]directory.HABMemberInput, error)
	SetUserHierarchy(username, managerEmail string, seniority int) error
	GetUserHierarchy(username string) (directory.UserHierarchy, bool, error)
	BuildHABTree(caller string) (directory.HABDirectory, error)
}

func (s *Server) abpHABStore() (ABPHABStore, bool) {
	st, ok := s.dir.(ABPHABStore)
	return st, ok
}

func (s *Server) registerABPHABRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/abp", s.protect(http.HandlerFunc(s.handleListABPs)))
	mux.Handle("POST /admin/abp", s.protect(http.HandlerFunc(s.handleCreateABP)))
	mux.Handle("GET /admin/abp/{id}", s.protect(http.HandlerFunc(s.handleGetABP)))
	mux.Handle("PUT /admin/abp/{id}", s.protect(http.HandlerFunc(s.handleUpdateABP)))
	mux.Handle("DELETE /admin/abp/{id}", s.protect(http.HandlerFunc(s.handleDeleteABP)))
	mux.Handle("GET /admin/abp/{id}/preview", s.protect(http.HandlerFunc(s.handlePreviewABP)))
	mux.Handle("POST /admin/abp/domain-defaults", s.protect(http.HandlerFunc(s.handleSetABPDomainDefault)))
	mux.Handle("DELETE /admin/abp/domain-defaults/{domain_id}", s.protect(http.HandlerFunc(s.handleClearABPDomainDefault)))
	mux.Handle("POST /admin/abp/user-assignments", s.protect(http.HandlerFunc(s.handleAssignUserABP)))
	mux.Handle("DELETE /admin/abp/user-assignments", s.protect(http.HandlerFunc(s.handleClearUserABP)))
	mux.Handle("GET /admin/abp/assignments", s.protect(http.HandlerFunc(s.handleListABPAssignments)))

	mux.Handle("GET /admin/hab/groups", s.protect(http.HandlerFunc(s.handleListHABGroups)))
	mux.Handle("POST /admin/hab/groups", s.protect(http.HandlerFunc(s.handleCreateHABGroup)))
	mux.Handle("PUT /admin/hab/groups/{id}", s.protect(http.HandlerFunc(s.handleUpdateHABGroup)))
	mux.Handle("DELETE /admin/hab/groups/{id}", s.protect(http.HandlerFunc(s.handleDeleteHABGroup)))
	mux.Handle("PUT /admin/hab/groups/{id}/members", s.protect(http.HandlerFunc(s.handleSetHABGroupMembers)))
	mux.Handle("PUT /admin/hab/hierarchy", s.protect(http.HandlerFunc(s.handleSetUserHierarchy)))
	mux.Handle("GET /admin/hab/tree", s.protect(http.HandlerFunc(s.handleGetHABTree)))

	s.registerABPHABUIRoutes(mux)
}

func (s *Server) abpScopeAllowed(userID int64, scopeType string, scopeID int64, write bool) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false
	}
	if write {
		return sc.canWriteScope(scopeType, scopeID)
	}
	return sc.canReadScope(scopeType, scopeID)
}

func (s *Server) requireABPHAB(w http.ResponseWriter, r *http.Request) (claims, ABPHABStore, bool) {
	cl := claimsOf(r)
	if cl.UserID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return claims{}, nil, false
	}
	st, ok := s.abpHABStore()
	if !ok {
		http.Error(w, "abp/hab unavailable", http.StatusNotImplemented)
		return claims{}, nil, false
	}
	return cl, st, true
}

func (s *Server) handleListABPs(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	list, err := st.ListAddressBookPolicies(r.URL.Query().Get("scope_type"), parseQueryInt64(r.URL.Query().Get("scope_id")))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.AddressBookPolicy, 0, len(list))
	for i := range list {
		if s.abpScopeAllowed(cl.UserID, list[i].ScopeType, list[i].ScopeID, false) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleGetABP(w http.ResponseWriter, r *http.Request) {
	_, pol, _, ok := s.loadABPForReq(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, pol)
}

func (s *Server) handleCreateABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	var in directory.AddressBookPolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateAddressBookPolicy(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, err := st.CreateAddressBookPolicy(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, found, err := st.GetAddressBookPolicy(id)
	if err != nil || !found {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{Category: "directory", Action: "abp.create", TargetType: "abp", Target: saved.Name})
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateABP(w http.ResponseWriter, r *http.Request) {
	cl, cur, st, ok := s.loadABPForReq(w, r, true)
	if !ok {
		return
	}
	var in directory.AddressBookPolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateAddressBookPolicy(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := st.UpdateAddressBookPolicy(cur.ID, in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, found, err := st.GetAddressBookPolicy(cur.ID)
	if err != nil || !found {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{Category: "directory", Action: "abp.update", TargetType: "abp", Target: updated.Name})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteABP(w http.ResponseWriter, r *http.Request) {
	_, cur, st, ok := s.loadABPForReq(w, r, true)
	if !ok {
		return
	}
	deleted, err := st.DeleteAddressBookPolicy(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{Category: "directory", Action: "abp.delete", TargetType: "abp", Target: cur.Name})
	writeJSON(w, map[string]any{"deleted": deleted, "id": cur.ID})
}

func (s *Server) handlePreviewABP(w http.ResponseWriter, r *http.Request) {
	_, cur, st, ok := s.loadABPForReq(w, r, false)
	if !ok {
		return
	}
	prev, err := st.PreviewABP(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, prev)
}

func (s *Server) handleSetABPDomainDefault(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	var body struct {
		DomainID int64 `json:"domain_id"`
		ABPID    int64 `json:"abp_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, directory.RuleScopeDomain, body.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, found, err := st.GetAddressBookPolicy(body.ABPID)
	if err != nil || !found || !s.abpScopeAllowed(cl.UserID, pol.ScopeType, pol.ScopeID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.SetDomainDefaultABP(body.DomainID, body.ABPID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"domain_id": body.DomainID, "abp_id": body.ABPID})
}

func (s *Server) handleClearABPDomainDefault(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domain_id"), 10, 64)
	if err != nil || domID <= 0 {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, directory.RuleScopeDomain, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.ClearDomainDefaultABP(domID); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"cleared": true, "domain_id": domID})
}

func (s *Server) handleAssignUserABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	var body struct {
		Username string `json:"username"`
		ABPID    int64  `json:"abp_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	pol, found, err := st.GetAddressBookPolicy(body.ABPID)
	if err != nil || !found || !s.abpScopeAllowed(cl.UserID, pol.ScopeType, pol.ScopeID, true) || !s.canManageUserHierarchy(cl.UserID, body.Username) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.AssignUserABP(body.Username, body.ABPID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"username": strings.ToLower(strings.TrimSpace(body.Username)), "abp_id": body.ABPID})
}

func (s *Server) handleClearUserABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	user := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("username")))
	if user == "" {
		http.Error(w, "username is required", http.StatusBadRequest)
		return
	}
	if !s.canManageUserHierarchy(cl.UserID, user) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.ClearUserABP(user); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"cleared": true, "username": user})
}

func (s *Server) handleListABPAssignments(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	doms, err := st.ListDomainDefaultABPs()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	users, err := st.ListUserABPAssignments(parseQueryInt64(r.URL.Query().Get("abp_id")))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		doms = s.filterDomainDefaults(cl.UserID, doms)
		users = s.filterUserAssignments(cl.UserID, st, users)
	}
	writeJSON(w, map[string]any{"domain_defaults": doms, "user_assignments": users})
}

func (s *Server) filterDomainDefaults(userID int64, in []directory.ABPDomainDefault) []directory.ABPDomainDefault {
	out := make([]directory.ABPDomainDefault, 0, len(in))
	for _, item := range in {
		if s.abpScopeAllowed(userID, directory.RuleScopeDomain, item.DomainID, false) {
			out = append(out, item)
		}
	}
	return out
}

func (s *Server) filterUserAssignments(userID int64, st ABPHABStore, in []directory.ABPUserAssignment) []directory.ABPUserAssignment {
	out := make([]directory.ABPUserAssignment, 0, len(in))
	for _, item := range in {
		pol, found, err := st.GetAddressBookPolicy(item.ABPID)
		if err == nil && found && s.abpScopeAllowed(userID, pol.ScopeType, pol.ScopeID, false) {
			out = append(out, item)
		}
	}
	return out
}

func (s *Server) handleListHABGroups(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	list, err := st.ListHABGroups(r.URL.Query().Get("scope_type"), parseQueryInt64(r.URL.Query().Get("scope_id")))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.HABGroup, 0, len(list))
	for i := range list {
		if s.abpScopeAllowed(cl.UserID, list[i].ScopeType, list[i].ScopeID, false) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleCreateHABGroup(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	var in directory.HABGroupInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, err := st.CreateHABGroup(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, found, err := st.GetHABGroup(id)
	if err != nil || !found {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{Category: "directory", Action: "hab.group.create", TargetType: "hab_group", Target: saved.Name})
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateHABGroup(w http.ResponseWriter, r *http.Request) {
	cl, cur, st, ok := s.loadHABGroupForReq(w, r, true)
	if !ok {
		return
	}
	var in directory.HABGroupInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := st.UpdateHABGroup(cur.ID, in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, found, err := st.GetHABGroup(cur.ID)
	if err != nil || !found {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, saved)
}

func (s *Server) handleDeleteHABGroup(w http.ResponseWriter, r *http.Request) {
	_, cur, st, ok := s.loadHABGroupForReq(w, r, true)
	if !ok {
		return
	}
	deleted, err := st.DeleteHABGroup(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"deleted": deleted, "id": cur.ID})
}

func (s *Server) handleSetHABGroupMembers(w http.ResponseWriter, r *http.Request) {
	_, cur, st, ok := s.loadHABGroupForReq(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Members []directory.HABMemberInput `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := st.SetHABGroupMembers(cur.ID, body.Members); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := st.ListHABGroupMembers(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, saved)
}

func (s *Server) handleSetUserHierarchy(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	var body struct {
		Username       string `json:"username"`
		ManagerEmail   string `json:"manager_email"`
		SeniorityIndex int    `json:"seniority_index"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.canManageUserHierarchy(cl.UserID, body.Username) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.SetUserHierarchy(body.Username, body.ManagerEmail, body.SeniorityIndex); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, _, err := st.GetUserHierarchy(body.Username)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, saved)
}

func (s *Server) handleGetHABTree(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return
	}
	caller := strings.TrimSpace(r.URL.Query().Get("caller"))
	if caller == "" {
		caller = cl.Login
	}
	if !s.isSystemAdmin(cl.UserID) && !strings.EqualFold(caller, cl.Login) && !s.canManageUserHierarchy(cl.UserID, caller) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	tree, err := st.BuildHABTree(caller)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, tree)
}

func (s *Server) canManageUserHierarchy(adminUserID int64, username string) bool {
	if s.isSystemAdmin(adminUserID) {
		return true
	}
	u, found, err := s.dir.GetUser(strings.ToLower(strings.TrimSpace(username)))
	if err != nil || !found {
		return false
	}
	return domainWriteAllowed(s.adminPerms(adminUserID), u.DomainID)
}

func (s *Server) loadABPForReq(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.AddressBookPolicy, ABPHABStore, bool) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return claims{}, directory.AddressBookPolicy{}, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return claims{}, directory.AddressBookPolicy{}, nil, false
	}
	pol, found, err := st.GetAddressBookPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, directory.AddressBookPolicy{}, nil, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return claims{}, directory.AddressBookPolicy{}, nil, false
	}
	if !s.abpScopeAllowed(cl.UserID, pol.ScopeType, pol.ScopeID, write) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return claims{}, directory.AddressBookPolicy{}, nil, false
	}
	return cl, pol, st, true
}

func (s *Server) loadHABGroupForReq(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.HABGroup, ABPHABStore, bool) {
	cl, st, ok := s.requireABPHAB(w, r)
	if !ok {
		return claims{}, directory.HABGroup{}, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return claims{}, directory.HABGroup{}, nil, false
	}
	grp, found, err := st.GetHABGroup(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, directory.HABGroup{}, nil, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return claims{}, directory.HABGroup{}, nil, false
	}
	if !s.abpScopeAllowed(cl.UserID, grp.ScopeType, grp.ScopeID, write) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return claims{}, directory.HABGroup{}, nil, false
	}
	return cl, grp, st, true
}

func parseQueryInt64(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}
