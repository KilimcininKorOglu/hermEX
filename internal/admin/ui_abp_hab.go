package admin

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) registerABPHABUIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/ui/abp-hab", s.handleUIABPHABPage)
	mux.HandleFunc("POST /admin/ui/abp", s.handleUICreateABP)
	mux.HandleFunc("POST /admin/ui/abp/{id}/delete", s.handleUIDeleteABP)
	mux.HandleFunc("POST /admin/ui/abp/domain-defaults", s.handleUISetABPDomainDefault)
	mux.HandleFunc("POST /admin/ui/abp/user-assignments", s.handleUIAssignUserABP)
	mux.HandleFunc("POST /admin/ui/hab/groups", s.handleUICreateHABGroup)
	mux.HandleFunc("POST /admin/ui/hab/groups/{id}/delete", s.handleUIDeleteHABGroup)
	mux.HandleFunc("POST /admin/ui/hab/hierarchy", s.handleUISetUserHierarchy)
}

func (s *Server) handleUIABPHABPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.renderABPHABUI(w, r, cl, "", "")
}

func (s *Server) renderABPHABUI(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string) {
	st, ok := s.abpHABStore()
	if !ok {
		http.Error(w, "abp/hab unavailable", http.StatusNotImplemented)
		return
	}
	abps, err := st.ListAddressBookPolicies("", 0)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	domDefs, err := st.ListDomainDefaultABPs()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	userAssigns, err := st.ListUserABPAssignments(0)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	groups, err := st.ListHABGroups("", 0)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	domains := s.fedWritableDomains(cl.UserID)
	data := map[string]any{
		"Nav": "abpHab", "CSRF": csrfCookieValue(r),
		"CanWrite":    s.isSystemAdmin(cl.UserID) || len(domains) > 0,
		"ABPs":        s.filterVisibleABPs(cl.UserID, abps),
		"DomainDefs":  s.filterDomainDefaults(cl.UserID, domDefs),
		"UserAssigns": s.filterUserAssignments(cl.UserID, st, userAssigns),
		"Groups":      s.filterVisibleHABGroups(cl.UserID, groups),
		"Domains":     domains,
		"Notice":      noticeKey, "Error": errKey,
	}
	s.render(w, r, "abp_hab.html", data)
}

func (s *Server) filterVisibleABPs(userID int64, list []directory.AddressBookPolicy) []directory.AddressBookPolicy {
	out := make([]directory.AddressBookPolicy, 0, len(list))
	for i := range list {
		if s.abpScopeAllowed(userID, list[i].ScopeType, list[i].ScopeID, false) {
			out = append(out, list[i])
		}
	}
	return out
}

func (s *Server) filterVisibleHABGroups(userID int64, list []directory.HABGroup) []directory.HABGroup {
	out := make([]directory.HABGroup, 0, len(list))
	for i := range list {
		if s.abpScopeAllowed(userID, list[i].ScopeType, list[i].ScopeID, false) {
			out = append(out, list[i])
		}
	}
	return out
}

func (s *Server) abpHABUIActionAuth(w http.ResponseWriter, r *http.Request) (claims, ABPHABStore, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, nil, false
	}
	if !validFormOrHeaderCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, nil, false
	}
	st, ok := s.abpHABStore()
	if !ok {
		http.Error(w, "abp/hab unavailable", http.StatusNotImplemented)
		return claims{}, nil, false
	}
	return cl, st, true
}

func (s *Server) handleUICreateABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	in := parseABPForm(r)
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := st.CreateAddressBookPolicy(in); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.abpCreated", "")
}

func (s *Server) handleUIDeleteABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	id := parseQueryInt64(r.PathValue("id"))
	pol, found, err := st.GetAddressBookPolicy(id)
	if err != nil || !found || !s.abpScopeAllowed(cl.UserID, pol.ScopeType, pol.ScopeID, true) {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	if _, err := st.DeleteAddressBookPolicy(id); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.deleted", "")
}

func (s *Server) handleUISetABPDomainDefault(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	domID := parseQueryInt64(r.FormValue("domain_id"))
	abpID := parseQueryInt64(r.FormValue("abp_id"))
	if !s.abpScopeAllowed(cl.UserID, directory.RuleScopeDomain, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.SetDomainDefaultABP(domID, abpID); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.assigned", "")
}

func (s *Server) handleUIAssignUserABP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	abpID := parseQueryInt64(r.FormValue("abp_id"))
	pol, found, err := st.GetAddressBookPolicy(abpID)
	if err != nil || !found || !s.abpScopeAllowed(cl.UserID, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := st.AssignUserABP(r.FormValue("username"), abpID); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.assigned", "")
}

func (s *Server) handleUICreateHABGroup(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	in := parseHABGroupForm(r)
	if !s.abpScopeAllowed(cl.UserID, in.ScopeType, in.ScopeID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := st.CreateHABGroup(in); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.habCreated", "")
}

func (s *Server) handleUIDeleteHABGroup(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	id := parseQueryInt64(r.PathValue("id"))
	grp, found, err := st.GetHABGroup(id)
	if err != nil || !found || !s.abpScopeAllowed(cl.UserID, grp.ScopeType, grp.ScopeID, true) {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	if _, err := st.DeleteHABGroup(id); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.deleted", "")
}

func (s *Server) handleUISetUserHierarchy(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.abpHABUIActionAuth(w, r)
	if !ok {
		return
	}
	user := r.FormValue("username")
	if !s.canManageUserHierarchy(cl.UserID, user) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sen, err := strconv.Atoi(strings.TrimSpace(r.FormValue("seniority_index")))
	if err != nil {
		sen = 0
	}
	if err := st.SetUserHierarchy(user, r.FormValue("manager_email"), sen); err != nil {
		s.renderABPHABUI(w, r, cl, "", "abpHabUi.actionFailed")
		return
	}
	s.renderABPHABUI(w, r, cl, "abpHabUi.hierarchySaved", "")
}

func parseABPForm(r *http.Request) directory.AddressBookPolicyInput {
	return directory.AddressBookPolicyInput{
		Name:                  r.FormValue("name"),
		ScopeType:             r.FormValue("scope_type"),
		ScopeID:               parseQueryInt64(r.FormValue("scope_id")),
		Enabled:               r.FormValue("enabled") == "1",
		GALDomains:            splitCommaList(r.FormValue("gal_domains")),
		GALDepartments:        splitCommaList(r.FormValue("gal_departments")),
		GALOffices:            splitCommaList(r.FormValue("gal_offices")),
		GALCompanies:          splitCommaList(r.FormValue("gal_companies")),
		GALFilterExpr:         r.FormValue("gal_filter_expr"),
		RoomDomains:           splitCommaList(r.FormValue("room_domains")),
		RoomDepartments:       splitCommaList(r.FormValue("room_departments")),
		RoomOffices:           splitCommaList(r.FormValue("room_offices")),
		RoomFilterExpr:        r.FormValue("room_filter_expr"),
		BlockCrossABPFreeBusy: r.FormValue("block_cross_abp_freebusy") == "1",
		Note:                  r.FormValue("note"),
	}
}

func parseHABGroupForm(r *http.Request) directory.HABGroupInput {
	var parent *int64
	if pid := parseQueryInt64(r.FormValue("parent_id")); pid > 0 {
		parent = &pid
	}
	sen, err := strconv.Atoi(strings.TrimSpace(r.FormValue("seniority_index")))
	if err != nil {
		sen = 0
	}
	return directory.HABGroupInput{
		ScopeType:      r.FormValue("scope_type"),
		ScopeID:        parseQueryInt64(r.FormValue("scope_id")),
		ParentID:       parent,
		Name:           r.FormValue("name"),
		Email:          r.FormValue("email"),
		Description:    r.FormValue("description"),
		SeniorityIndex: sen,
		AutoDepartment: r.FormValue("auto_department"),
		Enabled:        r.FormValue("enabled") == "1",
	}
}
