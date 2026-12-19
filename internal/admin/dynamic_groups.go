package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
)

// DynamicGroupStore is the optional directory capability backing query-based
// dynamic distribution groups and live membership browsing.
type DynamicGroupStore interface {
	CreateDynamicMList(listname string, listPriv int, filter directory.DynamicGroupFilter) (int64, error)
	SetDynamicMListFilter(listname string, filter directory.DynamicGroupFilter) (bool, error)
	GetDynamicMListFilter(listname string) (directory.DynamicGroupFilter, bool, error)
	PreviewDynamicMListFilter(domain string, filter directory.DynamicGroupFilter) ([]string, error)
	BrowseMListMembers(listAddr string) ([]string, bool, error)
}

func (s *Server) dynamicGroupStore() (DynamicGroupStore, bool) {
	st, ok := s.dir.(DynamicGroupStore)
	return st, ok
}

func (s *Server) registerDynamicGroupRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/mlists", s.protect(http.HandlerFunc(s.handleListMListsREST)))
	mux.Handle("POST /admin/mlists/dynamic", s.protect(http.HandlerFunc(s.handleCreateDynamicMListREST)))
	mux.Handle("POST /admin/mlists/dynamic/preview", s.protect(http.HandlerFunc(s.handlePreviewDynamicMListREST)))
	mux.Handle("GET /admin/mlists/{addr}/filter", s.protect(http.HandlerFunc(s.handleGetDynamicMListFilterREST)))
	mux.Handle("PUT /admin/mlists/{addr}/filter", s.protect(http.HandlerFunc(s.handleSetDynamicMListFilterREST)))
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/filter", s.handleUIMListFilter)
	mux.HandleFunc("POST /admin/ui/mlists/{addr}/preview", s.handleUIMListPreview)
}

func (s *Server) mlistDomainAllowed(userID int64, domain string, write bool) (int64, bool, error) {
	domID, orgID, found, err := s.dir.DomainScope(domain)
	if err != nil || !found || orgID < 0 {
		return 0, false, err
	}
	perms := s.adminPerms(userID)
	if write {
		return domID, domainWriteAllowed(perms, domID), nil
	}
	return domID, domainReadAllowed(perms, domID), nil
}

func (s *Server) handleListMListsREST(w http.ResponseWriter, r *http.Request) {
	lists, err := s.dir.ListMLists()
	if err != nil {
		s.fail(w, "could not list mailing lists", err, http.StatusInternalServerError)
		return
	}
	uid := claimsOf(r).UserID
	out := make([]directory.MListInfo, 0, len(lists))
	for i := range lists {
		domID, ok, dErr := s.mlistDomainAllowed(uid, directory.AddressDomain(lists[i].Listname), false)
		if dErr == nil && ok && domID > 0 {
			out = append(out, lists[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleCreateDynamicMListREST(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		http.Error(w, "dynamic groups unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Listname  string                       `json:"listname"`
		Privilege int                          `json:"privilege"`
		Filter    directory.DynamicGroupFilter `json:"filter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	listname := strings.ToLower(strings.TrimSpace(req.Listname))
	domID, allowed, dErr := s.mlistDomainAllowed(claimsOf(r).UserID, directory.AddressDomain(listname), true)
	if dErr != nil {
		s.fail(w, "could not resolve domain", dErr, http.StatusInternalServerError)
		return
	}
	if domID == 0 {
		http.Error(w, "domain not found", http.StatusBadRequest)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, err := ds.CreateDynamicMList(listname, req.Privilege, req.Filter)
	if err != nil {
		s.fail(w, "could not create dynamic group", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mlist", Action: "mlist.dynamic.create", TargetType: "mlist", Target: listname, DomainID: domID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"list_id": id, "privilege": req.Privilege}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id, "listname": listname, "type": directory.MListTypeDynamic})
}

func (s *Server) handlePreviewDynamicMListREST(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		http.Error(w, "dynamic groups unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Domain string                       `json:"domain"`
		Filter directory.DynamicGroupFilter `json:"filter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	domID, allowed, dErr := s.mlistDomainAllowed(claimsOf(r).UserID, dom, false)
	if dErr != nil {
		s.fail(w, "could not resolve domain", dErr, http.StatusInternalServerError)
		return
	}
	if domID == 0 {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	members, err := ds.PreviewDynamicMListFilter(dom, req.Filter)
	if err != nil {
		s.fail(w, "could not evaluate dynamic group filter", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"domain": dom, "count": len(members), "members": nonNilStrings(members)})
}

func (s *Server) handleGetDynamicMListFilterREST(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		http.Error(w, "dynamic groups unavailable", http.StatusNotImplemented)
		return
	}
	addr := strings.ToLower(strings.TrimSpace(r.PathValue("addr")))
	domID, allowed, dErr := s.mlistDomainAllowed(claimsOf(r).UserID, directory.AddressDomain(addr), false)
	if dErr != nil {
		s.fail(w, "could not resolve domain", dErr, http.StatusInternalServerError)
		return
	}
	if domID == 0 {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	filter, found, err := ds.GetDynamicMListFilter(addr)
	if errors.Is(err, directory.ErrMListNotDynamic) {
		http.Error(w, "list is not a dynamic group", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not read dynamic group filter", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	members, memFound, memErr := ds.BrowseMListMembers(addr)
	if memErr != nil {
		s.fail(w, "could not evaluate dynamic group members", memErr, http.StatusInternalServerError)
		return
	}
	if !memFound {
		members = nil
	}
	writeJSON(w, map[string]any{"listname": addr, "filter": filter, "count": len(members), "members": nonNilStrings(members)})
}

func (s *Server) handleSetDynamicMListFilterREST(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		http.Error(w, "dynamic groups unavailable", http.StatusNotImplemented)
		return
	}
	addr := strings.ToLower(strings.TrimSpace(r.PathValue("addr")))
	domID, allowed, dErr := s.mlistDomainAllowed(claimsOf(r).UserID, directory.AddressDomain(addr), true)
	if dErr != nil {
		s.fail(w, "could not resolve domain", dErr, http.StatusInternalServerError)
		return
	}
	if domID == 0 {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var filter directory.DynamicGroupFilter
	if err := json.NewDecoder(r.Body).Decode(&filter); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	found, err := ds.SetDynamicMListFilter(addr, filter)
	if errors.Is(err, directory.ErrLDAPMastered) {
		http.Error(w, "list is mastered by LDAP sync", http.StatusConflict)
		return
	}
	if errors.Is(err, directory.ErrMListNotDynamic) {
		http.Error(w, "list is not a dynamic group", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not save dynamic group filter", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mlist", Action: "mlist.dynamic.update", TargetType: "mlist", Target: addr, DomainID: domID,
	})
	w.WriteHeader(http.StatusNoContent)
}

func parseDynamicFilterFromForm(r *http.Request) directory.DynamicGroupFilter {
	f := directory.DynamicGroupFilter{
		MatchMode:        r.PostFormValue("match_mode"),
		Expression:       r.PostFormValue("expression"),
		IncludeShared:    formChecked(r, "include_shared"),
		IncludeRooms:     formChecked(r, "include_rooms"),
		ExcludeAddresses: strings.Fields(strings.ReplaceAll(r.PostFormValue("exclude_addresses"), ",", " ")),
	}
	fields := r.Form["rule_field"]
	ops := r.Form["rule_op"]
	vals := r.Form["rule_value"]
	for i := range fields {
		if i >= len(ops) || i >= len(vals) {
			break
		}
		val := strings.TrimSpace(vals[i])
		if val == "" {
			continue
		}
		f.Rules = append(f.Rules, directory.DynamicFilterRule{
			Field:    fields[i],
			Operator: ops[i],
			Value:    val,
		})
	}
	return directory.NormalizeDynamicGroupFilter(f)
}

func (s *Server) handleUIMListFilter(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	ds, ok := s.dynamicGroupStore()
	if !ok {
		s.render(w, r, "user-status", map[string]any{"Error": "mlistDetail.dynamicUnavailable"})
		return
	}
	filter := parseDynamicFilterFromForm(r)
	found, err := ds.SetDynamicMListFilter(r.PathValue("addr"), filter)
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatFilter"))
}

func (s *Server) handleUIMListPreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	ds, ok := s.dynamicGroupStore()
	if !ok {
		s.render(w, r, "mlist-preview", map[string]any{"Error": "mlistDetail.dynamicUnavailable"})
		return
	}
	addr := r.PathValue("addr")
	filter := parseDynamicFilterFromForm(r)
	members, err := ds.PreviewDynamicMListFilter(directory.AddressDomain(addr), filter)
	if err != nil {
		s.render(w, r, "mlist-preview", map[string]any{"Error": s.notice("mlistDetail.previewFailed", err)})
		return
	}
	s.render(w, r, "mlist-preview", map[string]any{"Members": members, "Count": len(members)})
}
