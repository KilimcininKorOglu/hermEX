package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

// hasOrgScope reports whether a user may write to an organization, resolved
// through the single permission path: a full system admin (SystemAdmin), an org
// admin over all orgs (OrgAdmin "*"), or an org admin scoped to this org. A
// read-only administrator is not granted write scope here, reads admit RO in
// orgScope instead.
func (s *Server) hasOrgScope(userID, orgID int64) bool {
	perms := s.adminPerms(userID)
	return hasPerm(perms, directory.PermSystemAdmin, "") ||
		hasPerm(perms, directory.PermOrgAdmin, "*") ||
		hasPerm(perms, directory.PermOrgAdmin, strconv.FormatInt(orgID, 10))
}

// orgIDParam parses the {orgID} path value, writing a 400 when it is not a
// number. The org-management routes are system-admin only (their requireSystem
// wrapper authorizes), so this only validates the format.
func orgIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("orgID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid organization id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

// orgInput is the JSON body for creating or updating an organization.
type orgInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// handleListOrgs returns every organization with its domain count.
func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	orgs, err := s.dir.ListOrgs()
	if err != nil {
		s.fail(w, "could not list organizations", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, orgs)
}

// handleCreateOrg creates an organization from the JSON body.
func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	var in orgInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateOrg(in.Name, in.Description)
	if err != nil {
		s.fail(w, "could not create organization", err, http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

// handleGetOrg returns one organization, 404 for an unknown id.
func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	org, found, err := s.dir.GetOrg(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	writeJSON(w, org)
}

// handleUpdateOrg replaces an organization's name and description.
func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	var in orgInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	found, err := s.dir.UpdateOrg(id, in.Name, in.Description)
	if err != nil {
		s.fail(w, "could not update organization", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteOrg deletes an organization; its domains become organizationless
// and its org-scoped configuration is removed. Deleting the reserved id 0 is
// refused by the directory and surfaces as a 400.
func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	found, err := s.dir.DeleteOrg(id)
	if errors.Is(err, directory.ErrLitigationHoldActive) {
		http.Error(w, "litigation hold is active", http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "could not delete organization", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAssignOrgDomain attaches the domain named in the path to the organization
// named in the path.
func (s *Server) handleAssignOrgDomain(w http.ResponseWriter, r *http.Request) {
	orgID, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	found, err := s.dir.AssignDomainToOrg(domID, orgID)
	if err != nil {
		s.fail(w, "could not assign the domain to the organization", err, orgQuotaHTTPStatus(err, http.StatusBadRequest))
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleUnassignOrgDomain detaches the domain named in the path from its
// organization (org_id 0).
func (s *Server) handleUnassignOrgDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := orgIDParam(w, r); !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	found, err := s.dir.AssignDomainToOrg(domID, 0)
	if err != nil {
		s.fail(w, "could not detach the domain from its organization", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Web UI (server-rendered HTML + htmx) ---

// handleUIOrgs renders the organizations management page (system administrators
// only).
func (s *Server) handleUIOrgs(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	orgs, err := s.dir.ListOrgs()
	s.render(w, r, "orgs.html", map[string]any{
		"Nav": "orgs", "CSRF": csrfCookieValue(r),
		"Orgs": orgs, "OrgsError": s.listFailure("what.orgs", err),
	})

}

// handleUICreateOrg creates an organization from the management form and returns
// the refreshed panel for htmx to swap in.
func (s *Server) handleUICreateOrg(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	var errMsg string
	if name := strings.TrimSpace(r.PostFormValue("name")); name == "" {
		errMsg = "orgs.nameRequired"
	} else if _, err := s.dir.CreateOrg(name, r.PostFormValue("description")); err != nil {
		errMsg = s.notice("orgs.createFailed", err)
	}
	orgs, err := s.dir.ListOrgs()
	s.render(w, r, "orgs-panel", map[string]any{
		"Orgs": orgs, "OrgsError": s.listFailure("what.orgs", err),
		"Error": errMsg,
	})

}

// orgDomainsData gathers an org's attached domains and the unassigned domains
// that can be added to it, for the domains panel on the detail page. A failed read
// of the domains is reported in the table, which must not read as an organization
// with no domains.
func (s *Server) orgDomainsData(orgID int64, csrf, errMsg string) map[string]any {
	domains, err := s.dir.ListDomains()
	var attached, available []directory.DomainInfo
	for _, dm := range domains {
		switch dm.OrgID {
		case orgID:
			attached = append(attached, dm)
		case 0:
			available = append(available, dm)
		}
	}
	data := map[string]any{
		"OrgID": orgID, "CSRF": csrf,
		"Attached": attached, "Available": available, "Error": errMsg,
	}
	if err != nil {
		data["DomainsError"] = s.notice("orgDetail.domainsUnread", err)
	}
	return data
}

// handleUIOrgDetail renders one organization's management page: edit its name and
// description, attach or detach its domains, and delete it.
func (s *Server) handleUIOrgDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	org, found, err := s.dir.GetOrg(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	data := s.orgDomainsData(id, csrfCookieValue(r), "")
	failed := readFailures{}
	s.addOrgEgress(data, failed, id)
	s.addOrgBranding(data, failed, id)
	s.addOrgQuotas(data, failed, id)
	data["ReadFailed"] = failed
	data["Nav"] = "orgs"
	data["Org"] = org
	s.render(w, r, "org_detail.html", data)
}

// handleUIUpdateOrg saves an org's name and description from the detail form and
// returns the refreshed status panel.
func (s *Server) handleUIUpdateOrg(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	data := map[string]any{}
	found, err := s.dir.UpdateOrg(id, r.PostFormValue("name"), r.PostFormValue("description"))
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveFailed", err)
	case !found:
		data["Error"] = "orgDetail.noSuchOrg"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// handleUIDeleteOrg deletes an org and redirects htmx back to the organizations
// page.
func (s *Server) handleUIDeleteOrg(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteOrg(id); errors.Is(err, directory.ErrLitigationHoldActive) {
		s.fail(w, "litigation hold is active", err, http.StatusConflict)
		return
	} else if err != nil {
		s.fail(w, "could not delete organization", err, http.StatusBadRequest)
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/orgs")
	w.WriteHeader(http.StatusOK)
}

// handleUIOrgAttachDomain attaches the form-selected domain to the org and
// returns the refreshed domains panel.
func (s *Server) handleUIOrgAttachDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	var errMsg string
	if domID, err := strconv.ParseInt(r.PostFormValue("domainID"), 10, 64); err != nil {
		errMsg = "orgDetail.selectDomain"
	} else if _, err := s.dir.AssignDomainToOrg(domID, id); err != nil {
		errMsg = s.notice("orgDetail.attachFailed", err)
	}
	s.render(w, r, "org-domains-panel", s.orgDomainsData(id, csrfCookieValue(r), errMsg))
}

// handleUIOrgDetachDomain detaches the path domain from the org (org_id 0) and
// returns the refreshed domains panel.
func (s *Server) handleUIOrgDetachDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	var errMsg string
	if domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64); err != nil {
		errMsg = "orgDetail.invalidDomain"
	} else if _, err := s.dir.AssignDomainToOrg(domID, 0); err != nil {
		errMsg = s.notice("orgDetail.detachFailed", err)
	}
	s.render(w, r, "org-domains-panel", s.orgDomainsData(id, csrfCookieValue(r), errMsg))
}

func orgQuotaHTTPStatus(err error, fallback int) int {
	if errors.Is(err, directory.ErrOrgDailySendLimit) {
		return http.StatusTooManyRequests
	}
	if errors.Is(err, directory.ErrOrgQuotaExceeded) || errors.Is(err, directory.ErrOrgStorageExceeded) {
		return http.StatusForbidden
	}
	return fallback
}

func (s *Server) handleGetOrgQuotas(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	st, found, err := s.dir.GetOrgQuotaStatus(id, time.Now().UTC())
	if err != nil {
		s.fail(w, "could not read organization quotas", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetOrgQuotas(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	cur, found, err := s.dir.GetOrgQuotas(id)
	if err != nil {
		s.fail(w, "could not read organization quotas", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	next, err := mergeOrgQuotaInput(r, cur)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	saved, err := s.dir.SetOrgQuotas(id, next)
	if err != nil {
		s.fail(w, "could not save organization quotas", err, http.StatusBadRequest)
		return
	}
	if !saved {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	st, _, err := s.dir.GetOrgQuotaStatus(id, time.Now().UTC())
	if err != nil {
		s.fail(w, "could not read organization quotas", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func mergeOrgQuotaInput(r *http.Request, cur directory.OrgQuotas) (directory.OrgQuotas, error) {
	var in struct {
		MaxUsers           *int64 `json:"max_users"`
		MaxDomains         *int64 `json:"max_domains"`
		MaxSharedMailboxes *int64 `json:"max_shared_mailboxes"`
		MaxMLists          *int64 `json:"max_mlists"`
		MaxStorageMB       *int64 `json:"max_storage_mb"`
		MaxDailySends      *int64 `json:"max_daily_sends"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return directory.OrgQuotas{}, err
	}
	setIf(&cur.MaxUsers, in.MaxUsers)
	setIf(&cur.MaxDomains, in.MaxDomains)
	setIf(&cur.MaxSharedMailboxes, in.MaxSharedMailboxes)
	setIf(&cur.MaxMLists, in.MaxMLists)
	setIf(&cur.MaxStorageMB, in.MaxStorageMB)
	setIf(&cur.MaxDailySends, in.MaxDailySends)
	return cur, nil
}

func (s *Server) addOrgQuotas(data map[string]any, failed readFailures, orgID int64) {
	st, found, err := s.dir.GetOrgQuotaStatus(orgID, time.Now().UTC())
	if !s.noteRead(failed, "orgQuotas", "orgDetail.quotasUnread", err) || !found {
		return
	}
	data["OrgQuotas"] = st.Quotas
	data["OrgUsage"] = st.Usage
	data["OrgAllocatedMB"] = st.Usage.AllocatedStorageKB / 1024
	data["OrgSnapshotMB"] = st.Usage.SnapshotUsedBytes / (1024 * 1024)
}

func (s *Server) handleUIOrgQuotas(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	q, valid := parseOrgQuotasForm(r)
	notice := s.saveUIOrgQuotas(id, q, valid)
	data := map[string]any{"Org": directory.OrgInfo{ID: id}, "CSRF": csrfCookieValue(r), "QuotasNotice": notice}
	failed := readFailures{}
	s.addOrgQuotas(data, failed, id)
	data["ReadFailed"] = failed
	s.render(w, r, "org-quotas-panel", data)
}

func (s *Server) saveUIOrgQuotas(orgID int64, q directory.OrgQuotas, valid bool) panelNotice {
	if !valid {
		return errorNotice("orgDetail.quotasInvalid")
	}
	found, err := s.dir.SetOrgQuotas(orgID, q)
	if err != nil {
		return s.failNotice("orgDetail.quotasSaveFailed", err)
	}
	if !found {
		return errorNotice("orgDetail.noSuchOrg")
	}
	return okNotice("orgDetail.quotasSaved")
}

func parseOrgQuotasForm(r *http.Request) (directory.OrgQuotas, bool) {
	valid := true
	parse := func(name string) int64 {
		raw := strings.TrimSpace(r.PostFormValue(name))
		if raw == "" {
			return 0
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			valid = false
			return 0
		}
		return n
	}
	q := directory.OrgQuotas{
		MaxUsers:           parse("max_users"),
		MaxDomains:         parse("max_domains"),
		MaxSharedMailboxes: parse("max_shared_mailboxes"),
		MaxMLists:          parse("max_mlists"),
		MaxStorageMB:       parse("max_storage_mb"),
		MaxDailySends:      parse("max_daily_sends"),
	}
	return q, valid
}
