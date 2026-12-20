package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
)

// mlistView is a distribution list rendered for the admin UI: the raw type and
// privilege ints carried alongside their human labels.
type mlistView struct {
	Listname          string
	ListType          int
	ListPriv          int
	TypeLabel         string
	PrivLabel         string
	CustomMailTip     string
	ModerationEnabled bool
	ModeratorsText    string
}

// mlistTypeLabel names a list_type for display.
func mlistTypeLabel(t int) string {
	switch t {
	case directory.MListTypeDomain:
		return "mlists.typeDomain"
	case directory.MListTypeDynamic:
		return "mlists.typeDynamic"
	default:
		return "mlists.typeNormal"
	}
}

// mlistPrivLabel names a list_privilege for display.
func mlistPrivLabel(p int) string {
	switch p {
	case 1:
		return "mlists.privMembers"
	case 2:
		return "mlists.privDomain"
	case 3:
		return "mlists.privSpecified"
	case 4:
		return "mlists.privAnnounce"
	default:
		return "mlists.privAnyoneShort"
	}
}

func mlistViewOf(m directory.MListInfo) mlistView {
	return mlistView{
		Listname:          m.Listname,
		ListType:          m.ListType,
		ListPriv:          m.ListPriv,
		TypeLabel:         mlistTypeLabel(m.ListType),
		PrivLabel:         mlistPrivLabel(m.ListPriv),
		CustomMailTip:     m.CustomMailTip,
		ModerationEnabled: m.ModerationEnabled,
		ModeratorsText:    strings.Join(m.Moderators, "\n"),
	}
}

func mlistViewsOf(lists []directory.MListInfo) []mlistView {
	out := make([]mlistView, len(lists))
	for i, m := range lists {
		out[i] = mlistViewOf(m)
	}
	return out
}

// handleUIMLists renders the distribution-lists management page (system
// administrators only).
func (s *Server) handleUIMLists(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	lists, err := s.dir.ListMLists()
	s.render(w, r, "mlists.html", map[string]any{
		"Nav": "mlists", "CSRF": csrfCookieValue(r),
		"Lists": mlistViewsOf(lists), "ListsError": s.listFailure("what.mlists", err),
	})

}

// handleUICreateMList creates a distribution list from the management form and
// returns the refreshed panel for htmx to swap in.
func (s *Server) handleUICreateMList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	name := r.PostFormValue("listname")
	var errMsg string
	switch name {
	case "":
		errMsg = "mlists.addressRequired"
	default:
		listType, listPriv := formInt(r, "type"), formInt(r, "privilege")
		if listType == directory.MListTypeDynamic {
			errMsg = s.createDynamicMListFromUI(name, listPriv, r)
		} else if _, err := s.dir.CreateMList(name, listType, listPriv); err != nil {
			errMsg = s.notice("mlists.createFailed", err)
		}
	}
	lists, err := s.dir.ListMLists()
	s.render(w, r, "mlists-panel", map[string]any{
		"Lists": mlistViewsOf(lists), "ListsError": s.listFailure("what.mlists", err),
		"Error": errMsg,
	})

}

// handleUIMListDetail renders a distribution list's management page: its type and
// privilege, its members, and (for the "specified" privilege) its permitted
// senders.
func (s *Server) handleUIMListDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	addr := r.PathValue("addr")
	lists, err := s.dir.ListMLists()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	var info *directory.MListInfo
	for i := range lists {
		if lists[i].Listname == addr {
			info = &lists[i]
			break
		}
	}
	if info == nil {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	data := map[string]any{
		"Nav": "mlists", "CSRF": csrfCookieValue(r), "ReadFailed": failed,
		"List": mlistViewOf(*info), "Owner": info.Owner,
	}
	switch info.ListType {
	case directory.MListTypeDynamic:
		s.fillDynamicMListDetail(data, failed, addr)
	case directory.MListTypeDomain:
		s.fillComputedMListMembers(data, failed, addr)
	default:
		members, mErr := s.dir.ListMembers(addr)
		if s.noteRead(failed, "members", "what.members", mErr) {
			data["Members"] = strings.Join(members, "\n")
		}
	}
	specifieds, err := s.dir.ListSpecifieds(addr)
	if s.noteRead(failed, "specifieds", "what.permittedSenders", err) {
		data["Specifieds"] = strings.Join(specifieds, "\n")
	}
	s.render(w, r, "mlist_detail.html", data)
}

func (s *Server) createDynamicMListFromUI(name string, listPriv int, r *http.Request) string {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		return "mlistDetail.dynamicUnavailable"
	}
	filter := parseDynamicFilterFromForm(r)
	if _, err := ds.CreateDynamicMList(name, listPriv, filter); err != nil {
		return s.notice("mlists.createFailed", err)
	}
	return ""
}

func (s *Server) fillDynamicMListDetail(data map[string]any, failed readFailures, addr string) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		data["DynamicUnavailable"] = true
		return
	}
	filter, found, err := ds.GetDynamicMListFilter(addr)
	if s.noteRead(failed, "filter", "what.mlistFilter", err) && found {
		data["Filter"] = filter
		data["ExcludeText"] = strings.Join(filter.ExcludeAddresses, "\n")
	}
	s.fillComputedMListMembers(data, failed, addr)
}

func (s *Server) fillComputedMListMembers(data map[string]any, failed readFailures, addr string) {
	ds, ok := s.dynamicGroupStore()
	if !ok {
		return
	}
	members, found, err := ds.BrowseMListMembers(addr)
	if s.noteRead(failed, "members", "what.members", err) && found {
		data["ComputedMembers"] = members
	}
}

// handleUIMListMembers saves a list's explicit members from the form and returns
// the refreshed status panel.
func (s *Server) handleUIMListMembers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetMembers(r.PathValue("addr"), strings.Fields(r.PostFormValue("members")))
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatMembers"))
}

// handleUIMListSpecifieds saves a list's permitted senders from the form and
// returns the refreshed status panel.
func (s *Server) handleUIMListSpecifieds(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetSpecifieds(r.PathValue("addr"), strings.Fields(r.PostFormValue("specifieds")))
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatSenders"))
}

// handleUIMListOwner sets or clears a list's owner (the Exchange managedBy
// attribute) from the form and returns the refreshed status panel.
func (s *Server) handleUIMListOwner(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetMListOwner(r.PathValue("addr"), r.PostFormValue("owner"))
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatOwner"))
}

func (s *Server) handleUIMListMailTip(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetMListMailTip(r.PathValue("addr"), r.PostFormValue("custom_mail_tip"))
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatMailTip"))
}

func (s *Server) handleUIMListModeration(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	enabled := r.PostFormValue("moderation_enabled") != ""
	mods := strings.Fields(r.PostFormValue("moderators"))
	found, err := s.dir.SetMListModeration(r.PathValue("addr"), enabled, mods)
	s.render(w, r, "user-status", s.mlistStatus(found, err, "mlistDetail.whatModeration"))
}

func (s *Server) authorizeMListDomainWrite(w http.ResponseWriter, r *http.Request, addr string) bool {
	domID, allowed, err := s.mlistDomainAllowed(claimsOf(r).UserID, directory.AddressDomain(addr), true)
	if err != nil {
		s.fail(w, "lookup domain failed", err, http.StatusInternalServerError)
		return false
	}
	if domID == 0 {
		http.Error(w, "no such list", http.StatusNotFound)
		return false
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleSetMListMailTipREST(w http.ResponseWriter, r *http.Request) {
	addr := r.PathValue("addr")
	if !s.authorizeMListDomainWrite(w, r, addr) {
		return
	}
	var req struct {
		CustomMailTip string `json:"custom_mail_tip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetMListMailTip(addr, req.CustomMailTip)
	if err != nil {
		s.fail(w, "could not update mail tip", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetMListModerationREST(w http.ResponseWriter, r *http.Request) {
	addr := r.PathValue("addr")
	if !s.authorizeMListDomainWrite(w, r, addr) {
		return
	}
	var req struct {
		Enabled    bool     `json:"enabled"`
		Moderators []string `json:"moderators"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetMListModeration(addr, req.Enabled, req.Moderators)
	if err != nil {
		s.fail(w, "could not update list moderation", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such list", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleUIDeleteMList deletes a distribution list and redirects htmx back to the
// lists page.
func (s *Server) handleUIDeleteMList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	if _, err := s.dir.DeleteMList(r.PathValue("addr")); err != nil {
		s.fail(w, "could not delete list", err, http.StatusBadRequest)
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/mlists")
	w.WriteHeader(http.StatusOK)
}

// mlistStatus builds the status-panel data for a list membership save.
func (s *Server) mlistStatus(found bool, err error, what string) map[string]any {
	data := map[string]any{}
	switch {
	case errors.Is(err, directory.ErrMListOwnerScope):
		data["Error"] = "mlistDetail.ownerScope"
	case errors.Is(err, directory.ErrMListComputed):
		data["Error"] = "mlistDetail.computedList"
	case errors.Is(err, directory.ErrMListNotDynamic):
		data["Error"] = "mlistDetail.notDynamic"
	case errors.Is(err, directory.ErrLDAPMastered):
		data["Error"] = "mlistDetail.ldapMastered"
	case err != nil:
		data["Error"] = s.notice(msg("mlistDetail.saveFailed", what), err)
	case !found:
		data["Error"] = "mlistDetail.noSuchList"
	default:
		data["Saved"] = true
	}
	return data
}
