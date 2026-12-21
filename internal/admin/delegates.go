package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

// handleUIUserDelegates saves the user's public-delegate list from the detail form
// (one address per line, whitespace-separated like the aliases form) and returns
// the refreshed status panel. This is the same per-mailbox list NSPI serves and a
// user edits from Outlook, so the admin console and the client manage one source
// of truth.
func (s *Server) handleUIUserDelegates(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice(userUnread, err)
	case !ok:
		data["Error"] = "userDetail.noSuchUser"
	default:
		list := strings.Fields(r.PostFormValue("delegates"))
		if refusal := s.orgRefusal(u.Username, list); refusal != "" {
			data["Error"] = refusal
			break
		}
		if err := s.store.SetDelegates(u.Maildir, list); err != nil {
			data["Error"] = s.notice("userDetail.saveDelegatesFailed", err)
		} else {
			s.reconcileGrantList(u.Username, directory.GrantTypeDelegate, list, cl.Login)
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) reconcileGrantList(owner, grantType string, keep []string, actor string) {
	st, ok := s.expiringGrantStore()
	if !ok {
		return
	}
	if err := st.ReconcileRevokedGrants(owner, grantType, keep, actor, time.Now().UTC().Unix()); err != nil && s.logger != nil {
		s.logger.Warn(loggingAdminSubsys(), "expiring_grants.reconcile_failed", logging.Fields{"owner": owner, "type": grantType, "err": err.Error()})
	}
}

// handleUIUserDelegateAccess sets the folder access one delegate holds on the
// mailbox's delegate folders: none, read (Reviewer) or write (Editor), the same
// levels webmail offers. Only a name already on the delegate list is accepted,
// so the form cannot hand folder rights to someone the list does not name.
func (s *Server) handleUIUserDelegateAccess(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	data := map[string]any{}
	if errKey := s.saveDelegateAccess(r); errKey != "" {
		data["Error"] = errKey
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// saveDelegateAccess validates and stores one delegate's access level, returning
// the notice key for a refusal or a failure, or "" on success.
func (s *Server) saveDelegateAccess(r *http.Request) string {
	access := objectstore.DelegateAccess(r.PostFormValue("access"))
	if access != objectstore.DelegateNoAccess && access != objectstore.DelegateRead && access != objectstore.DelegateWrite {
		return "userDetail.delegateAccessInvalid"
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	switch {
	case err != nil:
		return s.notice(userUnread, err)
	case !ok:
		return "userDetail.noSuchUser"
	}
	list, err := s.store.GetDelegates(u.Maildir)
	if err != nil {
		return s.notice("userDetail.saveDelegateAccessFailed", err)
	}
	grantee := strings.TrimSpace(r.PostFormValue("grantee"))
	if !slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		return "userDetail.delegateAccessNotListed"
	}
	if err := s.store.SetDelegateAccess(u.Maildir, grantee, access); err != nil {
		return s.notice("userDetail.saveDelegateAccessFailed", err)
	}
	return ""
}

func (s *Server) handleUIUserDelegateSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok || cl.UserID == 0 {
		return
	}
	data := map[string]any{}
	if errKey := s.saveDelegateSettings(r); errKey != "" {
		data["Error"] = errKey
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) saveDelegateSettings(r *http.Request) string {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	switch {
	case err != nil:
		return s.notice(userUnread, err)
	case !ok:
		return "userDetail.noSuchUser"
	}
	scope := strings.TrimSpace(r.PostFormValue("deliver_meeting_requests"))
	if scope != "" && !objectstore.ValidDeliverMeetingRequests(scope) {
		return "userDetail.delegateSettingsInvalid"
	}
	grantee := strings.TrimSpace(r.PostFormValue("grantee"))
	ds, err := s.store.GetDelegateSettings(u.Maildir)
	if err != nil {
		return s.notice("userDetail.saveDelegateSettingsFailed", err)
	}
	if scope != "" {
		ds.DeliverMeetingRequests = scope
	}
	if grantee != "" {
		if errKey := s.applyGranteeSettingsForm(u.Maildir, grantee, r, &ds); errKey != "" {
			return errKey
		}
	}
	if err := s.store.SetDelegateSettings(u.Maildir, ds); err != nil {
		return s.notice("userDetail.saveDelegateSettingsFailed", err)
	}
	return ""
}

func (s *Server) applyGranteeSettingsForm(maildir, grantee string, r *http.Request, ds *objectstore.DelegateSettings) string {
	allowed, err := s.isDelegateOrOwner(maildir, grantee)
	if err != nil {
		return s.notice("userDetail.saveDelegateSettingsFailed", err)
	}
	if !allowed {
		return "userDetail.delegateAccessNotListed"
	}
	if ds.Flags == nil {
		ds.Flags = map[string]objectstore.DelegateFlags{}
	}
	key := strings.ToLower(grantee)
	cur := ds.Flags[key]
	if isFormTruthy(r.PostFormValue("automap_only")) {
		v := isFormTruthy(r.PostFormValue("auto_map"))
		cur.AutoMap = &v
		ds.Flags[key] = cur
		return ""
	}
	cur.ReceiveCopiesOfMeetingMessages = isFormTruthy(r.PostFormValue("receive_copies"))
	cur.ViewPrivateItems = isFormTruthy(r.PostFormValue("view_private"))
	if isFormTruthy(r.PostFormValue("auto_map_present")) {
		v := isFormTruthy(r.PostFormValue("auto_map"))
		cur.AutoMap = &v
	}
	ds.Flags[key] = cur
	return ""
}

func (s *Server) isDelegateOrOwner(maildir, grantee string) (bool, error) {
	dels, err := s.store.GetDelegates(maildir)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(dels, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		return true, nil
	}
	owners, err := s.store.GetStoreOwners(maildir)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(owners, func(o string) bool { return strings.EqualFold(o, grantee) }), nil
}

type delegateSettingsRESTReq struct {
	DeliverMeetingRequests         string `json:"deliver_meeting_requests"`
	Grantee                        string `json:"grantee"`
	ReceiveCopiesOfMeetingMessages *bool  `json:"receive_copies_of_meeting_messages"`
	ViewPrivateItems               *bool  `json:"view_private_items"`
	AutoMap                        *bool  `json:"auto_map"`
}

func (s *Server) handleGetUserDelegateSettings(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	dels, err := s.store.GetDelegates(maildir)
	if err != nil {
		s.fail(w, "could not read delegates", err, http.StatusInternalServerError)
		return
	}
	owners, err := s.store.GetStoreOwners(maildir)
	if err != nil {
		s.fail(w, "could not read store owners", err, http.StatusInternalServerError)
		return
	}
	ds, err := s.store.GetDelegateSettings(maildir)
	if err != nil {
		s.fail(w, "could not read delegate settings", err, http.StatusInternalServerError)
		return
	}
	if dels == nil {
		dels = []string{}
	}
	if owners == nil {
		owners = []string{}
	}
	writeJSON(w, map[string]any{
		"delegates":                dels,
		"store_owners":             owners,
		"deliver_meeting_requests": ds.DeliverMeetingRequests,
		"flags":                    ds.Flags,
	})
}

func (s *Server) handleSetUserDelegateSettings(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	var req delegateSettingsRESTReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	scope, grantee, status, msg := validateDelegateSettingsREST(req)
	if msg != "" {
		http.Error(w, msg, status)
		return
	}
	ds, err := s.store.GetDelegateSettings(maildir)
	if err != nil {
		s.fail(w, "could not read delegate settings", err, http.StatusInternalServerError)
		return
	}
	if scope != "" {
		ds.DeliverMeetingRequests = scope
	}
	if grantee != "" {
		if status, msg := s.applyDelegateSettingsREST(maildir, grantee, req, &ds); msg != "" {
			http.Error(w, msg, status)
			return
		}
	}
	if err := s.store.SetDelegateSettings(maildir, ds); err != nil {
		s.fail(w, "could not save delegate settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ds)
}

func validateDelegateSettingsREST(req delegateSettingsRESTReq) (string, string, int, string) {
	scope := strings.TrimSpace(req.DeliverMeetingRequests)
	if scope != "" && !objectstore.ValidDeliverMeetingRequests(scope) {
		return "", "", http.StatusBadRequest, "invalid deliver_meeting_requests mode"
	}
	grantee := strings.TrimSpace(req.Grantee)
	if scope == "" && grantee == "" {
		return "", "", http.StatusBadRequest, "deliver_meeting_requests or grantee is required"
	}
	return scope, grantee, 0, ""
}

func (s *Server) applyDelegateSettingsREST(maildir, grantee string, req delegateSettingsRESTReq, ds *objectstore.DelegateSettings) (int, string) {
	allowed, err := s.isDelegateOrOwner(maildir, grantee)
	if err != nil {
		return http.StatusInternalServerError, "could not verify grantee"
	}
	if !allowed {
		return http.StatusBadRequest, "grantee is not on the user's delegate or store-owner list"
	}
	if ds.Flags == nil {
		ds.Flags = map[string]objectstore.DelegateFlags{}
	}
	key := strings.ToLower(grantee)
	cur := ds.Flags[key]
	if req.ReceiveCopiesOfMeetingMessages != nil {
		cur.ReceiveCopiesOfMeetingMessages = *req.ReceiveCopiesOfMeetingMessages
	}
	if req.ViewPrivateItems != nil {
		cur.ViewPrivateItems = *req.ViewPrivateItems
	}
	if req.AutoMap != nil {
		v := *req.AutoMap
		cur.AutoMap = &v
	}
	ds.Flags[key] = cur
	return 0, ""
}

func isFormTruthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}
