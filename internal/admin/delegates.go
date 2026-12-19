package admin

import (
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
	list, err := s.store.GetDelegates(maildir)
	if err != nil {
		return s.notice("userDetail.saveDelegateSettingsFailed", err)
	}
	if !slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		return "userDetail.delegateAccessNotListed"
	}
	if ds.Flags == nil {
		ds.Flags = map[string]objectstore.DelegateFlags{}
	}
	ds.Flags[strings.ToLower(grantee)] = objectstore.DelegateFlags{
		ReceiveCopiesOfMeetingMessages: isFormTruthy(r.PostFormValue("receive_copies")),
		ViewPrivateItems:               isFormTruthy(r.PostFormValue("view_private")),
	}
	return ""
}

func isFormTruthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}
