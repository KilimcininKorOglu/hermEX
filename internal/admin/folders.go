package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// folderRightsLevels are the named permission presets ([MS-OXWSFOLD] permission
// levels), highest to lowest. Each maps to an exact rights bitmask in mapi; the admin
// UI offers them as a dropdown and the API reports the matching name for a member's
// stored bitmask. A bitmask matching none (e.g. a bare free/busy grant) is "Custom".
var folderRightsLevels = []struct {
	Name   string
	Rights uint32
}{
	{"Owner", mapi.RightsOwner},
	{"Publishing Editor", mapi.RightsPublishingEditor},
	{"Editor", mapi.RightsEditor},
	{"Publishing Author", mapi.RightsPublishingAuthor},
	{"Author", mapi.RightsAuthor},
	{"Nonediting Author", mapi.RightsNoneditingAuthor},
	{"Reviewer", mapi.RightsReviewer},
	{"Contributor", mapi.RightsContributor},
	{"None", mapi.RightsNone},
}

// rightsLevelName returns the named level matching an exact rights bitmask, or
// "Custom" for any other combination.
func rightsLevelName(rights uint32) string {
	for _, l := range folderRightsLevels {
		if l.Rights == rights {
			return l.Name
		}
	}
	return "Custom"
}

// folderJSON is one folder in the user's tree for the API.
type folderJSON struct {
	ID          int64  `json:"id"`
	DisplayName string `json:"displayName"`
	ParentID    *int64 `json:"parentID,omitempty"`
}

// folderMemberJSON is one member of a folder's permission table for the API.
type folderMemberJSON struct {
	MemberID int64  `json:"memberID"`
	Name     string `json:"name"`
	Rights   uint32 `json:"rights"`
	Level    string `json:"level"`
}

// resolveMaildir looks up the user named in the request path and returns their
// mailbox path, writing a 404/500 and reporting ok=false when it cannot.
func (s *Server) resolveMaildir(w http.ResponseWriter, r *http.Request) (string, bool) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return "", false
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return "", false
	}
	return u.Maildir, true
}

// canonicalMember lowercases a typed member address and confirms it names a real
// user, returning the canonical form to store. An empty, alias, or unknown address is
// rejected (ok=false). This is the folder-permission counterpart of the resolution
// the protocol grant path performs: ResolvePermission compares the stored member name
// verbatim against the authenticated login, so a grant stored under a name no login
// resolves to (a typo, or an alias the primary login never matches) would be silently
// inert. Rejecting it here turns that silent miss into an explicit error.
func (s *Server) canonicalMember(username string) (member string, ok bool, err error) {
	member = strings.ToLower(strings.TrimSpace(username))
	if member == "" {
		return "", false, nil
	}
	_, found, err := s.dir.GetUser(member)
	if err != nil || !found {
		return "", false, err
	}
	return member, true, nil
}

// handleListUserFolders returns a user's folder tree. The route is gated by
// requireUserScope, so a domain administrator may read a user they administer.
func (s *Server) handleListUserFolders(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	folders, err := s.store.ListFolders(maildir)
	if err != nil {
		s.fail(w, "could not read folders", err, http.StatusInternalServerError)
		return
	}
	out := make([]folderJSON, 0, len(folders))
	for _, f := range folders {
		out = append(out, folderJSON{ID: f.ID, DisplayName: f.DisplayName, ParentID: f.ParentID})
	}
	writeJSON(w, out)
}

// handleListFolderPermissions returns the permission members of one of a user's
// folders. Gated by requireUserScope, like the rest of the folder endpoints.
func (s *Server) handleListFolderPermissions(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		http.Error(w, "invalid folder id", http.StatusBadRequest)
		return
	}
	perms, err := s.store.ListFolderPermissions(maildir, fid)
	if err != nil {
		s.fail(w, "could not read permissions", err, http.StatusInternalServerError)
		return
	}
	out := make([]folderMemberJSON, 0, len(perms))
	for _, p := range perms {
		out = append(out, folderMemberJSON{MemberID: p.MemberID, Name: p.Name, Rights: p.Rights, Level: rightsLevelName(p.Rights)})
	}
	writeJSON(w, out)
}

// handleSetFolderPermission grants or updates one member's rights on a folder
// (requireUserScope, plus a scope check on the member). The member is addressed by username; an existing
// member's rights are replaced, a new member is added.
func (s *Server) handleSetFolderPermission(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		http.Error(w, "invalid folder id", http.StatusBadRequest)
		return
	}
	var in struct {
		Username string `json:"username"`
		Rights   uint32 `json:"rights"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if bad, inScope := s.addressScopeError(s.adminPerms(claimsOf(r).UserID), []string{in.Username}); !inScope {
		http.Error(w, scopeRefusal("folder permission member", bad), http.StatusForbidden)
		return
	}
	member, ok, err := s.canonicalMember(in.Username)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such member user", http.StatusNotFound)
		return
	}
	// The store persists rights verbatim, so mask to the bits a client may set, as
	// every protocol's permission write does; a reserved bit stored here would
	// reach every surface that reads the folder's permissions.
	if err := s.store.SetFolderPermission(maildir, fid, member, in.Rights&mapi.RightsMaxROP); err != nil {
		s.fail(w, "could not set permission", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailbox", Action: "mailbox.folder_perm_set", ActorType: directory.AuditActorAdmin,
		TargetType: "mailbox", Target: r.PathValue("email"),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"folder_id": fid, "member": member, "rights": in.Rights & mapi.RightsMaxROP}),
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleRemoveFolderPermission drops one member from a folder's permission table
// (requireUserScope), addressed by the wire member id in the query.
func (s *Server) handleRemoveFolderPermission(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		http.Error(w, "invalid folder id", http.StatusBadRequest)
		return
	}
	memberID, err := strconv.ParseInt(r.URL.Query().Get("memberID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid member id", http.StatusBadRequest)
		return
	}
	if err := s.store.RemoveFolderPermission(maildir, fid, memberID); err != nil {
		s.fail(w, "could not remove permission", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailbox", Action: "mailbox.folder_perm_remove", ActorType: directory.AuditActorAdmin,
		TargetType: "mailbox", Target: r.PathValue("email"),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"folder_id": fid, "member_id": memberID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

// renderFolderPerms lists a folder's permission members and renders the permission
// panel (the htmx swap target), carrying an optional error message. A zero fid means
// no folder is selected and the panel renders empty.
func (s *Server) renderFolderPerms(w http.ResponseWriter, r *http.Request, email, maildir string, fid int64, csrf, errMsg string) {
	if fid == 0 {
		s.render(w, r, "folder-perms", map[string]any{"Email": email, "CSRF": csrf})
		return
	}
	perms, err := s.store.ListFolderPermissions(maildir, fid)
	if err != nil && errMsg == "" {
		errMsg = s.notice("folderPerms.permsUnread", err)
	}
	members := make([]folderMemberJSON, 0, len(perms))
	for _, p := range perms {
		members = append(members, folderMemberJSON{MemberID: p.MemberID, Name: p.Name, Rights: p.Rights, Level: rightsLevelName(p.Rights)})
	}
	s.render(w, r, "folder-perms", map[string]any{
		"Email": email, "CSRF": csrf, "FID": fid, "Members": members, "Levels": folderRightsLevels, "Error": errMsg,
	})

}

// uiFolderUser resolves the user named in a UI folder request; on failure it renders
// the panel with an error and reports ok=false. A failed read is reported as one,
// not as a missing user.
func (s *Server) uiFolderUser(w http.ResponseWriter, r *http.Request) (directory.UserDetail, bool) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	switch {
	case err != nil:
		s.render(w, r, "folder-perms", map[string]any{"Error": s.notice("userDetail.userUnread", err)})
		return directory.UserDetail{}, false
	case !ok:
		s.render(w, r, "folder-perms", map[string]any{"Error": "userDetail.noSuchUser"})
		return directory.UserDetail{}, false
	}
	return u, true
}

// handleUIFolderPerms renders the permission panel for the folder selected in the
// detail form's folder picker.
func (s *Server) handleUIFolderPerms(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	u, ok := s.uiFolderUser(w, r)
	if !ok {
		return
	}
	var fid int64
	if raw := strings.TrimSpace(r.FormValue("fid")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			s.renderFolderPerms(w, r, u.Username, u.Maildir, 0, csrfCookieValue(r), s.notice("folderPerms.permsUnread", err))
			return
		}
		fid = parsed
	}
	s.renderFolderPerms(w, r, u.Username, u.Maildir, fid, csrfCookieValue(r), "")
}

// handleUISetFolderPerm grants or updates a member's rights on the selected folder
// from the panel's add form and re-renders the panel.
func (s *Server) handleUISetFolderPerm(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	u, ok := s.uiFolderUser(w, r)
	if !ok {
		return
	}
	fid, fidErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("fid")), 10, 64)
	if fidErr != nil {
		s.renderFolderPerms(w, r, u.Username, u.Maildir, 0, csrfCookieValue(r), s.notice("folderPerms.grantFailed", fidErr))
		return
	}
	rights, rightsOK := formRights(r)
	username := r.PostFormValue("username")
	member, memberOK, mErr := s.canonicalMember(username)
	outOfScope, inScope := s.addressScopeError(s.adminPerms(cl.UserID), []string{username})
	errMsg := ""
	switch {
	case !rightsOK:
		errMsg = "folderPerms.rightsInvalid"
	case !inScope:
		errMsg = scopeRefusalMsg("scope.folderMember", outOfScope)
	case mErr != nil:
		errMsg = s.notice("folderPerms.lookupFailed", mErr)
	case !memberOK:
		errMsg = "folderPerms.noSuchMember"
	default:
		if err := s.store.SetFolderPermission(u.Maildir, fid, member, rights); err != nil {
			errMsg = s.notice("folderPerms.grantFailed", err)
		}
	}
	s.renderFolderPerms(w, r, u.Username, u.Maildir, fid, csrfCookieValue(r), errMsg)
}

// handleUIRemoveFolderPerm drops a member from the selected folder and re-renders the
// panel.
func (s *Server) handleUIRemoveFolderPerm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	u, ok := s.uiFolderUser(w, r)
	if !ok {
		return
	}
	fid, fidErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("fid")), 10, 64)
	if fidErr != nil {
		s.renderFolderPerms(w, r, u.Username, u.Maildir, 0, csrfCookieValue(r), s.notice("folderPerms.removeFailed", fidErr))
		return
	}
	memberID, memberOK := formMemberID(r)
	errMsg := ""
	if !memberOK {
		errMsg = "folderPerms.memberInvalid"
	} else if err := s.store.RemoveFolderPermission(u.Maildir, fid, memberID); err != nil {
		errMsg = s.notice("folderPerms.removeFailed", err)
	}
	s.renderFolderPerms(w, r, u.Username, u.Maildir, fid, csrfCookieValue(r), errMsg)
}
