package webmailapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type publicACLReq struct {
	Grantee   string `json:"grantee"`
	Rights    uint32 `json:"rights"`
	Recursive bool   `json:"recursive"`
}

type publicACLEntryJSON struct {
	MemberID  int64  `json:"member_id"`
	Grantee   string `json:"grantee"`
	Rights    uint32 `json:"rights"`
	IsDefault bool   `json:"is_default"`
}

// handleGetPublicFolderACL returns a public folder's permission table when the
// caller holds FrightsVisible.
func (s *Server) handleGetPublicFolderACL(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsVisible == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	entries, ok := s.readPublicPerms(w, c.Email, fid)
	if !ok {
		return
	}
	acl := make([]publicACLEntryJSON, 0, len(entries))
	for _, e := range entries {
		if e.MemberID == mapi.MemberIDAnonymous {
			continue
		}
		grantee := e.Name
		isDefault := e.MemberID == mapi.MemberIDDefault
		if isDefault {
			grantee = "anyone"
		}
		acl = append(acl, publicACLEntryJSON{
			MemberID:  e.MemberID,
			Grantee:   grantee,
			Rights:    e.Rights,
			IsDefault: isDefault,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fid":      fid,
		"is_owner": rights&mapi.FrightsOwner != 0,
		"acl":      acl,
	})
}

func (s *Server) readPublicPerms(w http.ResponseWriter, email string, fid int64) ([]objectstore.PermissionEntry, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "list_perms", Domain: publicOwner(email), Caller: email, FID: fid,
		})
		if err != nil || !resp.Exists {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read permissions"})
			return nil, false
		}
		return resp.Perms, true
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return nil, false
	}
	defer closeStore(st)
	entries, err := st.ListPermissions(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read permissions"})
		return nil, false
	}
	return entries, true
}

// handleSetPublicFolderACL adds or updates a permission entry for either
// "anyone" (org-wide default) or a same-domain mailbox user when caller holds
// FrightsOwner. Demoting the sole Owner returns 409 Conflict.
func (s *Server) handleSetPublicFolderACL(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	var body publicACLReq
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsOwner == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	change, ok := s.buildPublicACLChange(w, c.Email, body.Grantee, body.Rights)
	if !ok {
		return
	}
	perms, ok := s.readPublicPerms(w, c.Email, fid)
	if !ok {
		return
	}
	if !s.allowOwnerTransition(w, perms, change) {
		return
	}
	if !s.applyPublicACLChange(w, c.Email, fid, change, body.Recursive) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) buildPublicACLChange(w http.ResponseWriter, caller, rawGrantee string, rawRights uint32) (objectstore.PermissionChange, bool) {
	norm := mapi.NormalizeRights(aclSanitizeRights(rawRights), false)
	g := strings.ToLower(strings.TrimSpace(rawGrantee))
	if g == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "grantee is required"})
		return objectstore.PermissionChange{}, false
	}
	if g == "anyone" || g == "default" {
		return objectstore.PermissionChange{Op: objectstore.PermAdd, MemberID: mapi.MemberIDDefault, Rights: norm}, true
	}
	login, ok := s.publicGranteeLogin(w, g, caller)
	if !ok {
		return objectstore.PermissionChange{}, false
	}
	return objectstore.PermissionChange{Op: objectstore.PermAdd, Username: login, Rights: norm}, true
}

func (s *Server) publicGranteeLogin(w http.ResponseWriter, grantee, caller string) (string, bool) {
	login := strings.TrimSpace(grantee)
	if res, ok := s.accounts.(directory.CanonicalResolver); ok {
		l, found := res.CanonicalLogin(login)
		if !found {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no mailbox matches that address"})
			return "", false
		}
		login = l
	}
	if !strings.EqualFold(publicOwner(login), publicOwner(caller)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "grantee must belong to your domain"})
		return "", false
	}
	return strings.ToLower(login), true
}

func (s *Server) allowOwnerTransition(w http.ResponseWriter, perms []objectstore.PermissionEntry, ch objectstore.PermissionChange) bool {
	if ch.Rights&mapi.FrightsOwner != 0 {
		return true
	}
	targetID, currentlyOwner := findOwnerEntry(perms, ch)
	if !currentlyOwner {
		return true
	}
	if !objectstore.HasOtherOwner(perms, targetID) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot remove the last folder owner"})
		return false
	}
	return true
}

func findOwnerEntry(perms []objectstore.PermissionEntry, ch objectstore.PermissionChange) (int64, bool) {
	for _, p := range perms {
		if ch.Username == "" && p.MemberID == ch.MemberID {
			return p.MemberID, p.Rights&mapi.FrightsOwner != 0
		}
		if ch.Username != "" && p.MemberID > 0 && strings.EqualFold(p.Name, ch.Username) {
			return p.MemberID, p.Rights&mapi.FrightsOwner != 0
		}
	}
	return 0, false
}

func (s *Server) applyPublicACLChange(w http.ResponseWriter, caller string, fid int64, ch objectstore.PermissionChange, recursive bool) bool {
	if nodeID, remote := s.remoteDomainNode(publicOwner(caller)); remote {
		return s.applyRemotePublicACL(w, nodeID, caller, fid, ch, recursive)
	}
	st, ok := s.openCallerPublic(w, caller)
	if !ok {
		return false
	}
	defer closeStore(st)
	if err := st.ModifyPermissions(fid, false, []objectstore.PermissionChange{ch}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update permissions"})
		return false
	}
	if recursive {
		applyPublicACLToOwnedDescendants(st, fid, strings.ToLower(strings.TrimSpace(caller)), ch)
	}
	return true
}

func applyPublicACLToOwnedDescendants(st *objectstore.Store, fid int64, caller string, ch objectstore.PermissionChange) {
	folders, err := st.ListFolders()
	if err != nil {
		return
	}
	batch := []objectstore.PermissionChange{ch}
	for _, sub := range folderDescendants(folders, fid) {
		rights, rErr := st.ResolvePermission(sub, caller)
		if rErr != nil || rights&mapi.FrightsOwner == 0 {
			continue
		}
		if mErr := st.ModifyPermissions(sub, false, batch); mErr != nil {
			logError("public-recursive-acl", mErr, nil)
		}
	}
}

func (s *Server) applyRemotePublicACL(w http.ResponseWriter, nodeID int, caller string, fid int64, ch objectstore.PermissionChange, recursive bool) bool {
	c := ch
	domain := publicOwner(caller)
	if _, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "modify_perms", Domain: domain, Caller: caller, FID: fid, Change: &c,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update permissions"})
		return false
	}
	if recursive {
		if _, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "modify_perms_recursive", Domain: domain, Caller: caller, FID: fid, Change: &c, Recursive: true,
		}); err != nil {
			logError("public-remote-recursive-acl", err, nil)
		}
	}
	return true
}

// handleDeletePublicFolderACL revokes a permission entry on fid when the
// caller holds FrightsOwner, blocking removal of the last owner (409).
func (s *Server) handleDeletePublicFolderACL(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	rawGrantee := unescapePathValue(r.PathValue("grantee"))
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsOwner == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	s.revokePublicACLEntry(w, c.Email, fid, rawGrantee)
}

func unescapePathValue(v string) string {
	if dec, err := url.PathUnescape(v); err == nil {
		return dec
	}
	return v
}

func (s *Server) revokePublicACLEntry(w http.ResponseWriter, caller string, fid int64, rawGrantee string) {
	perms, ok := s.readPublicPerms(w, caller, fid)
	if !ok {
		return
	}
	entry, found := matchPublicPermission(perms, rawGrantee)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such grantee"})
		return
	}
	if entry.Rights&mapi.FrightsOwner != 0 && !objectstore.HasOtherOwner(perms, entry.MemberID) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot remove the last folder owner"})
		return
	}
	ch := objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: entry.MemberID}
	if !s.applyPublicACLChange(w, caller, fid, ch, false) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func matchPublicPermission(perms []objectstore.PermissionEntry, rawGrantee string) (objectstore.PermissionEntry, bool) {
	g := strings.ToLower(strings.TrimSpace(rawGrantee))
	if g == "anyone" || g == "default" {
		for _, p := range perms {
			if p.MemberID == mapi.MemberIDDefault {
				return p, true
			}
		}
		return objectstore.PermissionEntry{}, false
	}
	for _, p := range perms {
		if p.MemberID > 0 && strings.EqualFold(p.Name, g) {
			return p, true
		}
	}
	return objectstore.PermissionEntry{}, false
}
