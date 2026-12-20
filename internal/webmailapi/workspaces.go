package webmailapi

import (
	"context"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/workspace"
)

type workspaceDir interface {
	ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error)
	GetTeamWorkspace(idOrAddr string) (directory.TeamWorkspace, bool, error)
	UpdateTeamWorkspace(idOrAddr string, u directory.TeamWorkspaceUpdate) (directory.TeamWorkspace, bool, error)
	SetTeamWorkspaceMembers(idOrAddr string, members []directory.TeamWorkspaceMember, actor string) (directory.TeamWorkspace, []string, bool, error)
}

type workspaceUserInfoDir interface {
	GetUser(username string) (directory.UserDetail, bool, error)
	SetUserProperties(username string, props map[uint32]string) (bool, error)
}

type workspaceSettingsReq struct {
	Name          *string `json:"name"`
	ClientName    *string `json:"client_name"`
	Description   *string `json:"description"`
	CopyToMembers *bool   `json:"copy_to_members"`
}

type workspaceMembersReq struct {
	Members []directory.TeamWorkspaceMember `json:"members"`
}

func callerWorkspaceRole(ws directory.TeamWorkspace, email string) string {
	for i := range ws.Members {
		if strings.EqualFold(ws.Members[i].Email, email) {
			return ws.Members[i].Role
		}
	}
	return ""
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	wd, ok := s.auth.(workspaceDir)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"workspaces": []directory.TeamWorkspace{}})
		return
	}
	list, err := wd.ListTeamWorkspacesForMember(c.Email)
	if err != nil {
		logError("workspaces-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list workspaces"})
		return
	}
	if list == nil {
		list = []directory.TeamWorkspace{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": list})
}

func (s *Server) handleGetWorkspace(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	wd, ok := s.auth.(workspaceDir)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "workspace not found"})
		return
	}
	ws, found, err := wd.GetTeamWorkspace(r.PathValue("id"))
	if err != nil {
		logError("workspace-get", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load workspace"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "workspace not found"})
		return
	}
	role := callerWorkspaceRole(ws, c.Email)
	if role == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	ws.CallerRole = role
	writeJSON(w, http.StatusOK, map[string]any{"workspace": ws})
}

func (s *Server) loadOwnedActiveWorkspace(w http.ResponseWriter, r *http.Request) (sessionClaims, workspaceDir, directory.TeamWorkspace, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	wd, ok := s.auth.(workspaceDir)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "workspaces unavailable"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	ws, found, err := wd.GetTeamWorkspace(r.PathValue("id"))
	if err != nil {
		logError("workspace-load", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load workspace"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "workspace not found"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	if callerWorkspaceRole(ws, c.Email) != directory.WorkspaceRoleOwner {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "owner role required"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	if ws.Status != directory.WorkspaceStatusActive {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "workspace is archived"})
		return sessionClaims{}, nil, directory.TeamWorkspace{}, false
	}
	ws.CallerRole = directory.WorkspaceRoleOwner
	return c, wd, ws, true
}

func (s *Server) handleSetWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	c, wd, ws, ok := s.loadOwnedActiveWorkspace(w, r)
	if !ok {
		return
	}
	var req workspaceMembersReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	clean, status, errMsg := s.validateWebmailWorkspaceMembers(ws.Address, req.Members)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": errMsg})
		return
	}
	upd, removed, found, err := wd.SetTeamWorkspaceMembers(ws.ID, clean, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not update members"})
		return
	}
	if err = s.syncWebmailWorkspaceStore(upd); err != nil {
		logError("workspace-sync", err, logging.Fields{"workspace": upd.Address})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not sync permissions"})
		return
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "workspace.members_updated", directory.AuditOutcomeSuccess, upd.Address, map[string]any{"members": len(upd.Members), "removed": len(removed)})
	upd.CallerRole = directory.WorkspaceRoleOwner
	writeJSON(w, http.StatusOK, map[string]any{"workspace": upd, "removed": removed})
}

func (s *Server) validateWebmailWorkspaceMembers(wsAddr string, in []directory.TeamWorkspaceMember) ([]directory.TeamWorkspaceMember, int, string) {
	if len(in) == 0 {
		return nil, http.StatusBadRequest, "workspace requires at least one owner"
	}
	out := make([]directory.TeamWorkspaceMember, 0, len(in))
	hasOwner := false
	for i := range in {
		email, status, errMsg := s.normalizeAndScopeMember(wsAddr, in[i].Email)
		if status != 0 {
			return nil, status, errMsg
		}
		role := strings.ToLower(strings.TrimSpace(in[i].Role))
		if role == "" {
			role = directory.WorkspaceRoleMember
		}
		if role == directory.WorkspaceRoleOwner {
			hasOwner = true
		}
		out = append(out, directory.TeamWorkspaceMember{Email: email, Role: role, CopyInbox: in[i].CopyInbox})
	}
	if !hasOwner {
		return nil, http.StatusBadRequest, "workspace requires at least one owner"
	}
	return out, 0, ""
}

func (s *Server) normalizeAndScopeMember(wsAddr, raw string) (string, int, string) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || !strings.Contains(email, "@") {
		return "", http.StatusBadRequest, "invalid member email"
	}
	if cr, ok := s.accounts.(directory.CanonicalResolver); ok {
		canon, exists := cr.CanonicalLogin(email)
		if !exists {
			return "", http.StatusNotFound, "unknown user: " + email
		}
		email = canon
	}
	if sc, ok := s.accounts.(directory.ScopeChecker); ok {
		same, err := sc.SameScope(wsAddr, email)
		if err != nil || !same {
			return "", http.StatusForbidden, "member outside organization scope"
		}
	}
	if status, msg := s.checkMemberActiveUser(email); status != 0 {
		return "", status, msg
	}
	return email, 0, ""
}

func (s *Server) checkMemberActiveUser(email string) (int, string) {
	ud, ok := s.auth.(workspaceUserInfoDir)
	if !ok {
		return 0, ""
	}
	u, found, err := ud.GetUser(email)
	if err != nil || !found || u.Status != directory.UserStatusActive {
		return http.StatusBadRequest, "member must be an active user"
	}
	return 0, ""
}

func (s *Server) handleUpdateWorkspaceSettings(w http.ResponseWriter, r *http.Request) {
	c, wd, ws, ok := s.loadOwnedActiveWorkspace(w, r)
	if !ok {
		return
	}
	var req workspaceSettingsReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	upd, found, err := wd.UpdateTeamWorkspace(ws.ID, directory.TeamWorkspaceUpdate{
		Name: req.Name, ClientName: req.ClientName, Description: req.Description, CopyToMembers: req.CopyToMembers,
	})
	if err != nil || !found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not update workspace"})
		return
	}
	if ud, ok := s.auth.(workspaceUserInfoDir); ok {
		if _, pErr := ud.SetUserProperties(upd.Address, map[uint32]string{
			directory.PropDisplayName: upd.Name,
			uint32(mapi.PrComment):    upd.Description,
		}); pErr != nil {
			logError("workspace-props", pErr, logging.Fields{"workspace": upd.Address})
		}
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "workspace.updated", directory.AuditOutcomeSuccess, upd.Address, map[string]any{"copy_to_members": upd.CopyToMembers})
	upd.CallerRole = directory.WorkspaceRoleOwner
	writeJSON(w, http.StatusOK, map[string]any{"workspace": upd})
}

func (s *Server) syncWebmailWorkspaceStore(ws directory.TeamWorkspace) error {
	maildir, ok := s.accounts.Resolve(ws.Address)
	if !ok || maildir == "" {
		return nil
	}
	remoteNode := 0
	if ud, hasUD := s.auth.(workspaceUserInfoDir); hasUD {
		if u, found, err := ud.GetUser(ws.Address); err == nil && found {
			remoteNode = u.Homeserver
			if u.Maildir != "" {
				maildir = u.Maildir
			}
		}
	}
	syncer := &webmailWorkspaceSyncer{bridge: s.Bridge, nodeID: remoteNode}
	return workspace.SyncGrants(syncer, maildir, ws)
}

type webmailWorkspaceSyncer struct {
	bridge *podbridge.Client
	nodeID int
}

func (w *webmailWorkspaceSyncer) isRemote() bool {
	return w.bridge != nil && w.nodeID > 0 && !w.bridge.IsLocalNode(w.nodeID)
}

func (w *webmailWorkspaceSyncer) call(maildir string, req podbridge.AdminStoreReq) (podbridge.AdminStoreResp, error) {
	req.Maildir = maildir
	return w.bridge.AdminStore(context.Background(), w.nodeID, req)
}

func (w *webmailWorkspaceSyncer) withLocal(maildir string, fn func(*objectstore.Store) error) error {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	err = fn(st)
	if cerr := st.Close(); err == nil {
		err = cerr
	}
	return err
}

func (w *webmailWorkspaceSyncer) SetStoreOwners(maildir string, list []string) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_store_owners", List: list})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error { return st.SetStoreOwners(list) })
}

func (w *webmailWorkspaceSyncer) SetSendAs(maildir string, list []string) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_send_as", List: list})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error { return st.SetSendAs(list) })
}

func (w *webmailWorkspaceSyncer) SetSendOnBehalf(maildir string, list []string) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_send_on_behalf", List: list})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error { return st.SetSendOnBehalf(list) })
}

func (w *webmailWorkspaceSyncer) SetDelegates(maildir string, list []string) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_delegates", List: list})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error { return st.SetDelegates(list) })
}

func (w *webmailWorkspaceSyncer) SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_sent_copy", SentCopy: &cfg})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error { return st.SetSentCopyConfig(cfg) })
}

func (w *webmailWorkspaceSyncer) ListFolderPermissions(maildir string, folderID int64) (out []objectstore.PermissionEntry, err error) {
	if w.isRemote() {
		resp, callErr := w.call(maildir, podbridge.AdminStoreReq{Op: "list_folder_perms", FolderID: folderID})
		return resp.Perms, callErr
	}
	err = w.withLocal(maildir, func(st *objectstore.Store) (e error) {
		out, e = st.ListPermissions(folderID)
		return e
	})
	return out, err
}

func (w *webmailWorkspaceSyncer) SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "set_folder_perm", FolderID: folderID, Username: username, Rights: rights})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error {
		return st.ModifyPermissions(folderID, false, []objectstore.PermissionChange{
			{Op: objectstore.PermAdd, Username: username, Rights: rights},
		})
	})
}

func (w *webmailWorkspaceSyncer) RemoveFolderPermission(maildir string, folderID, memberID int64) error {
	if w.isRemote() {
		_, err := w.call(maildir, podbridge.AdminStoreReq{Op: "remove_folder_perm", FolderID: folderID, MemberID: memberID})
		return err
	}
	return w.withLocal(maildir, func(st *objectstore.Store) error {
		return st.ModifyPermissions(folderID, false, []objectstore.PermissionChange{
			{Op: objectstore.PermRemove, MemberID: memberID},
		})
	})
}
