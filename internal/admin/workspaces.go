package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/workspace"
)

type workspaceCreateReq struct {
	Name          string                          `json:"name"`
	Slug          string                          `json:"slug"`
	Domain        string                          `json:"domain"`
	DomainName    string                          `json:"domain_name"`
	Category      string                          `json:"category"`
	ClientName    string                          `json:"client_name"`
	Description   string                          `json:"description"`
	CopyToMembers bool                            `json:"copy_to_members"`
	MemberSendAs  *bool                           `json:"member_send_as"`
	AutoSentCopy  *bool                           `json:"auto_sent_copy"`
	Members       []directory.TeamWorkspaceMember `json:"members"`
}

type workspaceUpdateReq struct {
	Name          *string `json:"name"`
	Category      *string `json:"category"`
	ClientName    *string `json:"client_name"`
	Description   *string `json:"description"`
	CopyToMembers *bool   `json:"copy_to_members"`
	MemberSendAs  *bool   `json:"member_send_as"`
	AutoSentCopy  *bool   `json:"auto_sent_copy"`
}

type workspaceMembersReq struct {
	Members []directory.TeamWorkspaceMember `json:"members"`
}

type workspaceMemberReq struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	CopyInbox *bool  `json:"copy_inbox"`
}

func (s *Server) workspaceReadFilter(userID int64, r *http.Request) (directory.TeamWorkspaceFilter, bool) {
	q := r.URL.Query()
	flt := directory.TeamWorkspaceFilter{
		Status:   strings.TrimSpace(q.Get("status")),
		Category: strings.TrimSpace(q.Get("category")),
		Query:    strings.TrimSpace(q.Get("query")),
	}
	if s.isSystemReadAdmin(userID) {
		flt.All = true
		return flt, true
	}
	perms := s.adminPerms(userID)
	domains, err := s.dir.ListDomains()
	if err != nil {
		return flt, false
	}
	for i := range domains {
		if domainReadAllowed(perms, domains[i].ID) {
			flt.DomainIDs = append(flt.DomainIDs, domains[i].ID)
		}
	}
	return flt, len(flt.DomainIDs) > 0
}

func (s *Server) canWriteWorkspaceDomain(userID, domainID int64) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	return domainWriteAllowed(s.adminPerms(userID), domainID)
}

func (s *Server) canReadWorkspaceDomain(userID, domainID int64) bool {
	if s.isSystemReadAdmin(userID) {
		return true
	}
	return domainReadAllowed(s.adminPerms(userID), domainID)
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	flt, ok := s.workspaceReadFilter(claimsOf(r).UserID, r)
	if !ok {
		writeJSON(w, map[string]any{"data": []directory.TeamWorkspace{}})
		return
	}
	list, err := s.dir.ListTeamWorkspaces(flt)
	if err != nil {
		s.fail(w, "could not list workspaces", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.TeamWorkspace{}
	}
	writeJSON(w, map[string]any{"data": list})
}

func (s *Server) handleGetWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil {
		s.fail(w, "could not load workspace", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "workspace not found", http.StatusNotFound)
		return
	}
	if !s.canReadWorkspaceDomain(claimsOf(r).UserID, ws.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]any{"data": ws})
}

func (s *Server) resolveWorkspaceCreateDomain(userID int64, req workspaceCreateReq) (string, int64, int, string) {
	domName := strings.ToLower(strings.TrimSpace(req.Domain))
	if domName == "" {
		domName = strings.ToLower(strings.TrimSpace(req.DomainName))
	}
	if domName == "" {
		return "", 0, http.StatusBadRequest, "domain is required"
	}
	domID, _, found, err := s.dir.DomainScope(domName)
	if err != nil {
		return "", 0, http.StatusInternalServerError, "could not resolve domain"
	}
	if !found {
		return "", 0, http.StatusNotFound, "domain not found"
	}
	if !s.canWriteWorkspaceDomain(userID, domID) {
		return "", 0, http.StatusForbidden, "forbidden: requires write scope on workspace domain"
	}
	return domName, domID, 0, ""
}

func (s *Server) validateWorkspaceMembers(userID, domID int64, members []directory.TeamWorkspaceMember) ([]directory.TeamWorkspaceMember, int, string) {
	if len(members) == 0 {
		return []directory.TeamWorkspaceMember{}, 0, ""
	}
	addrs := make([]string, len(members))
	for i := range members {
		addrs[i] = strings.ToLower(strings.TrimSpace(members[i].Email))
	}
	if bad, ok := s.addressScopeError(s.adminPerms(userID), addrs); !ok {
		return nil, http.StatusForbidden, scopeRefusal("workspace member", bad)
	}
	canon, bad, err := s.canonicalGrantees(addrs)
	if err != nil {
		return nil, http.StatusInternalServerError, "could not verify workspace members"
	}
	if bad != "" {
		return nil, http.StatusNotFound, "no such user: " + bad
	}
	if foreign, err := s.memberOutsideWorkspaceOrg(domID, canon); err != nil {
		return nil, http.StatusInternalServerError, "could not verify organization scope"
	} else if foreign != "" {
		return nil, http.StatusForbidden, "forbidden: member outside workspace organization: " + foreign
	}
	return s.ensureActiveNormalMembers(members, canon)
}

func (s *Server) memberOutsideWorkspaceOrg(wsDomID int64, canon []string) (string, error) {
	wsOrgID := s.workspaceDomainOrgID(wsDomID)
	for _, email := range canon {
		at := strings.LastIndexByte(email, '@')
		if at <= 0 || at == len(email)-1 {
			return email, nil
		}
		mDomID, mOrgID, found, err := s.dir.DomainScope(email[at+1:])
		if err != nil {
			return "", err
		}
		if !found {
			return email, nil
		}
		if mDomID != wsDomID && (wsOrgID == 0 || mOrgID != wsOrgID) {
			return email, nil
		}
	}
	return "", nil
}

func (s *Server) workspaceDomainOrgID(domID int64) int64 {
	domains, err := s.dir.ListDomains()
	if err != nil {
		return 0
	}
	for i := range domains {
		if domains[i].ID == domID {
			return domains[i].OrgID
		}
	}
	return 0
}

func (s *Server) ensureActiveNormalMembers(members []directory.TeamWorkspaceMember, canon []string) ([]directory.TeamWorkspaceMember, int, string) {
	byEmail := make(map[string]directory.TeamWorkspaceMember, len(members))
	for i := range members {
		email := strings.ToLower(strings.TrimSpace(members[i].Email))
		role := strings.ToLower(strings.TrimSpace(members[i].Role))
		if role == "" {
			role = directory.WorkspaceRoleMember
		}
		byEmail[email] = directory.TeamWorkspaceMember{
			Email:     email,
			Role:      role,
			CopyInbox: members[i].CopyInbox,
		}
	}
	out := make([]directory.TeamWorkspaceMember, 0, len(canon))
	for _, email := range canon {
		u, found, err := s.dir.GetUser(email)
		if err != nil {
			return nil, http.StatusInternalServerError, "could not verify member status"
		}
		if !found || u.Status != directory.UserStatusActive {
			return nil, http.StatusBadRequest, "workspace member must be an active user: " + email
		}
		out = append(out, byEmail[email])
	}
	return out, 0, ""
}

func (s *Server) createWorkspaceProvisioned(actor string, req workspaceCreateReq, domName string, domID int64) (directory.TeamWorkspace, int, string, error) {
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	address := slug + "@" + domName
	memberSendAs := true
	if req.MemberSendAs != nil {
		memberSendAs = *req.MemberSendAs
	}
	autoSentCopy := true
	if req.AutoSentCopy != nil {
		autoSentCopy = *req.AutoSentCopy
	}
	maildir, status, errMsg, err := s.provisionWorkspaceMailbox(address, req.Name, req.Description)
	if err != nil || status != 0 {
		return directory.TeamWorkspace{}, status, errMsg, err
	}
	ws, err := s.dir.CreateTeamWorkspaceRecord(directory.TeamWorkspace{
		DomainID: domID, DomainName: domName, Address: address, Name: req.Name, Slug: slug,
		Category: req.Category, ClientName: req.ClientName, Description: req.Description,
		CopyToMembers: req.CopyToMembers, MemberSendAs: memberSendAs, AutoSentCopy: autoSentCopy,
		CreatedBy: actor, Members: req.Members,
	})
	if err != nil {
		s.cleanupFailedWorkspaceUser(address)
		return directory.TeamWorkspace{}, http.StatusBadRequest, "could not create workspace record", err
	}
	if err = workspace.SyncGrants(s.store, maildir, ws); err != nil {
		return ws, http.StatusInternalServerError, "workspace created but failed to sync permissions", err
	}
	return ws, 0, "", nil
}

func (s *Server) provisionWorkspaceMailbox(address, name, desc string) (string, int, string, error) {
	pass, err := workspace.GenerateInternalPassword()
	if err != nil {
		return "", http.StatusInternalServerError, "could not generate internal credential", err
	}
	maildir := s.paths.MaildirFor(address)
	if _, err = s.dir.CreateUser(address, pass, maildir); err != nil {
		return "", http.StatusBadRequest, "could not create workspace mailbox", err
	}
	upd := directory.UserUpdate{
		Status: directory.UserStatusShared, POP3IMAP: true, SMTP: true, Web: true,
		EAS: true, DAV: true, Sieve: true, JMAP: true,
	}
	if u, found, gErr := s.dir.GetUser(address); gErr == nil && found {
		upd = userUpdateFromDetail(u)
		upd.Status = directory.UserStatusShared
	}
	if ok, uErr := s.dir.UpdateUser(address, upd); uErr != nil || !ok {
		s.cleanupFailedWorkspaceUser(address)
		return "", http.StatusInternalServerError, "could not mark workspace mailbox as shared", uErr
	}
	props := map[uint32]string{
		directory.PropDisplayName: strings.TrimSpace(name),
		uint32(mapi.PrComment):    strings.TrimSpace(desc),
	}
	if _, pErr := s.dir.SetUserProperties(address, props); pErr != nil {
		s.cleanupFailedWorkspaceUser(address)
		return "", http.StatusInternalServerError, "could not set workspace mailbox properties", pErr
	}
	return maildir, 0, "", nil
}

func (s *Server) cleanupFailedWorkspaceUser(address string) {
	if _, err := s.dir.DeleteUser(address, true); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.Admin, Name: "workspace.rollback.fail",
			Fields: logging.Fields{"workspace": address}, Err: err.Error(),
		})
	}
}

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	var req workspaceCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	domName, domID, status, msgText := s.resolveWorkspaceCreateDomain(cl.UserID, req)
	if status != 0 {
		http.Error(w, msgText, status)
		return
	}
	cleanMembers, mStatus, mMsg := s.validateWorkspaceMembers(cl.UserID, domID, req.Members)
	if mStatus != 0 {
		http.Error(w, mMsg, mStatus)
		return
	}
	req.Members = cleanMembers
	ws, cStatus, cMsg, err := s.createWorkspaceProvisioned(cl.Login, req, domName, domID)
	if err != nil || cStatus != 0 {
		s.fail(w, cMsg, err, cStatus)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.created", TargetType: "workspace", Target: ws.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": ws.ID, "category": ws.Category, "members": len(ws.Members)}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"data": ws})
}

func (s *Server) loadEditableWorkspace(w http.ResponseWriter, r *http.Request) (directory.TeamWorkspace, bool) {
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil {
		s.fail(w, "could not load workspace", err, http.StatusInternalServerError)
		return directory.TeamWorkspace{}, false
	}
	if !found {
		http.Error(w, "workspace not found", http.StatusNotFound)
		return directory.TeamWorkspace{}, false
	}
	if !s.canWriteWorkspaceDomain(claimsOf(r).UserID, ws.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return directory.TeamWorkspace{}, false
	}
	return ws, true
}

func (s *Server) syncWorkspaceByAddress(ws directory.TeamWorkspace) error {
	u, found, err := s.dir.GetUser(ws.Address)
	if err != nil {
		return err
	}
	if !found || u.Maildir == "" {
		return nil
	}
	return workspace.SyncGrants(s.store, u.Maildir, ws)
}

func (s *Server) updateWorkspaceProps(ws directory.TeamWorkspace) error {
	props := map[uint32]string{
		directory.PropDisplayName: ws.Name,
		uint32(mapi.PrComment):    ws.Description,
	}
	_, err := s.dir.SetUserProperties(ws.Address, props)
	return err
}

func (s *Server) handleUpdateWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	var req workspaceUpdateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd, found, err := s.dir.UpdateTeamWorkspace(ws.ID, directory.TeamWorkspaceUpdate{
		Name: req.Name, Category: req.Category, ClientName: req.ClientName, Description: req.Description,
		CopyToMembers: req.CopyToMembers, MemberSendAs: req.MemberSendAs, AutoSentCopy: req.AutoSentCopy,
	})
	if err != nil {
		s.fail(w, "could not update workspace", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "workspace not found", http.StatusNotFound)
		return
	}
	if err = s.updateWorkspaceProps(upd); err != nil {
		s.fail(w, "could not update workspace profile", err, http.StatusInternalServerError)
		return
	}
	if err = s.syncWorkspaceByAddress(upd); err != nil {
		s.fail(w, "could not sync workspace permissions", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.updated", TargetType: "workspace", Target: upd.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": upd.ID, "copy_to_members": upd.CopyToMembers, "member_send_as": upd.MemberSendAs}),
	})
	writeJSON(w, map[string]any{"data": upd})
}

func (s *Server) handleSetWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	var req workspaceMembersReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	s.applyWorkspaceMembers(w, r, ws, req.Members)
}

func (s *Server) applyWorkspaceMembers(w http.ResponseWriter, r *http.Request, ws directory.TeamWorkspace, raw []directory.TeamWorkspaceMember) {
	cl := claimsOf(r)
	clean, status, msgText := s.validateWorkspaceMembers(cl.UserID, ws.DomainID, raw)
	if status != 0 {
		http.Error(w, msgText, status)
		return
	}
	upd, removed, found, err := s.dir.SetTeamWorkspaceMembers(ws.ID, clean, cl.Login)
	if err != nil {
		s.fail(w, "could not update workspace members", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "workspace not found", http.StatusNotFound)
		return
	}
	if err = s.syncWorkspaceByAddress(upd); err != nil {
		s.fail(w, "could not sync workspace permissions", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.members_updated", TargetType: "workspace", Target: upd.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": upd.ID, "members": len(upd.Members), "removed": len(removed)}),
	})
	writeJSON(w, map[string]any{"data": upd, "removed": removed})
}

func (s *Server) handleAddWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	var req workspaceMemberReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	copyInbox := true
	if req.CopyInbox != nil {
		copyInbox = *req.CopyInbox
	}
	next := upsertWorkspaceMemberSlice(ws.Members, directory.TeamWorkspaceMember{
		Email: req.Email, Role: req.Role, CopyInbox: copyInbox,
	})
	s.applyWorkspaceMembers(w, r, ws, next)
}

func upsertWorkspaceMemberSlice(existing []directory.TeamWorkspaceMember, add directory.TeamWorkspaceMember) []directory.TeamWorkspaceMember {
	email := strings.ToLower(strings.TrimSpace(add.Email))
	add.Email = email
	out := make([]directory.TeamWorkspaceMember, 0, len(existing)+1)
	replaced := false
	for i := range existing {
		if strings.EqualFold(existing[i].Email, email) {
			out = append(out, add)
			replaced = true
			continue
		}
		out = append(out, existing[i])
	}
	if !replaced {
		out = append(out, add)
	}
	return out
}

func (s *Server) handleRemoveWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	next := make([]directory.TeamWorkspaceMember, 0, len(ws.Members))
	for i := range ws.Members {
		if !strings.EqualFold(ws.Members[i].Email, target) {
			next = append(next, ws.Members[i])
		}
	}
	s.applyWorkspaceMembers(w, r, ws, next)
}

func (s *Server) handleArchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	s.setWorkspaceStatusHandler(w, r, directory.WorkspaceStatusArchived, "workspace.archived")
}

func (s *Server) handleUnarchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	s.setWorkspaceStatusHandler(w, r, directory.WorkspaceStatusActive, "workspace.unarchived")
}

func (s *Server) setWorkspaceStatusHandler(w http.ResponseWriter, r *http.Request, status, action string) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	upd, found, err := s.dir.SetTeamWorkspaceStatus(ws.ID, status)
	if err != nil {
		s.fail(w, "could not change workspace status", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "workspace not found", http.StatusNotFound)
		return
	}
	if err = s.syncWorkspaceByAddress(upd); err != nil {
		s.fail(w, "could not sync workspace permissions", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: action, TargetType: "workspace", Target: upd.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": upd.ID, "status": status}),
	})
	writeJSON(w, map[string]any{"data": upd})
}

func (s *Server) handleResyncWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	if err := s.syncWorkspaceByAddress(ws); err != nil {
		s.fail(w, "could not resync workspace permissions", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.resynced", TargetType: "workspace", Target: ws.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": ws.ID}),
	})
	writeJSON(w, map[string]any{"data": ws})
}

func (s *Server) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.loadEditableWorkspace(w, r)
	if !ok {
		return
	}
	delMailbox := strings.EqualFold(r.URL.Query().Get("delete_mailbox"), "true") || r.URL.Query().Get("delete_mailbox") == "1"
	if status, err := s.removeWorkspaceMailboxOrGrants(ws, delMailbox); err != nil {
		msgText := "could not clear workspace permissions"
		if delMailbox {
			msgText = "could not delete workspace mailbox"
		}
		s.fail(w, msgText, err, status)
		return
	}
	if deleted, found, err := s.dir.DeleteTeamWorkspaceRecord(ws.ID); err != nil || !found || deleted.ID == "" {
		s.fail(w, "could not delete workspace", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.deleted", TargetType: "workspace", Target: ws.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": ws.ID, "delete_mailbox": delMailbox}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeWorkspaceMailboxOrGrants(ws directory.TeamWorkspace, delMailbox bool) (int, error) {
	if delMailbox {
		if _, err := s.dir.DeleteUser(ws.Address, true); err != nil {
			return http.StatusConflict, err
		}
		return 0, nil
	}
	u, found, err := s.dir.GetUser(ws.Address)
	if err != nil || !found || u.Maildir == "" {
		return 0, err
	}
	if sErr := workspace.StripGrants(s.store, u.Maildir); sErr != nil {
		return http.StatusInternalServerError, sErr
	}
	return 0, nil
}
