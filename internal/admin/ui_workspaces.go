package admin

import (
	"fmt"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type workspaceRowView struct {
	ID            string
	Name          string
	Address       string
	ClientName    string
	Status        string
	StatusLabel   string
	CategoryLabel string
	MemberCount   int
	CanWrite      bool
}

func workspaceCategoryLabel(cat string) string {
	switch cat {
	case directory.WorkspaceCategoryClient:
		return "workspaces.catClient"
	case directory.WorkspaceCategoryTeam:
		return "workspaces.catTeam"
	default:
		return "workspaces.catProject"
	}
}

func workspaceStatusLabel(status string) string {
	if status == directory.WorkspaceStatusArchived {
		return "workspaces.statusArchived"
	}
	return "workspaces.statusActive"
}

func parseWorkspaceMembersText(raw string) ([]directory.TeamWorkspaceMember, error) {
	lines := strings.Split(raw, "\n")
	out := make([]directory.TeamWorkspaceMember, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		email, role := line, directory.WorkspaceRoleMember
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			email = strings.TrimSpace(line[:idx])
			role = strings.ToLower(strings.TrimSpace(line[idx+1:]))
		}
		if email == "" || !strings.Contains(email, "@") {
			return nil, fmt.Errorf("invalid member entry %q", line)
		}
		out = append(out, directory.TeamWorkspaceMember{Email: strings.ToLower(email), Role: role, CopyInbox: true})
	}
	return out, nil
}

func formatWorkspaceMembersText(members []directory.TeamWorkspaceMember) string {
	lines := make([]string, len(members))
	for i := range members {
		lines[i] = members[i].Email + ":" + members[i].Role
	}
	return strings.Join(lines, "\n")
}

func (s *Server) buildWorkspaceListData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	flt, hasScope := s.workspaceReadFilter(cl.UserID, r)
	var list []directory.TeamWorkspace
	var listErr error
	if hasScope {
		list, listErr = s.dir.ListTeamWorkspaces(flt)
	}
	rows := make([]workspaceRowView, len(list))
	for i := range list {
		ws := list[i]
		rows[i] = workspaceRowView{
			ID: ws.ID, Name: ws.Name, Address: ws.Address, ClientName: ws.ClientName,
			Status: ws.Status, StatusLabel: workspaceStatusLabel(ws.Status),
			CategoryLabel: workspaceCategoryLabel(ws.Category), MemberCount: len(ws.Members),
			CanWrite: s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID),
		}
	}
	domains, domErr := s.writableDomainsForWorkspace(cl.UserID)
	if domErr != nil {
		listErr = domErr
	}
	return map[string]any{
		"Nav": "workspaces", "CSRF": csrfCookieValue(r), "Notice": notice,
		"Workspaces": rows, "ListError": s.listFailure("nav.workspaces", listErr),
		"Domains": domains, "CanWrite": len(domains) > 0,
		"FilterStatus": flt.Status, "FilterCategory": flt.Category, "FilterQuery": flt.Query,
	}
}

func (s *Server) writableDomainsForWorkspace(userID int64) ([]directory.DomainInfo, error) {
	all, err := s.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	out := make([]directory.DomainInfo, 0, len(all))
	for i := range all {
		if s.canWriteWorkspaceDomain(userID, all[i].ID) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

func (s *Server) canReadAnyWorkspaceDomain(userID int64) bool {
	if s.isSystemReadAdmin(userID) {
		return true
	}
	perms := s.adminPerms(userID)
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false
	}
	for i := range domains {
		if domainReadAllowed(perms, domains[i].ID) {
			return true
		}
	}
	return false
}

func (s *Server) canWriteAnyWorkspaceDomain(userID int64) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	perms := s.adminPerms(userID)
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false
	}
	for i := range domains {
		if domainWriteAllowed(perms, domains[i].ID) {
			return true
		}
	}
	return false
}

func (s *Server) handleUIWorkspaces(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	s.render(w, r, "workspaces.html", s.buildWorkspaceListData(r, cl, panelNotice{}))
}

func (s *Server) handleUICreateWorkspace(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	notice := s.createWorkspaceFromForm(r, cl)
	s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, notice))
}

func (s *Server) createWorkspaceFromForm(r *http.Request, cl claims) panelNotice {
	members, err := parseWorkspaceMembersText(r.PostFormValue("members"))
	if err != nil {
		return panelNotice{Text: "workspaces.badForm", Kind: "error"}
	}
	sendAs := r.PostFormValue("member_send_as") == "1"
	autoCopy := r.PostFormValue("auto_sent_copy") == "1"
	req := workspaceCreateReq{
		Name: r.PostFormValue("name"), Slug: r.PostFormValue("slug"), Domain: r.PostFormValue("domain"),
		Category: r.PostFormValue("category"), ClientName: r.PostFormValue("client_name"),
		Description: r.PostFormValue("description"), CopyToMembers: r.PostFormValue("copy_to_members") == "1",
		MemberSendAs: &sendAs, AutoSentCopy: &autoCopy, Members: members,
	}
	domName, domID, status, domMsg := s.resolveWorkspaceCreateDomain(cl.UserID, req)
	if status != 0 || domMsg != "" {
		return panelNotice{Text: "workspaces.forbidden", Kind: "error"}
	}
	clean, mStatus, memMsg := s.validateWorkspaceMembers(cl.UserID, domID, req.Members)
	if mStatus != 0 || memMsg != "" {
		return panelNotice{Text: "workspaces.membersFailed", Kind: "error"}
	}
	req.Members = clean
	ws, cStatus, createMsg, cErr := s.createWorkspaceProvisioned(cl.Login, req, domName, domID)
	if cErr != nil || cStatus != 0 || createMsg != "" {
		return panelNotice{Text: "workspaces.createFailed", Kind: "error"}
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.created", TargetType: "workspace", Target: ws.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": ws.ID}),
	})
	return okNotice("workspaces.saved")
}

func (s *Server) handleUIWorkspaceDetail(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canReadWorkspaceDomain(cl.UserID, ws.DomainID) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.render(w, r, "workspace-detail.html", s.buildWorkspaceDetailData(r, cl, ws, panelNotice{}))
}

func (s *Server) buildWorkspaceDetailData(r *http.Request, cl claims, ws directory.TeamWorkspace, notice panelNotice) map[string]any {
	return map[string]any{
		"Nav": "workspaces", "CSRF": csrfCookieValue(r), "Notice": notice,
		"Workspace": ws, "MembersText": formatWorkspaceMembersText(ws.Members),
		"CanWrite": s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID),
	}
}

func (s *Server) handleUIUpdateWorkspace(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID) {
		s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, ws, panelNotice{Text: "workspaces.forbidden", Kind: "error"}))
		return
	}
	name, cat, client, desc := r.PostFormValue("name"), r.PostFormValue("category"), r.PostFormValue("client_name"), r.PostFormValue("description")
	copyMem := r.PostFormValue("copy_to_members") == "1"
	sendAs := r.PostFormValue("member_send_as") == "1"
	autoSent := r.PostFormValue("auto_sent_copy") == "1"
	upd, okUpd, uErr := s.dir.UpdateTeamWorkspace(ws.ID, directory.TeamWorkspaceUpdate{
		Name: &name, Category: &cat, ClientName: &client, Description: &desc,
		CopyToMembers: &copyMem, MemberSendAs: &sendAs, AutoSentCopy: &autoSent,
	})
	if uErr != nil || !okUpd {
		s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, ws, panelNotice{Text: "workspaces.updateFailed", Kind: "error"}))
		return
	}
	if pErr := s.updateWorkspaceProps(upd); pErr != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.Admin, Name: "workspace.props.fail",
			Fields: logging.Fields{"workspace": upd.Address}, Err: pErr.Error(),
		})
	}
	if sErr := s.syncWorkspaceByAddress(upd); sErr != nil {
		s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, upd, panelNotice{Text: "workspaces.resyncFailed", Kind: "error"}))
		return
	}
	s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, upd, okNotice("workspaces.saved")))
}

func (s *Server) handleUISetWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID) {
		s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, ws, panelNotice{Text: "workspaces.forbidden", Kind: "error"}))
		return
	}
	upd, notice := s.applyUISetWorkspaceMembers(r, cl, ws)
	s.render(w, r, "workspace-detail-panel", s.buildWorkspaceDetailData(r, cl, upd, notice))
}

func (s *Server) applyUISetWorkspaceMembers(r *http.Request, cl claims, ws directory.TeamWorkspace) (directory.TeamWorkspace, panelNotice) {
	parsed, pErr := parseWorkspaceMembersText(r.PostFormValue("members"))
	if pErr != nil {
		return ws, panelNotice{Text: "workspaces.badForm", Kind: "error"}
	}
	clean, status, memMsg := s.validateWorkspaceMembers(cl.UserID, ws.DomainID, parsed)
	if status != 0 || memMsg != "" {
		return ws, panelNotice{Text: "workspaces.membersFailed", Kind: "error"}
	}
	upd, removed, okUpd, uErr := s.dir.SetTeamWorkspaceMembers(ws.ID, clean, cl.Login)
	if uErr != nil || !okUpd || s.syncWorkspaceByAddress(upd) != nil {
		return ws, panelNotice{Text: "workspaces.membersFailed", Kind: "error"}
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "workspace", Action: "workspace.members_updated", TargetType: "workspace", Target: upd.Address,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"workspace_id": upd.ID, "members": len(upd.Members), "removed": len(removed)}),
	})
	return upd, okNotice("workspaces.membersSaved")
}

func (s *Server) handleUIArchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	s.uiSetWorkspaceStatus(w, r, directory.WorkspaceStatusArchived, "workspaces.archived")
}

func (s *Server) handleUIUnarchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	s.uiSetWorkspaceStatus(w, r, directory.WorkspaceStatusActive, "workspaces.unarchived")
}

func (s *Server) uiSetWorkspaceStatus(w http.ResponseWriter, r *http.Request, status, okMsg string) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID) {
		s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, panelNotice{Text: "workspaces.forbidden", Kind: "error"}))
		return
	}
	upd, okUpd, uErr := s.dir.SetTeamWorkspaceStatus(ws.ID, status)
	if uErr != nil || !okUpd || s.syncWorkspaceByAddress(upd) != nil {
		s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, panelNotice{Text: "workspaces.updateFailed", Kind: "error"}))
		return
	}
	s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, okNotice(okMsg)))
}

func (s *Server) handleUIResyncWorkspace(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID) {
		s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, panelNotice{Text: "workspaces.forbidden", Kind: "error"}))
		return
	}
	if s.syncWorkspaceByAddress(ws) != nil {
		s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, panelNotice{Text: "workspaces.resyncFailed", Kind: "error"}))
		return
	}
	s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, okNotice("workspaces.resynced")))
}

func (s *Server) handleUIDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWorkspaceDomain, w, r)
	if !ok {
		return
	}
	ws, found, err := s.dir.GetTeamWorkspace(r.PathValue("id"))
	if err != nil || !found || !s.canWriteWorkspaceDomain(cl.UserID, ws.DomainID) {
		s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, panelNotice{Text: "workspaces.forbidden", Kind: "error"}))
		return
	}
	notice := s.deleteUIWorkspace(ws, r.PostFormValue("delete_mailbox") == "1")
	s.render(w, r, "workspaces-panel", s.buildWorkspaceListData(r, cl, notice))
}

func (s *Server) deleteUIWorkspace(ws directory.TeamWorkspace, delMailbox bool) panelNotice {
	if _, err := s.removeWorkspaceMailboxOrGrants(ws, delMailbox); err != nil {
		return panelNotice{Text: "workspaces.deleteFailed", Kind: "error"}
	}
	if deleted, found, dErr := s.dir.DeleteTeamWorkspaceRecord(ws.ID); dErr != nil || !found || deleted.ID == "" {
		return panelNotice{Text: "workspaces.deleteFailed", Kind: "error"}
	}
	return okNotice("workspaces.deleted")
}
