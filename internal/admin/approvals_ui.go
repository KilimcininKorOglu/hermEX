package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type approvalActionCheck struct {
	Key     string
	Label   string
	Checked bool
}

type approvalRowView struct {
	ID           int64
	Action       string
	Target       string
	Reason       string
	Status       string
	RequestedBy  string
	DecidedBy    string
	ExpiresAt    string
	ErrorText    string
	DownloadPath string
	CanDecide    bool
	CanCancel    bool
	IsPending    bool
}

func (s *Server) handleUIApprovals(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.hasPanelAccess(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "approvals.html", s.approvalsPageData(r, cl, panelNotice{}))
}

func (s *Server) approvalsPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":     "approvals",
		"CSRF":    csrfCookieValue(r),
		"Notice":  notice,
		"System":  s.isSystemAdmin(cl.UserID),
		"Actions": buildApprovalActionChecks(nil),
	}
	st, ok := s.approvalStore()
	if !ok {
		data["Error"] = "approvals.unsupported"
		return data
	}
	cfg, _, sErr := st.GetApprovalSettings()
	if sErr != nil {
		data["Error"] = "approvals.loadFailed"
		return data
	}
	data["Settings"] = cfg
	data["Actions"] = buildApprovalActionChecks(cfg.RequiredActions)
	s.fillAliasRequestSettingsData(data)
	items, err := st.ListApprovalRequests(directory.ApprovalFilter{Limit: 200})
	if err != nil {
		data["RequestsError"] = "approvals.loadFailed"
		return data
	}
	data["Requests"] = s.buildApprovalRows(cl, items)
	return data
}

func buildApprovalActionChecks(selected []string) []approvalActionCheck {
	labels := map[string]string{
		directory.ApprovalActionEDiscoveryExport:     "approvals.actionEDiscoveryExport",
		directory.ApprovalActionSystemAdminGrant:     "approvals.actionSystemAdminGrant",
		directory.ApprovalActionDomainDelete:         "approvals.actionDomainDelete",
		directory.ApprovalActionArchivePurge:         "approvals.actionArchivePurge",
		directory.ApprovalActionLitigationHoldRemove: "approvals.actionLitigationHoldRemove",
	}
	out := make([]approvalActionCheck, 0, len(directory.DefaultApprovalActions))
	for _, key := range directory.DefaultApprovalActions {
		out = append(out, approvalActionCheck{
			Key:     key,
			Label:   labels[key],
			Checked: slices.Contains(selected, key),
		})
	}
	return out
}

func (s *Server) buildApprovalRows(cl claims, items []directory.ApprovalRequest) []approvalRowView {
	isSys := s.isSystemAdmin(cl.UserID)
	out := make([]approvalRowView, 0, len(items))
	for i := range items {
		it := items[i]
		if !s.canViewApproval(cl.UserID, it) {
			continue
		}
		isPending := it.Status == directory.ApprovalStatusPending
		canRole := s.canApproveRequestRole(cl.UserID, it)
		out = append(out, approvalRowView{
			ID:           it.ID,
			Action:       it.Action,
			Target:       it.TargetType + ": " + it.TargetLabel,
			Reason:       it.Reason,
			Status:       it.Status,
			RequestedBy:  it.RequestedByLogin,
			DecidedBy:    it.DecidedByLogin,
			ExpiresAt:    time.Unix(it.ExpiresAt, 0).UTC().Format("2006-01-02 15:04Z"),
			ErrorText:    it.ErrorText,
			DownloadPath: approvalUIDownloadPath(it),
			IsPending:    isPending,
			CanDecide:    isPending && canRole && it.RequestedByUserID != cl.UserID,
			CanCancel:    isPending && (isSys || it.RequestedByUserID == cl.UserID),
		})
	}
	return out
}

func approvalUIDownloadPath(it directory.ApprovalRequest) string {
	if it.Action != directory.ApprovalActionEDiscoveryItemExport || it.Status != directory.ApprovalStatusExecuted {
		return ""
	}
	var res map[string]string
	if err := json.Unmarshal([]byte(it.ResultJSON), &res); err != nil {
		return ""
	}
	return res["ui_download_path"]
}

func (s *Server) handleUISaveApprovalSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.approvalStore()
	if !hasStore {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.unsupported")))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.saveFailed")))
		return
	}
	actions := r.Form["required_actions"]
	if actions == nil {
		actions = []string{}
	}
	cfg := directory.ApprovalSettings{
		Enabled:         formCheck(r, "enabled"),
		TTLHours:        formInt(r, "ttl_hours"),
		MinReasonLen:    formInt(r, "min_reason_len"),
		RequiredActions: actions,
	}
	if err := st.SetApprovalSettings(cfg); err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, s.failNotice("approvals.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "approval_settings.update", logging.Fields{
		"enabled": cfg.Enabled, "ttl_hours": cfg.TTLHours, "min_reason_len": cfg.MinReasonLen,
		"required_actions": cfg.RequiredActions,
	})
	s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, okNotice("approvals.saved")))
}

func (s *Server) handleUIApproveRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiSessionAndCSRF(w, r)
	if !ok {
		return
	}
	st, hasStore := s.approvalStore()
	if !hasStore {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.unsupported")))
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	done, _, msg, err := s.approveAndExecute(r, st, cl, id, strings.TrimSpace(r.FormValue("note")))
	if err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, s.failNotice("approvals.actionFailed", err)))
		return
	}
	if msg != "" {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.actionForbidden")))
		return
	}
	if done.Status == directory.ApprovalStatusFailed {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.executionFailed")))
		return
	}
	s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, okNotice("approvals.executed")))
}

func (s *Server) handleUIDenyRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiSessionAndCSRF(w, r)
	if !ok {
		return
	}
	st, hasStore := s.approvalStore()
	if !hasStore {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.unsupported")))
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	cur, found, err := st.GetApprovalRequest(id)
	if err != nil || !found || !s.canApproveRequestRole(cl.UserID, cur) {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.actionForbidden")))
		return
	}
	denied, dErr := st.DenyApprovalRequest(id, cl.UserID, cl.Login, strings.TrimSpace(r.FormValue("note")), time.Now())
	if dErr != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, s.failNotice("approvals.actionFailed", dErr)))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "approval.deny", TargetType: denied.TargetType, Target: denied.TargetLabel,
		DomainID: denied.ScopeDomainID, DetailsJSON: encodeSanitizedDetails(map[string]any{"approval_id": denied.ID, "action": denied.Action}),
	})
	s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, okNotice("approvals.denied")))
}

func (s *Server) handleUICancelRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiSessionAndCSRF(w, r)
	if !ok {
		return
	}
	st, hasStore := s.approvalStore()
	if !hasStore {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.unsupported")))
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	cancelled, err := st.CancelApprovalRequest(id, cl.UserID, cl.Login, s.isSystemAdmin(cl.UserID), strings.TrimSpace(r.FormValue("note")), time.Now())
	if err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, s.failNotice("approvals.actionFailed", err)))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "approval.cancel", TargetType: cancelled.TargetType, Target: cancelled.TargetLabel,
		DomainID: cancelled.ScopeDomainID, DetailsJSON: encodeSanitizedDetails(map[string]any{"approval_id": cancelled.ID, "action": cancelled.Action}),
	})
	s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, okNotice("approvals.cancelled")))
}
