package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// ApprovalStore is the optional directory capability backing four-eyes admin approvals.
type ApprovalStore interface {
	GetApprovalSettings() (directory.ApprovalSettings, bool, error)
	SetApprovalSettings(s directory.ApprovalSettings) error
	CreateApprovalRequest(in directory.ApprovalRequest) (directory.ApprovalRequest, error)
	GetApprovalRequest(id int64) (directory.ApprovalRequest, bool, error)
	ListApprovalRequests(f directory.ApprovalFilter) ([]directory.ApprovalRequest, error)
	ClaimApprovalForExecution(id, approverUserID int64, approverLogin, note string, now time.Time) (directory.ApprovalRequest, error)
	CompleteApprovalExecution(id int64, resultJSON string, execErr error) (directory.ApprovalRequest, error)
	DenyApprovalRequest(id, approverUserID int64, approverLogin, note string, now time.Time) (directory.ApprovalRequest, error)
	CancelApprovalRequest(id, actorUserID int64, actorLogin string, isSysAdmin bool, note string, now time.Time) (directory.ApprovalRequest, error)
	ExecuteApprovalPayload(req directory.ApprovalRequest) (string, error)
}

type approvalSpec struct {
	Action        string
	TargetType    string
	TargetLabel   string
	ScopeDomainID int64
	ScopeOrgID    int64
	Payload       any
}

func (s *Server) approvalStore() (ApprovalStore, bool) {
	st, ok := s.dir.(ApprovalStore)
	return st, ok
}

func (s *Server) registerApprovalRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/approvals/settings", s.protect(http.HandlerFunc(s.handleGetApprovalSettings)))
	mux.Handle("PUT /admin/approvals/settings", s.protect(s.requireSystem(s.handleSetApprovalSettings)))
	mux.Handle("GET /admin/approvals", s.protect(http.HandlerFunc(s.handleListApprovals)))
	mux.Handle("GET /admin/approvals/{id}", s.protect(http.HandlerFunc(s.handleGetApproval)))
	mux.Handle("POST /admin/approvals/{id}/approve", s.protect(http.HandlerFunc(s.handleApproveRequest)))
	mux.Handle("POST /admin/approvals/{id}/deny", s.protect(http.HandlerFunc(s.handleDenyRequest)))
	mux.Handle("POST /admin/approvals/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelRequest)))

	mux.HandleFunc("GET /admin/ui/approvals", s.handleUIApprovals)
	mux.HandleFunc("POST /admin/ui/approvals/settings", s.handleUISaveApprovalSettings)
	mux.HandleFunc("POST /admin/ui/approvals/{id}/approve", s.handleUIApproveRequest)
	mux.HandleFunc("POST /admin/ui/approvals/{id}/deny", s.handleUIDenyRequest)
	mux.HandleFunc("POST /admin/ui/approvals/{id}/cancel", s.handleUICancelRequest)
}

func approvalReasonFromRequest(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("X-Approval-Reason")); h != "" {
		return h
	}
	if q := strings.TrimSpace(r.URL.Query().Get("approval_reason")); q != "" {
		return q
	}
	return strings.TrimSpace(r.FormValue("approval_reason"))
}

func (s *Server) actionRequiresApproval(action string) (bool, error) {
	st, ok := s.approvalStore()
	if !ok {
		return false, nil
	}
	cfg, _, err := st.GetApprovalSettings()
	if err != nil {
		return false, err
	}
	return cfg.RequiresApproval(action), nil
}

func (s *Server) queueApproval(r *http.Request, cl claims, spec approvalSpec) (directory.ApprovalRequest, error) {
	st, ok := s.approvalStore()
	if !ok {
		return directory.ApprovalRequest{}, directory.ErrInvalidApprovalRequest
	}
	raw, err := json.Marshal(spec.Payload)
	if err != nil {
		return directory.ApprovalRequest{}, err
	}
	created, err := st.CreateApprovalRequest(directory.ApprovalRequest{
		Action:            spec.Action,
		TargetType:        spec.TargetType,
		TargetLabel:       spec.TargetLabel,
		ScopeDomainID:     spec.ScopeDomainID,
		ScopeOrgID:        spec.ScopeOrgID,
		PayloadJSON:       string(raw),
		Reason:            approvalReasonFromRequest(r),
		RequestedByUserID: cl.UserID,
		RequestedByLogin:  cl.Login,
	})
	if err != nil {
		return directory.ApprovalRequest{}, err
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "security",
		Action:     "approval.request",
		TargetType: spec.TargetType,
		Target:     spec.TargetLabel,
		DomainID:   spec.ScopeDomainID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"approval_id": created.ID,
			"action":      created.Action,
			"expires_at":  created.ExpiresAt,
		}),
	})
	return created, nil
}

// maybeQueueApprovalREST returns true when the request has already been handled
// (either queued as HTTP 202 or failed with an error response).
func (s *Server) maybeQueueApprovalREST(w http.ResponseWriter, r *http.Request, cl claims, spec approvalSpec) bool {
	required, err := s.actionRequiresApproval(spec.Action)
	if err != nil {
		s.fail(w, "could not check approval policy", err, http.StatusInternalServerError)
		return true
	}
	if !required {
		return false
	}
	created, err := s.queueApproval(r, cl, spec)
	if errors.Is(err, directory.ErrApprovalReasonTooShort) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return true
	}
	if err != nil {
		s.fail(w, "could not create approval request", err, http.StatusInternalServerError)
		return true
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{
		"status":   "pending_approval",
		"approval": created,
	})
	return true
}

// maybeQueueApprovalUI queues a request when dual control is active for spec.Action.
// It returns queued=true when callers must stop immediate execution and render notice.
func (s *Server) maybeQueueApprovalUI(r *http.Request, cl claims, spec approvalSpec) (bool, panelNotice) {
	required, err := s.actionRequiresApproval(spec.Action)
	if err != nil {
		return true, s.failNotice("approvals.policyReadFailed", err)
	}
	if !required {
		return false, panelNotice{}
	}
	if _, qErr := s.queueApproval(r, cl, spec); errors.Is(qErr, directory.ErrApprovalReasonTooShort) {
		return true, errorNotice("approvals.reasonTooShort")
	} else if qErr != nil {
		return true, s.failNotice("approvals.createFailed", qErr)
	}
	return true, warnNotice("approvals.queued")
}

func (s *Server) canApproveRequestRole(userID int64, req directory.ApprovalRequest) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	switch req.Action {
	case directory.ApprovalActionEDiscoveryExport, directory.ApprovalActionEDiscoveryItemExport:
		return s.hasNamedPerm(userID, directory.PermDiscoveryManagement)
	case directory.ApprovalActionArchivePurge:
		return s.hasNamedPerm(userID, directory.PermComplianceAdmin)
	case directory.ApprovalActionLitigationHoldRemove:
		return s.canApproveHoldRemoval(userID, req)
	case directory.ApprovalActionAliasCreate:
		return s.canApproveAliasCreate(userID, req)
	default:
		return false
	}
}

func (s *Server) canApproveHoldRemoval(userID int64, req directory.ApprovalRequest) bool {
	if req.TargetType == "ediscovery_hold" {
		return s.hasNamedPerm(userID, directory.PermDiscoveryManagement)
	}
	if s.hasNamedPerm(userID, directory.PermComplianceAdmin) {
		return true
	}
	sc, err := s.callerComplianceScopes(userID, true)
	if err != nil {
		return false
	}
	if sc.allWrite {
		return true
	}
	if req.ScopeOrgID > 0 && slices.Contains(sc.orgWriteIDs, req.ScopeOrgID) {
		return true
	}
	return req.ScopeDomainID > 0 && slices.Contains(sc.domWriteIDs, req.ScopeDomainID)
}

func (s *Server) canViewApproval(userID int64, req directory.ApprovalRequest) bool {
	return s.isSystemReadAdmin(userID) ||
		req.RequestedByUserID == userID ||
		s.canApproveRequestRole(userID, req)
}

func (s *Server) hasValidItemExportApproval(r *http.Request, email string, mid int64, storeName string) bool {
	id, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("approval_id")), 10, 64)
	if err != nil || id <= 0 {
		return false
	}
	st, ok := s.approvalStore()
	if !ok {
		return false
	}
	req, found, gErr := st.GetApprovalRequest(id)
	if gErr != nil || !found {
		return false
	}
	return itemExportApprovalMatches(req, email, mid, storeName)
}

func itemExportApprovalMatches(req directory.ApprovalRequest, email string, mid int64, storeName string) bool {
	if req.Action != directory.ApprovalActionEDiscoveryItemExport || req.Status != directory.ApprovalStatusExecuted || req.ExpiresAt <= time.Now().Unix() {
		return false
	}
	var p directory.ApprovalItemExportPayload
	if err := json.Unmarshal([]byte(req.PayloadJSON), &p); err != nil {
		return false
	}
	return strings.EqualFold(p.Email, email) && p.MessageID == mid && strings.EqualFold(p.Store, strings.TrimSpace(storeName))
}

func permsIncludeSystemAdmin(perms []directory.Permission) bool {
	return hasPerm(perms, directory.PermSystemAdmin, "")
}

func roleUpdateEscalatesSystemAdmin(cur directory.RoleDetail, newPerms []directory.Permission, newUserIDs []int64) bool {
	hadSys := permsIncludeSystemAdmin(cur.Permissions)
	hasSys := permsIncludeSystemAdmin(newPerms)
	if !hasSys {
		return false
	}
	if !hadSys {
		return true
	}
	for _, uid := range newUserIDs {
		if !slices.Contains(cur.UserIDs, uid) {
			return true
		}
	}
	return false
}

func holdUpdateWeakens(oldEnabled bool, oldExpires int64, newEnabled bool, newExpires int64) bool {
	if !oldEnabled {
		return false
	}
	if !newEnabled {
		return true
	}
	return newExpires > 0 && (oldExpires == 0 || newExpires < oldExpires)
}

func (s *Server) handleGetApprovalSettings(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if !s.hasPanelAccess(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetApprovalSettings()
	if err != nil {
		s.fail(w, "could not read approval settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type approvalSettingsPatch struct {
	Enabled         *bool    `json:"enabled"`
	TTLHours        *int     `json:"ttl_hours"`
	MinReasonLen    *int     `json:"min_reason_len"`
	RequiredActions []string `json:"required_actions"`
}

func (s *Server) handleSetApprovalSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	var patch approvalSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, _, err := st.GetApprovalSettings()
	if err != nil {
		s.fail(w, "could not read approval settings", err, http.StatusInternalServerError)
		return
	}
	cur = mergeApprovalSettings(cur, patch)
	if err := st.SetApprovalSettings(cur); err != nil {
		if errors.Is(err, directory.ErrInvalidApprovalSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not save approval settings", err, http.StatusInternalServerError)
		return
	}
	updated, _, gErr := st.GetApprovalSettings()
	if gErr != nil {
		s.fail(w, "could not reload approval settings", gErr, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "approval_settings.update", logging.Fields{
		"enabled": updated.Enabled, "ttl_hours": updated.TTLHours, "min_reason_len": updated.MinReasonLen,
		"required_actions": updated.RequiredActions,
	})
	writeJSON(w, updated)
}

func mergeApprovalSettings(cur directory.ApprovalSettings, patch approvalSettingsPatch) directory.ApprovalSettings {
	if patch.Enabled != nil {
		cur.Enabled = *patch.Enabled
	}
	if patch.TTLHours != nil {
		cur.TTLHours = *patch.TTLHours
	}
	if patch.MinReasonLen != nil {
		cur.MinReasonLen = *patch.MinReasonLen
	}
	if patch.RequiredActions != nil {
		cur.RequiredActions = patch.RequiredActions
	}
	return cur
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	limit := 200
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	items, err := st.ListApprovalRequests(directory.ApprovalFilter{
		Status: q.Get("status"), Action: q.Get("action"), Limit: limit,
	})
	if err != nil {
		s.fail(w, "could not list approvals", err, http.StatusInternalServerError)
		return
	}
	uid := claimsOf(r).UserID
	out := make([]directory.ApprovalRequest, 0, len(items))
	for i := range items {
		if s.canViewApproval(uid, items[i]) {
			out = append(out, items[i])
		}
	}
	writeJSON(w, map[string]any{"approvals": out})
}

func (s *Server) handleGetApproval(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	req, found, err := st.GetApprovalRequest(id)
	if err != nil {
		s.fail(w, "could not load approval", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "approval request not found", http.StatusNotFound)
		return
	}
	if !s.canViewApproval(claimsOf(r).UserID, req) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, req)
}

func readApprovalNote(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	var body struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return ""
	}
	return strings.TrimSpace(body.Note)
}

func (s *Server) approveAndExecute(r *http.Request, st ApprovalStore, cl claims, id int64, note string) (directory.ApprovalRequest, int, string, error) {
	cur, found, err := st.GetApprovalRequest(id)
	if err != nil {
		return directory.ApprovalRequest{}, http.StatusInternalServerError, "could not load approval", err
	}
	if !found {
		return directory.ApprovalRequest{}, http.StatusNotFound, "approval request not found", nil
	}
	if !s.canApproveRequestRole(cl.UserID, cur) {
		return directory.ApprovalRequest{}, http.StatusForbidden, "forbidden: insufficient authority to approve this action", nil
	}
	if cur.RequestedByUserID == cl.UserID {
		return directory.ApprovalRequest{}, http.StatusForbidden, directory.ErrApprovalSelfDecisionForbidden.Error(), nil
	}
	claimed, err := st.ClaimApprovalForExecution(id, cl.UserID, cl.Login, note, time.Now())
	if err != nil {
		code, msg := mapApprovalErr(err)
		return directory.ApprovalRequest{}, code, msg, nil
	}
	resJSON, execErr := st.ExecuteApprovalPayload(claimed)
	if execErr == nil && claimed.Action == directory.ApprovalActionEDiscoveryExport && s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	done, cErr := st.CompleteApprovalExecution(id, resJSON, execErr)
	if cErr != nil {
		return directory.ApprovalRequest{}, http.StatusInternalServerError, "could not finalize approval", cErr
	}
	s.auditApprovalDecision(r, done, execErr)
	return done, http.StatusOK, "", nil
}

func (s *Server) auditApprovalDecision(r *http.Request, done directory.ApprovalRequest, execErr error) {
	action := "approval.execute"
	details := map[string]any{"approval_id": done.ID, "action": done.Action, "requested_by": done.RequestedByLogin}
	if execErr != nil {
		action = "approval.execute_failed"
		details["error"] = execErr.Error()
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: action, TargetType: done.TargetType, Target: done.TargetLabel,
		DomainID: done.ScopeDomainID, DetailsJSON: encodeSanitizedDetails(details),
	})
}

func mapApprovalErr(err error) (int, string) {
	switch {
	case errors.Is(err, directory.ErrApprovalNotFound):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, directory.ErrApprovalSelfDecisionForbidden):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, directory.ErrApprovalExpired), errors.Is(err, directory.ErrApprovalInvalidTransition):
		return http.StatusConflict, err.Error()
	default:
		return http.StatusInternalServerError, "approval transition failed"
	}
}

func (s *Server) handleApproveRequest(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	done, status, msg, err := s.approveAndExecute(r, st, claimsOf(r), id, readApprovalNote(r))
	if err != nil {
		s.fail(w, msg, err, status)
		return
	}
	if msg != "" {
		http.Error(w, msg, status)
		return
	}
	writeJSON(w, done)
}

func (s *Server) handleDenyRequest(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	cl := claimsOf(r)
	cur, found, err := st.GetApprovalRequest(id)
	if err != nil {
		s.fail(w, "could not load approval", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "approval request not found", http.StatusNotFound)
		return
	}
	if !s.canApproveRequestRole(cl.UserID, cur) {
		http.Error(w, "forbidden: insufficient authority to deny this action", http.StatusForbidden)
		return
	}
	denied, dErr := st.DenyApprovalRequest(id, cl.UserID, cl.Login, readApprovalNote(r), time.Now())
	if dErr != nil {
		code, msg := mapApprovalErr(dErr)
		http.Error(w, msg, code)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "approval.deny", TargetType: denied.TargetType, Target: denied.TargetLabel,
		DomainID: denied.ScopeDomainID, DetailsJSON: encodeSanitizedDetails(map[string]any{"approval_id": denied.ID, "action": denied.Action}),
	})
	writeJSON(w, denied)
}

func (s *Server) handleCancelRequest(w http.ResponseWriter, r *http.Request) {
	st, ok := s.approvalStore()
	if !ok {
		http.Error(w, "approvals unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "approval id")
	if !idOK {
		return
	}
	cl := claimsOf(r)
	cancelled, err := st.CancelApprovalRequest(id, cl.UserID, cl.Login, s.isSystemAdmin(cl.UserID), readApprovalNote(r), time.Now())
	if err != nil {
		code, msg := mapApprovalErr(err)
		http.Error(w, msg, code)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "approval.cancel", TargetType: cancelled.TargetType, Target: cancelled.TargetLabel,
		DomainID: cancelled.ScopeDomainID, DetailsJSON: encodeSanitizedDetails(map[string]any{"approval_id": cancelled.ID, "action": cancelled.Action}),
	})
	writeJSON(w, cancelled)
}
