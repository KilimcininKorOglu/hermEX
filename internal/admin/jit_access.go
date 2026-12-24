package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/systpl"
)

// JITAccessStore is the optional directory capability backing Just-In-Time privileged access.
type JITAccessStore interface {
	GetJITAccessSettings() (directory.JITAccessSettings, bool, error)
	SetJITAccessSettings(s directory.JITAccessSettings) error
	CreateJITEligibility(in directory.JITEligibility) (directory.JITEligibility, error)
	ListJITEligibilities(userID int64) ([]directory.JITEligibility, error)
	DeleteJITEligibility(id int64) (bool, error)
	HasJITEligibility(userID int64) (bool, error)
	CreateDirectJITGrant(userID int64, perm directory.Permission, durationMin int, reason, actor string) (directory.JITGrant, error)
	RequestJITGrant(userID int64, perm directory.Permission, durationMin int, reason, actor string) (directory.JITGrant, error)
	ApproveJITGrant(id int64, approver string, approverUserID int64, note string) (directory.JITGrant, error)
	DenyJITGrant(id int64, actor, note string) (directory.JITGrant, error)
	RevokeJITGrant(id int64, actor, note string) (directory.JITGrant, error)
	ExpireDueJITGrants(nowUnix int64, limit int) ([]directory.JITGrant, error)
	MarkJITGrantExpiredNotified(id, whenUnix int64) error
	GetJITGrant(id int64) (directory.JITGrant, bool, error)
	ListJITGrants(f directory.JITGrantFilter) ([]directory.JITGrant, error)
	ActiveJITGrantIDsForUser(userID, nowUnix int64) ([]int64, error)
}

func (s *Server) jitStore() (JITAccessStore, bool) {
	st, ok := s.dir.(JITAccessStore)
	return st, ok
}

func (s *Server) hasJITEligibility(userID int64) bool {
	st, ok := s.jitStore()
	if !ok {
		return false
	}
	has, err := st.HasJITEligibility(userID)
	return err == nil && has
}

func (s *Server) registerJITAccessRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/jit/settings", s.protect(s.requireSystemRead(s.handleGetJITSettings)))
	mux.Handle("PUT /admin/jit/settings", s.protect(s.requireSystem(s.handleSetJITSettings)))
	mux.Handle("GET /admin/jit/me", s.protect(http.HandlerFunc(s.handleJITMe)))
	mux.Handle("GET /admin/jit/eligibilities", s.protect(s.requireSystemRead(s.handleListJITEligibilities)))
	mux.Handle("POST /admin/jit/eligibilities", s.protect(s.requireSystem(s.handleCreateJITEligibility)))
	mux.Handle("DELETE /admin/jit/eligibilities/{id}", s.protect(s.requireSystem(s.handleDeleteJITEligibility)))
	mux.Handle("GET /admin/jit/grants", s.protect(s.requireSystemRead(s.handleListJITGrants)))
	mux.Handle("GET /admin/jit/grants/{id}", s.protect(http.HandlerFunc(s.handleGetJITGrant)))
	mux.Handle("POST /admin/jit/grants", s.protect(s.requireSystem(s.handleCreateDirectJITGrant)))
	mux.Handle("POST /admin/jit/requests", s.protect(http.HandlerFunc(s.handleRequestJITGrant)))
	mux.Handle("POST /admin/jit/grants/{id}/approve", s.protect(s.requireSystem(s.handleApproveJITGrant)))
	mux.Handle("POST /admin/jit/grants/{id}/deny", s.protect(s.requireSystem(s.handleDenyJITGrant)))
	mux.Handle("POST /admin/jit/grants/{id}/revoke", s.protect(http.HandlerFunc(s.handleRevokeJITGrant)))
	mux.Handle("POST /admin/jit/sweep", s.protect(s.requireSystem(s.handleRunJITSweep)))

	mux.HandleFunc("GET /admin/ui/jit", s.handleUIJIT)
	mux.HandleFunc("POST /admin/ui/jit/settings", s.handleUISaveJITSettings)
	mux.HandleFunc("POST /admin/ui/jit/eligibilities", s.handleUICreateJITEligibility)
	mux.HandleFunc("POST /admin/ui/jit/eligibilities/{id}/delete", s.handleUIDeleteJITEligibility)
	mux.HandleFunc("POST /admin/ui/jit/grants", s.handleUICreateDirectJITGrant)
	mux.HandleFunc("POST /admin/ui/jit/requests", s.handleUIRequestJITGrant)
	mux.HandleFunc("POST /admin/ui/jit/grants/{id}/approve", s.handleUIApproveJITGrant)
	mux.HandleFunc("POST /admin/ui/jit/grants/{id}/deny", s.handleUIDenyJITGrant)
	mux.HandleFunc("POST /admin/ui/jit/grants/{id}/revoke", s.handleUIRevokeJITGrant)
	mux.HandleFunc("POST /admin/ui/jit/sweep", s.handleUISweepJIT)
}

func (s *Server) requireSystemRead(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isSystemReadAdmin(claimsOf(r).UserID) {
			http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

type jitSettingsPatch struct {
	Enabled            *bool    `json:"enabled"`
	DefaultDurationMin *int     `json:"default_duration_min"`
	MaxDurationMin     *int     `json:"max_duration_min"`
	MinReasonLen       *int     `json:"min_reason_len"`
	RequireApproval    *bool    `json:"require_approval"`
	NotifyEnabled      *bool    `json:"notify_enabled"`
	AllowedPermissions []string `json:"allowed_permissions"`
}

func mergeJITSettingsPatch(base directory.JITAccessSettings, req jitSettingsPatch) directory.JITAccessSettings {
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.DefaultDurationMin != nil {
		base.DefaultDurationMin = *req.DefaultDurationMin
	}
	if req.MaxDurationMin != nil {
		base.MaxDurationMin = *req.MaxDurationMin
	}
	if req.MinReasonLen != nil {
		base.MinReasonLen = *req.MinReasonLen
	}
	if req.RequireApproval != nil {
		base.RequireApproval = *req.RequireApproval
	}
	if req.NotifyEnabled != nil {
		base.NotifyEnabled = *req.NotifyEnabled
	}
	if req.AllowedPermissions != nil {
		base.AllowedPermissions = req.AllowedPermissions
	}
	return base
}

var jitErrTable = []struct {
	target error
	status int
	msg    string
}{
	{sql.ErrNoRows, http.StatusNotFound, "not found"},
	{directory.ErrJITSelfApprovalForbidden, http.StatusForbidden, "self-approval of jit requests is forbidden"},
	{directory.ErrJITNotEligible, http.StatusForbidden, "user is not eligible for requested jit permission"},
	{directory.ErrJITDisabled, http.StatusForbidden, "jit access is disabled"},
	{directory.ErrJITPermissionDisallowed, http.StatusForbidden, "permission not allowed for jit access"},
	{directory.ErrJITInvalidTransition, http.StatusConflict, "invalid jit grant status transition"},
	{directory.ErrInvalidJITSettings, http.StatusBadRequest, "invalid jit request"},
	{directory.ErrJITReasonTooShort, http.StatusBadRequest, "jit justification reason is too short"},
	{directory.ErrJITDurationInvalid, http.StatusBadRequest, "jit duration outside policy bounds"},
}

func (s *Server) writeJITError(w http.ResponseWriter, err error) {
	for _, entry := range jitErrTable {
		if errors.Is(err, entry.target) {
			http.Error(w, entry.msg, entry.status)
			return
		}
	}
	s.fail(w, "internal error", err, http.StatusInternalServerError)
}

func (s *Server) handleGetJITSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	cfg, found, err := st.GetJITAccessSettings()
	if err != nil {
		s.fail(w, "could not read jit settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultJITAccessSettings()
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetJITSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	var req jitSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := st.GetJITAccessSettings()
	if err != nil {
		s.fail(w, "could not read jit settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultJITAccessSettings()
	}
	cfg := mergeJITSettingsPatch(cur, req)
	if err := st.SetJITAccessSettings(cfg); err != nil {
		s.writeJITError(w, err)
		return
	}
	if saved, ok, gErr := st.GetJITAccessSettings(); gErr == nil && ok {
		cfg = saved
	}
	s.auditJITAction(r, "jit_settings.update", "jit_access", "global", map[string]any{
		"enabled":              cfg.Enabled,
		"default_duration_min": cfg.DefaultDurationMin,
		"max_duration_min":     cfg.MaxDurationMin,
		"min_reason_len":       cfg.MinReasonLen,
		"require_approval":     cfg.RequireApproval,
		"notify_enabled":       cfg.NotifyEnabled,
		"allowed_permissions":  cfg.AllowedPermissions,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleJITMe(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	eligs, err := st.ListJITEligibilities(cl.UserID)
	if err != nil {
		s.fail(w, "could not list eligibilities", err, http.StatusInternalServerError)
		return
	}
	grants, err := st.ListJITGrants(directory.JITGrantFilter{UserID: cl.UserID, Limit: 50})
	if err != nil {
		s.fail(w, "could not list jit grants", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"eligibilities": eligs, "grants": grants})
}

func (s *Server) handleListJITEligibilities(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	var uid int64
	if raw := strings.TrimSpace(r.URL.Query().Get("user_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid user_id", http.StatusBadRequest)
			return
		}
		uid = parsed
	}
	items, err := st.ListJITEligibilities(uid)
	if err != nil {
		s.fail(w, "could not list eligibilities", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"eligibilities": items})
}

type jitEligibilityReq struct {
	Username        string `json:"username"`
	UserID          int64  `json:"user_id"`
	Permission      string `json:"permission"`
	Params          string `json:"params"`
	MaxDurationMin  int    `json:"max_duration_min"`
	RequireApproval bool   `json:"require_approval"`
	Note            string `json:"note"`
}

func (s *Server) resolveJITUserID(username string, userID int64) (int64, bool, error) {
	if userID > 0 {
		return userID, true, nil
	}
	clean := strings.ToLower(strings.TrimSpace(username))
	if clean == "" {
		return 0, false, nil
	}
	return s.dir.UserID(clean)
}

func (s *Server) handleCreateJITEligibility(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	var req jitEligibilityReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	uid, found, err := s.resolveJITUserID(req.Username, req.UserID)
	if err != nil {
		s.fail(w, "user lookup failed", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	created, err := st.CreateJITEligibility(directory.JITEligibility{
		UserID: uid, Permission: req.Permission, Params: req.Params,
		MaxDurationMin: req.MaxDurationMin, RequireApproval: req.RequireApproval,
		Note: req.Note, CreatedBy: claimsOf(r).Login,
	})
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	s.auditJITAction(r, "jit_eligibility.create", "jit_eligibility", strconv.FormatInt(created.ID, 10), map[string]any{
		"user": created.Username, "permission": created.Permission, "params": created.Params,
		"max_duration_min": created.MaxDurationMin, "require_approval": created.RequireApproval,
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteJITEligibility(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid eligibility id", http.StatusBadRequest)
		return
	}
	deleted, err := st.DeleteJITEligibility(id)
	if err != nil {
		s.fail(w, "could not delete eligibility", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.auditJITAction(r, "jit_eligibility.delete", "jit_eligibility", strconv.FormatInt(id, 10), nil)
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleListJITGrants(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	var uid int64
	if raw := strings.TrimSpace(q.Get("user_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid user_id", http.StatusBadRequest)
			return
		}
		uid = parsed
	}
	items, err := st.ListJITGrants(directory.JITGrantFilter{
		Status:     q.Get("status"),
		UserID:     uid,
		Permission: q.Get("permission"),
		Limit:      200,
	})
	if err != nil {
		s.fail(w, "could not list jit grants", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"grants": items})
}

func (s *Server) handleGetJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	g, found, err := st.GetJITGrant(id)
	if err != nil {
		s.fail(w, "could not load jit grant", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	cl := claimsOf(r)
	if g.UserID != cl.UserID && !s.isSystemReadAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, g)
}

type jitGrantReq struct {
	Username    string `json:"username"`
	UserID      int64  `json:"user_id"`
	Permission  string `json:"permission"`
	Params      string `json:"params"`
	DurationMin int    `json:"duration_min"`
	Reason      string `json:"reason"`
}

func (s *Server) handleCreateDirectJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	var req jitGrantReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	uid, found, err := s.resolveJITUserID(req.Username, req.UserID)
	if err != nil {
		s.fail(w, "user lookup failed", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if strings.TrimSpace(req.Permission) == directory.PermSystemAdmin {
		if s.maybeQueueApprovalREST(w, r, claimsOf(r), approvalSpec{
			Action:      directory.ApprovalActionSystemAdminGrant,
			TargetType:  "user",
			TargetLabel: req.Username,
			Payload: directory.ApprovalSysAdminPayload{
				Kind: "jit_direct", UserID: uid, Username: req.Username, Permission: req.Permission,
				Params: req.Params, DurationMin: req.DurationMin, Reason: req.Reason, Actor: claimsOf(r).Login,
			},
		}) {
			return
		}
	}
	g, err := st.CreateDirectJITGrant(uid, directory.Permission{Name: req.Permission, Params: req.Params}, req.DurationMin, req.Reason, claimsOf(r).Login)
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	s.auditJITAction(r, "jit_grant.create_direct", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "activated")
	writeJSONStatus(w, http.StatusCreated, g)
}

func (s *Server) handleRequestJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	var req jitGrantReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	g, err := st.RequestJITGrant(cl.UserID, directory.Permission{Name: req.Permission, Params: req.Params}, req.DurationMin, req.Reason, cl.Login)
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	action := "jit_grant.request"
	if g.Status == directory.JITStatusActive {
		action = "jit_grant.activate"
	}
	s.auditJITAction(r, action, "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	if g.Status == directory.JITStatusActive {
		s.notifyJITGrant(g, "activated")
	}
	writeJSONStatus(w, http.StatusCreated, g)
}

type jitDecisionReq struct {
	Note string `json:"note"`
}

func (s *Server) handleApproveJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	var req jitDecisionReq
	if r.Body != nil && r.ContentLength != 0 {
		if dErr := json.NewDecoder(r.Body).Decode(&req); dErr != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	cl := claimsOf(r)
	g, err := st.ApproveJITGrant(id, cl.Login, cl.UserID, req.Note)
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	s.auditJITAction(r, "jit_grant.approve", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "approved")
	writeJSON(w, g)
}

func (s *Server) handleDenyJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	var req jitDecisionReq
	if r.Body != nil && r.ContentLength != 0 {
		if dErr := json.NewDecoder(r.Body).Decode(&req); dErr != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	g, err := st.DenyJITGrant(id, claimsOf(r).Login, req.Note)
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	s.auditJITAction(r, "jit_grant.deny", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "denied")
	writeJSON(w, g)
}

func (s *Server) handleRevokeJITGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.jitStore()
	if !ok {
		http.Error(w, "jit access unsupported", http.StatusNotImplemented)
		return
	}
	id, cl, ok := s.loadRevokableJITGrant(w, r, st)
	if !ok {
		return
	}
	var req jitDecisionReq
	if err := decodeOptionalJSON(r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	g, err := st.RevokeJITGrant(id, cl.Login, req.Note)
	if err != nil {
		s.writeJITError(w, err)
		return
	}
	s.auditJITAction(r, "jit_grant.revoke", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "revoked")
	writeJSON(w, g)
}

func (s *Server) loadRevokableJITGrant(w http.ResponseWriter, r *http.Request, st JITAccessStore) (int64, claims, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return 0, claims{}, false
	}
	cur, found, err := st.GetJITGrant(id)
	if err != nil {
		s.fail(w, "could not load jit grant", err, http.StatusInternalServerError)
		return 0, claims{}, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return 0, claims{}, false
	}
	cl := claimsOf(r)
	if cur.UserID != cl.UserID && !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return 0, claims{}, false
	}
	return id, cl, true
}

func (s *Server) handleRunJITSweep(w http.ResponseWriter, r *http.Request) {
	expired, err := s.RunJITGrantsSweep(r.Context(), time.Now().UTC(), 200)
	if err != nil {
		s.fail(w, "jit sweep failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"expired": expired})
}

// RunJITGrantsSweep transitions overdue active JIT grants to expired, records
// immutable audit events, and sends optional notification emails.
func (s *Server) RunJITGrantsSweep(ctx context.Context, now time.Time, limit int) (int, error) {
	st, ok := s.jitStore()
	if !ok {
		return 0, nil
	}
	due, err := st.ExpireDueJITGrants(now.Unix(), limit)
	if err != nil {
		return 0, err
	}
	for _, g := range due {
		s.auditJITSystemAction("jit_grant.expire", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
		if s.notifyJITGrantCtx(ctx, g, "expired") {
			if mErr := st.MarkJITGrantExpiredNotified(g.ID, now.Unix()); mErr != nil && s.logger != nil {
				s.logger.Warn(logging.Admin, "jit_access.mark_notified_failed", logging.Fields{"id": g.ID, "err": mErr.Error()})
			}
		}
	}
	return len(due), nil
}

func jitGrantAuditDetails(g directory.JITGrant) map[string]any {
	return map[string]any{
		"user":       g.Username,
		"permission": g.Permission,
		"params":     g.Params,
		"status":     g.Status,
		"reason":     g.Reason,
		"starts_at":  g.StartsAt,
		"expires_at": g.ExpiresAt,
	}
}

func (s *Server) auditJITAction(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "jit_access",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) auditJITSystemAction(action, targetType, target string, details map[string]any) {
	s.recordAudit(nil, directory.AuditEvent{
		Source:      directory.AuditSourceAdminAPI,
		Category:    "jit_access",
		Action:      action,
		Actor:       "system",
		ActorType:   directory.AuditActorSystem,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) notifyJITGrant(g directory.JITGrant, event string) {
	if s.notifyJITGrantCtx(context.Background(), g, event) {
		return
	}
}

func (s *Server) notifyJITGrantCtx(ctx context.Context, g directory.JITGrant, event string) bool {
	if s.expGrantSender == nil || g.Username == "" {
		return false
	}
	st, ok := s.jitStore()
	if !ok {
		return false
	}
	cfg, _, err := st.GetJITAccessSettings()
	if err != nil || !cfg.NotifyEnabled {
		return false
	}
	fromHeader := s.notificationFromHeader(g.Username)
	subject := fmt.Sprintf("JIT privileged access %s: %s", event, g.Permission)
	expUTC := time.Unix(g.ExpiresAt, 0).UTC().Format(time.RFC3339)
	plain := fmt.Sprintf(
		"Grant ID: %d\nPermission: %s %s\nStatus: %s\nReason: %s\nExpires At (UTC): %s\n",
		g.ID, g.Permission, g.Params, g.Status, g.Reason, expUTC,
	)
	htmlBody := fmt.Sprintf(
		"<html><body><h3>%s</h3><p>Grant ID: %d<br>Permission: %s %s<br>Status: %s<br>Reason: %s<br>Expires At (UTC): %s</p></body></html>",
		html.EscapeString(subject), g.ID, html.EscapeString(g.Permission), html.EscapeString(g.Params),
		html.EscapeString(g.Status), html.EscapeString(g.Reason), html.EscapeString(expUTC),
	)
	raw, bErr := systpl.BuildMultipartEmail(fromHeader, g.Username, subject, plain, htmlBody, "auto-generated", "", time.Now().UTC())
	if bErr != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "jit_access.notify_build_failed", logging.Fields{"id": g.ID, "event": event, "err": bErr.Error()})
		}
		return false
	}
	if sErr := s.expGrantSender(ctx, g.Username, raw); sErr != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "jit_access.notify_failed", logging.Fields{"id": g.ID, "event": event, "err": sErr.Error()})
		}
		return false
	}
	return true
}
