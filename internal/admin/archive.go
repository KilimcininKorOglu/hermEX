package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) requireUserOrComplianceScope(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, found, err := s.dir.GetUser(r.PathValue("email"))
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		uid := claimsOf(r).UserID
		perms := s.adminPerms(uid)
		var allowed bool
		if isReadMethod(r.Method) {
			allowed = domainReadAllowed(perms, u.DomainID) || s.hasNamedPerm(uid, directory.PermComplianceAdmin)
		} else {
			allowed = domainWriteAllowed(perms, u.DomainID) || s.hasNamedPerm(uid, directory.PermComplianceAdmin)
		}
		if !allowed {
			http.Error(w, "forbidden: requires domain or compliance administrator", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) archiveMaildirFor(email string) string {
	type archivePathProvider interface {
		ArchiveMaildirFor(string) string
	}
	if ap, ok := s.paths.(archivePathProvider); ok {
		return ap.ArchiveMaildirFor(email)
	}
	if s.paths == nil {
		return ""
	}
	return filepath.Clean(s.paths.MaildirFor(email) + "_archive")
}

func (s *Server) handleGetUserRetention(w http.ResponseWriter, r *http.Request) {
	st, found, err := s.dir.GetUserRetentionState(r.PathValue("email"))
	if err != nil {
		s.fail(w, "could not read user retention state", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetUserRetention(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	var req struct {
		RetentionPolicyID *int64 `json:"retention_policy_id"`
		RetentionHold     bool   `json:"retention_hold"`
		HoldComment       string `json:"retention_hold_comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid retention JSON", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetUserRetention(email, req.RetentionPolicyID, req.RetentionHold, req.HoldComment)
	if err != nil {
		s.fail(w, "could not save user retention state", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	updated, reloaded, rErr := s.dir.GetUserRetentionState(email)
	if rErr != nil {
		s.fail(w, "could not read user retention state", rErr, http.StatusInternalServerError)
		return
	}
	if !reloaded {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "user_retention.update", logging.Fields{
		"email": email, "policy_id": req.RetentionPolicyID, "retention_hold": req.RetentionHold,
	})
	writeJSON(w, updated)
}

func (s *Server) handleGetUserArchive(w http.ResponseWriter, r *http.Request) {
	st, found, err := s.dir.GetUserArchiveStatus(r.PathValue("email"))
	if err != nil {
		s.fail(w, "could not read archive status", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleEnableUserArchive(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	var req struct {
		DisplayName string `json:"display_name"`
		QuotaKB     *int64 `json:"quota_kb"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid archive JSON", http.StatusBadRequest)
			return
		}
	}
	st, err := s.dir.EnableUserArchive(email, s.archiveMaildirFor(email), req.DisplayName, req.QuotaKB)
	if err != nil {
		s.fail(w, "could not enable archive mailbox", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "online_archive.enable", logging.Fields{
		"email": email, "quota_kb": st.QuotaKB,
	})
	writeJSON(w, st)
}

func (s *Server) handleDisableUserArchive(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	found, err := s.dir.DisableUserArchive(email)
	if err != nil {
		s.fail(w, "could not disable archive mailbox", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "online_archive.disable", logging.Fields{"email": email})
	st, reloaded, rErr := s.dir.GetUserArchiveStatus(email)
	if rErr != nil {
		s.fail(w, "could not read archive status", rErr, http.StatusInternalServerError)
		return
	}
	if !reloaded {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleUpdateUserArchive(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	var req struct {
		DisplayName string `json:"display_name"`
		QuotaKB     *int64 `json:"quota_kb"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid archive update JSON", http.StatusBadRequest)
		return
	}
	found, err := s.dir.UpdateUserArchive(email, req.DisplayName, req.QuotaKB)
	if err != nil {
		s.fail(w, "could not update archive mailbox", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "online_archive.update", logging.Fields{"email": email, "quota_kb": req.QuotaKB})
	st, reloaded, rErr := s.dir.GetUserArchiveStatus(email)
	if rErr != nil {
		s.fail(w, "could not read archive status", rErr, http.StatusInternalServerError)
		return
	}
	if !reloaded {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handlePurgeUserArchive(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	u, exists, gErr := s.dir.GetUser(email)
	if gErr != nil {
		s.fail(w, "could not load user", gErr, http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if s.maybeQueueApprovalREST(w, r, claimsOf(r), approvalSpec{
		Action:        directory.ApprovalActionArchivePurge,
		TargetType:    "user",
		TargetLabel:   u.Username,
		ScopeDomainID: u.DomainID,
		Payload:       directory.ApprovalArchivePurgePayload{Email: u.Username},
	}) {
		return
	}
	found, err := s.dir.PurgeUserArchive(email)
	if errors.Is(err, directory.ErrLitigationHoldActive) {
		http.Error(w, "litigation hold is active", http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "could not purge archive mailbox", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "online_archive.purge", logging.Fields{"email": email})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) addUserArchiveAndRetention(data map[string]any, failed readFailures, username string) {
	arch, _, aErr := s.dir.GetUserArchiveStatus(username)
	if s.noteRead(failed, "archive", "what.archive", aErr) {
		data["Archive"] = arch
		data["ArchiveQuotaMB"] = arch.QuotaKB / 1024
	}
	retState, _, rErr := s.dir.GetUserRetentionState(username)
	policies, pErr := s.dir.ListRetentionPolicies()
	if s.noteRead(failed, "retention", "what.userRetention", errors.Join(rErr, pErr)) {
		data["UserRetention"] = retState
		data["RetentionPolicies"] = policies
	}
}

func (s *Server) uiAuthorizedUserOrCompliance(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	if s.isSystemAdmin(cl.UserID) || s.hasNamedPerm(cl.UserID, directory.PermComplianceAdmin) {
		return cl, true
	}
	http.Error(w, "forbidden: requires administrator privileges", http.StatusForbidden)
	return claims{}, false
}

func (s *Server) handleUISetUserRetention(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorizedUserOrCompliance(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	var pidPtr *int64
	if raw := strings.TrimSpace(r.PostFormValue("retention_policy_id")); raw != "" && raw != "0" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			pidPtr = &parsed
		}
	}
	hold := formChecked(r, "retention_hold")
	comment := r.PostFormValue("retention_hold_comment")
	data := map[string]any{}
	if found, err := s.dir.SetUserRetention(email, pidPtr, hold, comment); err != nil {
		data["Error"] = s.notice("userDetail.saveFailed", err)
	} else if !found {
		data["Error"] = "userDetail.noSuchUser"
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUIEnableUserArchive(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorizedUserOrCompliance(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	qKB := archiveQuotaKBFromForm(r)
	data := map[string]any{}
	if _, err := s.dir.EnableUserArchive(email, s.archiveMaildirFor(email), r.PostFormValue("display_name"), qKB); err != nil {
		data["Error"] = s.notice("onlineArchive.saveFailed", err)
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUIDisableUserArchive(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorizedUserOrCompliance(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	data := map[string]any{}
	if found, err := s.dir.DisableUserArchive(email); err != nil {
		data["Error"] = s.notice("onlineArchive.saveFailed", err)
	} else if !found {
		data["Error"] = "userDetail.noSuchUser"
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUIUpdateUserArchive(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorizedUserOrCompliance(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	qKB := archiveQuotaKBFromForm(r)
	data := map[string]any{}
	if found, err := s.dir.UpdateUserArchive(email, r.PostFormValue("display_name"), qKB); err != nil {
		data["Error"] = s.notice("onlineArchive.saveFailed", err)
	} else if !found {
		data["Error"] = "userDetail.noSuchUser"
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUIPurgeUserArchive(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorizedUserOrCompliance(w, r)
	if !ok {
		return
	}
	email := r.PathValue("email")
	if u, exists, gErr := s.dir.GetUser(email); gErr == nil && exists {
		if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
			Action:        directory.ApprovalActionArchivePurge,
			TargetType:    "user",
			TargetLabel:   u.Username,
			ScopeDomainID: u.DomainID,
			Payload:       directory.ApprovalArchivePurgePayload{Email: u.Username},
		}); queued {
			s.render(w, r, "user-status", map[string]any{"Notice": notice})
			return
		}
	}
	data := map[string]any{}
	found, err := s.dir.PurgeUserArchive(email)
	switch {
	case errors.Is(err, directory.ErrLitigationHoldActive):
		data["Error"] = "onlineArchive.litigationHoldBlocked"
	case err != nil:
		data["Error"] = s.notice("onlineArchive.purgeFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func archiveQuotaKBFromForm(r *http.Request) *int64 {
	raw := strings.TrimSpace(r.PostFormValue("archive_quotamb"))
	if raw == "" {
		return nil
	}
	kb := quotaKB(raw)
	if kb < 0 {
		return nil
	}
	return &kb
}
