package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

type offboardingFormView struct {
	Email             string
	Manager           string
	EASAction         string
	RevokeSessions    bool
	RevokeAdmin       bool
	Clear2FAPush      bool
	ResetPassword     bool
	DisableProtocols  bool
	ConvertShared     bool
	HideGAL           bool
	GrantStoreOwner   bool
	GrantDelegate     bool
	GrantSendAs       bool
	GrantSendOnBehalf bool
	RemoveMLists      bool
	RemoveWorkspaces  bool
	TransferOwnership bool
	OOFEnabled        bool
	OOFInternal       string
	OOFExternal       string
	ForwardTo         string
	ForwardType       string
	LitigationHold    bool
	HoldReason        string
	EnableArchive     bool
	ArchiveQuotaMB    int64
}

func defaultOffboardingForm(email string) offboardingFormView {
	return offboardingFormView{
		Email:             strings.TrimSpace(email),
		EASAction:         OffboardEASDelete,
		RevokeSessions:    true,
		RevokeAdmin:       true,
		Clear2FAPush:      true,
		ResetPassword:     true,
		DisableProtocols:  true,
		ConvertShared:     true,
		HideGAL:           true,
		GrantStoreOwner:   true,
		GrantDelegate:     true,
		GrantSendAs:       true,
		GrantSendOnBehalf: true,
		RemoveMLists:      true,
		RemoveWorkspaces:  true,
		TransferOwnership: true,
		ForwardType:       OffboardForwardCC,
		LitigationHold:    true,
		HoldReason:        defaultOffboardHoldReason,
	}
}

func (s *Server) handleUIOffboarding(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.hasPanelAccess(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	form := defaultOffboardingForm(r.URL.Query().Get("email"))
	s.render(w, r, "offboarding.html", map[string]any{
		"Nav":       "offboarding",
		"CSRF":      csrfCookieValue(r),
		"Form":      form,
		"HasReport": false,
	})
}

func (s *Server) handleUIOffboardingPreview(w http.ResponseWriter, r *http.Request) {
	s.handleUIOffboardingRun(w, r, true)
}

func (s *Server) handleUIOffboardingExecute(w http.ResponseWriter, r *http.Request) {
	s.handleUIOffboardingRun(w, r, false)
}

func (s *Server) handleUIOffboardingRun(w http.ResponseWriter, r *http.Request, dryRun bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	form, req := parseOffboardingForm(r, dryRun, cl.Login)
	data := map[string]any{
		"Nav":       "offboarding",
		"CSRF":      csrfCookieValue(r),
		"Form":      form,
		"HasReport": false,
	}
	od, hasStore := s.offboardingDir()
	if !hasStore {
		data["Notice"] = panelNotice{Kind: "error", Text: "offboarding.unsupported"}
		s.render(w, r, "offboarding-panel", data)
		return
	}
	if status, msgText := s.authorizeOffboardingRequest(cl.UserID, req.Email, req.Manager); status != 0 {
		data["Error"] = msgText
		s.render(w, r, "offboarding-panel", data)
		return
	}
	rep, err := ExecuteOffboarding(od, s.store, s.archiveMaildirFor, req)
	if err != nil {
		data["Error"] = offboardingErrMessage(err)
		s.render(w, r, "offboarding-panel", data)
		return
	}
	s.auditOffboarding(r, rep)
	data["HasReport"] = true
	data["Report"] = rep
	data["Notice"] = offboardingNotice(rep)
	s.render(w, r, "offboarding-panel", data)
}

func offboardingErrMessage(err error) string {
	if ve, ok := errors.AsType[*OffboardingValidationError](err); ok {
		return ve.Message
	}
	return err.Error()
}

func offboardingNotice(rep OffboardingReport) panelNotice {
	if rep.DryRun {
		return panelNotice{Kind: "ok", Text: "offboarding.previewDone"}
	}
	if rep.Summary.Failed > 0 {
		return panelNotice{Kind: "error", Text: "offboarding.executePartial"}
	}
	return panelNotice{Kind: "ok", Text: "offboarding.executeDone"}
}

func formBoolPtr(r *http.Request, name string) *bool {
	v := r.PostFormValue(name) == "1" || strings.EqualFold(r.PostFormValue(name), "on") || strings.EqualFold(r.PostFormValue(name), "true")
	return &v
}

func parseOffboardingForm(r *http.Request, dryRun bool, actor string) (offboardingFormView, OffboardingRequest) {
	quota, qErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("archive_quota_mb")), 10, 64)
	if qErr != nil || quota < 0 {
		quota = 0
	}
	form := offboardingFormView{
		Email:             strings.TrimSpace(r.PostFormValue("email")),
		Manager:           strings.TrimSpace(r.PostFormValue("manager")),
		EASAction:         strings.TrimSpace(r.PostFormValue("eas_action")),
		RevokeSessions:    *formBoolPtr(r, "revoke_sessions"),
		RevokeAdmin:       *formBoolPtr(r, "revoke_admin"),
		Clear2FAPush:      *formBoolPtr(r, "clear_2fa_push"),
		ResetPassword:     *formBoolPtr(r, "reset_password"),
		DisableProtocols:  *formBoolPtr(r, "disable_protocols"),
		ConvertShared:     *formBoolPtr(r, "convert_shared"),
		HideGAL:           *formBoolPtr(r, "hide_gal"),
		GrantStoreOwner:   *formBoolPtr(r, "grant_store_owner"),
		GrantDelegate:     *formBoolPtr(r, "grant_delegate"),
		GrantSendAs:       *formBoolPtr(r, "grant_send_as"),
		GrantSendOnBehalf: *formBoolPtr(r, "grant_send_on_behalf"),
		RemoveMLists:      *formBoolPtr(r, "remove_mlists"),
		RemoveWorkspaces:  *formBoolPtr(r, "remove_workspaces"),
		TransferOwnership: *formBoolPtr(r, "transfer_ownership"),
		OOFEnabled:        *formBoolPtr(r, "oof_enabled"),
		OOFInternal:       strings.TrimSpace(r.PostFormValue("oof_internal")),
		OOFExternal:       strings.TrimSpace(r.PostFormValue("oof_external")),
		ForwardTo:         strings.TrimSpace(r.PostFormValue("forward_to")),
		ForwardType:       strings.TrimSpace(r.PostFormValue("forward_type")),
		LitigationHold:    *formBoolPtr(r, "litigation_hold"),
		HoldReason:        strings.TrimSpace(r.PostFormValue("hold_reason")),
		EnableArchive:     *formBoolPtr(r, "enable_archive"),
		ArchiveQuotaMB:    quota,
	}
	if form.EASAction == "" {
		form.EASAction = OffboardEASDelete
	}
	if form.ForwardType == "" {
		form.ForwardType = OffboardForwardCC
	}
	req := buildOffboardingReqFromForm(form, dryRun, actor)
	return form, req
}

func buildOffboardingReqFromForm(f offboardingFormView, dryRun bool, actor string) OffboardingRequest {
	return OffboardingRequest{
		Email:             f.Email,
		Manager:           f.Manager,
		DryRun:            dryRun,
		Actor:             actor,
		EASAction:         f.EASAction,
		RevokeSessions:    &f.RevokeSessions,
		RevokeAdmin:       &f.RevokeAdmin,
		Clear2FAPush:      &f.Clear2FAPush,
		ResetPassword:     &f.ResetPassword,
		DisableProtocols:  &f.DisableProtocols,
		ConvertShared:     &f.ConvertShared,
		HideGAL:           &f.HideGAL,
		GrantStoreOwner:   &f.GrantStoreOwner,
		GrantDelegate:     &f.GrantDelegate,
		GrantSendAs:       &f.GrantSendAs,
		GrantSendOnBehalf: &f.GrantSendOnBehalf,
		RemoveMLists:      &f.RemoveMLists,
		RemoveWorkspaces:  &f.RemoveWorkspaces,
		TransferOwnership: &f.TransferOwnership,
		OOFEnabled:        f.OOFEnabled,
		OOFInternal:       f.OOFInternal,
		OOFExternal:       f.OOFExternal,
		ForwardTo:         f.ForwardTo,
		ForwardType:       f.ForwardType,
		LitigationHold:    &f.LitigationHold,
		HoldReason:        f.HoldReason,
		EnableArchive:     f.EnableArchive,
		ArchiveQuotaMB:    f.ArchiveQuotaMB,
	}
}
