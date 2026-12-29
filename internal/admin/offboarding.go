package admin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"hermex/internal/directory"
)

// Offboarding EAS device action values.
const (
	OffboardEASDelete      = "delete"
	OffboardEASWipe        = "wipe"
	OffboardEASWipeAccount = "wipe-account"
	OffboardEASNone        = "none"

	OffboardStatusOK      = "ok"
	OffboardStatusPlanned = "planned"
	OffboardStatusSkipped = "skipped"
	OffboardStatusFailed  = "failed"

	OffboardForwardCC       = "cc"
	OffboardForwardRedirect = "redirect"

	defaultOffboardHoldReason = "Employee offboarding"
)

// OffboardingDir is the directory contract required by ExecuteOffboarding.
// *directory.SQLDirectory satisfies this interface directly.
type OffboardingDir interface {
	GetUser(username string) (directory.UserDetail, bool, error)
	UpdateUser(username string, u directory.UserUpdate) (bool, error)
	SetPassword(username, password string) (bool, error)
	EffectivePermissions(userID int64) ([]directory.Permission, error)
	SameScope(caller, other string) (bool, error)
	GetUserProperties(username string) (map[uint32]string, error)
	SetForwardWithOptions(username string, forwardType int, destination string, opts directory.ForwardOptions) (bool, error)
	RevokeAllUserAccess(email, keepWebmailJTI string) (directory.RevokeAllSummary, error)
	RevokeAllUserAdminAccess(userID int64, email, actor string) (directory.OffboardAdminRevokeSummary, error)
	ClearAllUser2FAAndPush(email string) (directory.OffboardSecurityClearSummary, error)
	HideUserFromGAL(username string, mask uint32) (bool, error)
	ListMLists() ([]directory.MListInfo, error)
	ListMembers(listname string) ([]string, error)
	SetMembers(listname string, members []string) (bool, error)
	ListSpecifieds(listname string) ([]string, error)
	SetSpecifieds(listname string, senders []string) (bool, error)
	SetMListOwner(listname, owner string) (bool, error)
	ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error)
	SetTeamWorkspaceMembers(idOrAddr string, members []directory.TeamWorkspaceMember, actor string) (directory.TeamWorkspace, []string, bool, error)
	GetLitigationHoldByTarget(targetType string, targetID int64) (directory.LitigationHold, bool, error)
	CreateLitigationHold(h directory.LitigationHold) (int64, error)
	UpdateLitigationHold(h directory.LitigationHold) (bool, error)
	EnableUserArchive(username, archiveMaildir, displayName string, quotaKB *int64) (directory.ArchiveStatus, error)
}

// OffboardingRequest configures one employee offboarding run.
// Nil boolean pointers resolve to the recommended defaults in ResolveOffboardingOptions.
type OffboardingRequest struct {
	Email             string `json:"email"`
	Manager           string `json:"manager,omitempty"`
	DryRun            bool   `json:"dry_run,omitempty"`
	Actor             string `json:"-"`
	EASAction         string `json:"eas_action,omitempty"`
	RevokeSessions    *bool  `json:"revoke_sessions,omitempty"`
	RevokeAdmin       *bool  `json:"revoke_admin,omitempty"`
	Clear2FAPush      *bool  `json:"clear_2fa_push,omitempty"`
	ResetPassword     *bool  `json:"reset_password,omitempty"`
	DisableProtocols  *bool  `json:"disable_protocols,omitempty"`
	ConvertShared     *bool  `json:"convert_shared,omitempty"`
	HideGAL           *bool  `json:"hide_gal,omitempty"`
	GrantStoreOwner   *bool  `json:"grant_store_owner,omitempty"`
	GrantDelegate     *bool  `json:"grant_delegate,omitempty"`
	GrantSendAs       *bool  `json:"grant_send_as,omitempty"`
	GrantSendOnBehalf *bool  `json:"grant_send_on_behalf,omitempty"`
	RemoveMLists      *bool  `json:"remove_mlists,omitempty"`
	RemoveWorkspaces  *bool  `json:"remove_workspaces,omitempty"`
	TransferOwnership *bool  `json:"transfer_ownership,omitempty"`
	OOFEnabled        bool   `json:"oof_enabled,omitempty"`
	OOFInternal       string `json:"oof_internal,omitempty"`
	OOFExternal       string `json:"oof_external,omitempty"`
	ForwardTo         string `json:"forward_to,omitempty"`
	ForwardType       string `json:"forward_type,omitempty"`
	LitigationHold    *bool  `json:"litigation_hold,omitempty"`
	HoldReason        string `json:"hold_reason,omitempty"`
	EnableArchive     bool   `json:"enable_archive,omitempty"`
	ArchiveQuotaMB    int64  `json:"archive_quota_mb,omitempty"`
}

// OffboardingOptions holds normalized, explicit values after applying defaults.
type OffboardingOptions struct {
	Email             string
	Manager           string
	DryRun            bool
	Actor             string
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

// OffboardingStepResult reports the outcome of one offboarding step.
type OffboardingStepResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// OffboardingSummary tallies step outcomes.
type OffboardingSummary struct {
	OK      int `json:"ok"`
	Planned int `json:"planned"`
	Skipped int `json:"skipped"`
	Failed  int `json:"failed"`
}

// OffboardingReport is returned by both dry-run previews and executions.
type OffboardingReport struct {
	Email   string                  `json:"email"`
	Manager string                  `json:"manager,omitempty"`
	DryRun  bool                    `json:"dry_run"`
	Summary OffboardingSummary      `json:"summary"`
	Steps   []OffboardingStepResult `json:"steps"`
}

// OffboardingValidationError maps validation failures to HTTP status codes.
type OffboardingValidationError struct {
	Status  int
	Message string
}

func (e *OffboardingValidationError) Error() string {
	return e.Message
}

func offboardOpt(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// ResolveOffboardingOptions normalizes req and applies defaults.
func ResolveOffboardingOptions(req OffboardingRequest) (OffboardingOptions, error) {
	opts := buildResolvedOffboardingOptions(req)
	if err := validateOffboardingOptions(&opts); err != nil {
		return OffboardingOptions{}, err
	}
	return opts, nil
}

func buildResolvedOffboardingOptions(req OffboardingRequest) OffboardingOptions {
	mgr := strings.ToLower(strings.TrimSpace(req.Manager))
	eas := strings.ToLower(strings.TrimSpace(req.EASAction))
	if eas == "" {
		eas = OffboardEASDelete
	}
	fwdType := strings.ToLower(strings.TrimSpace(req.ForwardType))
	if fwdType == "" {
		fwdType = OffboardForwardCC
	}
	holdReason := strings.TrimSpace(req.HoldReason)
	if holdReason == "" {
		holdReason = defaultOffboardHoldReason
	}
	return OffboardingOptions{
		Email:             strings.ToLower(strings.TrimSpace(req.Email)),
		Manager:           mgr,
		DryRun:            req.DryRun,
		Actor:             strings.ToLower(strings.TrimSpace(req.Actor)),
		EASAction:         eas,
		RevokeSessions:    offboardOpt(req.RevokeSessions, true),
		RevokeAdmin:       offboardOpt(req.RevokeAdmin, true),
		Clear2FAPush:      offboardOpt(req.Clear2FAPush, true),
		ResetPassword:     offboardOpt(req.ResetPassword, true),
		DisableProtocols:  offboardOpt(req.DisableProtocols, true),
		ConvertShared:     offboardOpt(req.ConvertShared, true),
		HideGAL:           offboardOpt(req.HideGAL, true),
		GrantStoreOwner:   offboardOpt(req.GrantStoreOwner, mgr != ""),
		GrantDelegate:     offboardOpt(req.GrantDelegate, mgr != ""),
		GrantSendAs:       offboardOpt(req.GrantSendAs, mgr != ""),
		GrantSendOnBehalf: offboardOpt(req.GrantSendOnBehalf, mgr != ""),
		RemoveMLists:      offboardOpt(req.RemoveMLists, true),
		RemoveWorkspaces:  offboardOpt(req.RemoveWorkspaces, true),
		TransferOwnership: offboardOpt(req.TransferOwnership, true),
		OOFEnabled:        req.OOFEnabled,
		OOFInternal:       strings.TrimSpace(req.OOFInternal),
		OOFExternal:       strings.TrimSpace(req.OOFExternal),
		ForwardTo:         strings.ToLower(strings.TrimSpace(req.ForwardTo)),
		ForwardType:       fwdType,
		LitigationHold:    offboardOpt(req.LitigationHold, true),
		HoldReason:        holdReason,
		EnableArchive:     req.EnableArchive,
		ArchiveQuotaMB:    req.ArchiveQuotaMB,
	}
}

func validateOffboardingOptions(o *OffboardingOptions) error {
	if !isValidOffboardEmail(o.Email) {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "a valid target email is required"}
	}
	if o.Actor != "" && strings.EqualFold(o.Email, o.Actor) {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "cannot offboard your own account"}
	}
	if err := validateOffboardingManager(o); err != nil {
		return err
	}
	if err := validateOffboardingEnums(o); err != nil {
		return err
	}
	return validateOffboardingExtras(o)
}

func isValidOffboardEmail(addr string) bool {
	return addr != "" && strings.Contains(addr, "@") && !hasOffboardCtl(addr)
}

func validateOffboardingManager(o *OffboardingOptions) error {
	if o.Manager == "" {
		return nil
	}
	if !isValidOffboardEmail(o.Manager) {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "manager must be a valid email address"}
	}
	if strings.EqualFold(o.Manager, o.Email) {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "manager cannot be the departing user"}
	}
	return nil
}

func validateOffboardingEnums(o *OffboardingOptions) error {
	switch o.EASAction {
	case OffboardEASDelete, OffboardEASWipe, OffboardEASWipeAccount, OffboardEASNone:
	default:
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "eas_action must be delete, wipe, wipe-account, or none"}
	}
	switch o.ForwardType {
	case OffboardForwardCC, OffboardForwardRedirect:
	default:
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "forward_type must be cc or redirect"}
	}
	return nil
}

func validateOffboardingExtras(o *OffboardingOptions) error {
	if o.ForwardTo != "" && (!strings.Contains(o.ForwardTo, "@") || hasOffboardCtl(o.ForwardTo)) {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "forward_to must be a valid email address"}
	}
	if o.OOFEnabled && o.OOFInternal == "" && o.OOFExternal == "" {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "oof_internal or oof_external is required when oof_enabled is true"}
	}
	if hasOffboardCtl(o.HoldReason) || len(o.HoldReason) > 512 {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "hold_reason must be <= 512 bytes without control characters"}
	}
	if o.ArchiveQuotaMB < 0 {
		return &OffboardingValidationError{Status: http.StatusBadRequest, Message: "archive_quota_mb cannot be negative"}
	}
	return nil
}

func hasOffboardCtl(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// ExecuteOffboarding validates target and manager accounts, then runs every
// offboarding step (or builds a dry-run preview) in best-effort idempotent order.
func ExecuteOffboarding(
	dir OffboardingDir,
	store MailboxStore,
	archiveMaildirFor func(string) string,
	req OffboardingRequest,
) (OffboardingReport, error) {
	opts, err := ResolveOffboardingOptions(req)
	if err != nil {
		return OffboardingReport{}, err
	}
	target, mgr, err := loadOffboardTargets(dir, opts)
	if err != nil {
		return OffboardingReport{}, err
	}
	ctx := &offboardCtx{
		dir:               dir,
		store:             store,
		archiveMaildirFor: archiveMaildirFor,
		opts:              opts,
		target:            target,
		manager:           mgr,
		report: OffboardingReport{
			Email:   target.Username,
			Manager: opts.Manager,
			DryRun:  opts.DryRun,
			Steps:   make([]OffboardingStepResult, 0, 14),
		},
	}
	ctx.runAll()
	return ctx.report, nil
}

func loadOffboardTargets(dir OffboardingDir, opts OffboardingOptions) (directory.UserDetail, directory.UserDetail, error) {
	target, found, err := dir.GetUser(opts.Email)
	if err != nil {
		return directory.UserDetail{}, directory.UserDetail{}, err
	}
	if !found {
		return directory.UserDetail{}, directory.UserDetail{}, &OffboardingValidationError{Status: http.StatusNotFound, Message: "target user not found"}
	}
	if opts.Manager == "" {
		return target, directory.UserDetail{}, nil
	}
	mgr, mFound, mErr := dir.GetUser(opts.Manager)
	if mErr != nil {
		return directory.UserDetail{}, directory.UserDetail{}, mErr
	}
	if !mFound {
		return directory.UserDetail{}, directory.UserDetail{}, &OffboardingValidationError{Status: http.StatusNotFound, Message: "manager user not found"}
	}
	if mgr.Status != directory.UserStatusActive {
		return directory.UserDetail{}, directory.UserDetail{}, &OffboardingValidationError{Status: http.StatusBadRequest, Message: "manager account must be active"}
	}
	same, sErr := dir.SameScope(target.Username, mgr.Username)
	if sErr != nil {
		return directory.UserDetail{}, directory.UserDetail{}, sErr
	}
	if !same {
		return directory.UserDetail{}, directory.UserDetail{}, &OffboardingValidationError{Status: http.StatusForbidden, Message: "manager must be in the same organization or domain scope"}
	}
	return target, mgr, nil
}

func (s *Server) offboardingDir() (OffboardingDir, bool) {
	od, ok := s.dir.(OffboardingDir)
	return od, ok
}

func (s *Server) registerOffboardingRoutes(mux *http.ServeMux) {
	mux.Handle("POST /admin/users/{email}/offboard", s.protect(s.requireUserScope(s.handleOffboardUser)))
	mux.HandleFunc("GET /admin/ui/offboarding", s.handleUIOffboarding)
	mux.HandleFunc("POST /admin/ui/offboarding/preview", s.handleUIOffboardingPreview)
	mux.HandleFunc("POST /admin/ui/offboarding/execute", s.handleUIOffboardingExecute)
}

func (s *Server) handleOffboardUser(w http.ResponseWriter, r *http.Request) {
	od, ok := s.offboardingDir()
	if !ok {
		http.Error(w, "offboarding is unavailable on this backend", http.StatusNotImplemented)
		return
	}
	var req OffboardingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	req.Email = r.PathValue("email")
	req.Actor = cl.Login
	if status, msg := s.authorizeOffboardingRequest(cl.UserID, req.Email, req.Manager); status != 0 {
		http.Error(w, msg, status)
		return
	}
	rep, err := ExecuteOffboarding(od, s.store, s.archiveMaildirFor, req)
	if err != nil {
		s.writeOffboardingErr(w, err)
		return
	}
	s.auditOffboarding(r, rep)
	writeJSON(w, rep)
}

func (s *Server) authorizeOffboardingRequest(callerID int64, targetEmail, managerEmail string) (int, string) {
	target, found, err := s.dir.GetUser(targetEmail)
	if err != nil {
		return http.StatusInternalServerError, "could not load target user"
	}
	if !found {
		return http.StatusNotFound, "target user not found"
	}
	callerPerms := s.adminPerms(callerID)
	if !domainWriteAllowed(callerPerms, target.DomainID) {
		return http.StatusForbidden, "forbidden: requires write scope over target user domain"
	}
	if !hasPerm(callerPerms, directory.PermSystemAdmin, "") {
		tPerms, pErr := s.dir.EffectivePermissions(target.ID)
		if pErr != nil {
			return http.StatusInternalServerError, "could not verify target permissions"
		}
		if hasPerm(tPerms, directory.PermSystemAdmin, "") {
			return http.StatusForbidden, "forbidden: only a SystemAdmin may offboard a SystemAdmin account"
		}
	}
	if strings.TrimSpace(managerEmail) != "" {
		if bad, ok := s.addressScopeError(callerPerms, []string{managerEmail}); !ok {
			return http.StatusForbidden, scopeRefusal("manager", bad)
		}
	}
	return 0, ""
}

func (s *Server) writeOffboardingErr(w http.ResponseWriter, err error) {
	if ve, ok := errors.AsType[*OffboardingValidationError](err); ok {
		http.Error(w, ve.Message, ve.Status)
		return
	}
	s.fail(w, "offboarding failed", err, http.StatusInternalServerError)
}

func (s *Server) auditOffboarding(r *http.Request, rep OffboardingReport) {
	action := "user.offboard"
	if rep.DryRun {
		action = "user.offboard.preview"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "user",
		Action:     action,
		TargetType: "user",
		Target:     rep.Email,
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"manager": rep.Manager,
			"dry_run": rep.DryRun,
			"summary": rep.Summary,
		}),
	})
}

func generateRandomOffboardPassword() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw) + "!Aa1", nil
}

func removeEmailFold(list []string, target string) ([]string, bool) {
	out := make([]string, 0, len(list))
	removed := false
	for _, entry := range list {
		if strings.EqualFold(strings.TrimSpace(entry), target) {
			removed = true
			continue
		}
		out = append(out, entry)
	}
	return out, removed
}

func appendUniqueFold(list []string, addr string) ([]string, bool) {
	if slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(strings.TrimSpace(x), addr) }) {
		return list, false
	}
	return append(list, addr), true
}

func fmtErrDetail(err error) string {
	return fmt.Sprintf("error: %s", err.Error())
}
