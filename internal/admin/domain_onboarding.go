package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimrotate"
	"hermex/internal/dkimsign"
	"hermex/internal/dnssync"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

func (s *Server) registerDomainOnboardingRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/onboarding/settings", s.protect(s.requireSystem(s.handleGetOnboardingSettings)))
	mux.Handle("PUT /admin/onboarding/settings", s.protect(s.requireSystem(s.handleSetOnboardingSettings)))
	mux.Handle("GET /admin/onboarding/requests", s.protect(http.HandlerFunc(s.handleListOnboardingRequests)))
	mux.Handle("POST /admin/onboarding/requests", s.protect(http.HandlerFunc(s.handleCreateOnboardingRequest)))
	mux.Handle("GET /admin/onboarding/requests/{id}", s.protect(http.HandlerFunc(s.handleGetOnboardingRequest)))
	mux.Handle("POST /admin/onboarding/requests/{id}/verify", s.protect(http.HandlerFunc(s.handleVerifyOnboardingRequest)))
	mux.Handle("POST /admin/onboarding/requests/{id}/retry", s.protect(http.HandlerFunc(s.handleRetryOnboardingRequest)))
	mux.Handle("POST /admin/onboarding/requests/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelOnboardingRequest)))
	mux.Handle("POST /admin/onboarding/sweep", s.protect(s.requireSystem(s.handleRunOnboardingSweep)))

	mux.HandleFunc("POST /admin/onboarding/public", s.handlePublicCreateOnboarding)
	mux.HandleFunc("GET /admin/onboarding/public/{statusToken}", s.handlePublicGetOnboarding)
	mux.HandleFunc("POST /admin/onboarding/public/{statusToken}/verify", s.handlePublicVerifyOnboarding)

	mux.HandleFunc("GET /admin/ui/onboarding", s.handleUIOnboardingPage)
	mux.HandleFunc("POST /admin/ui/onboarding/settings", s.handleUISaveOnboardingSettings)
	mux.HandleFunc("POST /admin/ui/onboarding/requests", s.handleUICreateOnboardingRequest)
	mux.HandleFunc("POST /admin/ui/onboarding/requests/{id}/verify", s.handleUIVerifyOnboardingRequest)
	mux.HandleFunc("POST /admin/ui/onboarding/requests/{id}/retry", s.handleUIRetryOnboardingRequest)
	mux.HandleFunc("POST /admin/ui/onboarding/requests/{id}/cancel", s.handleUICancelOnboardingRequest)
	mux.HandleFunc("POST /admin/ui/onboarding/sweep", s.handleUIRunOnboardingSweep)

	mux.HandleFunc("GET /admin/ui/register-domain", s.handleUIPublicOnboardingPage)
	mux.HandleFunc("POST /admin/ui/register-domain", s.handleUIPublicOnboardingCreate)
	mux.HandleFunc("GET /admin/ui/register-domain/{statusToken}", s.handleUIPublicOnboardingStatus)
	mux.HandleFunc("POST /admin/ui/register-domain/{statusToken}/verify", s.handleUIPublicOnboardingVerify)
}

type onboardingSettingsInput struct {
	Enabled              *bool   `json:"enabled"`
	PublicSignupEnabled  *bool   `json:"public_signup_enabled"`
	CheckIntervalMinutes *int    `json:"check_interval_minutes"`
	TokenTTLHours        *int    `json:"token_ttl_hours"`
	AutoDKIM             *bool   `json:"auto_dkim"`
	AutoDNSSync          *bool   `json:"auto_dns_sync"`
	AutoACME             *bool   `json:"auto_acme"`
	DefaultDNSSyncMode   *string `json:"default_dns_sync_mode"`
}

type onboardingCreateInput struct {
	DomainName     string `json:"domain_name"`
	OrgID          int64  `json:"org_id"`
	CreateOrg      bool   `json:"create_org"`
	OrgName        string `json:"org_name"`
	OrgDescription string `json:"org_description"`
	AdminLocalPart string `json:"admin_local_part"`
	AdminPassword  string `json:"admin_password"`
	DNSProviderID  *int64 `json:"dns_provider_id"`
}

type publicOnboardingResponse struct {
	DomainName        string `json:"domain_name"`
	CreateOrg         bool   `json:"create_org"`
	OrgName           string `json:"org_name,omitempty"`
	AdminLocalPart    string `json:"admin_local_part,omitempty"`
	VerifyRecordName  string `json:"verify_record_name"`
	VerifyRecordValue string `json:"verify_record_value"`
	Status            string `json:"status"`
	StatusToken       string `json:"status_token,omitempty"`
	ExpiresAt         int64  `json:"expires_at"`
	LastCheckedAt     int64  `json:"last_checked_at"`
	CheckCount        int    `json:"check_count"`
	VerifiedAt        int64  `json:"verified_at"`
	ActivatedAt       int64  `json:"activated_at"`
	DKIMStatus        string `json:"dkim_status"`
	DKIMError         string `json:"dkim_error,omitempty"`
	DNSSyncStatus     string `json:"dns_sync_status"`
	DNSSyncError      string `json:"dns_sync_error,omitempty"`
	ACMEStatus        string `json:"acme_status"`
	ACMEError         string `json:"acme_error,omitempty"`
	LastError         string `json:"last_error,omitempty"`
}

func toPublicOnboardingResponse(req directory.DomainOnboardingRequest, statusToken string) publicOnboardingResponse {
	return publicOnboardingResponse{
		DomainName:        req.DomainName,
		CreateOrg:         req.CreateOrg,
		OrgName:           req.OrgName,
		AdminLocalPart:    req.AdminLocalPart,
		VerifyRecordName:  req.VerifyRecordName,
		VerifyRecordValue: req.VerifyRecordValue,
		Status:            req.Status,
		StatusToken:       statusToken,
		ExpiresAt:         req.ExpiresAt,
		LastCheckedAt:     req.LastCheckedAt,
		CheckCount:        req.CheckCount,
		VerifiedAt:        req.VerifiedAt,
		ActivatedAt:       req.ActivatedAt,
		DKIMStatus:        req.DKIMStatus,
		DKIMError:         req.DKIMError,
		DNSSyncStatus:     req.DNSSyncStatus,
		DNSSyncError:      req.DNSSyncError,
		ACMEStatus:        req.ACMEStatus,
		ACMEError:         req.ACMEError,
		LastError:         req.LastError,
	}
}

func (s *Server) handleGetOnboardingSettings(w http.ResponseWriter, _ *http.Request) {
	st, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		s.fail(w, "could not read domain onboarding settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetOnboardingSettings(w http.ResponseWriter, r *http.Request) {
	var in onboardingSettingsInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		s.fail(w, "could not read domain onboarding settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeOnboardingSettings(cur, in)
	if err := s.dir.SetDomainOnboardingSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		s.fail(w, "could not reload domain onboarding settings", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_onboarding.settings.update", logging.Fields{
		"enabled":               updated.Enabled,
		"public_signup_enabled": updated.PublicSignupEnabled,
		"auto_dkim":             updated.AutoDKIM,
		"auto_dns_sync":         updated.AutoDNSSync,
		"auto_acme":             updated.AutoACME,
	})
	writeJSON(w, updated)
}

func mergeOnboardingSettings(cur directory.DomainOnboardingSettings, in onboardingSettingsInput) directory.DomainOnboardingSettings {
	cur.Enabled = pickBool(in.Enabled, cur.Enabled)
	cur.PublicSignupEnabled = pickBool(in.PublicSignupEnabled, cur.PublicSignupEnabled)
	if in.CheckIntervalMinutes != nil {
		cur.CheckIntervalMinutes = *in.CheckIntervalMinutes
	}
	if in.TokenTTLHours != nil {
		cur.TokenTTLHours = *in.TokenTTLHours
	}
	cur.AutoDKIM = pickBool(in.AutoDKIM, cur.AutoDKIM)
	cur.AutoDNSSync = pickBool(in.AutoDNSSync, cur.AutoDNSSync)
	cur.AutoACME = pickBool(in.AutoACME, cur.AutoACME)
	if in.DefaultDNSSyncMode != nil {
		cur.DefaultDNSSyncMode = strings.ToLower(strings.TrimSpace(*in.DefaultDNSSyncMode))
	}
	return cur
}

func (s *Server) scopedOnboardingList(userID int64, status string, limit int) ([]directory.DomainOnboardingRequest, error) {
	if s.isSystemReadAdmin(userID) {
		return s.dir.ListDomainOnboardingRequests(directory.DomainOnboardingFilter{Status: status, Limit: limit})
	}
	all, err := s.dir.ListDomainOnboardingRequests(directory.DomainOnboardingFilter{Status: status, Limit: limit})
	if err != nil {
		return nil, err
	}
	var out []directory.DomainOnboardingRequest
	for i := range all {
		if s.canReadOnboardingRequest(userID, all[i]) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

func (s *Server) canReadOnboardingRequest(userID int64, req directory.DomainOnboardingRequest) bool {
	if s.isSystemReadAdmin(userID) {
		return true
	}
	if req.OrgID > 0 {
		return s.hasOrgReadScope(userID, req.OrgID)
	}
	return req.ActivatedOrgID > 0 && s.hasOrgReadScope(userID, req.ActivatedOrgID)
}

func (s *Server) canWriteOnboardingRequest(userID int64, req directory.DomainOnboardingRequest) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	if req.OrgID > 0 {
		return s.hasOrgScope(userID, req.OrgID)
	}
	return req.ActivatedOrgID > 0 && s.hasOrgScope(userID, req.ActivatedOrgID)
}

func (s *Server) hasOrgReadScope(userID, orgID int64) bool {
	perms := s.adminPerms(userID)
	return hasPerm(perms, directory.PermSystemAdminRO, "") ||
		hasPerm(perms, directory.PermOrgAdmin, "*") ||
		hasPerm(perms, directory.PermOrgAdmin, strconv.FormatInt(orgID, 10))
}

func (s *Server) authorizeOnboardingCreate(userID int64, in onboardingCreateInput) error {
	if s.isSystemAdmin(userID) {
		return nil
	}
	if in.CreateOrg || in.OrgID <= 0 {
		return errors.New("forbidden: organization administrators must specify their own org_id")
	}
	if !s.hasOrgScope(userID, in.OrgID) {
		return errors.New("forbidden: no write access to this organization")
	}
	return nil
}

func (s *Server) handleListOnboardingRequests(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = v
	}
	rows, err := s.scopedOnboardingList(claimsOf(r).UserID, status, limit)
	if err != nil {
		s.fail(w, "could not list domain onboarding requests", err, http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []directory.DomainOnboardingRequest{}
	}
	writeJSON(w, rows)
}

func (s *Server) handleCreateOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	var in onboardingCreateInput
	if !readJSON(w, r, &in) {
		return
	}
	cl := claimsOf(r)
	if err := s.authorizeOnboardingCreate(cl.UserID, in); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	req, statusToken, err := s.dir.CreateDomainOnboardingRequest(directory.DomainOnboardingCreateInput{
		DomainName:     in.DomainName,
		OrgID:          in.OrgID,
		CreateOrg:      in.CreateOrg,
		OrgName:        in.OrgName,
		OrgDescription: in.OrgDescription,
		AdminLocalPart: in.AdminLocalPart,
		AdminPassword:  in.AdminPassword,
		DNSProviderID:  in.DNSProviderID,
		RequestedBy:    cl.Login,
		RequestedIP:    serve.ClientAddr(r),
	})
	if err != nil {
		http.Error(w, err.Error(), onboardingCreateHTTPStatus(err))
		return
	}
	s.auditAction(r, "domain_onboarding.create", logging.Fields{
		"request_id": req.ID, "domain": req.DomainName, "org_id": req.OrgID, "create_org": req.CreateOrg,
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"request": req, "status_token": statusToken})
}

func onboardingCreateHTTPStatus(err error) int {
	if errors.Is(err, directory.ErrOnboardingDomainExists) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

func (s *Server) loadOnboardingForAccess(w http.ResponseWriter, r *http.Request, write bool) (directory.DomainOnboardingRequest, bool) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return directory.DomainOnboardingRequest{}, false
	}
	req, found, err := s.dir.GetDomainOnboardingRequest(id)
	if err != nil {
		s.fail(w, "could not read onboarding request", err, http.StatusInternalServerError)
		return directory.DomainOnboardingRequest{}, false
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return directory.DomainOnboardingRequest{}, false
	}
	uid := claimsOf(r).UserID
	allowed := s.canReadOnboardingRequest(uid, req)
	if write {
		allowed = s.canWriteOnboardingRequest(uid, req)
	}
	if !allowed {
		http.Error(w, "forbidden: no access to this onboarding request", http.StatusForbidden)
		return directory.DomainOnboardingRequest{}, false
	}
	return req, true
}

func (s *Server) handleGetOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	req, ok := s.loadOnboardingForAccess(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, req)
}

func (s *Server) handleVerifyOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	req, ok := s.loadOnboardingForAccess(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updated, verified, err := s.VerifyDomainOnboardingRequest(ctx, req.ID, claimsOf(r).Login)
	if err != nil {
		http.Error(w, err.Error(), onboardingActionHTTPStatus(err))
		return
	}
	s.auditAction(r, "domain_onboarding.verify", logging.Fields{
		"request_id": req.ID, "domain": req.DomainName, "verified": verified, "status": updated.Status,
	})
	writeJSON(w, map[string]any{"verified": verified, "request": updated})
}

func (s *Server) handleRetryOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	req, ok := s.loadOnboardingForAccess(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updated, err := s.RetryDomainOnboardingRequest(ctx, req.ID, claimsOf(r).Login)
	if err != nil {
		http.Error(w, err.Error(), onboardingActionHTTPStatus(err))
		return
	}
	s.auditAction(r, "domain_onboarding.retry", logging.Fields{
		"request_id": req.ID, "domain": req.DomainName, "status": updated.Status,
	})
	writeJSON(w, updated)
}

func (s *Server) handleCancelOnboardingRequest(w http.ResponseWriter, r *http.Request) {
	req, ok := s.loadOnboardingForAccess(w, r, true)
	if !ok {
		return
	}
	cancelled, err := s.dir.CancelDomainOnboardingRequest(req.ID)
	if err != nil {
		http.Error(w, err.Error(), onboardingActionHTTPStatus(err))
		return
	}
	if !cancelled {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "domain_onboarding.cancel", logging.Fields{"request_id": req.ID, "domain": req.DomainName})
	w.WriteHeader(http.StatusNoContent)
}

func onboardingActionHTTPStatus(err error) int {
	switch {
	case errors.Is(err, directory.ErrOnboardingNotFound):
		return http.StatusNotFound
	case errors.Is(err, directory.ErrOnboardingConflict), errors.Is(err, directory.ErrOnboardingExpired), errors.Is(err, directory.ErrOnboardingDomainExists):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func (s *Server) handleRunOnboardingSweep(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	results, expired, err := s.RunDomainOnboardingSweep(ctx, false, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not run domain onboarding sweep", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_onboarding.sweep", logging.Fields{"checked": len(results), "expired": expired})
	writeJSON(w, map[string]any{"expired": expired, "results": results})
}

func (s *Server) requirePublicOnboarding(w http.ResponseWriter, r *http.Request) (directory.DomainOnboardingSettings, bool) {
	st, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		s.fail(w, "could not read onboarding settings", err, http.StatusInternalServerError)
		return st, false
	}
	if !st.PublicSignupEnabled {
		http.Error(w, "public domain onboarding is disabled", http.StatusForbidden)
		return st, false
	}
	addr := serve.ClientAddr(r)
	if s.limiter != nil && !s.limiter.Allowed(addr, "onboarding") {
		http.Error(w, "too many onboarding attempts, try again later", http.StatusTooManyRequests)
		return st, false
	}
	return st, true
}

func (s *Server) handlePublicCreateOnboarding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requirePublicOnboarding(w, r); !ok {
		return
	}
	var in onboardingCreateInput
	if !readJSON(w, r, &in) {
		return
	}
	addr := serve.ClientAddr(r)
	if s.limiter != nil {
		s.limiter.Fail(addr, "onboarding")
	}
	if strings.TrimSpace(in.AdminLocalPart) == "" || in.AdminPassword == "" {
		http.Error(w, "admin_local_part and admin_password are required for public signup", http.StatusBadRequest)
		return
	}
	req, statusToken, err := s.dir.CreateDomainOnboardingRequest(directory.DomainOnboardingCreateInput{
		DomainName:     in.DomainName,
		CreateOrg:      true,
		OrgName:        in.OrgName,
		OrgDescription: in.OrgDescription,
		AdminLocalPart: in.AdminLocalPart,
		AdminPassword:  in.AdminPassword,
		RequestedBy:    "public-signup",
		RequestedIP:    addr,
	})
	if err != nil {
		http.Error(w, err.Error(), onboardingCreateHTTPStatus(err))
		return
	}
	writeJSONStatus(w, http.StatusCreated, toPublicOnboardingResponse(req, statusToken))
}

func (s *Server) handlePublicGetOnboarding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requirePublicOnboarding(w, r); !ok {
		return
	}
	tok := strings.TrimSpace(r.PathValue("statusToken"))
	req, found, err := s.dir.GetDomainOnboardingRequestByStatusToken(tok)
	if err != nil {
		s.fail(w, "could not read onboarding request", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return
	}
	writeJSON(w, toPublicOnboardingResponse(req, ""))
}

func (s *Server) handlePublicVerifyOnboarding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requirePublicOnboarding(w, r); !ok {
		return
	}
	tok := strings.TrimSpace(r.PathValue("statusToken"))
	req, found, err := s.dir.GetDomainOnboardingRequestByStatusToken(tok)
	if err != nil {
		s.fail(w, "could not read onboarding request", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "onboarding request not found", http.StatusNotFound)
		return
	}
	addr := serve.ClientAddr(r)
	if s.limiter != nil {
		s.limiter.Fail(addr, "onboarding")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updated, verified, vErr := s.VerifyDomainOnboardingRequest(ctx, req.ID, "public-signup")
	if vErr != nil {
		http.Error(w, vErr.Error(), onboardingActionHTTPStatus(vErr))
		return
	}
	if verified && s.limiter != nil {
		s.limiter.Succeed(addr, "onboarding")
	}
	writeJSON(w, map[string]any{"verified": verified, "request": toPublicOnboardingResponse(updated, "")})
}

// VerifyDomainOnboardingRequest queries DNS TXT records for _hermex-verify.<domain>,
// activates the domain atomically on match, and runs best-effort DKIM/DNS sync/ACME setup.
func (s *Server) VerifyDomainOnboardingRequest(ctx context.Context, id int64, actor string) (directory.DomainOnboardingRequest, bool, error) {
	req, found, err := s.dir.GetDomainOnboardingRequest(id)
	if err != nil {
		return directory.DomainOnboardingRequest{}, false, err
	}
	if !found {
		return directory.DomainOnboardingRequest{}, false, directory.ErrOnboardingNotFound
	}
	if req.Status != directory.OnboardingStatusPending {
		return req, req.Status == directory.OnboardingStatusActive, directory.ErrOnboardingConflict
	}
	nowMs := time.Now().UnixMilli()
	if expErr := s.expireOnboardingIfDue(req, nowMs); expErr != nil {
		return req, false, expErr
	}
	matched, lookupErr := s.lookupOnboardingTXTOwnership(ctx, req.VerifyRecordName, req.VerifyToken)
	if !matched {
		return s.recordOnboardingTXTMiss(req, nowMs, lookupErr), false, nil
	}
	if rErr := s.dir.RecordDomainOnboardingCheck(id, nowMs, ""); rErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.record_check_failed", logging.Fields{"id": id, "err": rErr.Error()})
	}
	return s.activateAndProvisionOnboarding(ctx, id, nowMs, actor)
}

func (s *Server) expireOnboardingIfDue(req directory.DomainOnboardingRequest, nowMs int64) error {
	if req.ExpiresAt <= 0 || req.ExpiresAt > nowMs {
		return nil
	}
	if _, expErr := s.dir.ExpireStaleDomainOnboardingRequests(nowMs); expErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.expire_failed", logging.Fields{"err": expErr.Error()})
	}
	return directory.ErrOnboardingExpired
}

func (s *Server) recordOnboardingTXTMiss(req directory.DomainOnboardingRequest, nowMs int64, lookupErr error) directory.DomainOnboardingRequest {
	msg := "TXT verification record not found or token mismatch"
	if lookupErr != nil {
		msg = "DNS TXT lookup failed: " + lookupErr.Error()
	}
	if rErr := s.dir.RecordDomainOnboardingCheck(req.ID, nowMs, msg); rErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.record_check_failed", logging.Fields{"id": req.ID, "err": rErr.Error()})
	}
	refreshed, foundRef, rGetErr := s.dir.GetDomainOnboardingRequest(req.ID)
	if rGetErr != nil || !foundRef {
		return req
	}
	return refreshed
}

func (s *Server) lookupOnboardingTXTOwnership(ctx context.Context, recordName, expectedToken string) (bool, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	txts, err := s.resolver.LookupTXT(lookupCtx, recordName)
	if err != nil {
		return false, err
	}
	return directory.VerifyOnboardingTXTRecord(txts, expectedToken), nil
}

func (s *Server) activateAndProvisionOnboarding(ctx context.Context, id, verifiedAtMs int64, actor string) (directory.DomainOnboardingRequest, bool, error) {
	req, found, err := s.dir.GetDomainOnboardingRequest(id)
	if err != nil {
		return directory.DomainOnboardingRequest{}, false, err
	}
	if !found {
		return directory.DomainOnboardingRequest{}, false, directory.ErrOnboardingNotFound
	}
	activated, err := s.dir.ActivateDomainOnboardingRequest(id, s.paths.HomedirFor(req.DomainName), s.paths.MaildirFor)
	if err != nil {
		if mErr := s.dir.MarkDomainOnboardingActivationFailed(id, verifiedAtMs, err.Error()); mErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "domain_onboarding.mark_failed", logging.Fields{"id": id, "err": mErr.Error()})
		}
		refreshed, _, gErr := s.dir.GetDomainOnboardingRequest(id)
		if gErr == nil {
			return refreshed, true, err
		}
		return req, true, err
	}
	s.provisionOnboardedDomain(ctx, activated, actor)
	finalReq, _, gErr := s.dir.GetDomainOnboardingRequest(id)
	if gErr != nil {
		return activated, true, nil
	}
	return finalReq, true, nil
}

// RetryDomainOnboardingRequest retries activation for a verified-but-failed claim
// or re-runs incomplete/failed provisioning steps for an active domain.
func (s *Server) RetryDomainOnboardingRequest(ctx context.Context, id int64, actor string) (directory.DomainOnboardingRequest, error) {
	req, found, err := s.dir.GetDomainOnboardingRequest(id)
	if err != nil {
		return directory.DomainOnboardingRequest{}, err
	}
	if !found {
		return directory.DomainOnboardingRequest{}, directory.ErrOnboardingNotFound
	}
	if req.Status == directory.OnboardingStatusFailed && req.VerifiedAt > 0 {
		out, _, aErr := s.activateAndProvisionOnboarding(ctx, id, req.VerifiedAt, actor)
		return out, aErr
	}
	if req.Status != directory.OnboardingStatusActive {
		return req, directory.ErrOnboardingConflict
	}
	s.provisionOnboardedDomain(ctx, req, actor)
	updated, _, gErr := s.dir.GetDomainOnboardingRequest(id)
	if gErr != nil {
		return req, nil
	}
	return updated, nil
}

func (s *Server) provisionOnboardedDomain(ctx context.Context, req directory.DomainOnboardingRequest, actor string) {
	cfg, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "domain_onboarding.settings_read_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	prov := directory.DomainOnboardingProvisioning{
		DKIMStatus:    req.DKIMStatus,
		DKIMError:     req.DKIMError,
		DNSSyncStatus: req.DNSSyncStatus,
		DNSSyncError:  req.DNSSyncError,
		ACMEStatus:    req.ACMEStatus,
		ACMEError:     req.ACMEError,
	}
	s.runOnboardingDKIMGenerate(req, cfg, &prov)
	s.runOnboardingDNSSync(ctx, req, cfg, actor, &prov)
	s.runOnboardingDKIMVerify(ctx, req, cfg, &prov)
	s.runOnboardingACME(cfg, &prov)
	if uErr := s.dir.UpdateDomainOnboardingProvisioning(req.ID, prov); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.update_prov_failed", logging.Fields{"id": req.ID, "err": uErr.Error()})
	}
}

func (s *Server) runOnboardingDKIMGenerate(req directory.DomainOnboardingRequest, cfg directory.DomainOnboardingSettings, prov *directory.DomainOnboardingProvisioning) {
	if !cfg.AutoDKIM {
		prov.DKIMStatus = directory.OnboardingStepSkipped
		prov.DKIMError = ""
		return
	}
	info, hasKey, err := s.dir.GetDKIMKeyInfo(req.DomainName)
	if err != nil {
		prov.DKIMStatus = directory.OnboardingStepFailed
		prov.DKIMError = err.Error()
		return
	}
	if hasKey {
		if info.Enabled {
			prov.DKIMStatus = directory.OnboardingStepOK
			prov.DKIMError = ""
		} else {
			prov.DKIMStatus = directory.OnboardingStepPendingDNS
		}
		return
	}
	privPEM, dnsTXT, gErr := dkimsign.GenerateKey(dkimsign.KeyRSA)
	if gErr != nil {
		prov.DKIMStatus = directory.OnboardingStepFailed
		prov.DKIMError = gErr.Error()
		return
	}
	if sErr := s.dir.SetDKIMKey(req.DomainName, dkimSelector, privPEM, dnsTXT); sErr != nil {
		prov.DKIMStatus = directory.OnboardingStepFailed
		prov.DKIMError = sErr.Error()
		return
	}
	prov.DKIMStatus = directory.OnboardingStepPendingDNS
	prov.DKIMError = ""
}

func (s *Server) runOnboardingDNSSync(ctx context.Context, req directory.DomainOnboardingRequest, cfg directory.DomainOnboardingSettings, actor string, prov *directory.DomainOnboardingProvisioning) {
	if !cfg.AutoDNSSync {
		prov.DNSSyncStatus = directory.OnboardingStepSkipped
		prov.DNSSyncError = ""
		return
	}
	if prov.DNSSyncStatus == directory.OnboardingStepOK {
		return
	}
	provCfg, found, err := s.findOnboardingDNSProvider(req)
	if err != nil {
		prov.DNSSyncStatus = directory.OnboardingStepFailed
		prov.DNSSyncError = err.Error()
		return
	}
	if !found || !provCfg.Enabled {
		prov.DNSSyncStatus = directory.OnboardingStepSkipped
		prov.DNSSyncError = "no matching enabled DNS provider"
		return
	}
	pol := directory.DomainDNSSyncPolicy{
		DomainID:     req.DomainID,
		Mode:         cfg.DefaultDNSSyncMode,
		ProviderID:   &provCfg.ID,
		RecordGroups: directory.DefaultDNSSyncGroups(),
	}
	if ok, pErr := s.dir.SetDomainDNSSyncPolicy(pol); pErr != nil {
		prov.DNSSyncStatus = directory.OnboardingStepFailed
		prov.DNSSyncError = pErr.Error()
		return
	} else if !ok {
		prov.DNSSyncStatus = directory.OnboardingStepFailed
		prov.DNSSyncError = "domain not found for DNS sync policy"
		return
	}
	dryRun := cfg.DefaultDNSSyncMode != directory.DNSSyncModeAutoRepair
	plan, _, sErr := s.ExecuteDomainDNSSync(ctx, req.DomainID, dryRun, directory.DNSSyncTriggerManual, actor)
	applyOnboardingDNSSyncOutcome(plan, sErr, prov)
	if !dryRun && sErr == nil {
		s.markDKIMPublishedFromPlan(req.DomainName, plan)
	}
}

func (s *Server) findOnboardingDNSProvider(req directory.DomainOnboardingRequest) (directory.ACMEDNSProvider, bool, error) {
	if req.DNSProviderID != nil && *req.DNSProviderID > 0 {
		return s.dir.GetACMEDNSProvider(*req.DNSProviderID)
	}
	return s.dir.ResolveACMEDNSProviderForName(req.DomainName)
}

func applyOnboardingDNSSyncOutcome(plan dnssync.SyncPlan, err error, prov *directory.DomainOnboardingProvisioning) {
	if err != nil {
		prov.DNSSyncStatus = directory.OnboardingStepFailed
		prov.DNSSyncError = err.Error()
		return
	}
	switch plan.Status {
	case directory.DNSSyncStatusInSync, directory.DNSSyncStatusRepaired:
		prov.DNSSyncStatus = directory.OnboardingStepOK
		prov.DNSSyncError = ""
	case directory.DNSSyncStatusDrift:
		prov.DNSSyncStatus = directory.OnboardingStepPendingDNS
		prov.DNSSyncError = fmt.Sprintf("%d record(s) require update", plan.DriftCount)
	case directory.DNSSyncStatusSkipped:
		prov.DNSSyncStatus = directory.OnboardingStepSkipped
		prov.DNSSyncError = "no matching DNS records applied"
	default:
		prov.DNSSyncStatus = directory.OnboardingStepFailed
		prov.DNSSyncError = plan.ErrorMessage
		if prov.DNSSyncError == "" {
			prov.DNSSyncError = fmt.Sprintf("dns sync %s (%d error(s))", plan.Status, plan.ErrorCount)
		}
	}
}

func (s *Server) markDKIMPublishedFromPlan(domainName string, plan dnssync.SyncPlan) {
	info, hasKey, err := s.dir.GetDKIMKeyInfo(domainName)
	if err != nil || !hasKey || info.Selector == "" {
		return
	}
	target := strings.ToLower(info.Selector + "._domainkey." + domainName)
	for i := range plan.Diffs {
		d := plan.Diffs[i]
		if strings.ToLower(d.Name) == target && (d.Action == dnssync.ActionApplied || d.Action == dnssync.ActionInSync) {
			if mErr := s.dir.MarkDKIMKeyDNSPublished(domainName, info.Selector); mErr != nil && s.logger != nil {
				s.logger.Warn(logging.Admin, "domain_onboarding.mark_dkim_published", logging.Fields{"domain": domainName, "err": mErr.Error()})
			}
			return
		}
	}
}

func (s *Server) runOnboardingDKIMVerify(ctx context.Context, req directory.DomainOnboardingRequest, cfg directory.DomainOnboardingSettings, prov *directory.DomainOnboardingProvisioning) {
	if !cfg.AutoDKIM || prov.DKIMStatus != directory.OnboardingStepPendingDNS {
		return
	}
	info, hasKey, err := s.dir.GetDKIMKeyInfo(req.DomainName)
	if err != nil || !hasKey || info.Selector == "" {
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	recName := info.Selector + "._domainkey." + req.DomainName
	txts, lErr := s.resolver.LookupTXT(lookupCtx, recName)
	if lErr != nil || !dkimrotate.VerifyPublishedDKIMTXT(txts, info.PublicTXT) {
		return
	}
	s.markDKIMVerifiedAndEnable(req.DomainName, info.Selector, prov)
}

func (s *Server) markDKIMVerifiedAndEnable(domainName, selector string, prov *directory.DomainOnboardingProvisioning) {
	if mErr := s.dir.MarkDKIMKeyDNSPublished(domainName, selector); mErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.dkim_pub_flag", logging.Fields{"domain": domainName, "err": mErr.Error()})
	}
	if vErr := s.dir.MarkDKIMKeyDNSVerified(domainName, selector, time.Now().UnixMilli()); vErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "domain_onboarding.dkim_verify_flag", logging.Fields{"domain": domainName, "err": vErr.Error()})
	}
	if eErr := s.dir.SetDKIMEnabled(domainName, true); eErr != nil {
		prov.DKIMStatus = directory.OnboardingStepFailed
		prov.DKIMError = eErr.Error()
		return
	}
	prov.DKIMStatus = directory.OnboardingStepOK
	prov.DKIMError = ""
}

func (s *Server) runOnboardingACME(cfg directory.DomainOnboardingSettings, prov *directory.DomainOnboardingProvisioning) {
	if !cfg.AutoACME {
		prov.ACMEStatus = directory.OnboardingStepSkipped
		prov.ACMEError = ""
		return
	}
	if prov.ACMEStatus == directory.OnboardingStepTriggered || prov.ACMEStatus == directory.OnboardingStepOK {
		return
	}
	if _, err := s.dir.TriggerACMEReconcile(); err != nil {
		prov.ACMEStatus = directory.OnboardingStepFailed
		prov.ACMEError = err.Error()
		return
	}
	prov.ACMEStatus = directory.OnboardingStepTriggered
	prov.ACMEError = ""
}

// RunDomainOnboardingSweep expires stale claims and polls due pending DNS TXT verifications.
func (s *Server) RunDomainOnboardingSweep(ctx context.Context, scheduledOnly bool, actor string) ([]map[string]any, int64, error) {
	cfg, _, err := s.dir.GetDomainOnboardingSettings()
	if err != nil {
		return nil, 0, err
	}
	nowMs := time.Now().UnixMilli()
	expired, eErr := s.dir.ExpireStaleDomainOnboardingRequests(nowMs)
	if eErr != nil {
		return nil, 0, eErr
	}
	if scheduledOnly && !cfg.Enabled {
		return nil, expired, nil
	}
	interval := cfg.CheckIntervalMinutes
	if !scheduledOnly {
		interval = 0
	}
	due, err := s.dir.ListPendingDomainOnboardingDue(nowMs, interval, 50)
	if err != nil {
		return nil, expired, err
	}
	results := make([]map[string]any, 0, len(due))
	for i := range due {
		req := due[i]
		updated, verified, vErr := s.VerifyDomainOnboardingRequest(ctx, req.ID, actor)
		entry := map[string]any{"id": req.ID, "domain": req.DomainName, "verified": verified, "status": updated.Status}
		if vErr != nil {
			entry["error"] = vErr.Error()
		}
		results = append(results, entry)
	}
	return results, expired, nil
}
