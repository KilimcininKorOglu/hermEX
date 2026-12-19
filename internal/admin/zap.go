package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/zap"
)

// ZAPController executes Zero-Hour Auto Purge jobs, rollbacks, and ClamAV sweeps.
type ZAPController interface {
	RunJob(ctx context.Context, req zap.RunRequest) (directory.ZAPJob, []directory.ZAPJobItem, error)
	RollbackJob(ctx context.Context, jobID, itemID int64, actor string) (directory.ZAPJob, int, error)
	TriggerClamAVScan(ctx context.Context, actor string, lookbackHours int, dryRun bool) (directory.ZAPJob, []directory.ZAPJobItem, error)
}

// ZAPStore is the optional directory capability backing ZAP settings and job history.
type ZAPStore interface {
	GetZAPSettings() (directory.ZAPSettings, error)
	SetZAPSettings(s directory.ZAPSettings) error
	ListZAPJobs(f directory.ZAPJobFilter) ([]directory.ZAPJob, error)
	GetZAPJob(id int64) (directory.ZAPJob, bool, error)
	ListZAPJobItems(jobID int64) ([]directory.ZAPJobItem, error)
}

func (s *Server) zapStore() (ZAPStore, bool) {
	st, ok := s.dir.(ZAPStore)
	return st, ok
}

func (s *Server) registerZAPRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/zap/jobs", s.protect(http.HandlerFunc(s.handleListZAPJobs)))
	mux.Handle("POST /admin/zap/jobs", s.protect(http.HandlerFunc(s.handleRunZAPJob)))
	mux.Handle("GET /admin/zap/jobs/{id}", s.protect(http.HandlerFunc(s.handleGetZAPJob)))
	mux.Handle("POST /admin/zap/jobs/{id}/rollback", s.protect(http.HandlerFunc(s.handleRollbackZAPJob)))
	mux.Handle("GET /admin/zap/settings", s.protect(http.HandlerFunc(s.handleGetZAPSettings)))
	mux.Handle("PUT /admin/zap/settings", s.protect(s.requireSystem(s.handleSetZAPSettings)))
	mux.Handle("POST /admin/zap/clamav-scan", s.protect(http.HandlerFunc(s.handleTriggerZAPClamAVScan)))

	mux.HandleFunc("GET /admin/ui/zap", s.handleUIZAPPage)
	mux.HandleFunc("GET /admin/ui/zap/{id}", s.handleUIZAPDetail)
	mux.HandleFunc("POST /admin/ui/zap/run", s.handleUIRunZAP)
	mux.HandleFunc("POST /admin/ui/zap/{id}/rollback", s.handleUIRollbackZAP)
	mux.HandleFunc("POST /admin/ui/zap/settings", s.handleUISaveZAPSettings)
	mux.HandleFunc("POST /admin/ui/zap/clamav-scan", s.handleUITriggerZAPClamAVScan)
}

type runZAPJobReq struct {
	Action         string   `json:"action"`
	DryRun         bool     `json:"dry_run"`
	ScopeType      string   `json:"scope_type"`
	ScopeDomainID  int64    `json:"scope_domain_id"`
	ScopeOrgID     int64    `json:"scope_org_id"`
	ScopeMailbox   string   `json:"scope_mailbox"`
	MessageIDs     []string `json:"message_ids"`
	Senders        []string `json:"senders"`
	URLs           []string `json:"urls"`
	AttachmentSHA  []string `json:"attachment_sha256"`
	MessageSHA256  []string `json:"message_sha256"`
	UseClamAV      bool     `json:"use_clamav"`
	LookbackHours  int      `json:"lookback_hours"`
	IncludeDeleted bool     `json:"include_deleted"`
	Reason         string   `json:"reason"`
	SourceReportID int64    `json:"source_report_id"`
}

func (s *Server) authorizeZAPTarget(userID int64, req *runZAPJobReq) (bool, error) {
	all, domIDs, orgIDs, allowed, err := s.callerZAPWriteScope(userID)
	if err != nil || !allowed {
		return false, err
	}
	if all {
		s.fillZAPMailboxDomain(req)
		return true, nil
	}
	scope := strings.ToLower(strings.TrimSpace(req.ScopeType))
	if scope == "" || scope == directory.ZAPScopeAll {
		return false, nil
	}
	req.ScopeType = scope
	return s.scopedTargetPermitted(req, domIDs, orgIDs)
}

func (s *Server) fillZAPMailboxDomain(req *runZAPJobReq) {
	if req.ScopeType != directory.ZAPScopeMailbox || req.ScopeDomainID != 0 {
		return
	}
	mbox := strings.ToLower(strings.TrimSpace(req.ScopeMailbox))
	if mbox == "" {
		return
	}
	if u, ok, uErr := s.dir.GetUser(mbox); uErr == nil && ok {
		req.ScopeDomainID = u.DomainID
	}
}

func (s *Server) scopedTargetPermitted(req *runZAPJobReq, domIDs, orgIDs []int64) (bool, error) {
	switch req.ScopeType {
	case directory.ZAPScopeDomain:
		return req.ScopeDomainID > 0 && slices.Contains(domIDs, req.ScopeDomainID), nil
	case directory.ZAPScopeOrg:
		return req.ScopeOrgID > 0 && slices.Contains(orgIDs, req.ScopeOrgID), nil
	case directory.ZAPScopeMailbox:
		u, ok, err := s.dir.GetUser(strings.ToLower(strings.TrimSpace(req.ScopeMailbox)))
		if err != nil || !ok {
			return false, err
		}
		if !slices.Contains(domIDs, u.DomainID) {
			return false, nil
		}
		req.ScopeDomainID = u.DomainID
		return true, nil
	default:
		return false, nil
	}
}

func zapJobInScope(all bool, domIDs, orgIDs []int64, j directory.ZAPJob) bool {
	if all {
		return true
	}
	return (j.ScopeDomainID > 0 && slices.Contains(domIDs, j.ScopeDomainID)) ||
		(j.ScopeOrgID > 0 && slices.Contains(orgIDs, j.ScopeOrgID))
}

func (s *Server) handleListZAPJobs(w http.ResponseWriter, r *http.Request) {
	store, ok := s.zapStore()
	if !ok {
		http.Error(w, "ZAP unsupported", http.StatusNotImplemented)
		return
	}
	all, domIDs, orgIDs, allowed, err := s.callerZAPReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	jobs, err := store.ListZAPJobs(directory.ZAPJobFilter{
		AllScopes: all,
		DomainIDs: domIDs,
		OrgIDs:    orgIDs,
		Status:    strings.TrimSpace(q.Get("status")),
		Limit:     parseBoundedInt(q.Get("limit"), 100, 500),
		Offset:    max(parseBoundedInt(q.Get("offset"), 0, 1000000), 0),
	})
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"jobs": normalizeNilSlice(jobs), "all_scopes": all})
}

func (s *Server) handleGetZAPJob(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "job id")
	if !ok {
		return
	}
	store, ok := s.zapStore()
	if !ok {
		http.Error(w, "ZAP unsupported", http.StatusNotImplemented)
		return
	}
	all, domIDs, orgIDs, allowed, err := s.callerZAPReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	job, found, err := store.GetZAPJob(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "ZAP job not found", http.StatusNotFound)
		return
	}
	if !zapJobInScope(all, domIDs, orgIDs, job) {
		http.Error(w, "forbidden: ZAP job outside your scope", http.StatusForbidden)
		return
	}
	items, err := store.ListZAPJobItems(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"job": job, "items": normalizeNilSlice(items)})
}

func (s *Server) handleRunZAPJob(w http.ResponseWriter, r *http.Request) {
	if s.zapMgr == nil {
		http.Error(w, "ZAP engine unavailable", http.StatusNotImplemented)
		return
	}
	var req runZAPJobReq
	if !readJSON(w, r, &req) {
		return
	}
	cl := claimsOf(r)
	ok, err := s.authorizeZAPTarget(cl.UserID, &req)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "forbidden: scope outside your privileges", http.StatusForbidden)
		return
	}
	job, items, runErr := s.executeZAPReq(r.Context(), cl.Login, directory.ZAPTriggerManual, req)
	if runErr != nil {
		if errors.Is(runErr, directory.ErrInvalidZAPRequest) {
			http.Error(w, runErr.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "ZAP execution failed", runErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_job.run",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(job.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"action": job.Action, "dry_run": job.DryRun, "scope": job.ScopeType, "matched": job.MessagesMatched, "purged": job.MessagesPurged}),
	})
	writeJSON(w, map[string]any{"job": job, "items": normalizeNilSlice(items)})
}

func (s *Server) executeZAPReq(ctx context.Context, actor, trigger string, req runZAPJobReq) (directory.ZAPJob, []directory.ZAPJobItem, error) {
	scope := strings.ToLower(strings.TrimSpace(req.ScopeType))
	if scope == "" {
		scope = directory.ZAPScopeAll
	}
	return s.zapMgr.RunJob(ctx, zap.RunRequest{
		TriggerType:    trigger,
		SourceReportID: req.SourceReportID,
		Action:         req.Action,
		DryRun:         req.DryRun,
		ScopeType:      scope,
		ScopeDomainID:  req.ScopeDomainID,
		ScopeOrgID:     req.ScopeOrgID,
		ScopeMailbox:   req.ScopeMailbox,
		Reason:         strings.TrimSpace(req.Reason),
		RequestedBy:    actor,
		Criteria: directory.ZAPCriteria{
			MessageIDs:     req.MessageIDs,
			Senders:        req.Senders,
			URLs:           req.URLs,
			AttachmentSHA:  req.AttachmentSHA,
			MessageSHA256:  req.MessageSHA256,
			UseClamAV:      req.UseClamAV,
			LookbackHours:  req.LookbackHours,
			IncludeDeleted: req.IncludeDeleted,
		},
	})
}

type rollbackZAPReq struct {
	ItemID int64 `json:"item_id"`
}

func (s *Server) handleRollbackZAPJob(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "job id")
	if !ok {
		return
	}
	if s.zapMgr == nil {
		http.Error(w, "ZAP engine unavailable", http.StatusNotImplemented)
		return
	}
	store, ok := s.zapStore()
	if !ok {
		http.Error(w, "ZAP unsupported", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	job, status, err := s.authorizeExistingZAPJobWrite(cl.UserID, store, id)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	var req rollbackZAPReq
	if !readOptionalJSON(w, r, &req) {
		return
	}
	updated, restored, rbErr := s.zapMgr.RollbackJob(r.Context(), job.ID, req.ItemID, cl.Login)
	if rbErr != nil && restored == 0 {
		if errors.Is(rbErr, objectstore.ErrNotFound) {
			http.Error(w, "ZAP job not found", http.StatusNotFound)
			return
		}
		s.fail(w, "ZAP rollback failed", rbErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_job.rollback",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(job.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"item_id": req.ItemID, "restored": restored}),
	})
	writeJSON(w, map[string]any{"job": updated, "restored": restored})
}

func (s *Server) authorizeExistingZAPJobWrite(userID int64, store ZAPStore, id int64) (directory.ZAPJob, int, error) {
	all, domIDs, orgIDs, allowed, err := s.callerZAPWriteScope(userID)
	if err != nil {
		return directory.ZAPJob{}, http.StatusInternalServerError, err
	}
	if !allowed {
		return directory.ZAPJob{}, http.StatusForbidden, errors.New("forbidden: insufficient privileges")
	}
	job, found, gErr := store.GetZAPJob(id)
	if gErr != nil {
		return directory.ZAPJob{}, http.StatusInternalServerError, gErr
	}
	if !found {
		return directory.ZAPJob{}, http.StatusNotFound, errors.New("ZAP job not found")
	}
	if !zapJobInScope(all, domIDs, orgIDs, job) {
		return directory.ZAPJob{}, http.StatusForbidden, errors.New("forbidden: ZAP job outside your scope")
	}
	return job, http.StatusOK, nil
}

func (s *Server) handleGetZAPSettings(w http.ResponseWriter, r *http.Request) {
	if !s.canReadAllZAP(claimsOf(r).UserID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	store, ok := s.zapStore()
	if !ok {
		http.Error(w, "ZAP unsupported", http.StatusNotImplemented)
		return
	}
	st, err := store.GetZAPSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetZAPSettings(w http.ResponseWriter, r *http.Request) {
	store, ok := s.zapStore()
	if !ok {
		http.Error(w, "ZAP unsupported", http.StatusNotImplemented)
		return
	}
	var req directory.ZAPSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := store.SetZAPSettings(req); err != nil {
		if errors.Is(err, directory.ErrInvalidZAPSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	updated, gErr := store.GetZAPSettings()
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "settings",
		Action:      "zap_settings.update",
		TargetType:  "zap_settings",
		Target:      "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": updated.Enabled, "auto_clamav": updated.AutoClamAVEnabled, "default_action": updated.DefaultAction, "lookback_hours": updated.LookbackHours}),
	})
	writeJSON(w, updated)
}

type clamAVScanReq struct {
	LookbackHours int  `json:"lookback_hours"`
	DryRun        bool `json:"dry_run"`
}

func (s *Server) handleTriggerZAPClamAVScan(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if !s.canOperateAllZAP(cl.UserID) {
		http.Error(w, "forbidden: system admin or quarantine operator required", http.StatusForbidden)
		return
	}
	if s.zapMgr == nil {
		http.Error(w, "ZAP engine unavailable", http.StatusNotImplemented)
		return
	}
	var req clamAVScanReq
	if !readOptionalJSON(w, r, &req) {
		return
	}
	job, items, err := s.zapMgr.TriggerClamAVScan(r.Context(), cl.Login, req.LookbackHours, req.DryRun)
	if err != nil {
		s.fail(w, "ZAP ClamAV scan failed", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_clamav.scan",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(job.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"lookback_hours": req.LookbackHours, "dry_run": req.DryRun, "purged": job.MessagesPurged}),
	})
	writeJSON(w, map[string]any{"job": job, "items": normalizeNilSlice(items)})
}

func readOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength <= 0 {
		return true
	}
	return readJSON(w, r, dst)
}

func (s *Server) triggerZAPFromPhishingReport(ctx context.Context, actor string, rep directory.PhishingReport, action, scope string) (int64, int, error) {
	if s.zapMgr == nil {
		return 0, 0, errors.New("ZAP engine unavailable")
	}
	req := s.buildZAPReqFromPhishingReport(rep, action, scope)
	job, items, err := s.executeZAPReq(ctx, actor, directory.ZAPTriggerPhishingReport, req)
	if err != nil {
		return 0, 0, err
	}
	return job.ID, len(items), nil
}

func (s *Server) buildZAPReqFromPhishingReport(rep directory.PhishingReport, action, scope string) runZAPJobReq {
	act := strings.ToLower(strings.TrimSpace(action))
	if !directory.ValidZAPAction(act) {
		act = directory.ZAPActionQuarantine
	}
	req := runZAPJobReq{
		Action:         act,
		ScopeType:      normalizePhishingZAPScope(scope),
		ScopeDomainID:  rep.DomainID,
		SourceReportID: rep.ID,
		IncludeDeleted: true,
		Reason:         fmt.Sprintf("Phishing report #%d", rep.ID),
	}
	s.populatePhishingZAPCriteria(&req, rep)
	return req
}

func normalizePhishingZAPScope(scope string) string {
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" || sc == directory.ZAPScopeDomain {
		return directory.ZAPScopeDomain
	}
	return directory.ZAPScopeAll
}

func (s *Server) populatePhishingZAPCriteria(req *runZAPJobReq, rep directory.PhishingReport) {
	if msgID := strings.TrimSpace(rep.MessageIDHdr); msgID != "" {
		req.MessageIDs = []string{msgID}
	} else if sender := strings.TrimSpace(rep.MailFrom); sender != "" {
		req.Senders = []string{sender}
	}
	if raw, hasRaw, err := s.dir.GetPhishingReportRaw(rep.ID); err == nil && hasRaw {
		if attHashes := objectstore.ExtractAttachmentSHA256s(raw); len(attHashes) > 0 {
			req.AttachmentSHA = attHashes
		}
	}
	if rep.SHA256 != "" && len(req.MessageIDs) == 0 && len(req.AttachmentSHA) == 0 {
		req.MessageSHA256 = []string{rep.SHA256}
	}
}
