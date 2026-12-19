package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/execbrief"
)

// ExecutiveBriefStore is the optional directory capability backing weekly security briefs.
type ExecutiveBriefStore interface {
	execbrief.Directory
	CreateExecutiveBriefPolicy(in directory.ExecutiveBriefPolicy) (directory.ExecutiveBriefPolicy, error)
	UpdateExecutiveBriefPolicy(in directory.ExecutiveBriefPolicy) (directory.ExecutiveBriefPolicy, bool, error)
	DeleteExecutiveBriefPolicy(id int64) (bool, error)
	GetExecutiveBriefPolicy(id int64) (directory.ExecutiveBriefPolicy, bool, error)
	ListExecutiveBriefPolicies() ([]directory.ExecutiveBriefPolicy, error)
	ListDueExecutiveBriefPolicies(nowUnix int64) ([]directory.ExecutiveBriefPolicy, error)
	MarkExecutiveBriefPolicyRun(id int64, status, errText string, ranAt, nextRunAt int64) error
	RecordExecutiveBriefRun(r directory.ExecutiveBriefRun) (directory.ExecutiveBriefRun, error)
	ListExecutiveBriefRuns(policyID int64, limit int) ([]directory.ExecutiveBriefRun, error)
	GetExecutiveBriefRun(id int64) (directory.ExecutiveBriefRun, bool, error)
	PruneExecutiveBriefRuns(cutoffUnix int64) (int64, error)
	ResolveExecutiveBriefRecipients(scopeType string, scopeID int64, autoIncludeAdmins bool, extra []string) ([]string, error)
}

// ExecutiveBriefMailFunc delivers one RFC 5322 brief message to one recipient.
type ExecutiveBriefMailFunc func(ctx context.Context, to string, raw []byte) error

// SetExecutiveBriefSender attaches the MTA-backed outbound mail sender for briefs.
func (s *Server) SetExecutiveBriefSender(fn ExecutiveBriefMailFunc) {
	s.execBriefSender = fn
}

// ReadMailboxQuotaBytes reads used bytes and storage quota limit in bytes for maildir across single or clustered pods.
func (s *Server) ReadMailboxQuotaBytes(maildir string) (usedBytes, limitBytes int64, err error) {
	limits, used, err := s.store.GetQuota(maildir)
	return used, int64(limits.StorageKB) * 1024, err
}

func (s *Server) executiveBriefStore() (ExecutiveBriefStore, bool) {
	st, ok := s.dir.(ExecutiveBriefStore)
	return st, ok
}

func (s *Server) registerExecutiveBriefRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/executive-brief/policies", s.protect(http.HandlerFunc(s.handleListExecBriefPolicies)))
	mux.Handle("POST /admin/executive-brief/policies", s.protect(http.HandlerFunc(s.handleCreateExecBriefPolicy)))
	mux.Handle("GET /admin/executive-brief/policies/{id}", s.protect(http.HandlerFunc(s.handleGetExecBriefPolicy)))
	mux.Handle("PUT /admin/executive-brief/policies/{id}", s.protect(http.HandlerFunc(s.handleUpdateExecBriefPolicy)))
	mux.Handle("DELETE /admin/executive-brief/policies/{id}", s.protect(http.HandlerFunc(s.handleDeleteExecBriefPolicy)))
	mux.Handle("POST /admin/executive-brief/policies/{id}/send", s.protect(http.HandlerFunc(s.handleSendExecBriefPolicy)))
	mux.Handle("POST /admin/executive-brief/preview", s.protect(http.HandlerFunc(s.handlePreviewExecBrief)))
	mux.Handle("POST /admin/executive-brief/send", s.protect(http.HandlerFunc(s.handleSendExecBriefAdHoc)))
	mux.Handle("GET /admin/executive-brief/runs", s.protect(http.HandlerFunc(s.handleListExecBriefRuns)))
	mux.Handle("GET /admin/executive-brief/runs/{id}", s.protect(http.HandlerFunc(s.handleGetExecBriefRun)))
	mux.Handle("GET /admin/executive-brief/runs/{id}/html", s.protect(http.HandlerFunc(s.handleGetExecBriefRunHTML)))
	mux.Handle("GET /admin/executive-brief/runs/{id}/pdf", s.protect(http.HandlerFunc(s.handleGetExecBriefRunPDF)))

	mux.HandleFunc("GET /admin/ui/executive-brief", s.handleUIExecBriefPage)
	mux.HandleFunc("POST /admin/ui/executive-brief/policies", s.handleUISaveExecBriefPolicy)
	mux.HandleFunc("POST /admin/ui/executive-brief/policies/{id}/delete", s.handleUIDeleteExecBriefPolicy)
	mux.HandleFunc("POST /admin/ui/executive-brief/policies/{id}/send", s.handleUISendExecBriefPolicy)
	mux.HandleFunc("POST /admin/ui/executive-brief/preview", s.handleUIPreviewExecBrief)
}

func (s *Server) execBriefDeps(st ExecutiveBriefStore) execbrief.Deps {
	return execbrief.Deps{
		Dir:      st,
		Resolver: s.resolver,
		Now:      time.Now,
		Quota: func(maildir string) (int64, int64, error) {
			limits, used, err := s.store.GetQuota(maildir)
			return used, int64(limits.StorageKB) * 1024, err
		},
	}
}

func execBriefScopeAllowed(sc ruleAccessScopes, scopeType string, scopeID int64, write bool) bool {
	if write {
		if sc.allWrite {
			return true
		}
		return scopedIDAllowed(scopeType, scopeID, sc.orgWriteIDs, sc.domWriteIDs)
	}
	if sc.allRead {
		return true
	}
	return scopedIDAllowed(scopeType, scopeID, sc.orgReadIDs, sc.domReadIDs)
}

func scopedIDAllowed(scopeType string, scopeID int64, orgIDs, domIDs []int64) bool {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case directory.ExecutiveBriefScopeOrg:
		return scopeID > 0 && slices.Contains(orgIDs, scopeID)
	case directory.ExecutiveBriefScopeDomain:
		return scopeID > 0 && slices.Contains(domIDs, scopeID)
	default:
		return false
	}
}

func (s *Server) authorizeExecBrief(userID int64, scopeType string, scopeID int64, write bool) (bool, error) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		return false, err
	}
	return execBriefScopeAllowed(sc, scopeType, scopeID, write), nil
}

// ExecBriefPreviewRequest controls ad-hoc preview or send operations.
type ExecBriefPreviewRequest struct {
	ScopeType       string   `json:"scope_type"`
	ScopeID         int64    `json:"scope_id,omitempty"`
	LookbackDays    int      `json:"lookback_days,omitempty"`
	Lang            string   `json:"lang,omitempty"`
	LiveDNSChecks   bool     `json:"live_dns_checks,omitempty"`
	IncludePDF      bool     `json:"include_pdf,omitempty"`
	ExtraRecipients []string `json:"extra_recipients,omitempty"`
	AutoAdmins      *bool    `json:"auto_include_admins,omitempty"`
	PolicyName      string   `json:"policy_name,omitempty"`
}

// ExecuteExecutiveBrief builds, persists, and optionally emails one executive brief run.
func (s *Server) ExecuteExecutiveBrief(ctx context.Context, st ExecutiveBriefStore, pol directory.ExecutiveBriefPolicy, trigger, requestedBy string, sendMail bool) (directory.ExecutiveBriefRun, execbrief.Report, error) {
	rep, err := execbrief.Build(ctx, s.execBriefDeps(st), execbrief.BuildOptions{
		ScopeType: pol.ScopeType, ScopeID: pol.ScopeID, LookbackDays: pol.LookbackDays,
		LiveDNSChecks: pol.LiveDNSChecks, SaveSnapshot: true, PolicyName: pol.Name,
	})
	if err != nil {
		return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
	}
	htmlBody, err := execbrief.RenderHTML(rep, pol.Lang)
	if err != nil {
		return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
	}
	var pdfBytes []byte
	if pol.IncludePDF {
		pdfBytes, err = execbrief.RenderPDF(rep, pol.Lang)
		if err != nil {
			return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
		}
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
	}
	recipients, err := st.ResolveExecutiveBriefRecipients(pol.ScopeType, pol.ScopeID, pol.AutoIncludeAdmins, pol.ExtraRecipients)
	if err != nil {
		return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
	}
	run := directory.ExecutiveBriefRun{
		PolicyID: pol.ID, PolicyName: pol.Name, ScopeType: pol.ScopeType, ScopeID: pol.ScopeID,
		TriggerType: trigger, Lang: pol.Lang, IncludePDF: pol.IncludePDF,
		PeriodStart: rep.PeriodStart, PeriodEnd: rep.PeriodEnd, Recipients: recipients,
		ComplianceScore: rep.Compliance.AverageScore, BlockedThreats: rep.Threats.TotalBlocked,
		DLPIncidents: rep.DLP.Total, Status: "preview",
		ReportJSON: string(repJSON), HTMLBody: htmlBody, PDFBlob: pdfBytes,
		RequestedBy: requestedBy, CreatedAt: time.Now().UTC().Unix(),
	}
	if sendMail {
		s.deliverBriefRun(ctx, rep, pol, recipients, htmlBody, pdfBytes, &run)
	}
	saved, err := st.RecordExecutiveBriefRun(run)
	if err != nil {
		return directory.ExecutiveBriefRun{}, execbrief.Report{}, err
	}
	return saved, rep, nil
}

func (s *Server) deliverBriefRun(ctx context.Context, rep execbrief.Report, pol directory.ExecutiveBriefPolicy, recipients []string, htmlBody string, pdfBytes []byte, run *directory.ExecutiveBriefRun) {
	if len(recipients) == 0 {
		run.Status = "no_recipients"
		run.ErrorText = "no recipient resolved for scope"
		return
	}
	if s.execBriefSender == nil {
		run.Status = "failed"
		run.ErrorText = "mail sender unavailable"
		return
	}
	from := s.execBriefFromAddr()
	now := time.Now().UTC()
	var lastErr string
	for i := range recipients {
		raw, err := execbrief.BuildRFC5322(from, recipients[i], rep, htmlBody, pdfBytes, pol.Lang, pol.IncludePDF, now)
		if err != nil {
			run.FailedCount++
			lastErr = err.Error()
			continue
		}
		if err := s.execBriefSender(ctx, recipients[i], raw); err != nil {
			run.FailedCount++
			lastErr = err.Error()
			continue
		}
		run.DeliveredCount++
	}
	run.ErrorText = lastErr
	switch {
	case run.DeliveredCount > 0 && run.FailedCount == 0:
		run.Status = "sent"
	case run.DeliveredCount > 0:
		run.Status = "partial"
	default:
		run.Status = "failed"
	}
}

func (s *Server) execBriefFromAddr() string {
	host := strings.TrimSpace(s.paths.ServerHostname())
	if host == "" {
		host = "localhost"
	}
	return "security-brief@" + host
}

func (s *Server) handleListExecBriefPolicies(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	st, ok := s.executiveBriefStore()
	if !ok {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	all, err := st.ListExecutiveBriefPolicies()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.ExecutiveBriefPolicy, 0, len(all))
	for i := range all {
		if execBriefScopeAllowed(sc, all[i].ScopeType, all[i].ScopeID, false) {
			out = append(out, all[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleGetExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	pol, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, pol.ScopeType, pol.ScopeID, false)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	writeJSON(w, pol)
}

func (s *Server) handleCreateExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	st, ok := s.executiveBriefStore()
	if !ok {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	var req directory.ExecutiveBriefPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req = directory.NormalizeExecutiveBriefPolicy(req)
	if err := directory.ValidateExecutiveBriefPolicy(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, req.ScopeType, req.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	req.CreatedBy = claimsOf(r).Login
	saved, err := st.CreateExecutiveBriefPolicy(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, cur, allowed := s.loadMutableBriefPolicy(w, r, id)
	if !allowed {
		return
	}
	var req directory.ExecutiveBriefPolicy
	if dErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); dErr != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.ID = cur.ID
	req = directory.NormalizeExecutiveBriefPolicy(req)
	if vErr := directory.ValidateExecutiveBriefPolicy(req); vErr != nil {
		http.Error(w, vErr.Error(), http.StatusBadRequest)
		return
	}
	s.applyAuthorizedBriefPolicyUpdate(w, r, st, req)
}

func (s *Server) loadMutableBriefPolicy(w http.ResponseWriter, r *http.Request, id int64) (ExecutiveBriefStore, directory.ExecutiveBriefPolicy, bool) {
	st, supported := s.executiveBriefStore()
	if !supported {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return nil, directory.ExecutiveBriefPolicy{}, false
	}
	cur, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, directory.ExecutiveBriefPolicy{}, false
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return nil, directory.ExecutiveBriefPolicy{}, false
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, cur.ScopeType, cur.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return nil, directory.ExecutiveBriefPolicy{}, false
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return nil, directory.ExecutiveBriefPolicy{}, false
	}
	return st, cur, true
}

func (s *Server) applyAuthorizedBriefPolicyUpdate(w http.ResponseWriter, r *http.Request, st ExecutiveBriefStore, req directory.ExecutiveBriefPolicy) {
	newAllowed, naErr := s.authorizeExecBrief(claimsOf(r).UserID, req.ScopeType, req.ScopeID, true)
	if naErr != nil {
		s.fail(w, "server error", naErr, http.StatusInternalServerError)
		return
	}
	if !newAllowed {
		http.Error(w, "forbidden: target scope outside caller permissions", http.StatusForbidden)
		return
	}
	updated, exists, uErr := st.UpdateExecutiveBriefPolicy(req)
	if uErr != nil {
		http.Error(w, uErr.Error(), http.StatusBadRequest)
		return
	}
	if !exists {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleDeleteExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	cur, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, cur.ScopeType, cur.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	deleted, dErr := st.DeleteExecutiveBriefPolicy(id)
	if dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSendExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	pol, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, pol.ScopeType, pol.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	run, rep, runErr := s.ExecuteExecutiveBrief(r.Context(), st, pol, "manual", claimsOf(r).Login, true)
	if runErr != nil {
		s.fail(w, "executive brief execution failed", runErr, http.StatusInternalServerError)
		return
	}
	next := pol.NextRunAt
	if pol.Enabled {
		next = directory.ComputeNextExecutiveBriefRun(pol.DayOfWeek, pol.HourUTC, pol.MinuteUTC, time.Now().UTC())
	}
	if mErr := st.MarkExecutiveBriefPolicyRun(pol.ID, run.Status, run.ErrorText, run.CreatedAt, next); mErr != nil {
		s.fail(w, "server error", mErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"run": run, "report": rep})
}

func (s *Server) handlePreviewExecBrief(w http.ResponseWriter, r *http.Request) {
	s.runAdHocExecBrief(w, r, false)
}

func (s *Server) handleSendExecBriefAdHoc(w http.ResponseWriter, r *http.Request) {
	s.runAdHocExecBrief(w, r, true)
}

func (s *Server) runAdHocExecBrief(w http.ResponseWriter, r *http.Request, sendMail bool) {
	st, ok := s.executiveBriefStore()
	if !ok {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	var req ExecBriefPreviewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	pol, vErr := policyFromPreviewReq(req)
	if vErr != nil {
		http.Error(w, vErr.Error(), http.StatusBadRequest)
		return
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, pol.ScopeType, pol.ScopeID, sendMail)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	if !sendMail {
		rep, err := execbrief.Build(r.Context(), s.execBriefDeps(st), execbrief.BuildOptions{
			ScopeType: pol.ScopeType, ScopeID: pol.ScopeID, LookbackDays: pol.LookbackDays,
			LiveDNSChecks: pol.LiveDNSChecks, SaveSnapshot: false, PolicyName: pol.Name,
		})
		if err != nil {
			s.fail(w, "preview failed", err, http.StatusBadRequest)
			return
		}
		writeJSON(w, rep)
		return
	}
	run, rep, runErr := s.ExecuteExecutiveBrief(r.Context(), st, pol, "manual", claimsOf(r).Login, true)
	if runErr != nil {
		s.fail(w, "send failed", runErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"run": run, "report": rep})
}

func policyFromPreviewReq(req ExecBriefPreviewRequest) (directory.ExecutiveBriefPolicy, error) {
	autoAdmins := true
	if req.AutoAdmins != nil {
		autoAdmins = *req.AutoAdmins
	}
	name := strings.TrimSpace(req.PolicyName)
	if name == "" {
		name = "Executive Security Brief"
	}
	pol := directory.NormalizeExecutiveBriefPolicy(directory.ExecutiveBriefPolicy{
		Name: name, ScopeType: req.ScopeType, ScopeID: req.ScopeID,
		Lang: req.Lang, AutoIncludeAdmins: autoAdmins, ExtraRecipients: req.ExtraRecipients,
		IncludePDF: req.IncludePDF, LiveDNSChecks: req.LiveDNSChecks, LookbackDays: req.LookbackDays,
		DayOfWeek: 1, HourUTC: 8, MinuteUTC: 0,
	})
	if err := directory.ValidateExecutiveBriefPolicy(pol); err != nil {
		return directory.ExecutiveBriefPolicy{}, err
	}
	return pol, nil
}

func (s *Server) handleListExecBriefRuns(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	st, ok := s.executiveBriefStore()
	if !ok {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return
	}
	polID, limit, errMsg := parseExecBriefRunsQuery(r)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	runs, err := st.ListExecutiveBriefRuns(polID, limit)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterExecBriefRuns(sc, runs))
}

func parseExecBriefRunsQuery(r *http.Request) (int64, int, string) {
	var polID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("policy_id")); raw != "" {
		parsed, pErr := strconv.ParseInt(raw, 10, 64)
		if pErr != nil || parsed < 0 {
			return 0, 0, "invalid policy_id"
		}
		polID = parsed
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, pErr := strconv.Atoi(raw)
		if pErr != nil || parsed < 1 || parsed > 200 {
			return 0, 0, "invalid limit"
		}
		limit = parsed
	}
	return polID, limit, ""
}

func filterExecBriefRuns(sc ruleAccessScopes, runs []directory.ExecutiveBriefRun) []directory.ExecutiveBriefRun {
	out := make([]directory.ExecutiveBriefRun, 0, len(runs))
	for i := range runs {
		if execBriefScopeAllowed(sc, runs[i].ScopeType, runs[i].ScopeID, false) {
			out = append(out, runs[i])
		}
	}
	return out
}

func (s *Server) loadAuthorizedBriefRun(w http.ResponseWriter, r *http.Request) (directory.ExecutiveBriefRun, bool) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return directory.ExecutiveBriefRun{}, false
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		http.Error(w, "executive brief unavailable", http.StatusNotImplemented)
		return directory.ExecutiveBriefRun{}, false
	}
	run, found, err := st.GetExecutiveBriefRun(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.ExecutiveBriefRun{}, false
	}
	if !found {
		http.Error(w, "run not found", http.StatusNotFound)
		return directory.ExecutiveBriefRun{}, false
	}
	allowed, aErr := s.authorizeExecBrief(claimsOf(r).UserID, run.ScopeType, run.ScopeID, false)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return directory.ExecutiveBriefRun{}, false
	}
	if !allowed {
		http.Error(w, "forbidden: run outside caller scope", http.StatusForbidden)
		return directory.ExecutiveBriefRun{}, false
	}
	return run, true
}

func (s *Server) handleGetExecBriefRun(w http.ResponseWriter, r *http.Request) {
	if run, ok := s.loadAuthorizedBriefRun(w, r); ok {
		writeJSON(w, run)
	}
}

func (s *Server) handleGetExecBriefRunHTML(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadAuthorizedBriefRun(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	writeRawBytes(w, []byte(run.HTMLBody))
}

func (s *Server) handleGetExecBriefRunPDF(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadAuthorizedBriefRun(w, r)
	if !ok {
		return
	}
	if len(run.PDFBlob) == 0 {
		http.Error(w, "pdf not generated for this run", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="executive-brief-%d.pdf"`, run.ID))
	writeRawBytes(w, run.PDFBlob)
}

func (s *Server) handleUIExecBriefPage(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, ""))
}

func (s *Server) handleUISaveExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiExecBriefFormAction(w, r)
	if !ok {
		return
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.unsupported"))
		return
	}
	pol, errKey := parseExecBriefUIForm(r)
	if errKey != "" {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, errKey))
		return
	}
	if !execBriefScopeAllowed(sc, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	pol.CreatedBy = cl.Login
	if _, err := st.CreateExecutiveBriefPolicy(pol); err != nil {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.saveFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/executive-brief", http.StatusSeeOther)
}

func (s *Server) handleUIDeleteExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiExecBriefFormAction(w, r)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	st, supported := s.executiveBriefStore()
	if !valid || !supported {
		return
	}
	pol, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil || !found {
		http.Redirect(w, r, "/admin/ui/executive-brief", http.StatusSeeOther)
		return
	}
	if !execBriefScopeAllowed(sc, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	if _, dErr := st.DeleteExecutiveBriefPolicy(id); dErr != nil {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.deleteFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/executive-brief", http.StatusSeeOther)
}

func (s *Server) handleUISendExecBriefPolicy(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiExecBriefFormAction(w, r)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	st, supported := s.executiveBriefStore()
	if !valid || !supported {
		return
	}
	pol, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil || !found {
		http.Redirect(w, r, "/admin/ui/executive-brief", http.StatusSeeOther)
		return
	}
	if !execBriefScopeAllowed(sc, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	if _, _, runErr := s.ExecuteExecutiveBrief(r.Context(), st, pol, "manual", cl.Login, true); runErr != nil {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.sendFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/executive-brief", http.StatusSeeOther)
}

func (s *Server) handleUIPreviewExecBrief(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiExecBriefFormAction(w, r)
	if !ok {
		return
	}
	st, supported := s.executiveBriefStore()
	if !supported {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.unsupported"))
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, sErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("scope_id")), 10, 64)
	if sErr != nil && r.PostFormValue("scope_id") != "" {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.invalidInput"))
		return
	}
	if !execBriefScopeAllowed(sc, scopeType, scopeID, false) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	rep, err := execbrief.Build(r.Context(), s.execBriefDeps(st), execbrief.BuildOptions{
		ScopeType: scopeType, ScopeID: scopeID, LookbackDays: 7,
		LiveDNSChecks: r.PostFormValue("live_dns_checks") == "1", SaveSnapshot: false,
	})
	if err != nil {
		s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, nil, "execbrief.previewFailed"))
		return
	}
	s.render(w, r, "executive_brief.html", s.execBriefUIData(r, cl, sc, &rep, ""))
}

func (s *Server) uiExecBriefFormAction(w http.ResponseWriter, r *http.Request) (claims, ruleAccessScopes, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, ruleAccessScopes{}, false
	}
	if !validFormCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) execBriefUIData(r *http.Request, cl claims, sc ruleAccessScopes, preview *execbrief.Report, errKey string) map[string]any {
	data := map[string]any{
		"Nav": "executiveBrief", "CSRF": csrfCookieValue(r),
		"ErrKey": errKey, "CanWrite": sc.allWrite || len(sc.orgWriteIDs) > 0 || len(sc.domWriteIDs) > 0,
		"Preview": preview, "IsSystem": sc.allRead, "User": cl.Login,
	}
	st, ok := s.executiveBriefStore()
	if !ok {
		return data
	}
	s.populateExecBriefUILists(st, sc, data)
	return data
}

func (s *Server) populateExecBriefUILists(st ExecutiveBriefStore, sc ruleAccessScopes, data map[string]any) {
	pols, err := st.ListExecutiveBriefPolicies()
	if err == nil {
		visible := make([]directory.ExecutiveBriefPolicy, 0, len(pols))
		for i := range pols {
			if execBriefScopeAllowed(sc, pols[i].ScopeType, pols[i].ScopeID, false) {
				visible = append(visible, pols[i])
			}
		}
		data["Policies"] = visible
	}
	runs, rErr := st.ListExecutiveBriefRuns(0, 30)
	if rErr == nil {
		visibleRuns := make([]directory.ExecutiveBriefRun, 0, len(runs))
		for i := range runs {
			if execBriefScopeAllowed(sc, runs[i].ScopeType, runs[i].ScopeID, false) {
				visibleRuns = append(visibleRuns, runs[i])
			}
		}
		data["Runs"] = visibleRuns
	}
}

func parseExecBriefUIForm(r *http.Request) (directory.ExecutiveBriefPolicy, string) {
	scopeID, err := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err != nil {
		return directory.ExecutiveBriefPolicy{}, "execbrief.invalidInput"
	}
	day, dErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("day_of_week")))
	hour, hErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("hour_utc")))
	minute, mErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("minute_utc")))
	days, lErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("lookback_days")))
	if dErr != nil || hErr != nil || mErr != nil || lErr != nil {
		return directory.ExecutiveBriefPolicy{}, "execbrief.invalidInput"
	}
	pol := directory.NormalizeExecutiveBriefPolicy(directory.ExecutiveBriefPolicy{
		Name: r.PostFormValue("name"), ScopeType: r.PostFormValue("scope_type"), ScopeID: scopeID,
		Enabled: r.PostFormValue("enabled") == "1", DayOfWeek: day, HourUTC: hour, MinuteUTC: minute,
		Lang: r.PostFormValue("lang"), AutoIncludeAdmins: r.PostFormValue("auto_include_admins") == "1",
		ExtraRecipients: splitMailFlowAddrs(r.PostFormValue("extra_recipients")),
		IncludePDF:      r.PostFormValue("include_pdf") == "1",
		LiveDNSChecks:   r.PostFormValue("live_dns_checks") == "1",
		LookbackDays:    days,
	})
	if vErr := directory.ValidateExecutiveBriefPolicy(pol); vErr != nil {
		return directory.ExecutiveBriefPolicy{}, "execbrief.invalidInput"
	}
	return pol, ""
}
