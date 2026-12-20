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
	"hermex/internal/gitops"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

type declManifestReq struct {
	Content string `json:"content"`
	Format  string `json:"format"`
	Prune   bool   `json:"prune"`
	DryRun  bool   `json:"dry_run"`
}

type declBaselineReq struct {
	Content      string `json:"content"`
	Format       string `json:"format"`
	PruneDefault bool   `json:"prune_default"`
}

func (s *Server) registerDeclarativeConfigRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/declarative-config/export", s.protect(s.requireSystem(s.handleDeclExport)))
	mux.Handle("POST /admin/declarative-config/validate", s.protect(s.requireSystem(s.handleDeclValidate)))
	mux.Handle("POST /admin/declarative-config/diff", s.protect(s.requireSystem(s.handleDeclDiff)))
	mux.Handle("POST /admin/declarative-config/apply", s.protect(s.requireSystem(s.handleDeclApply)))
	mux.Handle("GET /admin/declarative-config/baseline", s.protect(s.requireSystem(s.handleDeclGetBaseline)))
	mux.Handle("PUT /admin/declarative-config/baseline", s.protect(s.requireSystem(s.handleDeclSetBaseline)))
	mux.Handle("DELETE /admin/declarative-config/baseline", s.protect(s.requireSystem(s.handleDeclDeleteBaseline)))
	mux.Handle("POST /admin/declarative-config/baseline/check", s.protect(s.requireSystem(s.handleDeclCheckBaseline)))
	mux.Handle("GET /admin/declarative-config/runs", s.protect(s.requireSystem(s.handleDeclListRuns)))
	mux.Handle("GET /admin/declarative-config/runs/{id}", s.protect(s.requireSystem(s.handleDeclGetRun)))

	mux.HandleFunc("GET /admin/ui/declarative-config", s.handleUIDeclPage)
	mux.HandleFunc("POST /admin/ui/declarative-config/diff", s.handleUIDeclDiff)
	mux.HandleFunc("POST /admin/ui/declarative-config/apply", s.handleUIDeclApply)
	mux.HandleFunc("POST /admin/ui/declarative-config/baseline", s.handleUIDeclSaveBaseline)
	mux.HandleFunc("POST /admin/ui/declarative-config/baseline/check", s.handleUIDeclCheckDrift)
	mux.HandleFunc("GET /admin/ui/declarative-config/runs/{id}", s.handleUIDeclRunDetail)
}

func (s *Server) handleDeclExport(w http.ResponseWriter, r *http.Request) {
	fmtName, contentType, ext, err := resolveDeclExportFormat(r.URL.Query().Get("format"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sections, err := parseDeclSectionsParam(r.URL.Query().Get("sections"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m, err := gitops.Export(s.dir, sections)
	if err != nil {
		s.fail(w, "could not export declarative config", err, http.StatusInternalServerError)
		return
	}
	raw, err := encodeDeclManifest(m, fmtName)
	if err != nil {
		s.fail(w, "could not encode declarative config", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="hermex-config.%s"`, ext))
	if _, wErr := w.Write(raw); wErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "declarative_config.export_write_failed", logging.Fields{"err": wErr.Error()})
	}
}

func (s *Server) handleDeclValidate(w http.ResponseWriter, r *http.Request) {
	var req declManifestReq
	if !readJSON(w, r, &req) {
		return
	}
	m, fmtName, err := s.parseDeclRequest(req.Content, req.Format)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{
		"valid":    true,
		"format":   fmtName,
		"sections": presentDeclSections(m),
		"sha256":   gitops.SHA256Hex([]byte(req.Content)),
	})
}

func (s *Server) handleDeclDiff(w http.ResponseWriter, r *http.Request) {
	var req declManifestReq
	if !readJSON(w, r, &req) {
		return
	}
	m, fmtName, err := s.parseDeclRequest(req.Content, req.Format)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	started := nowUnixSec()
	cur, err := gitops.Export(s.dir, presentDeclSections(m))
	if err != nil {
		s.fail(w, "could not read live config", err, http.StatusInternalServerError)
		return
	}
	plan := gitops.Diff(cur, m, req.Prune)
	actor := declActorFromRequest(r)
	run := buildDeclPlanRun(plan, directory.DeclActionPlan, "api", actor, fmtName, req.Content, req.Prune, started)
	s.persistDeclRun(&run)
	observability.RecordConfigRun(run.Action, run.Status)
	writeJSON(w, plan)
}

func (s *Server) handleDeclApply(w http.ResponseWriter, r *http.Request) {
	var req declManifestReq
	if !readJSON(w, r, &req) {
		return
	}
	m, fmtName, err := s.parseDeclRequest(req.Content, req.Format)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := declActorFromRequest(r)
	rep, err := s.executeDeclarativeApply(m, fmtName, req.Content, req.Prune, req.DryRun, "api", actor)
	if err != nil {
		s.recordDeclAudit(r, actor, "declarative_config.apply", directory.AuditOutcomeFailure, fmtName, summarizeDeclPlan(rep.Plan))
		s.fail(w, "could not apply declarative config", err, http.StatusInternalServerError)
		return
	}
	s.recordDeclAudit(r, actor, "declarative_config.apply", directory.AuditOutcomeSuccess, fmtName, summarizeDeclPlan(rep.Plan))
	writeJSON(w, rep)
}

func (s *Server) handleDeclGetBaseline(w http.ResponseWriter, r *http.Request) {
	b, found, err := s.dir.GetDeclarativeBaseline()
	if err != nil {
		s.fail(w, "could not read baseline", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no baseline configured", http.StatusNotFound)
		return
	}
	writeJSON(w, b)
}

func (s *Server) handleDeclSetBaseline(w http.ResponseWriter, r *http.Request) {
	var req declBaselineReq
	if !readJSON(w, r, &req) {
		return
	}
	_, fmtName, err := s.parseDeclRequest(req.Content, req.Format)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := declActorFromRequest(r)
	in := directory.DeclarativeConfigBaseline{
		Format:       fmtName,
		ContentText:  req.Content,
		SHA256:       gitops.SHA256Hex([]byte(req.Content)),
		PruneDefault: req.PruneDefault,
		UpdatedBy:    actor,
	}
	if err := s.dir.SetDeclarativeBaseline(in); err != nil {
		s.fail(w, "could not save baseline", err, http.StatusInternalServerError)
		return
	}
	saved, found, err := s.dir.GetDeclarativeBaseline()
	if err != nil || !found {
		s.recordDeclAudit(r, actor, "declarative_config.baseline_set", directory.AuditOutcomeSuccess, fmtName, in.SHA256)
		writeJSON(w, in)
		return
	}
	s.recordDeclAudit(r, actor, "declarative_config.baseline_set", directory.AuditOutcomeSuccess, fmtName, saved.SHA256)
	writeJSON(w, saved)
}

func (s *Server) handleDeclDeleteBaseline(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.dir.DeleteDeclarativeBaseline()
	if err != nil {
		s.fail(w, "could not delete baseline", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no baseline configured", http.StatusNotFound)
		return
	}
	observability.SetConfigDriftGauge(0)
	s.recordDeclAudit(r, declActorFromRequest(r), "declarative_config.baseline_delete", directory.AuditOutcomeSuccess, "baseline", "deleted")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeclCheckBaseline(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	run, found, err := s.CheckDeclarativeBaselineDrift(ctx, "api", declActorFromRequest(r))
	if err != nil {
		s.fail(w, "could not check baseline drift", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no baseline configured", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleDeclListRuns(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 200 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = v
	}
	runs, err := s.dir.ListDeclarativeConfigRuns(limit)
	if err != nil {
		s.fail(w, "could not list runs", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, runs)
}

func (s *Server) handleDeclGetRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID64(w, r, "id", "declarative config run")
	if !ok {
		return
	}
	run, found, err := s.dir.GetDeclarativeConfigRun(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

// CheckDeclarativeBaselineDrift compares live state against the stored baseline.
func (s *Server) CheckDeclarativeBaselineDrift(ctx context.Context, trigger, actor string) (directory.DeclarativeConfigRun, bool, error) {
	if err := ctx.Err(); err != nil {
		return directory.DeclarativeConfigRun{}, false, err
	}
	b, found, err := s.dir.GetDeclarativeBaseline()
	if err != nil || !found {
		return directory.DeclarativeConfigRun{}, found, err
	}
	run, evalErr := s.evaluateDeclBaselineDrift(b, trigger, actor)
	return run, true, evalErr
}

func (s *Server) evaluateDeclBaselineDrift(b directory.DeclarativeConfigBaseline, trigger, actor string) (directory.DeclarativeConfigRun, error) {
	started := nowUnixSec()
	m, fmtName, err := s.parseDeclRequest(b.ContentText, b.Format)
	if err != nil {
		return s.recordDeclDriftError(b, trigger, actor, started, err), err
	}
	cur, err := gitops.Export(s.dir, presentDeclSections(m))
	if err != nil {
		return s.recordDeclDriftError(b, trigger, actor, started, err), err
	}
	plan := gitops.Diff(cur, m, b.PruneDefault)
	driftCount := plan.Creates + plan.Updates + plan.Deletes
	finished := nowUnixSec()
	if err := s.dir.UpdateDeclarativeBaselineDrift(driftCount, finished); err != nil {
		return directory.DeclarativeConfigRun{}, err
	}
	observability.SetConfigDriftGauge(driftCount)
	run := buildDeclPlanRun(plan, directory.DeclActionDrift, trigger, actor, fmtName, b.ContentText, b.PruneDefault, started)
	run.FinishedAt = finished
	s.persistDeclRun(&run)
	observability.RecordConfigRun(run.Action, run.Status)
	if plan.HasDrift() {
		s.emitDeclWebhook(directory.WebhookEventConfigDriftDetected, actor, map[string]any{
			"run_id":      run.ID,
			"trigger":     trigger,
			"drift_count": driftCount,
			"creates":     plan.Creates,
			"updates":     plan.Updates,
			"deletes":     plan.Deletes,
			"summary":     run.Summary,
		})
	}
	return run, nil
}

func (s *Server) recordDeclDriftError(b directory.DeclarativeConfigBaseline, trigger, actor string, started int64, err error) directory.DeclarativeConfigRun {
	run := directory.DeclarativeConfigRun{
		Action:         directory.DeclActionDrift,
		TriggerType:    trigger,
		Actor:          actor,
		Format:         b.Format,
		ManifestSHA256: b.SHA256,
		Prune:          b.PruneDefault,
		DryRun:         true,
		Errors:         1,
		Status:         directory.DeclStatusError,
		Summary:        err.Error(),
		DiffJSON:       "[]",
		StartedAt:      started,
		FinishedAt:     nowUnixSec(),
	}
	s.persistDeclRun(&run)
	observability.RecordConfigRun(run.Action, run.Status)
	return run
}

func (s *Server) persistDeclRun(run *directory.DeclarativeConfigRun) {
	id, err := s.dir.InsertDeclarativeConfigRun(*run)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "declarative_config.run_save_failed", logging.Fields{"action": run.Action, "err": err.Error()})
		}
		return
	}
	run.ID = id
}

func (s *Server) emitDeclWebhook(eventType, actor string, data map[string]any) {
	if _, err := s.dir.EnqueueWebhookEvent(directory.WebhookEvent{
		EventType: eventType,
		DomainID:  0,
		Actor:     actor,
		Data:      data,
	}); err != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "declarative_config.webhook_enqueue_failed", logging.Fields{"event": eventType, "err": err.Error()})
	}
}

func (s *Server) recordDeclAudit(r *http.Request, actor, action, outcome, targetName, summary string) {
	raw, err := json.Marshal(map[string]string{"summary": summary})
	details := "{}"
	if err == nil {
		details = string(raw)
	}
	s.recordAudit(r, directory.AuditEvent{
		Source:      "admin_api",
		Category:    "config",
		Action:      action,
		Outcome:     outcome,
		Actor:       actor,
		TargetType:  "declarative_config",
		Target:      targetName,
		DetailsJSON: details,
	})
}

func resolveDeclExportFormat(raw string) (fmtName, contentType, ext string, err error) {
	f := strings.ToLower(strings.TrimSpace(raw))
	switch f {
	case "", "yaml", "yml":
		return "yaml", "application/x-yaml; charset=utf-8", "yaml", nil
	case "json":
		return "json", "application/json; charset=utf-8", "json", nil
	default:
		return "", "", "", fmt.Errorf("unsupported format %q (expected yaml or json)", raw)
	}
}

func parseDeclSectionsParam(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		clean := strings.ToLower(strings.TrimSpace(parts[i]))
		if clean == "" {
			continue
		}
		if !slices.Contains(gitops.AllSections, clean) {
			return nil, fmt.Errorf("unknown section %q", clean)
		}
		out = append(out, clean)
	}
	return out, nil
}

func encodeDeclManifest(m gitops.Manifest, fmtName string) ([]byte, error) {
	if fmtName == "json" {
		return gitops.EncodeJSON(m)
	}
	return gitops.EncodeYAML(m)
}

func buildDeclPlanRun(plan gitops.Plan, action, trigger, actor, fmtName, rawContent string, prune bool, started int64) directory.DeclarativeConfigRun {
	return directory.DeclarativeConfigRun{
		Action:         action,
		TriggerType:    trigger,
		Actor:          actor,
		Format:         fmtName,
		ManifestSHA256: gitops.SHA256Hex([]byte(rawContent)),
		Prune:          prune,
		DryRun:         true,
		Creates:        plan.Creates,
		Updates:        plan.Updates,
		Deletes:        plan.Deletes,
		Unmanaged:      plan.Unmanaged,
		Status:         declRunStatusFromPlan(plan, action),
		Summary:        summarizeDeclPlan(plan),
		DiffJSON:       marshalDiffJSON(plan),
		StartedAt:      started,
		FinishedAt:     nowUnixSec(),
	}
}

func declActorFromRequest(r *http.Request) string {
	login := strings.TrimSpace(claimsOf(r).Login)
	if login == "" {
		return "admin"
	}
	return login
}

func (s *Server) declPageData(r *http.Request, editorContent, format string, prune bool, plan *gitops.Plan, notice panelNotice) map[string]any {
	stats, stErr := s.dir.GetDeclarativeConfigStats()
	runs, rErr := s.dir.ListDeclarativeConfigRuns(20)
	if format == "" {
		format = "yaml"
	}
	data := map[string]any{
		"Nav":           "declarativeConfig",
		"CSRF":          csrfCookieValue(r),
		"Stats":         stats,
		"Runs":          runs,
		"EditorContent": editorContent,
		"Format":        format,
		"Prune":         prune,
		"Plan":          plan,
		"Notice":        notice,
		"IsSystemAdmin": s.isSystemAdmin(claimsOf(r).UserID),
	}
	if stErr != nil || rErr != nil {
		data["LoadError"] = "declCfg.unread"
	}
	return data
}

func (s *Server) parseDeclRequest(content, format string) (gitops.Manifest, string, error) {
	m, fmtName, err := gitops.Decode([]byte(content), format)
	if err != nil {
		return gitops.Manifest{}, "", err
	}
	if err := gitops.Validate(m, false); err != nil {
		return gitops.Manifest{}, "", err
	}
	return m, fmtName, nil
}

func summarizeDeclPlan(p gitops.Plan) string {
	return fmt.Sprintf("%d create, %d update, %d delete, %d unmanaged", p.Creates, p.Updates, p.Deletes, p.Unmanaged)
}

func marshalDiffJSON(p gitops.Plan) string {
	raw, err := json.Marshal(p.Changes)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func declRunStatusFromPlan(p gitops.Plan, action string) string {
	if action == directory.DeclActionApply {
		return directory.DeclStatusApplied
	}
	if p.HasDrift() {
		return directory.DeclStatusDrift
	}
	return directory.DeclStatusInSync
}

func nowUnixSec() int64 {
	return time.Now().UTC().Unix()
}
