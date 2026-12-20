package admin

import (
	"context"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"hermex/internal/directory"
	"hermex/internal/gitops"
	"hermex/internal/observability"
)

func (s *Server) handleUIDeclPage(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	content := ""
	format := "yaml"
	prune := false
	if b, found, err := s.dir.GetDeclarativeBaseline(); err == nil && found {
		content = b.ContentText
		format = b.Format
		prune = b.PruneDefault
	} else if m, eErr := gitops.Export(s.dir, nil); eErr == nil {
		if raw, yErr := gitops.EncodeYAML(m); yErr == nil {
			content = string(raw)
		}
	}
	s.render(w, r, "declarative_config.html", s.declPageData(r, content, format, prune, nil, panelNotice{}))
}

func (s *Server) handleUIDeclDiff(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	content := r.PostFormValue("content")
	format := r.PostFormValue("format")
	prune := r.PostFormValue("prune") == "1"
	m, fmtName, err := s.parseDeclRequest(content, format)
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, format, prune, nil, s.failNotice("declCfg.invalidManifest", err)))
		return
	}
	cur, err := gitops.Export(s.dir, presentDeclSections(m))
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, nil, s.failNotice("declCfg.unread", err)))
		return
	}
	plan := gitops.Diff(cur, m, prune)
	s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, &plan, okNotice(msg("declCfg.diffDone", summarizeDeclPlan(plan)))))
}

func (s *Server) handleUIDeclApply(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	content := r.PostFormValue("content")
	format := r.PostFormValue("format")
	prune := r.PostFormValue("prune") == "1"
	m, fmtName, err := s.parseDeclRequest(content, format)
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, format, prune, nil, s.failNotice("declCfg.invalidManifest", err)))
		return
	}
	rep, err := s.executeDeclarativeApply(m, fmtName, content, prune, false, "ui", cl.Login)
	if err != nil {
		s.recordDeclAudit(r, cl.Login, "declarative_config.apply", directory.AuditOutcomeFailure, fmtName, summarizeDeclPlan(rep.Plan))
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, &rep.Plan, s.failNotice("declCfg.applyFailed", err)))
		return
	}
	s.recordDeclAudit(r, cl.Login, "declarative_config.apply", directory.AuditOutcomeSuccess, fmtName, summarizeDeclPlan(rep.Plan))
	s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, &rep.Plan, okNotice(msg("declCfg.applyDone", summarizeDeclPlan(rep.Plan)))))
}

func (s *Server) handleUIDeclSaveBaseline(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	content := r.PostFormValue("content")
	format := r.PostFormValue("format")
	prune := r.PostFormValue("prune") == "1"
	_, fmtName, err := s.parseDeclRequest(content, format)
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, format, prune, nil, s.failNotice("declCfg.invalidManifest", err)))
		return
	}
	err = s.dir.SetDeclarativeBaseline(directory.DeclarativeConfigBaseline{
		Format: fmtName, ContentText: content, SHA256: gitops.SHA256Hex([]byte(content)),
		PruneDefault: prune, UpdatedBy: cl.Login,
	})
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, nil, s.failNotice("declCfg.baselineSaveFailed", err)))
		return
	}
	s.recordDeclAudit(r, cl.Login, "declarative_config.baseline_set", directory.AuditOutcomeSuccess, fmtName, gitops.SHA256Hex([]byte(content)))
	s.render(w, r, "declcfg-panel", s.declPageData(r, content, fmtName, prune, nil, okNotice("declCfg.baselineSaved")))
}

func (s *Server) handleUIDeclCheckDrift(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	run, found, err := s.CheckDeclarativeBaselineDrift(ctx, "ui", cl.Login)
	if err != nil {
		s.render(w, r, "declcfg-panel", s.declPageData(r, "", "yaml", false, nil, s.failNotice("declCfg.driftFailed", err)))
		return
	}
	if !found {
		s.render(w, r, "declcfg-panel", s.declPageData(r, "", "yaml", false, nil, errorNotice("declCfg.driftMissing")))
		return
	}
	s.render(w, r, "declcfg-panel", s.declPageData(r, "", run.Format, run.Prune, nil, okNotice(msg("declCfg.driftChecked", run.Summary))))
}

func (s *Server) handleUIDeclRunDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "declcfg-run-detail", map[string]any{"Error": "declCfg.runNotFound"})
		return
	}
	run, found, err := s.dir.GetDeclarativeConfigRun(id)
	if err != nil || !found {
		s.render(w, r, "declcfg-run-detail", map[string]any{"Error": "declCfg.runNotFound"})
		return
	}
	s.render(w, r, "declcfg-run-detail", map[string]any{"Run": run})
}

func (s *Server) executeDeclarativeApply(m gitops.Manifest, fmtName, rawContent string, prune, dryRun bool, trigger, actor string) (gitops.ApplyReport, error) {
	started := nowUnixSec()
	rep, applyErr := gitops.Apply(s.dir, m, gitops.ApplyOptions{
		Prune:           prune,
		DryRun:          dryRun,
		AllowEnvSecrets: false,
		DomainHomedir:   s.declDomainHomedirFunc(),
	})
	run := buildDeclApplyRun(rep.Plan, fmtName, rawContent, prune, dryRun, trigger, actor, started, applyErr)
	s.persistDeclRun(&run)
	observability.RecordConfigRun(run.Action, run.Status)
	if applyErr != nil {
		return rep, applyErr
	}
	if !dryRun {
		s.refreshDeclDriftGauge()
		s.emitDeclWebhook(directory.WebhookEventConfigApplied, actor, map[string]any{
			"run_id":    run.ID,
			"trigger":   trigger,
			"creates":   rep.Plan.Creates,
			"updates":   rep.Plan.Updates,
			"deletes":   rep.Plan.Deletes,
			"unmanaged": rep.Plan.Unmanaged,
			"sha256":    run.ManifestSHA256,
			"summary":   run.Summary,
		})
	}
	return rep, nil
}

func (s *Server) declDomainHomedirFunc() func(string) string {
	if s.paths != nil {
		return s.paths.HomedirFor
	}
	return func(domain string) string {
		return filepath.Join("/var/lib/hermex/mail", domain)
	}
}

func (s *Server) refreshDeclDriftGauge() {
	b, found, err := s.dir.GetDeclarativeBaseline()
	if err != nil || !found {
		observability.SetConfigDriftGauge(0)
		return
	}
	m, _, err := s.parseDeclRequest(b.ContentText, b.Format)
	if err != nil {
		return
	}
	cur, err := gitops.Export(s.dir, presentDeclSections(m))
	if err != nil {
		return
	}
	plan := gitops.Diff(cur, m, b.PruneDefault)
	observability.SetConfigDriftGauge(plan.Creates + plan.Updates + plan.Deletes)
}

func buildDeclApplyRun(plan gitops.Plan, fmtName, rawContent string, prune, dryRun bool, trigger, actor string, started int64, applyErr error) directory.DeclarativeConfigRun {
	run := directory.DeclarativeConfigRun{
		Action:         directory.DeclActionApply,
		TriggerType:    trigger,
		Actor:          actor,
		Format:         fmtName,
		ManifestSHA256: gitops.SHA256Hex([]byte(rawContent)),
		Prune:          prune,
		DryRun:         dryRun,
		Creates:        plan.Creates,
		Updates:        plan.Updates,
		Deletes:        plan.Deletes,
		Unmanaged:      plan.Unmanaged,
		Summary:        summarizeDeclPlan(plan),
		DiffJSON:       marshalDiffJSON(plan),
		StartedAt:      started,
		FinishedAt:     nowUnixSec(),
	}
	if applyErr != nil {
		run.Errors = 1
		run.Status = directory.DeclStatusError
		run.Summary = applyErr.Error()
		return run
	}
	if dryRun {
		run.Status = declRunStatusFromPlan(plan, directory.DeclActionPlan)
		return run
	}
	run.Status = directory.DeclStatusApplied
	return run
}

func presentDeclSections(m gitops.Manifest) []string {
	var out []string
	if m.Antispam != nil {
		out = append(out, "antispam")
	}
	if m.Domains != nil {
		out = append(out, "domains")
	}
	if m.TransportRules != nil {
		out = append(out, "transport_rules")
	}
	if m.DLPRules != nil {
		out = append(out, "dlp_rules")
	}
	if m.MRM != nil {
		out = append(out, "mrm")
	}
	if m.RBACRoles != nil {
		out = append(out, "rbac_roles")
	}
	if m.Webhooks != nil {
		out = append(out, "webhooks")
	}
	if m.EgressPools != nil {
		out = append(out, "egress_pools")
	}
	return out
}
