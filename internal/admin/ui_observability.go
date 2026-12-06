package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/observability"
	"hermex/internal/ssrfguard"
)

type alertEventRow struct {
	directory.AlertEvent
	When stamp
}

func (s *Server) uiObservabilityWrite(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden: requires a full system administrator", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) handleUIObservability(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	cl, _ := s.uiClaims(r)
	s.render(w, r, "observability.html", s.observabilityPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) handleUIObservabilityPanel(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	cl, _ := s.uiClaims(r)
	s.render(w, r, "observability-panel", s.observabilityPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) observabilityPageData(r *http.Request, cl claims, notice panelNotice, newToken, errDetail string) map[string]any {
	clk := requestClock(r)
	data := map[string]any{
		"Nav":             "observability",
		"CSRF":            csrfCookieValue(r),
		"Clock":           clk,
		"CanWrite":        s.isSystemAdmin(cl.UserID),
		"Notice":          notice,
		"ErrorDetail":     errDetail,
		"NewMetricsToken": newToken,
		"MetricsEndpoint": s.adminExternalBaseURL(r) + "/admin/metrics",
		"Metrics":         observability.AllMetrics(),
		"Operators":       []string{"gt", "gte", "lt", "lte", "eq"},
		"Severities":      []string{"info", "warning", "critical"},
		"TargetKinds":     []string{"webhook", "alertmanager", "slack", "discord", "email"},
		"Targets":         []directory.AlertTarget{},
		"Rules":           []directory.AlertRule{},
		"Events":          []alertEventRow{},
	}
	s.fillObservabilityData(clk, data)
	return data
}

func (s *Server) fillObservabilityData(clk clock, data map[string]any) {
	cfg, err := s.dir.GetObservabilitySettings()
	data["SettingsError"] = s.listFailure("what.observability", err)
	if err == nil {
		data["Settings"] = redactObservabilitySettings(cfg)
	}
	targets, tErr := s.dir.ListAlertTargets()
	data["TargetsError"] = s.listFailure("what.alertTargets", tErr)
	if tErr == nil {
		for i := range targets {
			targets[i] = redactAlertTarget(targets[i])
		}
		data["Targets"] = targets
	}
	rules, rErr := s.dir.ListAlertRules()
	data["RulesError"] = s.listFailure("what.alertRules", rErr)
	if rErr == nil {
		data["Rules"] = rules
	}
	events, eErr := s.dir.ListAlertEvents(directory.AlertEventFilter{Limit: 50})
	data["EventsError"] = s.listFailure("what.alertEvents", eErr)
	if eErr == nil {
		data["Events"] = wrapAlertEventRows(events, clk)
	}
}

func wrapAlertEventRows(events []directory.AlertEvent, clk clock) []alertEventRow {
	rows := make([]alertEventRow, 0, len(events))
	for _, ev := range events {
		rows = append(rows, alertEventRow{
			AlertEvent: ev,
			When:       clk.unix(ev.OccurredAt),
		})
	}
	return rows
}

func (s *Server) renderObservabilityNotice(w http.ResponseWriter, r *http.Request, cl claims, notice panelNotice, errDetail string) {
	s.render(w, r, "observability-panel", s.observabilityPageData(r, cl, notice, "", errDetail))
}

func (s *Server) handleUISetObservability(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	cur, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.saveFailed", err), "")
		return
	}
	next, msg := buildObsSettingsFromForm(cur, r)
	if msg != "" {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.invalidSettings"), msg)
		return
	}
	if err := s.dir.SetObservabilitySettings(next); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.saveFailed", err), "")
		return
	}
	observability.SetDomainLabelsEnabled(next.MetricsDomainLabels)
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.saved"), "")
}

func buildObsSettingsFromForm(cur directory.ObservabilitySettings, r *http.Request) (directory.ObservabilitySettings, string) {
	next := cur
	next.MetricsEnabled = r.PostFormValue("metrics_enabled") != ""
	next.MetricsDomainLabels = r.PostFormValue("metrics_domain_labels") != ""
	next.OTELEnabled = r.PostFormValue("otel_enabled") != ""
	next.OTELEndpoint = strings.TrimSpace(r.PostFormValue("otel_endpoint"))
	next.OTELServicePrefix = strings.TrimSpace(r.PostFormValue("otel_service_prefix"))
	next.OTELInsecure = r.PostFormValue("otel_insecure") != ""
	next.OTELAllowInternal = r.PostFormValue("otel_allow_internal") != ""
	if msg := parseObsNumericFields(r, &next); msg != "" {
		return next, msg
	}
	applyOTELHeadersInput(&next, r.PostFormValue("otel_headers"), r.PostFormValue("clear_otel_headers") != "")
	return next, validateObservabilitySettings(next)
}

func parseObsNumericFields(r *http.Request, next *directory.ObservabilitySettings) string {
	if raw := strings.TrimSpace(r.PostFormValue("otel_sample_rate")); raw != "" {
		rate, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return "invalid otel_sample_rate"
		}
		next.OTELSampleRate = rate
	}
	if raw := strings.TrimSpace(r.PostFormValue("alert_eval_interval_sec")); raw != "" {
		sec, err := strconv.Atoi(raw)
		if err != nil {
			return "invalid alert_eval_interval_sec"
		}
		next.AlertEvalIntervalSec = sec
	}
	if raw := strings.TrimSpace(r.PostFormValue("alert_history_retention_days")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil {
			return "invalid alert_history_retention_days"
		}
		next.AlertHistoryRetentionDays = days
	}
	return ""
}

func (s *Server) handleUIRotateMetricsToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	plain, _, err := s.rotateMetricsBearerToken()
	if err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.tokenRotateFailed", err), "")
		return
	}
	s.render(w, r, "observability-panel", s.observabilityPageData(r, cl, okNotice("observability.tokenRotated"), plain, ""))
}

func (s *Server) handleUIRevokeMetricsToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	if err := s.dir.ClearMetricsBearerToken(); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.tokenRevokeFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.tokenRevoked"), "")
}

func (s *Server) handleUITestOTLP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	cfg, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.otelTestFailed", err), "")
		return
	}
	if err := ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal); err != nil {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.invalidSettings"), err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := observability.TestOTLP(ctx, "admin", cfg); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.otelTestFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.otelTestOK"), "")
}

func (s *Server) handleUICreateAlertTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	t := directory.AlertTarget{
		Name:          strings.TrimSpace(r.PostFormValue("name")),
		Kind:          strings.ToLower(strings.TrimSpace(r.PostFormValue("kind"))),
		Enabled:       r.PostFormValue("enabled") != "",
		URL:           strings.TrimSpace(r.PostFormValue("url")),
		Secret:        r.PostFormValue("secret"),
		EmailTo:       strings.TrimSpace(r.PostFormValue("email_to")),
		AllowInternal: r.PostFormValue("allow_internal") != "",
		CustomHeaders: strings.TrimSpace(r.PostFormValue("custom_headers")),
	}
	if err := observability.ValidateTargetConfig(t); err != nil {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.invalidTarget"), err.Error())
		return
	}
	if _, err := s.dir.CreateAlertTarget(t); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.saveFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.targetSaved"), "")
}

func (s *Server) handleUITestAlertTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.invalidTarget"), "invalid target id")
		return
	}
	t, found, err := s.dir.GetAlertTarget(id)
	if err != nil || !found {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.targetNotFound"), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.dispatchAlertTest(ctx, t); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.targetTestFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.targetTestOK"), "")
}

func (s *Server) handleUIDeleteAlertTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.targetNotFound"), "")
		return
	}
	if _, err := s.dir.DeleteAlertTarget(id); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.deleteFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.targetDeleted"), "")
}

func (s *Server) handleUICreateAlertRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	rule, msg := buildAlertRuleFromForm(r)
	if msg == "" {
		msg = s.validateAlertRule(rule)
	}
	if msg != "" {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.invalidRule"), msg)
		return
	}
	if _, err := s.dir.CreateAlertRule(rule); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.saveFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.ruleSaved"), "")
}

func buildAlertRuleFromForm(r *http.Request) (directory.AlertRule, string) {
	thresh, err := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("threshold")), 64)
	if err != nil {
		return directory.AlertRule{}, "invalid threshold"
	}
	winSec := parseFormIntOrDefault(r.PostFormValue("window_seconds"), 300)
	coolSec := parseFormIntOrDefault(r.PostFormValue("cooldown_seconds"), 900)
	if winSec < 0 || coolSec < 0 {
		return directory.AlertRule{}, "invalid window or cooldown"
	}
	tids, tErr := parseFormIDList(r.PostForm["target_ids"])
	if tErr != nil {
		return directory.AlertRule{}, "invalid target_ids"
	}
	return directory.AlertRule{
		Name:            strings.TrimSpace(r.PostFormValue("name")),
		Metric:          strings.TrimSpace(r.PostFormValue("metric")),
		Operator:        strings.TrimSpace(r.PostFormValue("operator")),
		Threshold:       thresh,
		WindowSeconds:   winSec,
		CooldownSeconds: coolSec,
		Severity:        pickStr(strings.TrimSpace(r.PostFormValue("severity")), "warning"),
		Enabled:         r.PostFormValue("enabled") != "",
		NotifyResolved:  r.PostFormValue("notify_resolved") != "",
		State:           "ok",
		TargetIDs:       tids,
	}, ""
}

func parseFormIntOrDefault(raw string, def int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil {
		return -1
	}
	return v
}

func parseFormIDList(raws []string) ([]int64, error) {
	var out []int64
	for _, s := range raws {
		if strings.TrimSpace(s) == "" {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil || id <= 0 {
			return nil, strconv.ErrSyntax
		}
		out = append(out, id)
	}
	return out, nil
}

func (s *Server) handleUIToggleAlertRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.ruleNotFound"), "")
		return
	}
	rule, found, err := s.dir.GetAlertRule(id)
	if err != nil || !found {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.ruleNotFound"), "")
		return
	}
	rule.Enabled = !rule.Enabled
	if _, err := s.dir.UpdateAlertRule(rule); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.saveFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.ruleSaved"), "")
}

func (s *Server) handleUIDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderObservabilityNotice(w, r, cl, errorNotice("observability.ruleNotFound"), "")
		return
	}
	if _, err := s.dir.DeleteAlertRule(id); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.deleteFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.ruleDeleted"), "")
}

func (s *Server) handleUIEvaluateAlerts(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if _, err := s.EvaluateAlerts(ctx); err != nil {
		s.renderObservabilityNotice(w, r, cl, s.failNotice("observability.evalFailed", err), "")
		return
	}
	s.renderObservabilityNotice(w, r, cl, okNotice("observability.evaluated"), "")
}
