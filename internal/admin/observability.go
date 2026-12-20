package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	dto "github.com/prometheus/client_model/go"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/ssrfguard"
)

func (s *Server) registerObservabilityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/metrics", s.handleMetrics)
	mux.Handle("GET /admin/observability/settings", s.protect(s.requireSystem(s.handleGetObservabilitySettings)))
	mux.Handle("PUT /admin/observability/settings", s.protect(s.requireSystem(s.handleSetObservabilitySettings)))
	mux.Handle("POST /admin/observability/metrics-token/rotate", s.protect(s.requireSystem(s.handleRotateMetricsToken)))
	mux.Handle("POST /admin/observability/metrics-token/revoke", s.protect(s.requireSystem(s.handleRevokeMetricsToken)))
	mux.Handle("POST /admin/observability/otel/test", s.protect(s.requireSystem(s.handleTestOTLP)))

	mux.Handle("GET /admin/alerts/targets", s.protect(s.requireSystem(s.handleListAlertTargets)))
	mux.Handle("POST /admin/alerts/targets", s.protect(s.requireSystem(s.handleCreateAlertTarget)))
	mux.Handle("GET /admin/alerts/targets/{id}", s.protect(s.requireSystem(s.handleGetAlertTarget)))
	mux.Handle("PUT /admin/alerts/targets/{id}", s.protect(s.requireSystem(s.handleUpdateAlertTarget)))
	mux.Handle("DELETE /admin/alerts/targets/{id}", s.protect(s.requireSystem(s.handleDeleteAlertTarget)))
	mux.Handle("POST /admin/alerts/targets/{id}/test", s.protect(s.requireSystem(s.handleTestAlertTarget)))

	mux.Handle("GET /admin/alerts/rules", s.protect(s.requireSystem(s.handleListAlertRules)))
	mux.Handle("POST /admin/alerts/rules", s.protect(s.requireSystem(s.handleCreateAlertRule)))
	mux.Handle("GET /admin/alerts/rules/{id}", s.protect(s.requireSystem(s.handleGetAlertRule)))
	mux.Handle("PUT /admin/alerts/rules/{id}", s.protect(s.requireSystem(s.handleUpdateAlertRule)))
	mux.Handle("DELETE /admin/alerts/rules/{id}", s.protect(s.requireSystem(s.handleDeleteAlertRule)))
	mux.Handle("POST /admin/alerts/evaluate", s.protect(s.requireSystem(s.handleEvaluateAlerts)))
	mux.Handle("GET /admin/alerts/events", s.protect(s.requireSystem(s.handleListAlertEvents)))

	mux.HandleFunc("GET /admin/ui/observability", s.handleUIObservability)
	mux.HandleFunc("GET /admin/ui/observability/panel", s.handleUIObservabilityPanel)
	mux.HandleFunc("POST /admin/ui/observability/settings", s.handleUISetObservability)
	mux.HandleFunc("POST /admin/ui/observability/token/rotate", s.handleUIRotateMetricsToken)
	mux.HandleFunc("POST /admin/ui/observability/token/revoke", s.handleUIRevokeMetricsToken)
	mux.HandleFunc("POST /admin/ui/observability/otel/test", s.handleUITestOTLP)
	mux.HandleFunc("POST /admin/ui/observability/targets", s.handleUICreateAlertTarget)
	mux.HandleFunc("POST /admin/ui/observability/targets/test", s.handleUITestAlertTarget)
	mux.HandleFunc("POST /admin/ui/observability/targets/delete", s.handleUIDeleteAlertTarget)
	mux.HandleFunc("POST /admin/ui/observability/rules", s.handleUICreateAlertRule)
	mux.HandleFunc("POST /admin/ui/observability/rules/toggle", s.handleUIToggleAlertRule)
	mux.HandleFunc("POST /admin/ui/observability/rules/delete", s.handleUIDeleteAlertRule)
	mux.HandleFunc("POST /admin/ui/observability/evaluate", s.handleUIEvaluateAlerts)
}

type observabilitySettingsInput struct {
	MetricsEnabled            *bool    `json:"metrics_enabled"`
	MetricsDomainLabels       *bool    `json:"metrics_domain_labels"`
	OTELEnabled               *bool    `json:"otel_enabled"`
	OTELEndpoint              *string  `json:"otel_endpoint"`
	OTELHeaders               string   `json:"otel_headers"`
	ClearOTELHeaders          bool     `json:"clear_otel_headers"`
	OTELSampleRate            *float64 `json:"otel_sample_rate"`
	OTELServicePrefix         *string  `json:"otel_service_prefix"`
	OTELInsecure              *bool    `json:"otel_insecure"`
	OTELAllowInternal         *bool    `json:"otel_allow_internal"`
	AlertEvalIntervalSec      *int     `json:"alert_eval_interval_sec"`
	AlertHistoryRetentionDays *int     `json:"alert_history_retention_days"`
}

func (s *Server) handleGetObservabilitySettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.fail(w, "could not read observability settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, redactObservabilitySettings(cfg))
}

func redactObservabilitySettings(cfg directory.ObservabilitySettings) directory.ObservabilitySettings {
	cfg.MetricsBearerHash = ""
	cfg.OTELHeadersSet = cfg.OTELHeadersSet || strings.TrimSpace(cfg.OTELHeaders) != ""
	cfg.OTELHeaders = ""
	return cfg
}

func (s *Server) handleSetObservabilitySettings(w http.ResponseWriter, r *http.Request) {
	var in observabilitySettingsInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	cur, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.fail(w, "could not read observability settings", err, http.StatusInternalServerError)
		return
	}
	next, msg := mergeObservabilitySettings(cur, in)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if err := s.dir.SetObservabilitySettings(next); err != nil {
		s.fail(w, "could not save observability settings", err, http.StatusInternalServerError)
		return
	}
	observability.SetDomainLabelsEnabled(next.MetricsDomainLabels)
	writeJSON(w, redactObservabilitySettings(next))
}

func mergeObservabilitySettings(cur directory.ObservabilitySettings, in observabilitySettingsInput) (directory.ObservabilitySettings, string) {
	next := cur
	next.MetricsEnabled = pickBool(in.MetricsEnabled, cur.MetricsEnabled)
	next.MetricsDomainLabels = pickBool(in.MetricsDomainLabels, cur.MetricsDomainLabels)
	next.OTELEnabled = pickBool(in.OTELEnabled, cur.OTELEnabled)
	next.OTELInsecure = pickBool(in.OTELInsecure, cur.OTELInsecure)
	next.OTELAllowInternal = pickBool(in.OTELAllowInternal, cur.OTELAllowInternal)
	if in.OTELEndpoint != nil {
		next.OTELEndpoint = strings.TrimSpace(*in.OTELEndpoint)
	}
	if in.OTELServicePrefix != nil {
		next.OTELServicePrefix = strings.TrimSpace(*in.OTELServicePrefix)
	}
	if in.OTELSampleRate != nil {
		next.OTELSampleRate = *in.OTELSampleRate
	}
	if in.AlertEvalIntervalSec != nil {
		next.AlertEvalIntervalSec = *in.AlertEvalIntervalSec
	}
	if in.AlertHistoryRetentionDays != nil {
		next.AlertHistoryRetentionDays = *in.AlertHistoryRetentionDays
	}
	applyOTELHeadersInput(&next, in.OTELHeaders, in.ClearOTELHeaders)
	return next, validateObservabilitySettings(next)
}

func applyOTELHeadersInput(next *directory.ObservabilitySettings, rawHeaders string, clearHeaders bool) {
	if clearHeaders {
		next.OTELHeaders = ""
		next.OTELHeadersSet = false
		return
	}
	if strings.TrimSpace(rawHeaders) != "" {
		next.OTELHeaders = strings.TrimSpace(rawHeaders)
		next.OTELHeadersSet = true
	}
}

func validateObservabilitySettings(cfg directory.ObservabilitySettings) string {
	if msg := validateObsNumericSettings(cfg); msg != "" {
		return msg
	}
	return validateObsEndpointAndHeaders(cfg)
}

func validateObsNumericSettings(cfg directory.ObservabilitySettings) string {
	if math.IsNaN(cfg.OTELSampleRate) || cfg.OTELSampleRate < 0 || cfg.OTELSampleRate > 1 {
		return "otel_sample_rate must be between 0.0 and 1.0"
	}
	if cfg.AlertEvalIntervalSec < 5 || cfg.AlertEvalIntervalSec > 3600 {
		return "alert_eval_interval_sec must be between 5 and 3600"
	}
	if cfg.AlertHistoryRetentionDays < 1 || cfg.AlertHistoryRetentionDays > 3650 {
		return "alert_history_retention_days must be between 1 and 3650"
	}
	return ""
}

func validateObsEndpointAndHeaders(cfg directory.ObservabilitySettings) string {
	if cfg.OTELHeaders != "" {
		if _, err := observability.ParseOTLPHeaders(cfg.OTELHeaders); err != nil {
			return "invalid otel_headers format"
		}
	}
	if cfg.OTELEndpoint != "" {
		if err := ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal); err != nil {
			return "invalid otel_endpoint: " + err.Error()
		}
		return ""
	}
	if cfg.OTELEnabled {
		return "otel_endpoint is required when otel_enabled is true"
	}
	return ""
}

func (s *Server) rotateMetricsBearerToken() (plain, prefix string, err error) {
	raw := make([]byte, 24)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	plain = "hxm_" + hex.EncodeToString(raw)
	prefix = plain[:12]
	hash := directory.HashMetricsToken(plain)
	if err = s.dir.SetMetricsBearerTokenHash(hash, prefix); err != nil {
		return "", "", err
	}
	return plain, prefix, nil
}

func (s *Server) handleRotateMetricsToken(w http.ResponseWriter, r *http.Request) {
	plain, prefix, err := s.rotateMetricsBearerToken()
	if err != nil {
		s.fail(w, "could not rotate metrics token", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{
		"token":                 plain,
		"metrics_bearer_prefix": prefix,
	})
}

func (s *Server) handleRevokeMetricsToken(w http.ResponseWriter, r *http.Request) {
	if err := s.dir.ClearMetricsBearerToken(); err != nil {
		s.fail(w, "could not revoke metrics token", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestOTLP(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.fail(w, "could not read observability settings", err, http.StatusInternalServerError)
		return
	}
	var in observabilitySettingsInput
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "malformed request", http.StatusBadRequest)
			return
		}
		var msg string
		cfg, msg = mergeObservabilitySettings(cfg, in)
		if msg != "" && msg != "otel_endpoint is required when otel_enabled is true" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
	}
	if err := ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal); err != nil {
		http.Error(w, "invalid otel_endpoint: "+err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := observability.TestOTLP(ctx, "admin", cfg); err != nil {
		s.logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.Admin,
			Name:      "admin_otel_test_failed",
			Err:       err.Error(),
		})
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "OTLP test export failed"})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "endpoint": cfg.OTELEndpoint})
}

type alertTargetInput struct {
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Enabled            *bool  `json:"enabled"`
	URL                string `json:"url"`
	Secret             string `json:"secret"`
	ClearSecret        bool   `json:"clear_secret"`
	EmailTo            string `json:"email_to"`
	AllowInternal      *bool  `json:"allow_internal"`
	CustomHeaders      string `json:"custom_headers"`
	ClearCustomHeaders bool   `json:"clear_custom_headers"`
}

func redactAlertTarget(t directory.AlertTarget) directory.AlertTarget {
	t.SecretSet = t.SecretSet || t.Secret != ""
	t.Secret = ""
	t.CustomHeadersSet = t.CustomHeadersSet || strings.TrimSpace(t.CustomHeaders) != ""
	t.CustomHeaders = ""
	return t
}

func (s *Server) handleListAlertTargets(w http.ResponseWriter, r *http.Request) {
	list, err := s.dir.ListAlertTargets()
	if err != nil {
		s.fail(w, "could not list alert targets", err, http.StatusInternalServerError)
		return
	}
	for i := range list {
		list[i] = redactAlertTarget(list[i])
	}
	writeJSON(w, list)
}

func (s *Server) handleGetAlertTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	t, found, err := s.dir.GetAlertTarget(id)
	if err != nil {
		s.fail(w, "could not read alert target", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "alert target not found", http.StatusNotFound)
		return
	}
	writeJSON(w, redactAlertTarget(t))
}

func (s *Server) handleCreateAlertTarget(w http.ResponseWriter, r *http.Request) {
	var in alertTargetInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	t := directory.AlertTarget{
		Name:          strings.TrimSpace(in.Name),
		Kind:          strings.ToLower(strings.TrimSpace(in.Kind)),
		Enabled:       pickBool(in.Enabled, true),
		URL:           strings.TrimSpace(in.URL),
		Secret:        in.Secret,
		EmailTo:       strings.TrimSpace(in.EmailTo),
		AllowInternal: pickBool(in.AllowInternal, false),
		CustomHeaders: strings.TrimSpace(in.CustomHeaders),
	}
	if err := observability.ValidateTargetConfig(t); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateAlertTarget(t)
	if err != nil {
		s.fail(w, "could not create alert target", err, http.StatusBadRequest)
		return
	}
	created, found, gerr := s.dir.GetAlertTarget(id)
	if gerr != nil {
		s.fail(w, "could not read created alert target", gerr, http.StatusInternalServerError)
		return
	}
	if !found {
		created = t
		created.ID = id
	}
	writeJSONStatus(w, http.StatusCreated, redactAlertTarget(created))
}

func (s *Server) handleUpdateAlertTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	cur, found, err := s.dir.GetAlertTarget(id)
	if err != nil {
		s.fail(w, "could not read alert target", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "alert target not found", http.StatusNotFound)
		return
	}
	var in alertTargetInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	next := mergeAlertTargetUpdate(cur, in)
	if err := observability.ValidateTargetConfig(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateAlertTarget(next); err != nil {
		s.fail(w, "could not update alert target", err, http.StatusBadRequest)
		return
	}
	updated, found, uerr := s.dir.GetAlertTarget(id)
	if uerr != nil {
		s.fail(w, "could not read updated alert target", uerr, http.StatusInternalServerError)
		return
	}
	if !found {
		updated = next
	}
	writeJSON(w, redactAlertTarget(updated))
}

func mergeAlertTargetUpdate(cur directory.AlertTarget, in alertTargetInput) directory.AlertTarget {
	next := cur
	next.Name = pickStr(strings.TrimSpace(in.Name), cur.Name)
	next.Kind = strings.ToLower(pickStr(strings.TrimSpace(in.Kind), cur.Kind))
	next.Enabled = pickBool(in.Enabled, cur.Enabled)
	next.URL = pickStr(strings.TrimSpace(in.URL), cur.URL)
	next.EmailTo = pickStr(strings.TrimSpace(in.EmailTo), cur.EmailTo)
	next.AllowInternal = pickBool(in.AllowInternal, cur.AllowInternal)
	if in.ClearSecret {
		next.Secret = ""
	} else if in.Secret != "" {
		next.Secret = in.Secret
	}
	if in.ClearCustomHeaders {
		next.CustomHeaders = ""
	} else if strings.TrimSpace(in.CustomHeaders) != "" {
		next.CustomHeaders = strings.TrimSpace(in.CustomHeaders)
	}
	return next
}

func (s *Server) handleDeleteAlertTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteAlertTarget(id)
	if err != nil {
		s.fail(w, "could not delete alert target", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "alert target not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestAlertTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	t, found, err := s.dir.GetAlertTarget(id)
	if err != nil {
		s.fail(w, "could not read alert target", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "alert target not found", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	derr := s.dispatchAlertTest(ctx, t)
	if derr != nil {
		s.logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.Admin,
			Name:      "admin_alert_test_failed",
			Err:       derr.Error(),
			Fields:    logging.Fields{"target": t.Name},
		})
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "alert delivery failed"})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "target": t.Name})
}

func (s *Server) dispatchAlertTest(ctx context.Context, t directory.AlertTarget) error {
	now := time.Now()
	payload := observability.AlertPayload{
		Event:      "alert.test",
		Status:     "firing",
		RuleName:   "test",
		Metric:     observability.MetricDaemonDown,
		Operator:   "gt",
		Value:      1,
		Threshold:  0,
		Severity:   "info",
		Summary:    "test alert delivery from hermEX",
		OccurredAt: now.Unix(),
		NodeID:     s.nodeID,
	}
	derr := observability.DispatchTarget(ctx, t, payload, s.alertMail)
	ev := directory.AlertEvent{
		RuleName:   "test",
		Metric:     observability.MetricDaemonDown,
		Severity:   "info",
		Status:     "test",
		Value:      1,
		Threshold:  0,
		Summary:    payload.Summary,
		TargetID:   t.ID,
		TargetName: t.Name,
		DeliveryOK: derr == nil,
		OccurredAt: now.Unix(),
	}
	if derr != nil {
		ev.DeliveryError = derr.Error()
	}
	if _, err := s.dir.InsertAlertEvent(ev); err != nil {
		return err
	}
	return derr
}

type alertRuleInput struct {
	Name            string  `json:"name"`
	Metric          string  `json:"metric"`
	Operator        string  `json:"operator"`
	Threshold       float64 `json:"threshold"`
	HasThreshold    bool    `json:"-"`
	WindowSeconds   *int    `json:"window_seconds"`
	CooldownSeconds *int    `json:"cooldown_seconds"`
	Severity        string  `json:"severity"`
	Enabled         *bool   `json:"enabled"`
	NotifyResolved  *bool   `json:"notify_resolved"`
	TargetIDs       []int64 `json:"target_ids"`
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.dir.ListAlertRules()
	if err != nil {
		s.fail(w, "could not list alert rules", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

func (s *Server) handleGetAlertRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	rule, found, err := s.dir.GetAlertRule(id)
	if err != nil {
		s.fail(w, "could not read alert rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "alert rule not found", http.StatusNotFound)
		return
	}
	writeJSON(w, rule)
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeAlertRuleJSON(w, r)
	if !ok {
		return
	}
	rule := directory.AlertRule{
		Name:            strings.TrimSpace(in.Name),
		Metric:          strings.TrimSpace(in.Metric),
		Operator:        strings.TrimSpace(in.Operator),
		Threshold:       in.Threshold,
		WindowSeconds:   pickPositiveInt(in.WindowSeconds, 300),
		CooldownSeconds: pickNonNegInt(in.CooldownSeconds, 900),
		Severity:        pickStr(strings.TrimSpace(in.Severity), "warning"),
		Enabled:         pickBool(in.Enabled, true),
		NotifyResolved:  pickBool(in.NotifyResolved, true),
		State:           "ok",
		TargetIDs:       in.TargetIDs,
	}
	if msg := s.validateAlertRule(rule); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateAlertRule(rule)
	if err != nil {
		s.fail(w, "could not create alert rule", err, http.StatusBadRequest)
		return
	}
	created, found, gerr := s.dir.GetAlertRule(id)
	if gerr != nil {
		s.fail(w, "could not read created alert rule", gerr, http.StatusInternalServerError)
		return
	}
	if !found {
		created = rule
		created.ID = id
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	cur, found, err := s.dir.GetAlertRule(id)
	if err != nil {
		s.fail(w, "could not read alert rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "alert rule not found", http.StatusNotFound)
		return
	}
	in, ok := decodeAlertRuleJSON(w, r)
	if !ok {
		return
	}
	next := mergeAlertRuleUpdate(cur, in)
	if msg := s.validateAlertRule(next); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateAlertRule(next); err != nil {
		s.fail(w, "could not update alert rule", err, http.StatusBadRequest)
		return
	}
	updated, found, uerr := s.dir.GetAlertRule(id)
	if uerr != nil {
		s.fail(w, "could not read updated alert rule", uerr, http.StatusInternalServerError)
		return
	}
	if !found {
		updated = next
	}
	writeJSON(w, updated)
}

func decodeAlertRuleJSON(w http.ResponseWriter, r *http.Request) (alertRuleInput, bool) {
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return alertRuleInput{}, false
	}
	buf, err := json.Marshal(raw)
	if err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return alertRuleInput{}, false
	}
	var in alertRuleInput
	if err := json.Unmarshal(buf, &in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return alertRuleInput{}, false
	}
	_, in.HasThreshold = raw["threshold"]
	return in, true
}

func mergeAlertRuleUpdate(cur directory.AlertRule, in alertRuleInput) directory.AlertRule {
	next := cur
	next.Name = pickStr(strings.TrimSpace(in.Name), cur.Name)
	next.Metric = pickStr(strings.TrimSpace(in.Metric), cur.Metric)
	next.Operator = pickStr(strings.TrimSpace(in.Operator), cur.Operator)
	if in.HasThreshold {
		next.Threshold = in.Threshold
	}
	if in.WindowSeconds != nil {
		next.WindowSeconds = *in.WindowSeconds
	}
	if in.CooldownSeconds != nil {
		next.CooldownSeconds = *in.CooldownSeconds
	}
	next.Severity = pickStr(strings.TrimSpace(in.Severity), cur.Severity)
	next.Enabled = pickBool(in.Enabled, cur.Enabled)
	next.NotifyResolved = pickBool(in.NotifyResolved, cur.NotifyResolved)
	if in.TargetIDs != nil {
		next.TargetIDs = in.TargetIDs
	}
	return next
}

func (s *Server) validateAlertRule(r directory.AlertRule) string {
	if r.Name == "" {
		return "name is required"
	}
	if !observability.ValidMetric(r.Metric) {
		return "unsupported metric"
	}
	if !observability.ValidOperator(r.Operator) {
		return "unsupported operator"
	}
	if !observability.ValidSeverity(r.Severity) {
		return "unsupported severity"
	}
	if r.WindowSeconds < 0 || r.CooldownSeconds < 0 {
		return "window_seconds and cooldown_seconds must be non-negative"
	}
	for _, tid := range r.TargetIDs {
		if _, found, err := s.dir.GetAlertTarget(tid); err != nil || !found {
			return fmt.Sprintf("unknown alert target id %d", tid)
		}
	}
	return ""
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteAlertRule(id)
	if err != nil {
		s.fail(w, "could not delete alert rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "alert rule not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleEvaluateAlerts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rep, err := s.EvaluateAlerts(ctx)
	if err != nil {
		s.fail(w, "could not evaluate alerts", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleListAlertEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var filter directory.AlertEventFilter
	filter.Status = strings.TrimSpace(q.Get("status"))
	if rawRule := strings.TrimSpace(q.Get("rule_id")); rawRule != "" {
		id, err := strconv.ParseInt(rawRule, 10, 64)
		if err != nil || id < 0 {
			http.Error(w, "invalid rule_id", http.StatusBadRequest)
			return
		}
		filter.RuleID = id
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		lim, err := strconv.Atoi(rawLimit)
		if err != nil || lim <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		filter.Limit = lim
	}
	events, err := s.dir.ListAlertEvents(filter)
	if err != nil {
		s.fail(w, "could not list alert events", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, events)
}

// EvaluateAlerts evaluates all enabled threshold rules against live cluster
// metrics and dispatches notifications to bound alert targets.
func (s *Server) EvaluateAlerts(ctx context.Context) (observability.EvalReport, error) {
	rules, err := s.dir.ListAlertRules()
	if err != nil {
		return observability.EvalReport{}, err
	}
	targetsList, err := s.dir.ListAlertTargets()
	if err != nil {
		return observability.EvalReport{}, err
	}
	targets := make(map[int64]directory.AlertTarget, len(targetsList))
	for _, t := range targetsList {
		targets[t.ID] = t
	}
	return observability.EvaluateRules(ctx, observability.EvalDeps{
		Rules:         rules,
		Targets:       targets,
		MeasureMetric: s.measureAlertMetric,
		UpdateState:   s.dir.UpdateAlertRuleState,
		InsertEvent:   s.dir.InsertAlertEvent,
		SendMail:      s.alertMail,
		Logger:        s.logger,
		NodeID:        s.nodeID,
	})
}

func (s *Server) measureAlertMetric(ctx context.Context, metric string, windowSec int) (observability.MetricSample, error) {
	if windowSec <= 0 {
		windowSec = 300
	}
	since := time.Now().Add(-time.Duration(windowSec) * time.Second).UnixNano()
	switch metric {
	case observability.MetricDaemonDown:
		return s.measureDaemonDown(ctx)
	case observability.MetricMailqTotal, observability.MetricMailqHeld, observability.MetricMailqOldestSeconds:
		return s.measureQueueMetric(metric)
	case observability.MetricTLSCertExpiryDays:
		return s.measureTLSExpiryDays()
	case observability.MetricAuthLockoutsRecent:
		return s.measureLogCountMetric(ctx, []string{"auth.throttled", "auth.lockout"}, since, "recent auth lockout events")
	case observability.MetricMailboxFailuresRecent:
		return s.measureLogCountMetric(ctx, []string{mailboxUnusableEvent}, since, "recent mailbox delivery failure events")
	default:
		return s.measureExtendedAlertMetric(ctx, metric, windowSec, since)
	}
}

func (s *Server) measureExtendedAlertMetric(ctx context.Context, metric string, windowSec int, since int64) (observability.MetricSample, error) {
	switch metric {
	case observability.MetricAVErrorsRecent:
		return s.measureLogCountMetric(ctx, []string{"av.scanner.unavailable", "av.scanner.error"}, since, "recent antivirus scanner errors")
	case observability.MetricLogSpillActive:
		return s.measureLogSpillActive(ctx, since)
	case observability.MetricBackupFailuresRecent:
		return s.measureBackupFailuresRecent(windowSec)
	case observability.MetricBackupDrillFailuresRecent:
		return s.measureBackupDrillFailuresRecent(windowSec)
	case observability.MetricBackupLastSuccessAgeHours:
		return s.measureBackupLastSuccessAge()
	case observability.MetricDNSDriftDomains:
		return s.measureDNSDriftDomains()
	case observability.MetricDNSSyncFailuresRecent:
		return s.measureDNSSyncFailuresRecent(windowSec)
	default:
		return s.measureClusterAndQuotaAlertMetric(metric)
	}
}

func (s *Server) measureClusterAndQuotaAlertMetric(metric string) (observability.MetricSample, error) {
	switch metric {
	case observability.MetricQuotaWarningMailboxes:
		return s.measureQuotaWarningCount(false)
	case observability.MetricQuotaCriticalMailboxes:
		return s.measureQuotaWarningCount(true)
	case observability.MetricPodMaintenanceActive:
		return s.measurePodMaintenanceActive()
	case observability.MetricDNSBLListedIPs:
		return s.measureDNSBLMetric(false)
	case observability.MetricDNSBLPausedIPs:
		return s.measureDNSBLMetric(true)
	case observability.MetricConfigDriftChanges:
		return s.measureConfigDriftMetric()
	case observability.MetricTLSPolicyFailureRatePct:
		return s.measureDeliverabilityMetric(false)
	case observability.MetricBounceHardRatePct:
		return s.measureDeliverabilityMetric(true)
	default:
		return observability.MetricSample{}, fmt.Errorf("unsupported metric %q", metric)
	}
}

func (s *Server) measureDeliverabilityMetric(hardBounce bool) (observability.MetricSample, error) {
	rep, err := s.dir.GetDeliverabilityObservatory(directory.DeliverabilityFilter{Days: 7, AllScopes: true})
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetDeliverabilityGauges(rep.TLS.PQCSharePct, rep.PolicyFailPct, rep.Bounces.HardBouncePct)
	if hardBounce {
		return observability.MetricSample{
			Value:   rep.Bounces.HardBouncePct,
			Summary: fmt.Sprintf("%.1f%% hard bounce rate over 7d", rep.Bounces.HardBouncePct),
		}, nil
	}
	return observability.MetricSample{
		Value:   rep.PolicyFailPct,
		Summary: fmt.Sprintf("%.1f%% DANE/MTA-STS policy failure rate over 7d", rep.PolicyFailPct),
	}, nil
}

func (s *Server) measureConfigDriftMetric() (observability.MetricSample, error) {
	st, err := s.dir.GetDeclarativeConfigStats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetConfigDriftGauge(st.LastDriftCount)
	return observability.MetricSample{
		Value:   float64(st.LastDriftCount),
		Summary: fmt.Sprintf("%d pending declarative config drift change(s)", st.LastDriftCount),
	}, nil
}

func (s *Server) measureDNSBLMetric(pausedOnly bool) (observability.MetricSample, error) {
	st, err := s.dir.GetDNSBLMonitorStats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetDNSBLGauges(st.ListedIPs, st.AutoPausedIPs)
	if pausedOnly {
		return observability.MetricSample{
			Value:   float64(st.AutoPausedIPs),
			Summary: fmt.Sprintf("%d IP(s) auto-paused due to DNSBL listings", st.AutoPausedIPs),
		}, nil
	}
	return observability.MetricSample{
		Value:   float64(st.ListedIPs),
		Summary: fmt.Sprintf("%d IP(s) currently listed on DNSBL", st.ListedIPs),
	}, nil
}

func (s *Server) measurePodMaintenanceActive() (observability.MetricSample, error) {
	draining, maint, err := s.dir.CountServersByDrainState()
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetClusterDrainGauges(draining, maint)
	total := draining + maint
	return observability.MetricSample{
		Value:   float64(total),
		Summary: fmt.Sprintf("%d pod(s) draining (%d) or in maintenance (%d)", total, draining, maint),
	}, nil
}

func (s *Server) measureQuotaWarningCount(critical bool) (observability.MetricSample, error) {
	st, err := s.dir.GetQuotaWarningStats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetQuotaWarningGauges(st.WarnedCount, st.CriticalCount)
	if critical {
		return observability.MetricSample{
			Value:   float64(st.CriticalCount),
			Summary: fmt.Sprintf("%d mailbox(es) at or above critical (>=95%%) quota threshold", st.CriticalCount),
		}, nil
	}
	return observability.MetricSample{
		Value:   float64(st.WarnedCount),
		Summary: fmt.Sprintf("%d mailbox(es) at or above a quota warning threshold", st.WarnedCount),
	}, nil
}

func (s *Server) measureDNSDriftDomains() (observability.MetricSample, error) {
	st, err := s.dir.GetDNSSyncStats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	observability.SetDNSSyncDriftGauges(st.DriftDomains, st.DriftRecords)
	return observability.MetricSample{
		Value:   float64(st.DriftDomains),
		Summary: fmt.Sprintf("%d domain(s) with %d drifted DNS record(s)", st.DriftDomains, st.DriftRecords),
	}, nil
}

func (s *Server) measureDNSSyncFailuresRecent(windowSec int) (observability.MetricSample, error) {
	sinceMs := time.Now().Add(-time.Duration(windowSec) * time.Second).UnixMilli()
	cnt, err := s.dir.CountFailedDNSSyncRunsSince(sinceMs)
	if err != nil {
		return observability.MetricSample{}, err
	}
	return observability.MetricSample{
		Value:   float64(cnt),
		Summary: fmt.Sprintf("%d failed DNS sync run(s) in window", cnt),
	}, nil
}

func (s *Server) measureBackupFailuresRecent(windowSec int) (observability.MetricSample, error) {
	sinceUnix := time.Now().Add(-time.Duration(windowSec) * time.Second).Unix()
	cnt, err := s.dir.CountFailedBackupRunsSince(sinceUnix)
	if err != nil {
		return observability.MetricSample{}, err
	}
	return observability.MetricSample{
		Value:   float64(cnt),
		Summary: fmt.Sprintf("%d failed backup run(s) in window", cnt),
	}, nil
}

func (s *Server) measureBackupDrillFailuresRecent(windowSec int) (observability.MetricSample, error) {
	sinceUnix := time.Now().Add(-time.Duration(windowSec) * time.Second).Unix()
	cnt, err := s.dir.CountFailedBackupDrillsSince(sinceUnix)
	if err != nil {
		return observability.MetricSample{}, err
	}
	return observability.MetricSample{
		Value:   float64(cnt),
		Summary: fmt.Sprintf("%d failed backup restore drill(s) in window", cnt),
	}, nil
}

func (s *Server) measureBackupLastSuccessAge() (observability.MetricSample, error) {
	st, err := s.dir.GetBackupStats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	if st.PoliciesEnabled == 0 {
		return observability.MetricSample{Value: 0, Summary: "no enabled backup policies"}, nil
	}
	if st.LastSuccessAt <= 0 {
		return observability.MetricSample{Value: 9999, Summary: "no successful backup recorded yet"}, nil
	}
	ageHours := time.Since(time.Unix(st.LastSuccessAt, 0)).Hours()
	if ageHours < 0 {
		ageHours = 0
	}
	return observability.MetricSample{
		Value:   ageHours,
		Summary: fmt.Sprintf("last successful backup %.1f hours ago", ageHours),
	}, nil
}

func (s *Server) measureDaemonDown(ctx context.Context) (observability.MetricSample, error) {
	rep, err := s.probeClusterHealth(ctx)
	if err != nil {
		return observability.MetricSample{}, err
	}
	var bad []string
	for _, item := range rep.Flat {
		if item.Status != "Up" {
			bad = append(bad, item.Name)
		}
	}
	return observability.MetricSample{
		Value:   float64(len(bad)),
		Summary: formatProbeSummary(len(bad), bad),
	}, nil
}

func (s *Server) measureQueueMetric(metric string) (observability.MetricSample, error) {
	if s.mailq == nil {
		return observability.MetricSample{Value: 0, Summary: "relay mailq not attached"}, nil
	}
	st, err := s.mailq.Stats()
	if err != nil {
		return observability.MetricSample{}, err
	}
	switch metric {
	case observability.MetricMailqTotal:
		return observability.MetricSample{Value: float64(st.Total), Summary: fmt.Sprintf("%d message(s) in relay queue", st.Total)}, nil
	case observability.MetricMailqHeld:
		return observability.MetricSample{Value: float64(st.Held), Summary: fmt.Sprintf("%d held message(s) in relay queue", st.Held)}, nil
	default:
		sec := queueOldestAgeSeconds(st.OldestEnqueuedUnix)
		return observability.MetricSample{Value: sec, Summary: fmt.Sprintf("oldest queued message age %.0fs", sec)}, nil
	}
}

func (s *Server) measureTLSExpiryDays() (observability.MetricSample, error) {
	certs, err := s.dir.ListTLSCerts()
	if err != nil {
		return observability.MetricSample{}, err
	}
	if len(certs) == 0 {
		return observability.MetricSample{Value: 9999, Summary: "no stored TLS certificates"}, nil
	}
	now := time.Now()
	minDays := math.Inf(1)
	minName := "default"
	for _, c := range certs {
		days := time.UnixMilli(c.NotAfter).Sub(now).Hours() / 24.0
		if days < minDays {
			minDays = days
			if c.Name != "" {
				minName = c.Name
			} else {
				minName = "default"
			}
		}
	}
	return observability.MetricSample{
		Value:   minDays,
		Summary: fmt.Sprintf("certificate %s expires in %.1f days", minName, minDays),
	}, nil
}

func (s *Server) measureLogCountMetric(ctx context.Context, events []string, sinceNano int64, label string) (observability.MetricSample, error) {
	cnt, err := s.dir.CountRecentLogEvents(ctx, events, sinceNano)
	if err != nil {
		return observability.MetricSample{}, err
	}
	return observability.MetricSample{
		Value:   float64(cnt),
		Summary: fmt.Sprintf("%d %s", cnt, label),
	}, nil
}

func (s *Server) measureLogSpillActive(ctx context.Context, sinceNano int64) (observability.MetricSample, error) {
	cnt, err := s.dir.CountRecentLogEvents(ctx, []string{"log.spill", "log.dropped"}, sinceNano)
	if err != nil {
		return observability.MetricSample{}, err
	}
	localSpills := countLocalSpillMetrics()
	total := float64(cnt)
	if float64(localSpills) > total {
		total = float64(localSpills)
	}
	return observability.MetricSample{
		Value:   total,
		Summary: fmt.Sprintf("%.0f log spill indicators active", total),
	}, nil
}

func countLocalSpillMetrics() int64 {
	fams, err := observability.GatherFamilies()
	if err != nil {
		return 0
	}
	for _, fam := range fams {
		if fam.GetName() == "hermex_log_dropped_total" {
			return sumSpillSamples(fam)
		}
	}
	return 0
}

func sumSpillSamples(fam *dto.MetricFamily) int64 {
	var total float64
	for _, m := range fam.Metric {
		if hasLabel(m.Label, "kind", "spill") && m.Counter != nil {
			total += m.Counter.GetValue()
		}
	}
	return int64(total)
}

func hasLabel(labels []*dto.LabelPair, k, v string) bool {
	for _, lp := range labels {
		if lp.GetName() == k && lp.GetValue() == v {
			return true
		}
	}
	return false
}

func parseIDParam(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid "+name, http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func pickPositiveInt(p *int, fallback int) int {
	if p != nil && *p > 0 {
		return *p
	}
	return fallback
}

func pickNonNegInt(p *int, fallback int) int {
	if p != nil && *p >= 0 {
		return *p
	}
	return fallback
}
