package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/observability"
	"hermex/internal/relay"
	"hermex/internal/ssrfguard"
)

var observabilityCommands = []command{
	{
		name:    "show-observability-settings",
		note:    "show Prometheus metrics, OpenTelemetry OTLP, and alert evaluation settings",
		minArgs: 0, maxArgs: 0,
		run: runShowObservabilitySettings,
	},
	{
		name:    "set-observability-settings",
		args:    "[options]...",
		note:    "update observability settings (--metrics-enabled= --domain-labels= --otel-enabled= --otel-endpoint= --otel-sample-rate= ...)",
		minArgs: 1, maxArgs: 0,
		run: runSetObservabilitySettings,
	},
	{
		name:    "rotate-metrics-token",
		note:    "generate a new bearer token for GET /admin/metrics",
		minArgs: 0, maxArgs: 0,
		run: runRotateMetricsToken,
	},
	{
		name:    "revoke-metrics-token",
		note:    "revoke the active GET /admin/metrics bearer token",
		minArgs: 0, maxArgs: 0,
		run: runRevokeMetricsToken,
	},
	{
		name:    "list-alert-targets",
		note:    "list configured alert notification targets",
		minArgs: 0, maxArgs: 0,
		run: runListAlertTargets,
	},
	{
		name:    "create-alert-target",
		args:    "[options]...",
		note:    "create an alert target (--name= --kind=webhook|alertmanager|slack|discord|email --url=|--email-to= ...)",
		minArgs: 1, maxArgs: 0,
		run: runCreateAlertTarget,
	},
	{
		name:    "update-alert-target",
		args:    "<target-id> [options]...",
		note:    "update an alert target",
		minArgs: 2, maxArgs: 0,
		run: runUpdateAlertTarget,
	},
	{
		name:    "delete-alert-target",
		args:    "<target-id>",
		note:    "delete an alert target by id",
		minArgs: 2, maxArgs: 2,
		run: runDeleteAlertTarget,
	},
	{
		name:    "test-alert-target",
		args:    "<target-id>",
		note:    "send a test alert notification to a target",
		minArgs: 2, maxArgs: 2,
		run: runTestAlertTarget,
	},
	{
		name:    "list-alert-rules",
		note:    "list configured threshold alert rules",
		minArgs: 0, maxArgs: 0,
		run: runListAlertRules,
	},
	{
		name:    "create-alert-rule",
		args:    "[options]...",
		note:    "create an alert rule (--name= --metric= --operator= --threshold= --severity= --targets= ...)",
		minArgs: 1, maxArgs: 0,
		run: runCreateAlertRule,
	},
	{
		name:    "update-alert-rule",
		args:    "<rule-id> [options]...",
		note:    "update an alert rule",
		minArgs: 2, maxArgs: 0,
		run: runUpdateAlertRule,
	},
	{
		name:    "delete-alert-rule",
		args:    "<rule-id>",
		note:    "delete an alert rule by id",
		minArgs: 2, maxArgs: 2,
		run: runDeleteAlertRule,
	},
	{
		name:    "evaluate-alerts",
		note:    "evaluate all enabled alert rules now and dispatch notifications",
		minArgs: 0, maxArgs: 0,
		run: runEvaluateAlertsCLI,
	},
	{
		name:    "list-alert-events",
		args:    "[options]...",
		note:    "list alert history events (--status=firing|resolved|test --rule-id= --limit=)",
		minArgs: 1, maxArgs: 0,
		run: runListAlertEvents,
	},
}

func init() {
	commands = append(commands, observabilityCommands...)
}

func readRedactedObservabilityCLI(dir *directory.SQLDirectory) func() (any, error) {
	return func() (any, error) {
		cfg, err := dir.GetObservabilitySettings()
		if err != nil {
			return nil, err
		}
		return redactObsCLISettings(cfg), nil
	}
}

func redactObsCLISettings(cfg directory.ObservabilitySettings) directory.ObservabilitySettings {
	cfg.MetricsBearerHash = ""
	cfg.OTELHeadersSet = cfg.OTELHeadersSet || strings.TrimSpace(cfg.OTELHeaders) != ""
	cfg.OTELHeaders = ""
	return cfg
}

func redactTargetCLI(t directory.AlertTarget) directory.AlertTarget {
	t.SecretSet = t.SecretSet || t.Secret != ""
	t.Secret = ""
	t.CustomHeadersSet = t.CustomHeadersSet || strings.TrimSpace(t.CustomHeaders) != ""
	t.CustomHeaders = ""
	return t
}

func runShowObservabilitySettings(c *cmdContext) {
	cfg, err := c.dir.GetObservabilitySettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-observability-settings: %v", err)
	}
	printCLIJSON(redactObsCLISettings(cfg))
}

func runSetObservabilitySettings(c *cmdContext) {
	cur, err := c.dir.GetObservabilitySettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-observability-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if aerr := applyObsFlag(arg, &cur); aerr != nil {
			log.Fatalf("hermex-admin: set-observability-settings: %v", aerr)
		}
	}
	if verr := validateObsCLISettings(cur); verr != nil {
		log.Fatalf("hermex-admin: set-observability-settings: %v", verr)
	}
	if err := c.dir.SetObservabilitySettings(cur); err != nil {
		log.Fatalf("hermex-admin: set-observability-settings: %v", err)
	}
	printCLIJSON(redactObsCLISettings(cur))
}

func applyObsFlag(arg string, cfg *directory.ObservabilitySettings) error {
	if handled, err := applyObsBoolFlag(arg, cfg); handled || err != nil {
		return err
	}
	if handled, err := applyObsValueFlag(arg, cfg); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyObsBoolFlag(arg string, cfg *directory.ObservabilitySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--metrics-enabled="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--metrics-enabled="), &cfg.MetricsEnabled)
	case strings.HasPrefix(arg, "--domain-labels="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--domain-labels="), &cfg.MetricsDomainLabels)
	case strings.HasPrefix(arg, "--otel-enabled="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--otel-enabled="), &cfg.OTELEnabled)
	case strings.HasPrefix(arg, "--otel-insecure="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--otel-insecure="), &cfg.OTELInsecure)
	case strings.HasPrefix(arg, "--otel-allow-internal="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--otel-allow-internal="), &cfg.OTELAllowInternal)
	case arg == "--clear-otel-headers":
		cfg.OTELHeaders = ""
		cfg.OTELHeadersSet = false
		return true, nil
	}
	return false, nil
}

func applyObsValueFlag(arg string, cfg *directory.ObservabilitySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--otel-endpoint="):
		cfg.OTELEndpoint = strings.TrimSpace(strings.TrimPrefix(arg, "--otel-endpoint="))
		return true, nil
	case strings.HasPrefix(arg, "--otel-headers="):
		cfg.OTELHeaders = strings.TrimSpace(strings.TrimPrefix(arg, "--otel-headers="))
		cfg.OTELHeadersSet = cfg.OTELHeaders != ""
		return true, nil
	case strings.HasPrefix(arg, "--otel-service-prefix="):
		cfg.OTELServicePrefix = strings.TrimSpace(strings.TrimPrefix(arg, "--otel-service-prefix="))
		return true, nil
	case strings.HasPrefix(arg, "--otel-sample-rate="):
		v, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--otel-sample-rate="), 64)
		if err != nil {
			return true, fmt.Errorf("invalid --otel-sample-rate: %w", err)
		}
		cfg.OTELSampleRate = v
		return true, nil
	case strings.HasPrefix(arg, "--eval-interval="):
		return setIntFromCLI(strings.TrimPrefix(arg, "--eval-interval="), &cfg.AlertEvalIntervalSec, "eval-interval")
	case strings.HasPrefix(arg, "--retention-days="):
		return setIntFromCLI(strings.TrimPrefix(arg, "--retention-days="), &cfg.AlertHistoryRetentionDays, "retention-days")
	}
	return false, nil
}

func parseBoolIntoCLI(raw string, dst *bool) error {
	v, err := parseToggleBoolCLI(raw)
	if err != nil {
		return err
	}
	*dst = v
	return nil
}

func parseIntIntoCLI(raw string, dst *int, name string) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid --%s: %w", name, err)
	}
	*dst = v
	return nil
}

func setBoolFromCLI(raw string, dst *bool) (bool, error) {
	return true, parseBoolIntoCLI(raw, dst)
}

func setIntFromCLI(raw string, dst *int, name string) (bool, error) {
	return true, parseIntIntoCLI(raw, dst, name)
}

func parseToggleBoolCLI(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", raw)
	}
}

func validateObsCLISettings(cfg directory.ObservabilitySettings) error {
	if err := validateObsCLINumerics(cfg); err != nil {
		return err
	}
	return validateObsCLIEndpointAndHeaders(cfg)
}

func validateObsCLINumerics(cfg directory.ObservabilitySettings) error {
	if math.IsNaN(cfg.OTELSampleRate) || cfg.OTELSampleRate < 0 || cfg.OTELSampleRate > 1 {
		return fmt.Errorf("otel_sample_rate must be between 0.0 and 1.0")
	}
	if cfg.AlertEvalIntervalSec < 5 || cfg.AlertEvalIntervalSec > 3600 {
		return fmt.Errorf("alert_eval_interval_sec must be between 5 and 3600")
	}
	if cfg.AlertHistoryRetentionDays < 1 || cfg.AlertHistoryRetentionDays > 3650 {
		return fmt.Errorf("alert_history_retention_days must be between 1 and 3650")
	}
	return nil
}

func validateObsCLIEndpointAndHeaders(cfg directory.ObservabilitySettings) error {
	if cfg.OTELHeaders != "" {
		if _, err := observability.ParseOTLPHeaders(cfg.OTELHeaders); err != nil {
			return err
		}
	}
	if cfg.OTELEndpoint != "" {
		return ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal)
	}
	if cfg.OTELEnabled {
		return fmt.Errorf("otel_endpoint is required when otel_enabled is true")
	}
	return nil
}

func runRotateMetricsToken(c *cmdContext) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		log.Fatalf("hermex-admin: rotate-metrics-token: %v", err)
	}
	plain := "hxm_" + hex.EncodeToString(raw)
	prefix := plain[:12]
	if err := c.dir.SetMetricsBearerTokenHash(directory.HashMetricsToken(plain), prefix); err != nil {
		log.Fatalf("hermex-admin: rotate-metrics-token: %v", err)
	}
	printCLIJSON(map[string]string{
		"token":                 plain,
		"metrics_bearer_prefix": prefix,
	})
}

func runRevokeMetricsToken(c *cmdContext) {
	if err := c.dir.ClearMetricsBearerToken(); err != nil {
		log.Fatalf("hermex-admin: revoke-metrics-token: %v", err)
	}
	outln("metrics bearer token revoked")
}

func runListAlertTargets(c *cmdContext) {
	targets, err := c.dir.ListAlertTargets()
	if err != nil {
		log.Fatalf("hermex-admin: list-alert-targets: %v", err)
	}
	for i := range targets {
		targets[i] = redactTargetCLI(targets[i])
	}
	printCLIJSON(targets)
}

func runCreateAlertTarget(c *cmdContext) {
	t := directory.AlertTarget{Enabled: true}
	for _, arg := range c.args[1:] {
		if err := applyTargetFlag(arg, &t); err != nil {
			log.Fatalf("hermex-admin: create-alert-target: %v", err)
		}
	}
	if err := observability.ValidateTargetConfig(t); err != nil {
		log.Fatalf("hermex-admin: create-alert-target: %v", err)
	}
	id, err := c.dir.CreateAlertTarget(t)
	if err != nil {
		log.Fatalf("hermex-admin: create-alert-target: %v", err)
	}
	created, found, gerr := c.dir.GetAlertTarget(id)
	if gerr != nil || !found {
		t.ID = id
		printCLIJSON(redactTargetCLI(t))
		return
	}
	printCLIJSON(redactTargetCLI(created))
}

func runUpdateAlertTarget(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-alert-target")
	cur, found, err := c.dir.GetAlertTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-alert-target: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-alert-target: target %d not found", id)
	}
	for _, arg := range c.args[2:] {
		if err := applyTargetFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: update-alert-target: %v", err)
		}
	}
	if err := observability.ValidateTargetConfig(cur); err != nil {
		log.Fatalf("hermex-admin: update-alert-target: %v", err)
	}
	if _, err := c.dir.UpdateAlertTarget(cur); err != nil {
		log.Fatalf("hermex-admin: update-alert-target: %v", err)
	}
	updated, _, uerr := c.dir.GetAlertTarget(id)
	if uerr != nil {
		printCLIJSON(redactTargetCLI(cur))
		return
	}
	printCLIJSON(redactTargetCLI(updated))
}

func applyTargetFlag(arg string, t *directory.AlertTarget) error {
	if handled, err := applyTargetStrFlag(arg, t); handled || err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		return parseBoolIntoCLI(strings.TrimPrefix(arg, "--enabled="), &t.Enabled)
	case strings.HasPrefix(arg, "--allow-internal="):
		return parseBoolIntoCLI(strings.TrimPrefix(arg, "--allow-internal="), &t.AllowInternal)
	case arg == "--clear-secret":
		t.Secret = ""
		t.SecretSet = false
		return nil
	case arg == "--clear-headers":
		t.CustomHeaders = ""
		t.CustomHeadersSet = false
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyTargetStrFlag(arg string, t *directory.AlertTarget) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		t.Name = strings.TrimSpace(strings.TrimPrefix(arg, "--name="))
	case strings.HasPrefix(arg, "--kind="):
		t.Kind = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--kind=")))
	case strings.HasPrefix(arg, "--url="):
		t.URL = strings.TrimSpace(strings.TrimPrefix(arg, "--url="))
	case strings.HasPrefix(arg, "--secret="):
		t.Secret = strings.TrimPrefix(arg, "--secret=")
		t.SecretSet = t.Secret != ""
	case strings.HasPrefix(arg, "--email-to="):
		t.EmailTo = strings.TrimSpace(strings.TrimPrefix(arg, "--email-to="))
	case strings.HasPrefix(arg, "--headers="):
		t.CustomHeaders = strings.TrimSpace(strings.TrimPrefix(arg, "--headers="))
		t.CustomHeadersSet = t.CustomHeaders != ""
	default:
		return false, nil
	}
	return true, nil
}

func runDeleteAlertTarget(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-alert-target")
	deleted, err := c.dir.DeleteAlertTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-alert-target: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-alert-target: target %d not found", id)
	}
	outf("alert target %d deleted\n", id)
}

func runTestAlertTarget(c *cmdContext) {
	id := parseCLIID(c.args[1], "test-alert-target")
	t, found, err := c.dir.GetAlertTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: test-alert-target: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: test-alert-target: target %d not found", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	payload := observability.AlertPayload{
		Event:      "alert.test",
		Status:     "firing",
		RuleName:   "test",
		Metric:     observability.MetricDaemonDown,
		Operator:   "gt",
		Value:      1,
		Threshold:  0,
		Severity:   "info",
		Summary:    "test alert delivery from hermex-admin CLI",
		OccurredAt: time.Now().Unix(),
		NodeID:     c.cfg.NodeIDValue(),
	}
	sendMail := newAlertMailSender(c.dir, c.cfg)
	if derr := observability.DispatchTarget(ctx, t, payload, sendMail); derr != nil {
		log.Fatalf("hermex-admin: test-alert-target: %v", derr)
	}
	if _, ierr := c.dir.InsertAlertEvent(directory.AlertEvent{
		RuleName: "test", Metric: observability.MetricDaemonDown, Severity: "info",
		Status: "test", Value: 1, Threshold: 0, Summary: payload.Summary,
		TargetID: t.ID, TargetName: t.Name, DeliveryOK: true, OccurredAt: payload.OccurredAt,
	}); ierr != nil {
		log.Fatalf("hermex-admin: test-alert-target record event: %v", ierr)
	}
	outf("alert target %d (%s) test delivered\n", t.ID, t.Name)
}

func runListAlertRules(c *cmdContext) {
	rules, err := c.dir.ListAlertRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-alert-rules: %v", err)
	}
	printCLIJSON(rules)
}

func runCreateAlertRule(c *cmdContext) {
	rule := directory.AlertRule{
		WindowSeconds:   300,
		CooldownSeconds: 900,
		Severity:        "warning",
		Enabled:         true,
		NotifyResolved:  true,
		State:           "ok",
	}
	for _, arg := range c.args[1:] {
		if err := applyRuleFlag(arg, &rule); err != nil {
			log.Fatalf("hermex-admin: create-alert-rule: %v", err)
		}
	}
	if err := validateAlertRuleCLI(c.dir, rule); err != nil {
		log.Fatalf("hermex-admin: create-alert-rule: %v", err)
	}
	id, err := c.dir.CreateAlertRule(rule)
	if err != nil {
		log.Fatalf("hermex-admin: create-alert-rule: %v", err)
	}
	created, found, gerr := c.dir.GetAlertRule(id)
	if gerr != nil || !found {
		rule.ID = id
		printCLIJSON(rule)
		return
	}
	printCLIJSON(created)
}

func runUpdateAlertRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-alert-rule")
	cur, found, err := c.dir.GetAlertRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-alert-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-alert-rule: rule %d not found", id)
	}
	for _, arg := range c.args[2:] {
		if err := applyRuleFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: update-alert-rule: %v", err)
		}
	}
	if err := validateAlertRuleCLI(c.dir, cur); err != nil {
		log.Fatalf("hermex-admin: update-alert-rule: %v", err)
	}
	if _, err := c.dir.UpdateAlertRule(cur); err != nil {
		log.Fatalf("hermex-admin: update-alert-rule: %v", err)
	}
	updated, _, uerr := c.dir.GetAlertRule(id)
	if uerr != nil {
		printCLIJSON(cur)
		return
	}
	printCLIJSON(updated)
}

func applyRuleFlag(arg string, r *directory.AlertRule) error {
	if handled, err := applyRuleStrFlag(arg, r); handled || err != nil {
		return err
	}
	if handled, err := applyRuleNumFlag(arg, r); handled || err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		return parseBoolIntoCLI(strings.TrimPrefix(arg, "--enabled="), &r.Enabled)
	case strings.HasPrefix(arg, "--notify-resolved="):
		return parseBoolIntoCLI(strings.TrimPrefix(arg, "--notify-resolved="), &r.NotifyResolved)
	case strings.HasPrefix(arg, "--targets="):
		ids, err := parseCommaIDsCLI(strings.TrimPrefix(arg, "--targets="))
		if err != nil {
			return err
		}
		r.TargetIDs = ids
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyRuleStrFlag(arg string, r *directory.AlertRule) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		r.Name = strings.TrimSpace(strings.TrimPrefix(arg, "--name="))
	case strings.HasPrefix(arg, "--metric="):
		r.Metric = strings.TrimSpace(strings.TrimPrefix(arg, "--metric="))
	case strings.HasPrefix(arg, "--operator="):
		r.Operator = strings.TrimSpace(strings.TrimPrefix(arg, "--operator="))
	case strings.HasPrefix(arg, "--severity="):
		r.Severity = strings.TrimSpace(strings.TrimPrefix(arg, "--severity="))
	default:
		return false, nil
	}
	return true, nil
}

func applyRuleNumFlag(arg string, r *directory.AlertRule) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--threshold="):
		v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(arg, "--threshold=")), 64)
		if err != nil {
			return true, fmt.Errorf("invalid --threshold: %w", err)
		}
		r.Threshold = v
		return true, nil
	case strings.HasPrefix(arg, "--window="):
		return setIntFromCLI(strings.TrimPrefix(arg, "--window="), &r.WindowSeconds, "window")
	case strings.HasPrefix(arg, "--cooldown="):
		return setIntFromCLI(strings.TrimPrefix(arg, "--cooldown="), &r.CooldownSeconds, "cooldown")
	}
	return false, nil
}

func parseCommaIDsCLI(raw string) ([]int64, error) {
	if strings.TrimSpace(raw) == "" {
		return []int64{}, nil
	}
	parts := strings.Split(raw, ",")
	ids := make([]int64, 0, len(parts))
	for _, p := range parts {
		id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("invalid target id %q", p)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func validateAlertRuleCLI(dir *directory.SQLDirectory, r directory.AlertRule) error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if !observability.ValidMetric(r.Metric) {
		return fmt.Errorf("unsupported metric %q", r.Metric)
	}
	if !observability.ValidOperator(r.Operator) {
		return fmt.Errorf("unsupported operator %q", r.Operator)
	}
	if !observability.ValidSeverity(r.Severity) {
		return fmt.Errorf("unsupported severity %q", r.Severity)
	}
	if r.WindowSeconds < 0 || r.CooldownSeconds < 0 {
		return fmt.Errorf("window and cooldown must be non-negative")
	}
	for _, tid := range r.TargetIDs {
		if _, found, err := dir.GetAlertTarget(tid); err != nil || !found {
			return fmt.Errorf("unknown alert target id %d", tid)
		}
	}
	return nil
}

func runDeleteAlertRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-alert-rule")
	deleted, err := c.dir.DeleteAlertRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-alert-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-alert-rule: rule %d not found", id)
	}
	outf("alert rule %d deleted\n", id)
}

func runEvaluateAlertsCLI(c *cmdContext) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatalf("hermex-admin: evaluate-alerts: %v", err)
	}
	srv := admin.NewServer(c.dir, c.cfg, secret)
	srv.SetNodeID(c.cfg.NodeIDValue())
	srv.SetAlertMailSender(newAlertMailSender(c.dir, c.cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rep, err := srv.EvaluateAlerts(ctx)
	if err != nil {
		log.Fatalf("hermex-admin: evaluate-alerts: %v", err)
	}
	printCLIJSON(rep)
}

func runListAlertEvents(c *cmdContext) {
	var f directory.AlertEventFilter
	for _, arg := range c.args[1:] {
		if err := applyEventFilterFlag(arg, &f); err != nil {
			log.Fatalf("hermex-admin: list-alert-events: %v", err)
		}
	}
	events, err := c.dir.ListAlertEvents(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-alert-events: %v", err)
	}
	printCLIJSON(events)
}

func applyEventFilterFlag(arg string, f *directory.AlertEventFilter) error {
	switch {
	case strings.HasPrefix(arg, "--status="):
		f.Status = strings.TrimSpace(strings.TrimPrefix(arg, "--status="))
		return nil
	case strings.HasPrefix(arg, "--rule-id="):
		v, err := strconv.ParseInt(strings.TrimPrefix(arg, "--rule-id="), 10, 64)
		if err != nil || v < 0 {
			return fmt.Errorf("invalid --rule-id")
		}
		f.RuleID = v
		return nil
	case strings.HasPrefix(arg, "--limit="):
		return parseIntIntoCLI(strings.TrimPrefix(arg, "--limit="), &f.Limit, "limit")
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
}

func newAlertMailSender(dir *directory.SQLDirectory, cfg *config.Config) observability.MailSendFunc {
	return func(ctx context.Context, to, subject, body string) error {
		addr, err := mail.ParseAddress(strings.TrimSpace(to))
		if err != nil {
			return fmt.Errorf("invalid alert recipient %q: %w", to, err)
		}
		cleanSubj := strings.NewReplacer("\r", "", "\n", " ").Replace(subject)
		host := strings.TrimSpace(cfg.ServerHostname())
		if host == "" {
			host = "localhost"
		}
		from := "alerts@" + host
		raw := formatAlertRFC5322(from, addr.Address, cleanSubj, body, host)
		var sp *relay.Spool
		if dsn := strings.TrimSpace(cfg.RelayDSN()); dsn != "" {
			opened, oerr := relay.OpenMariaDB(dsn)
			if oerr == nil {
				sp = opened
				defer closeLogged("alert relay spool", sp)
			}
		}
		unresolved, derr := mta.DeliverAndRelay(dir, sp, from, []string{addr.Address}, raw, time.Now())
		if derr != nil {
			return derr
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("unresolved alert recipient %s", unresolved[0])
		}
		return nil
	}
}

func formatAlertRFC5322(from, to, subject, body, host string) []byte {
	msgID := fmt.Sprintf("<alert-%d@%s>", time.Now().UnixNano(), host)
	return []byte(strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: " + subject,
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"Message-ID: " + msgID,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\r\n"),
		"",
	}, "\r\n"))
}

func runAlertEvaluator(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	interval := evalAlertOnce(ctx, srv, dir, logger)
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			interval = evalAlertOnce(ctx, srv, dir, logger)
			timer.Reset(interval)
		}
	}
}

func evalAlertOnce(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) time.Duration {
	interval := 30 * time.Second
	if cfg, err := dir.GetObservabilitySettings(); err == nil && cfg.AlertEvalIntervalSec >= 5 {
		interval = time.Duration(cfg.AlertEvalIntervalSec) * time.Second
	}
	release, ok, err := dir.TryLock(ctx, directory.LockAlertEval)
	if err != nil {
		logger.Warn(logging.Admin, "admin_alert_eval_lock_failed", logging.Fields{"err": err.Error()})
		return interval
	}
	if !ok {
		return interval
	}
	defer release()
	evalCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, eerr := srv.EvaluateAlerts(evalCtx); eerr != nil {
		logger.Warn(logging.Admin, "admin_alert_eval_failed", logging.Fields{"err": eerr.Error()})
	}
	return interval
}

func runAlertRetention(ctx context.Context, dir *directory.SQLDirectory) {
	pruneAlertsOnce(dir)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pruneAlertsOnce(dir)
		}
	}
}

func pruneAlertsOnce(dir *directory.SQLDirectory) {
	cfg, err := dir.GetObservabilitySettings()
	if err != nil || cfg.AlertHistoryRetentionDays <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -cfg.AlertHistoryRetentionDays).Unix()
	if n, perr := dir.PruneAlertEventsBefore(cutoff); perr != nil {
		log.Printf("hermex-admin: prune alert events: %v", perr)
	} else if n > 0 {
		log.Printf("hermex-admin: pruned %d expired alert events", n)
	}
}
