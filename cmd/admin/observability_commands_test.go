package main

import (
	"encoding/json"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestObservabilityCommandsRegistered(t *testing.T) {
	expected := []string{
		"show-observability-settings",
		"set-observability-settings",
		"rotate-metrics-token",
		"revoke-metrics-token",
		"list-alert-targets",
		"create-alert-target",
		"update-alert-target",
		"delete-alert-target",
		"test-alert-target",
		"list-alert-rules",
		"create-alert-rule",
		"update-alert-rule",
		"delete-alert-rule",
		"evaluate-alerts",
		"list-alert-events",
	}
	for _, name := range expected {
		cmd, ok := lookup(name)
		if !ok || cmd.name != name || cmd.run == nil {
			t.Errorf("lookup(%q) = (%+v, %v), want registered command", name, cmd, ok)
		}
	}
}

func TestObservabilityFlagValidationAndSSRF(t *testing.T) {
	cfg := directory.DefaultObservabilitySettings()
	args := []string{
		"--metrics-enabled=on", "--domain-labels=on", "--otel-enabled=on",
		"--otel-endpoint=https://collector.example.com/v1/traces",
		"--otel-sample-rate=0.5", "--otel-service-prefix=prod",
		"--eval-interval=45", "--retention-days=60",
	}
	for _, a := range args {
		if err := applyObsFlag(a, &cfg); err != nil {
			t.Fatalf("applyObsFlag(%q): %v", a, err)
		}
	}
	if err := validateObsCLISettings(cfg); err != nil {
		t.Fatalf("validateObsCLISettings public HTTPS failed: %v", err)
	}

	cfg.OTELEndpoint = "http://127.0.0.1:4318/v1/traces"
	cfg.OTELAllowInternal = false
	if err := validateObsCLISettings(cfg); err == nil {
		t.Error("expected SSRF refusal on 127.0.0.1 OTLP endpoint without --otel-allow-internal=on")
	}

	cfg.OTELAllowInternal = true
	cfg.OTELSampleRate = 1.5
	if err := validateObsCLISettings(cfg); err == nil {
		t.Error("expected sample rate range validation failure for 1.5")
	}
}

func TestObservabilityCLILifecycleMariaDB(t *testing.T) {
	e := newCLITestEnv(t)
	assertCLIObsSettingsAndToken(t, e)
	assertCLIAlertTargetAndRule(t, e)
}

func assertCLIObsSettingsAndToken(t *testing.T, e *cliTestEnv) {
	t.Helper()
	out := e.capture(runSetObservabilitySettings,
		"set-observability-settings", "--metrics-enabled=on", "--domain-labels=on",
		"--otel-enabled=on", "--otel-endpoint=https://collector.example.com/v1/traces",
		"--otel-headers=Authorization: Bearer cli-secret", "--eval-interval=25")
	if strings.Contains(out, "cli-secret") || !strings.Contains(out, `"otel_headers_set": true`) {
		t.Fatalf("set-observability-settings unexpected/leaked output: %s", out)
	}
	rotOut := e.capture(runRotateMetricsToken, "rotate-metrics-token")
	if !strings.Contains(rotOut, `"token": "hxm_`) {
		t.Fatalf("rotate-metrics-token missing plaintext token: %s", rotOut)
	}
	revOut := e.capture(runRevokeMetricsToken, "revoke-metrics-token")
	if !strings.Contains(revOut, "revoked") {
		t.Fatalf("revoke-metrics-token unexpected: %s", revOut)
	}
}

func assertCLIAlertTargetAndRule(t *testing.T, e *cliTestEnv) {
	t.Helper()
	tOut := e.capture(runCreateAlertTarget, "create-alert-target",
		"--name=CLIWebhook", "--kind=webhook", "--url=https://hooks.example.com/alert", "--secret=cli-hmac")
	if strings.Contains(tOut, "cli-hmac") || !strings.Contains(tOut, `"secret_set": true`) {
		t.Fatalf("create-alert-target unexpected output: %s", tOut)
	}
	var createdTarget directory.AlertTarget
	if err := json.Unmarshal([]byte(tOut), &createdTarget); err != nil || createdTarget.ID <= 0 {
		t.Fatalf("parse created target: err=%v body=%s", err, tOut)
	}
	idStr := itoaCLI(createdTarget.ID)
	rOut := e.capture(runCreateAlertRule, "create-alert-rule",
		"--name=CLIRule", "--metric=mailq_total", "--operator=gte", "--threshold=0", "--targets="+idStr)
	var createdRule directory.AlertRule
	if err := json.Unmarshal([]byte(rOut), &createdRule); err != nil || createdRule.ID <= 0 {
		t.Fatalf("parse created rule: err=%v body=%s", err, rOut)
	}
	assertCLISystemSettingsIncludesObs(t, e)
	e.capture(runDeleteAlertRule, "delete-alert-rule", itoaCLI(createdRule.ID))
	e.capture(runDeleteAlertTarget, "delete-alert-target", idStr)
}

func assertCLISystemSettingsIncludesObs(t *testing.T, e *cliTestEnv) {
	t.Helper()
	allSys, err := collectCLISystemSettings(e.dir)
	if err != nil {
		t.Fatalf("collectCLISystemSettings: %v", err)
	}
	if _, hasObs := allSys["observability"]; !hasObs {
		t.Errorf("show-system-settings missing observability section: %+v", allSys)
	}
}

func itoaCLI(id int64) string {
	b, err := json.Marshal(id)
	if err != nil {
		return ""
	}
	return string(b)
}
