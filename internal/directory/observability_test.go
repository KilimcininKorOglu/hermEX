package directory

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func setupObsDir(t *testing.T) (*SQLDirectory, *sql.DB) {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanTables(t, db)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	return d, db
}

func TestObservabilitySettingsWrappingAndTokens(t *testing.T) {
	d, rawDB := setupObsDir(t)

	def, err := d.GetObservabilitySettings()
	mustNoErr(t, "get default settings", err)
	wantEq(t, "default metrics enabled", def.MetricsEnabled, true)
	wantEq(t, "default sample rate", def.OTELSampleRate, DefaultOTELSampleRate)
	wantEq(t, "default service prefix", def.OTELServicePrefix, DefaultOTELServicePrefix)

	// Hostile sample rate > 1 must be refused and keep DB empty.
	bad := def
	bad.OTELSampleRate = 1.5
	if err := d.SetObservabilitySettings(bad); err == nil {
		t.Fatal("expected error for sample_rate > 1")
	}
	wantRows(t, rawDB, "rows after rejected save", 0, `SELECT COUNT(*) FROM observability_settings`)

	saveValidObsSettings(t, d, rawDB, def)
	verifyTokenRotationAndRevoke(t, d)
}

func saveValidObsSettings(t *testing.T, d *SQLDirectory, rawDB *sql.DB, def ObservabilitySettings) {
	t.Helper()
	upd := def
	upd.MetricsDomainLabels = true
	upd.OTELEnabled = true
	upd.OTELEndpoint = "https://collector.example.test:4318/v1/traces"
	upd.OTELHeaders = "Authorization: Bearer secret-tok"
	upd.OTELSampleRate = 0.5
	mustNoErr(t, "save observability settings", d.SetObservabilitySettings(upd))

	var rawEnc string
	if err := rawDB.QueryRow(`SELECT otel_headers_enc FROM observability_settings WHERE id = 1`).Scan(&rawEnc); err != nil {
		t.Fatalf("read otel_headers_enc: %v", err)
	}
	if !strings.HasPrefix(rawEnc, wrapPrefix) {
		t.Fatalf("expected enc:v1 wrapped otel headers, got %q", rawEnc)
	}
	got, err := d.GetObservabilitySettings()
	mustNoErr(t, "read saved settings", err)
	wantEq(t, "domain labels", got.MetricsDomainLabels, true)
	wantEq(t, "headers set", got.OTELHeadersSet, true)
	wantEq(t, "decrypted headers", got.OTELHeaders, "Authorization: Bearer secret-tok")
}

func verifyTokenRotationAndRevoke(t *testing.T, d *SQLDirectory) {
	t.Helper()
	hash := HashMetricsToken("hxm_testtokenvalue")
	mustNoErr(t, "set token hash", d.SetMetricsBearerTokenHash(hash, "hxm_test"))
	got, err := d.GetObservabilitySettings()
	mustNoErr(t, "read after token set", err)
	wantEq(t, "token hash stored", got.MetricsBearerHash, hash)
	wantEq(t, "token prefix stored", got.MetricsBearerPrefix, "hxm_test")

	mustNoErr(t, "clear token", d.ClearMetricsBearerToken())
	afterClear, err := d.GetObservabilitySettings()
	mustNoErr(t, "read after token clear", err)
	wantEq(t, "token hash cleared", afterClear.MetricsBearerHash, "")
	wantEq(t, "otel endpoint preserved", afterClear.OTELEndpoint, "https://collector.example.test:4318/v1/traces")
}

func TestAlertTargetsRulesCascadeAndEvents(t *testing.T) {
	d, rawDB := setupObsDir(t)

	if _, err := d.CreateAlertTarget(AlertTarget{Name: "", Kind: "webhook"}); err == nil {
		t.Fatal("expected error for missing target name")
	}
	tid, err := d.CreateAlertTarget(AlertTarget{
		Name:          "Primary Webhook",
		Kind:          "webhook",
		Enabled:       true,
		URL:           "https://alerts.example.test/hook",
		Secret:        "hmac-secret-123",
		CustomHeaders: "X-Org: mailops",
	})
	mustNoErr(t, "create target", err)
	verifyTargetSecretPreserve(t, d, rawDB, tid)

	rid := verifyRuleLifecycle(t, d, rawDB, tid)
	verifyEventsAndCascadeDelete(t, d, rawDB, tid, rid)
}

func verifyTargetSecretPreserve(t *testing.T, d *SQLDirectory, rawDB *sql.DB, tid int64) {
	t.Helper()
	var rawSec string
	if err := rawDB.QueryRow(`SELECT secret_enc FROM alert_targets WHERE id = ?`, tid).Scan(&rawSec); err != nil {
		t.Fatalf("read raw target secret: %v", err)
	}
	if !strings.HasPrefix(rawSec, wrapPrefix) {
		t.Fatalf("expected enc:v1 wrapped secret, got %q", rawSec)
	}
	tgt, found, err := d.GetAlertTarget(tid)
	mustNoErr(t, "get target", err)
	wantEq(t, "target found", found, true)
	tgt.URL = "https://alerts.example.test/v2"
	tgt.Secret = ""
	tgt.CustomHeaders = ""
	ok, err := d.UpdateAlertTarget(tgt)
	mustNoErr(t, "update target", err)
	wantEq(t, "update ok", ok, true)
	after, found, err := d.GetAlertTarget(tid)
	mustNoErr(t, "get target after update", err)
	wantEq(t, "still found", found, true)
	wantEq(t, "preserved secret", after.Secret, "hmac-secret-123")
	wantEq(t, "preserved headers", after.CustomHeaders, "X-Org: mailops")
}

func verifyRuleLifecycle(t *testing.T, d *SQLDirectory, rawDB *sql.DB, tid int64) int64 {
	t.Helper()
	rid, err := d.CreateAlertRule(AlertRule{
		Name:            "Queue Backlog",
		Metric:          "mailq_total",
		Operator:        "gte",
		Threshold:       10,
		WindowSeconds:   300,
		CooldownSeconds: 600,
		Severity:        "critical",
		Enabled:         true,
		NotifyResolved:  true,
		TargetIDs:       []int64{tid, tid},
	})
	mustNoErr(t, "create rule", err)
	wantRows(t, rawDB, "deduped rule target links", 1, `SELECT COUNT(*) FROM alert_rule_targets`)

	got, found, err := d.GetAlertRule(rid)
	mustNoErr(t, "get rule", err)
	wantEq(t, "rule found", found, true)
	wantEq(t, "target count", len(got.TargetIDs), 1)

	now := time.Now().Unix()
	mustNoErr(t, "update rule state", d.UpdateAlertRuleState(rid, "firing", 12, "12 queued", now, now, now))
	after, found, err := d.GetAlertRule(rid)
	mustNoErr(t, "get firing rule", err)
	wantEq(t, "rule found after state update", found, true)
	wantEq(t, "state firing", after.State, "firing")
	wantEq(t, "last value", after.LastValue, 12.0)
	return rid
}

func verifyEventsAndCascadeDelete(t *testing.T, d *SQLDirectory, rawDB *sql.DB, tid, rid int64) {
	t.Helper()
	oldTs := time.Now().Add(-48 * time.Hour).Unix()
	newTs := time.Now().Unix()
	if _, err := d.InsertAlertEvent(AlertEvent{RuleID: rid, RuleName: "Queue Backlog", Metric: "mailq_total", Severity: "critical", Status: "firing", Value: 12, Threshold: 10, TargetID: tid, TargetName: "Primary Webhook", DeliveryOK: true, OccurredAt: oldTs}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.InsertAlertEvent(AlertEvent{RuleID: rid, RuleName: "Queue Backlog", Metric: "mailq_total", Severity: "critical", Status: "resolved", Value: 0, Threshold: 10, TargetID: tid, TargetName: "Primary Webhook", DeliveryOK: true, OccurredAt: newTs}); err != nil {
		t.Fatal(err)
	}
	evs, err := d.ListAlertEvents(AlertEventFilter{RuleID: rid, Status: "resolved", Limit: 10})
	mustNoErr(t, "filter alert events", err)
	wantEq(t, "filtered count", len(evs), 1)
	pruned, err := d.PruneAlertEventsBefore(time.Now().Add(-24 * time.Hour).Unix())
	mustNoErr(t, "prune events", err)
	wantEq(t, "pruned rows", pruned, int64(1))

	// Deleting target cascades alert_rule_targets automatically.
	delTargetOK, err := d.DeleteAlertTarget(tid)
	mustNoErr(t, "delete target", err)
	wantEq(t, "target deleted", delTargetOK, true)
	wantRows(t, rawDB, "cascaded rule target links", 0, `SELECT COUNT(*) FROM alert_rule_targets`)

	delRuleOK, err := d.DeleteAlertRule(rid)
	mustNoErr(t, "delete rule", err)
	wantEq(t, "rule deleted", delRuleOK, true)

	// Verify system_logs parameterized count works cleanly on empty table.
	cnt, err := d.CountRecentLogEvents(context.Background(), []string{"auth.lockout"}, time.Now().Add(-5*time.Minute).UnixNano())
	mustNoErr(t, "count recent log events", err)
	wantEq(t, "empty log count", cnt, int64(0))
}
