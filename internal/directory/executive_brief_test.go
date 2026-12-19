package directory

import (
	"slices"
	"testing"
	"time"
)

func TestExecutiveBriefValidationAndSchedule(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC) // Monday 09:00 UTC
	nextSameDay := ComputeNextExecutiveBriefRun(1, 10, 0, now)
	if got := time.Unix(nextSameDay, 0).UTC(); got.Day() != 21 || got.Hour() != 10 {
		t.Fatalf("expected same Monday 10:00 UTC, got %v", got)
	}
	nextWeek := ComputeNextExecutiveBriefRun(1, 8, 0, now)
	if got := time.Unix(nextWeek, 0).UTC(); got.Day() != 28 || got.Hour() != 8 {
		t.Fatalf("expected next Monday 08:00 UTC, got %v", got)
	}
	assertInvalidExecBriefPolicies(t)
}

func assertInvalidExecBriefPolicies(t *testing.T) {
	t.Helper()
	bad := []ExecutiveBriefPolicy{
		{Name: "", ScopeType: "global", Lang: "en", AutoIncludeAdmins: true, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "BadScope", ScopeType: "global", ScopeID: 3, Lang: "en", AutoIncludeAdmins: true, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "BadDomain", ScopeType: "domain", ScopeID: 0, Lang: "en", AutoIncludeAdmins: true, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "BadLang", ScopeType: "global", Lang: "de", AutoIncludeAdmins: true, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "NoRecipients", ScopeType: "global", Lang: "en", AutoIncludeAdmins: false, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "CRLF", ScopeType: "global", Lang: "en", ExtraRecipients: []string{"a@b.test\r\nX-Bad: 1"}, DayOfWeek: 1, HourUTC: 8, LookbackDays: 7},
		{Name: "BadDay", ScopeType: "global", Lang: "en", AutoIncludeAdmins: true, DayOfWeek: 7, HourUTC: 8, LookbackDays: 7},
		{Name: "BadDays", ScopeType: "global", Lang: "en", AutoIncludeAdmins: true, DayOfWeek: 1, HourUTC: 8, LookbackDays: 91},
	}
	for i := range bad {
		if err := ValidateExecutiveBriefPolicy(bad[i]); err == nil {
			t.Fatalf("case %d (%s): expected validation error, got nil", i, bad[i].Name)
		}
	}
}

func TestExecutiveBriefCRUDRecipientsAndMetrics(t *testing.T) {
	d := setupWebhookTestDir(t)
	domID, err := d.CreateDomain("brief.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sysID, err := d.CreateUser("sys@brief.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.GrantAdminRole(sysID, AdminSystem, 0); err != nil {
		t.Fatal(err)
	}
	domAdminID, err := d.CreateUser("da@brief.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.GrantAdminRole(domAdminID, AdminDomain, domID); err != nil {
		t.Fatal(err)
	}
	assertBriefPolicyAndRunCRUD(t, d, domID)
	assertBriefMetricsAndSnapshots(t, d, domID)
}

func assertBriefPolicyAndRunCRUD(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	created, err := d.CreateExecutiveBriefPolicy(ExecutiveBriefPolicy{
		Name: "Weekly Domain Brief", ScopeType: ExecutiveBriefScopeDomain, ScopeID: domID,
		Enabled: true, DayOfWeek: 1, HourUTC: 8, MinuteUTC: 0, Lang: "tr",
		AutoIncludeAdmins: true, ExtraRecipients: []string{"CISO@brief.test"},
		IncludePDF: true, LiveDNSChecks: false, LookbackDays: 7, CreatedBy: "sys@brief.test",
	})
	if err != nil || created.ID <= 0 {
		t.Fatalf("CreateExecutiveBriefPolicy: id=%d err=%v", created.ID, err)
	}
	recips, rErr := d.ResolveExecutiveBriefRecipients(ExecutiveBriefScopeDomain, domID, true, created.ExtraRecipients)
	if rErr != nil || !slices.Contains(recips, "da@brief.test") || !slices.Contains(recips, "ciso@brief.test") {
		t.Fatalf("unexpected resolved recipients: %v err=%v", recips, rErr)
	}
	created.Name = "Updated Brief"
	created.Lang = "en"
	upd, ok, uErr := d.UpdateExecutiveBriefPolicy(created)
	if uErr != nil || !ok || upd.Name != "Updated Brief" || upd.Lang != "en" {
		t.Fatalf("UpdateExecutiveBriefPolicy: ok=%v err=%v upd=%+v", ok, uErr, upd)
	}
	assertBriefRunAndDelete(t, d, upd, recips)
}

func assertBriefRunAndDelete(t *testing.T, d *SQLDirectory, upd ExecutiveBriefPolicy, recips []string) {
	t.Helper()
	run, runErr := d.RecordExecutiveBriefRun(ExecutiveBriefRun{
		PolicyID: upd.ID, PolicyName: upd.Name, ScopeType: upd.ScopeType, ScopeID: upd.ScopeID,
		TriggerType: "manual", Lang: "en", IncludePDF: true, PeriodStart: 100, PeriodEnd: 200,
		Recipients: recips, DeliveredCount: 2, ComplianceScore: 88, BlockedThreats: 4, DLPIncidents: 1,
		Status: "sent", ReportJSON: `{"ok":true}`, HTMLBody: "<h1>Brief</h1>", PDFBlob: []byte("%PDF-1.4"),
	})
	if runErr != nil || run.ID <= 0 {
		t.Fatalf("RecordExecutiveBriefRun: %v", runErr)
	}
	gotRun, found, gErr := d.GetExecutiveBriefRun(run.ID)
	if gErr != nil || !found || string(gotRun.PDFBlob) != "%PDF-1.4" {
		t.Fatalf("GetExecutiveBriefRun: found=%v err=%v blob=%q", found, gErr, string(gotRun.PDFBlob))
	}
	deleted, dErr := d.DeleteExecutiveBriefPolicy(upd.ID)
	if dErr != nil || !deleted {
		t.Fatalf("DeleteExecutiveBriefPolicy: deleted=%v err=%v", deleted, dErr)
	}
}

func assertBriefMetricsAndSnapshots(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	now := time.Now().UTC().Unix()
	today := time.Unix(now, 0).UTC().Format("2006-01-02")
	if err := d.UpsertExecutiveQuotaSnapshot(ExecutiveQuotaSnapshot{
		SnapshotDate: today, DomainID: domID, UsedBytes: 2048, QuotaBytes: 10240, MailboxCount: 2, Over80PctCount: 1, CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertExecutiveQuotaSnapshot: %v", err)
	}
	snaps, err := d.ListExecutiveQuotaSnapshots([]int64{domID}, today)
	if err != nil || len(snaps) != 1 || snaps[0].UsedBytes != 2048 {
		t.Fatalf("ListExecutiveQuotaSnapshots: snaps=%+v err=%v", snaps, err)
	}
	seedBriefMetricsRows(t, d, domID, now)
	m, mErr := d.QueryExecutiveBriefMetrics([]int64{domID}, now-3600, now+60)
	if mErr != nil {
		t.Fatalf("QueryExecutiveBriefMetrics: %v", mErr)
	}
	if m.SpamBlocked != 1 || m.DLPBlock != 1 || len(m.TopTargets) == 0 || m.TopTargets[0].Recipient != "alice@brief.test" {
		t.Fatalf("unexpected brief metrics: %+v", m)
	}
}

func seedBriefMetricsRows(t *testing.T, d *SQLDirectory, domID, now int64) {
	t.Helper()
	if _, err := d.db.Exec(
		`INSERT INTO message_traces (trace_id, message_id, direction, source, sender, sender_domain_id, recipient, recipient_domain_id, subject, size_bytes, spam_score, spam_verdict, status, started_at, updated_at)
		 VALUES ('eb-tr-1', '<eb1@test>', 'inbound', 'smtp', 'bad@ext.test', 0, 'alice@brief.test', ?, 'Spam', 123, 12, 'spam', 'rejected', ?, ?)`,
		domID, now-60, now-60,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.Exec(
		`INSERT INTO dlp_incidents (rule_id, rule_name, scope_type, scope_id, domain_id, org_id, direction, action, sender, recipients, subject, matches_json, total_matches, created_at)
		 VALUES (1, 'CreditCard', 'domain', ?, ?, 0, 'outbound', 'block', 'alice@brief.test', 'ext@out.test', 'Card', '[]', 1, ?)`,
		domID, domID, now-30,
	); err != nil {
		t.Fatal(err)
	}
}
