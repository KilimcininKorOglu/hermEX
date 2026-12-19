package directory

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRecurringMailSettingsAndRuleLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()
	if _, err := d.CreateDomain("hermex.test", filepath.Join(root, "dom")); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	const alice = "alice@hermex.test"
	seedUser(t, d, root, alice, "StrongPass!123")

	assertRecurringSettingsRoundTrip(t, d)
	rule := createTestRecurringRule(t, d, alice)
	assertRecurringClaimAdvanceAndExpire(t, d, rule)
	assertRecurringIsolationAndDelete(t, d, rule)
}

func assertRecurringSettingsRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := DefaultRecurringMailSettings()
	bad.MinIntervalMinutes = 0
	if err := ValidateRecurringMailSettings(bad); err == nil {
		t.Fatal("expected min_interval_minutes=0 rejected")
	}
	want := RecurringMailSettings{
		Enabled: true, MaxRulesPerUser: 25, MinIntervalMinutes: 30,
		MaxRecipientsPerRule: 40, AllowExternal: false, DefaultApprovalTimeoutMinutes: 720,
	}
	mustNoErr(t, "SetRecurringMailSettings", d.SetRecurringMailSettings(want))
	got, found, err := d.GetRecurringMailSettings()
	mustNoErr(t, "GetRecurringMailSettings", err)
	if !found || got.MaxRulesPerUser != 25 || got.AllowExternal || got.DefaultApprovalTimeoutMinutes != 720 {
		t.Fatalf("unexpected settings: found=%t got=%+v", found, got)
	}
}

func createTestRecurringRule(t *testing.T, d *SQLDirectory, user string) RecurringMailRule {
	t.Helper()
	now := time.Now().Unix()
	r, err := d.CreateRecurringMailRule(RecurringMailRule{
		UserEmail: user, FromAddr: user, MailboxPath: "/tmp/alice", Name: "Weekly Status",
		To: []string{"bob@hermex.test"}, SubjectTemplate: "Status {week}", BodyTemplate: "Run {run_number}",
		IsHTML: true, SaveSentCopy: true, ScheduleKind: "weekly", CronExpr: "0 9 * * 1", Timezone: "UTC",
		RequireApproval: true, ApprovalLeadMinutes: 60, ApprovalTimeoutMinutes: 120,
		NextRunAt: now + 3600, NextTriggerAt: now - 10,
	})
	mustNoErr(t, "CreateRecurringMailRule", err)
	cnt, err := d.CountRecurringMailRulesForUser(user)
	mustNoErr(t, "CountRecurringMailRulesForUser", err)
	if cnt != 1 {
		t.Fatalf("active rule count = %d, want 1", cnt)
	}
	return r
}

func assertRecurringClaimAdvanceAndExpire(t *testing.T, d *SQLDirectory, rule RecurringMailRule) {
	t.Helper()
	now := time.Now().Unix()
	claimed, found, err := d.ClaimDueRecurringMailRule("worker-1", now, now-60)
	mustNoErr(t, "ClaimDueRecurringMailRule", err)
	if !found || claimed.ID != rule.ID {
		t.Fatalf("expected rule %s claimed, got found=%t id=%s", rule.ID, found, claimed.ID)
	}
	// Second worker must not double-claim the same rule.
	if _, again, err := d.ClaimDueRecurringMailRule("worker-2", now, now-60); err != nil || again {
		t.Fatalf("expected double claim suppressed, got again=%t err=%v", again, err)
	}
	run, err := d.RecordRecurringMailRunAndAdvance(RecurringMailRun{
		RuleID: rule.ID, UserID: rule.UserID, UserEmail: rule.UserEmail, RunNumber: 1,
		ScheduledFor: rule.NextRunAt, Status: RecurringRunAwaiting, DraftUID: 42,
		RenderedSubject: "Status 2026-W51", RenderedBody: "Run 1", ApprovalExpiresAt: now - 1,
	}, RecurringAdvanceUpdate{
		RuleID: rule.ID, OccurrenceCount: 1, NextRunAt: now + 86400, NextTriggerAt: now + 82800,
		LastRunAt: now, LastStatus: RecurringRunAwaiting, Status: RecurringRuleActive,
	})
	mustNoErr(t, "RecordRecurringMailRunAndAdvance", err)
	expired, err := d.ExpireAwaitingRecurringMailRuns(now)
	mustNoErr(t, "ExpireAwaitingRecurringMailRuns", err)
	if len(expired) != 1 || expired[0].ID != run.ID {
		t.Fatalf("expected run %d expired, got %+v", run.ID, expired)
	}
}

func assertRecurringIsolationAndDelete(t *testing.T, d *SQLDirectory, rule RecurringMailRule) {
	t.Helper()
	if _, found, err := d.GetRecurringMailRuleForUser(rule.ID, "other@hermex.test"); err != nil || found {
		t.Fatalf("cross-user rule read leaked: found=%t err=%v", found, err)
	}
	if err := d.DeleteRecurringMailRule(rule.ID, "other@hermex.test"); !errors.Is(err, ErrRecurringRuleNotFound) {
		t.Fatalf("cross-user delete err=%v, want ErrRecurringRuleNotFound", err)
	}
	mustNoErr(t, "DeleteRecurringMailRule", d.DeleteRecurringMailRule(rule.ID, rule.UserEmail))
}
