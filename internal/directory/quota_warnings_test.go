package directory

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestQuotaWarningThresholdsAndValidation(t *testing.T) {
	got, err := NormalizeQuotaWarnThresholds(nil, 0)
	mustNoErr(t, "defaults", err)
	if !slices.Equal(got, []int{80, 90, 95}) {
		t.Fatalf("defaults = %v, want [80 90 95]", got)
	}

	got, err = NormalizeQuotaWarnThresholds([]int{95, 80, 90, 80}, 0)
	mustNoErr(t, "dedup sort", err)
	if !slices.Equal(got, []int{80, 90, 95}) {
		t.Fatalf("dedup sort = %v, want [80 90 95]", got)
	}

	got, err = NormalizeQuotaWarnThresholds(nil, 82)
	mustNoErr(t, "legacy single", err)
	if !slices.Equal(got, []int{82}) {
		t.Fatalf("legacy single = %v, want [82]", got)
	}

	if _, err = NormalizeQuotaWarnThresholds([]int{40, 80}, 0); err == nil {
		t.Fatal("expected threshold < 50 error")
	}
	if _, err = NormalizeQuotaWarnThresholds([]int{50, 60, 70, 80, 90, 95}, 0); err == nil {
		t.Fatal("expected >5 thresholds error")
	}
	if _, err = ParseQuotaWarnThresholds("80,abc,95"); err == nil {
		t.Fatal("expected invalid csv threshold error")
	}
	badSet := DefaultSystemEmailSettings()
	badSet.QuotaWarnAdminEmail = "bad\r\n@evil.test"
	if err = ValidateSystemEmailSettings(badSet); err == nil {
		t.Fatal("expected CRLF admin email error")
	}
	badSet.QuotaWarnAdminEmail = "not-an-email"
	if err = ValidateSystemEmailSettings(badSet); err == nil {
		t.Fatal("expected malformed admin email error")
	}
}

func TestQuotaWarningPolicyResolutionStatesAndCascade(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM system_email_settings`); err != nil {
		t.Fatalf("clean system_email_settings: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM quota_warning_policies`); err != nil {
		t.Fatalf("clean quota_warning_policies: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM quota_warning_state`); err != nil {
		t.Fatalf("clean quota_warning_state: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM quota_warning_state`); err != nil {
			t.Logf("cleanup quota_warning_state: %v", err)
		}
		if _, err := db.Exec(`DELETE FROM quota_warning_policies`); err != nil {
			t.Logf("cleanup quota_warning_policies: %v", err)
		}
		if _, err := db.Exec(`DELETE FROM system_email_settings`); err != nil {
			t.Logf("cleanup system_email_settings: %v", err)
		}
	})

	sysSet := DefaultSystemEmailSettings()
	sysSet.QuotaWarnThresholds = []int{75, 85, 95}
	sysSet.QuotaWarnNotifyAdmin = true
	sysSet.QuotaWarnAdminThresholdPct = 95
	sysSet.QuotaWarnAdminEmail = "ops@global.test"
	mustNoErr(t, "SetSystemEmailSettings", d.SetSystemEmailSettings(sysSet))

	effGlobal, err := d.ResolveQuotaWarningPolicy("unknown.test")
	mustNoErr(t, "Resolve global", err)
	wantEq(t, "global scope", effGlobal.ScopeType, BrandingScopeGlobal)
	wantEq(t, "global notify admin", effGlobal.NotifyAdmin, true)
	if !slices.Equal(effGlobal.Thresholds, []int{75, 85, 95}) {
		t.Fatalf("global thresholds = %v, want [75 85 95]", effGlobal.Thresholds)
	}

	root := t.TempDir()
	orgID, err := d.CreateOrg("QuotaOrg", "")
	mustNoErr(t, "CreateOrg", err)
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "quota-pol.test")
	if homedir == "" || maildir == "" {
		t.Fatal("expected domain paths")
	}
	_, err = d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	_, err = d.CreateDomainAlias("quota-alias.test", domID, true, false, false, false)
	mustNoErr(t, "CreateDomainAlias", err)

	verifyQuotaPolicyScopeCascade(t, d, root, orgID, domID)
}

func verifyQuotaPolicyScopeCascade(t *testing.T, d *SQLDirectory, root string, orgID, domID int64) {
	t.Helper()
	if _, err := d.UpsertQuotaWarningPolicy(QuotaWarningPolicy{ScopeType: BrandingScopeGlobal, ScopeID: 0, Thresholds: []int{80}}); !errors.Is(err, ErrInvalidQuotaWarningPolicy) {
		t.Fatalf("global policy override err = %v, want ErrInvalidQuotaWarningPolicy", err)
	}

	_, err := d.UpsertQuotaWarningPolicy(QuotaWarningPolicy{
		ScopeType: BrandingScopeOrg, ScopeID: orgID, Enabled: true,
		Thresholds: []int{70, 85, 92}, CooldownHours: 12,
		NotifyAdmin: true, AdminThresholdPct: 92, AdminEmail: "org-admin@quota-pol.test", UpdatedBy: "sys",
	})
	mustNoErr(t, "Upsert org policy", err)
	effOrg, err := d.ResolveQuotaWarningPolicy("quota-alias.test")
	mustNoErr(t, "Resolve org via alias", err)
	wantEq(t, "org scope resolved", effOrg.ScopeType, BrandingScopeOrg)
	wantEq(t, "org admin threshold", effOrg.AdminThresholdPct, 92)

	_, err = d.UpsertQuotaWarningPolicy(QuotaWarningPolicy{
		ScopeType: BrandingScopeDomain, ScopeID: domID, Enabled: true,
		Thresholds: []int{80, 90, 95}, CooldownHours: 6,
		NotifyAdmin: false, AdminThresholdPct: 95, UpdatedBy: "sys",
	})
	mustNoErr(t, "Upsert domain policy", err)
	effDom, err := d.ResolveQuotaWarningPolicy("quota-alias.test")
	mustNoErr(t, "Resolve domain via alias", err)
	wantEq(t, "domain scope resolved", effDom.ScopeType, BrandingScopeDomain)
	wantEq(t, "domain cooldown", effDom.CooldownHours, 6)

	now := time.Unix(1750001000, 0)
	mustNoErr(t, "Record tier 80", d.RecordQuotaWarningTierSent("alice@quota-pol.test", "quota-pol.test", 820, 1000, 82, 80, false, now))
	mustNoErr(t, "Record tier 95 admin", d.RecordQuotaWarningTierSent("alice@quota-pol.test", "quota-pol.test", 960, 1000, 96, 95, true, now.Add(time.Minute)))
	qs, found, err := d.GetQuotaWarningState("alice@quota-pol.test")
	mustNoErr(t, "GetQuotaWarningState", err)
	wantEq(t, "state found", found, true)
	wantEq(t, "last threshold", qs.LastThresholdPct, 95)
	wantEq(t, "last admin threshold", qs.LastAdminThresholdPct, 95)
	wantEq(t, "warn count", qs.WarnCount, 2)

	states, err := d.ListQuotaWarningStates("quota-pol.test", 90, 50)
	mustNoErr(t, "ListQuotaWarningStates", err)
	wantEq(t, "filtered states len", len(states), 1)

	stats, err := d.GetQuotaWarningStats()
	mustNoErr(t, "GetQuotaWarningStats", err)
	wantEq(t, "warned count", stats.WarnedCount, 1)
	wantEq(t, "critical count", stats.CriticalCount, 1)

	mustCreateUser(t, d, root, "alice@quota-pol.test", "StrongPass123!")
	purged, err := d.PurgeDomain(domID, false)
	mustNoErr(t, "PurgeDomain", err)
	wantEq(t, "purged", purged, true)
	_, ok, err := d.GetQuotaWarningPolicy(BrandingScopeDomain, domID)
	mustNoErr(t, "domain policy gone", err)
	wantEq(t, "domain policy deleted", ok, false)

	deleted, err := d.DeleteOrg(orgID)
	mustNoErr(t, "DeleteOrg", err)
	wantEq(t, "org deleted", deleted, true)
	_, ok, err = d.GetQuotaWarningPolicy(BrandingScopeOrg, orgID)
	mustNoErr(t, "org policy gone", err)
	wantEq(t, "org policy deleted", ok, false)
}
