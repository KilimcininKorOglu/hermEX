package directory

import (
	"database/sql"
	"testing"
	"time"
)

func TestStorageAnalyticsCRUDValidationAndPurge(t *testing.T) {
	d, db := freshDirectory(t)
	cleanAnalyticsTables(t, db)
	assertAnalyticsSettingsAndRates(t, d)
	assertAnalyticsSnapshotAndPurge(t, d, db)
}

func cleanAnalyticsTables(t *testing.T, db *sql.DB) {
	t.Helper()
	execClean := func() {
		if _, err := db.Exec(`DELETE FROM storage_analytics_settings`); err != nil {
			t.Errorf("clean settings: %v", err)
		}
		if _, err := db.Exec(`DELETE FROM chargeback_rate_plans`); err != nil {
			t.Errorf("clean rates: %v", err)
		}
	}
	execClean()
	t.Cleanup(execClean)
}

func assertAnalyticsSettingsAndRates(t *testing.T, d *SQLDirectory) {
	t.Helper()
	badSet := DefaultStorageAnalyticsSettings()
	badSet.SnapshotHourUTC = 29
	if err := d.SetStorageAnalyticsSettings(badSet); err == nil {
		t.Fatal("expected invalid snapshot hour to be rejected")
	}
	mustNoErr(t, "SetStorageAnalyticsSettings", d.SetStorageAnalyticsSettings(StorageAnalyticsSettings{
		Enabled: true, SnapshotHourUTC: 3, InactiveDaysDefault: 60, RetentionDays: 180,
	}))
	gotSet, found, err := d.GetStorageAnalyticsSettings()
	mustNoErr(t, "GetStorageAnalyticsSettings", err)
	wantEq(t, "settings found", found, true)
	wantEq(t, "inactive days", gotSet.InactiveDaysDefault, 60)

	if err := d.UpsertChargebackRatePlan(ChargebackRatePlan{OrgID: 0, Currency: "US"}); err == nil {
		t.Fatal("expected invalid currency code to be rejected")
	}
	if err := d.UpsertChargebackRatePlan(ChargebackRatePlan{OrgID: 0, Currency: "USD", PricePerMailboxCents: -1}); err == nil {
		t.Fatal("expected negative rate to be rejected")
	}
	mustNoErr(t, "UpsertChargebackRatePlan", d.UpsertChargebackRatePlan(ChargebackRatePlan{
		OrgID: 0, Currency: "usd", PricePerMailboxCents: 500, PricePerSharedCents: 200,
		IncludedGiBPerMailbox: 5, PricePerGiBCents: 100, PricePer1KOutboundCent: 50,
	}))
	plan, ok, err := d.GetChargebackRatePlan(0)
	mustNoErr(t, "GetChargebackRatePlan", err)
	wantEq(t, "rate found", ok, true)
	wantEq(t, "currency uppercased", plan.Currency, "USD")
}

func assertAnalyticsSnapshotAndPurge(t *testing.T, d *SQLDirectory, db *sql.DB) {
	t.Helper()
	root := t.TempDir()
	orgID, err := d.CreateOrg("BillingOrg", "")
	mustNoErr(t, "CreateOrg", err)
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "bill-sa.test")
	if homedir == "" || maildir == "" {
		t.Fatal("expected domain paths")
	}
	assigned, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	wantEq(t, "domain assigned", assigned, true)
	uid := mustCreateUser(t, d, root, "alice@bill-sa.test", "StrongPass123!")

	d.touchLastLogin(uid)
	acts, err := d.ListStorageUserActivity()
	mustNoErr(t, "ListStorageUserActivity", err)
	foundAlice := false
	for i := range acts {
		if acts[i].UserID == uid && acts[i].LastLoginAt > 0 {
			foundAlice = true
		}
	}
	wantEq(t, "alice last login recorded", foundAlice, true)

	mustNoErr(t, "UpsertStorageUsageSnapshot", d.UpsertStorageUsageSnapshot(StorageUsageSnapshot{
		SnapshotDate: "2026-12-20", UserID: uid, UserEmail: "alice@bill-sa.test",
		DomainID: domID, OrgID: orgID, AccountKind: "user", UsedBytes: 1024, QuotaBytes: 4096,
		MessageCount: 5, AttachmentBytes: 512, AttachmentCount: 1, CreatedAt: time.Now().Unix(),
	}))
	mustNoErr(t, "ReplaceStorageAttachmentStats", d.ReplaceStorageAttachmentStats("2026-12-20", uid, domID, orgID, []StorageAttachmentStat{
		{FileType: "pdf", MimeType: "application/pdf", TotalBytes: 512, ItemCount: 1},
	}))
	mustNoErr(t, "UpsertChargebackRatePlan org", d.UpsertChargebackRatePlan(ChargebackRatePlan{
		OrgID: orgID, Currency: "EUR", PricePerMailboxCents: 700,
	}))

	snaps, err := d.ListStorageUsageSnapshots("2026-12-01", "2026-12-31", orgID, domID)
	mustNoErr(t, "ListStorageUsageSnapshots", err)
	wantEq(t, "snapshot count", len(snaps), 1)
	atts, err := d.ListStorageAttachmentStats("2026-12-20", orgID, domID)
	mustNoErr(t, "ListStorageAttachmentStats", err)
	wantEq(t, "att stat count", len(atts), 1)

	purged, err := d.PurgeDomain(domID, false)
	mustNoErr(t, "PurgeDomain", err)
	wantEq(t, "domain purged", purged, true)
	var cnt int
	mustNoErr(t, "count domain snapshots", db.QueryRow(`SELECT COUNT(*) FROM storage_usage_snapshots WHERE domain_id = ?`, domID).Scan(&cnt))
	wantEq(t, "domain snapshots purged", cnt, 0)

	deleted, err := d.DeleteOrg(orgID)
	mustNoErr(t, "DeleteOrg", err)
	wantEq(t, "org deleted", deleted, true)
	mustNoErr(t, "count org rates", db.QueryRow(`SELECT COUNT(*) FROM chargeback_rate_plans WHERE org_id = ?`, orgID).Scan(&cnt))
	wantEq(t, "org rate plan purged", cnt, 0)
}
