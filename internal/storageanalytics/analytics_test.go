package storageanalytics

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubAnalyticsDir struct {
	orgs  []directory.OrgInfo
	doms  []directory.DomainInfo
	snaps []directory.StorageUsageSnapshot
	atts  []directory.StorageAttachmentStat
	vols  []directory.DomainMailVolume
	plans []directory.ChargebackRatePlan
	set   directory.StorageAnalyticsSettings
}

func (s *stubAnalyticsDir) ListOrgs() ([]directory.OrgInfo, error)       { return s.orgs, nil }
func (s *stubAnalyticsDir) ListDomains() ([]directory.DomainInfo, error) { return s.doms, nil }
func (s *stubAnalyticsDir) GetStorageAnalyticsSettings() (directory.StorageAnalyticsSettings, bool, error) {
	return s.set, true, nil
}
func (s *stubAnalyticsDir) ListStorageUserActivity() ([]directory.StorageUserActivity, error) {
	return nil, nil
}
func (s *stubAnalyticsDir) UpsertStorageUsageSnapshot(directory.StorageUsageSnapshot) error {
	return nil
}
func (s *stubAnalyticsDir) ReplaceStorageAttachmentStats(string, int64, int64, int64, []directory.StorageAttachmentStat) error {
	return nil
}
func (s *stubAnalyticsDir) ListStorageUsageSnapshots(string, string, int64, int64) ([]directory.StorageUsageSnapshot, error) {
	return s.snaps, nil
}
func (s *stubAnalyticsDir) ListStorageAttachmentStats(string, int64, int64) ([]directory.StorageAttachmentStat, error) {
	return s.atts, nil
}
func (s *stubAnalyticsDir) PruneStorageAnalytics(string) (int64, error) { return 0, nil }
func (s *stubAnalyticsDir) ListDomainMailVolume(int64, int64) ([]directory.DomainMailVolume, error) {
	return s.vols, nil
}
func (s *stubAnalyticsDir) ListChargebackRatePlans() ([]directory.ChargebackRatePlan, error) {
	return s.plans, nil
}

func newTestAnalyticsDir(now time.Time, gib int64) *stubAnalyticsDir {
	return &stubAnalyticsDir{
		orgs: []directory.OrgInfo{{ID: 1, Name: "=SUM(A1:A2)"}, {ID: 2, Name: "Beta"}},
		doms: []directory.DomainInfo{{ID: 10, Name: "a.test", OrgID: 1}, {ID: 20, Name: "b.test", OrgID: 2}},
		set:  directory.DefaultStorageAnalyticsSettings(),
		snaps: []directory.StorageUsageSnapshot{
			{SnapshotDate: "2026-12-10", UserID: 1, UserEmail: "u1@a.test", DomainID: 10, OrgID: 1, AccountKind: "user", UsedBytes: 2 * gib, QuotaBytes: 10 * gib},
			{SnapshotDate: "2026-12-20", UserID: 1, UserEmail: "u1@a.test", DomainID: 10, OrgID: 1, AccountKind: "user", UsedBytes: 7 * gib, QuotaBytes: 10 * gib, LastLoginAt: now.Add(-120 * 24 * time.Hour).Unix()},
			{SnapshotDate: "2026-12-20", UserID: 2, UserEmail: "shared@a.test", DomainID: 10, OrgID: 1, AccountKind: "shared", UsedBytes: 1 * gib, QuotaBytes: 10 * gib, LastLoginAt: now.Unix()},
		},
		atts: []directory.StorageAttachmentStat{
			{SnapshotDate: "2026-12-20", UserID: 1, DomainID: 10, OrgID: 1, FileType: "pdf", MimeType: "application/pdf", TotalBytes: 4096, ItemCount: 2},
			{SnapshotDate: "2026-12-20", UserID: 1, DomainID: 10, OrgID: 1, FileType: "zip", MimeType: "application/zip", TotalBytes: 1024, ItemCount: 1},
		},
		vols: []directory.DomainMailVolume{
			{DomainID: 10, OrgID: 1, SentCount: 2000, SentBytes: 50000, ReceivedCount: 500, ReceivedBytes: 10000},
		},
		plans: []directory.ChargebackRatePlan{
			{OrgID: 0, Currency: "USD", PricePerMailboxCents: 500, PricePerSharedCents: 200, IncludedGiBPerMailbox: 2, PricePerGiBCents: 100, PricePer1KOutboundCent: 50},
		},
	}
}

func TestChargebackMathCSVNeutralizationAndGrowth(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	gib := int64(1024 * 1024 * 1024)
	dir := newTestAnalyticsDir(now, gib)
	assertOverviewMetrics(t, dir, now, gib)
	assertChargebackAndCSV(t, dir, now)
}

func assertOverviewMetrics(t *testing.T, dir *stubAnalyticsDir, now time.Time, gib int64) {
	t.Helper()
	ov, err := BuildOverview(dir, nil, OverviewOptions{Days: 30, InactiveDays: 90, AccountKind: "user"}, now)
	if err != nil {
		t.Fatalf("BuildOverview: %v", err)
	}
	if ov.Growth.DeltaBytes != 6*gib || len(ov.InactiveMailboxes) != 1 || ov.InactiveMailboxes[0].UserEmail != "u1@a.test" {
		t.Fatalf("unexpected overview: growth=%+v inactive=%+v", ov.Growth, ov.InactiveMailboxes)
	}
	if len(ov.TopAttachments) != 2 || ov.TopAttachments[0].FileType != "pdf" {
		t.Fatalf("unexpected top attachments: %+v", ov.TopAttachments)
	}
}

func assertChargebackAndCSV(t *testing.T, dir *stubAnalyticsDir, now time.Time) {
	t.Helper()
	rep, err := BuildChargebackReport(dir, 0, 30, now)
	if err != nil {
		t.Fatalf("BuildChargebackReport: %v", err)
	}
	if len(rep.Rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rep.Rows))
	}
	r := rep.Rows[0]
	// 1 user (500) + 1 shared (200) = 700; included 2*2=4 GiB, used 8 GiB -> 4 GiB overage (400); 2000 outbound -> 100; total = 1200 cents.
	if r.TotalChargeCents != 1200 || r.OverageGiB != 4 {
		t.Fatalf("unexpected chargeback math: %+v", r)
	}
	csvBytes, err := RenderChargebackCSV(rep)
	if err != nil {
		t.Fatalf("RenderChargebackCSV: %v", err)
	}
	if !strings.Contains(string(csvBytes), "'=SUM(A1:A2)") {
		t.Fatalf("CSV formula injection not neutralized: %s", string(csvBytes))
	}
}
