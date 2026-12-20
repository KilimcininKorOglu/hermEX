package directory

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDNSSyncSettingsAndPolicyValidation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM dns_sync_settings WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.SetDNSSyncSettings(DefaultDNSSyncSettings()); err != nil {
			t.Logf("reset dns_sync_settings: %v", err)
		}
	})
	st, found, err := d.GetDNSSyncSettings()
	if err != nil {
		t.Fatal(err)
	}
	if found || st.CheckIntervalMinutes != DefaultDNSSyncCheckIntervalMinutes || st.DefaultTTLSeconds != DefaultDNSSyncTTLSeconds {
		t.Fatalf("unexpected default dns sync settings: found=%v st=%+v", found, st)
	}
	if err := d.SetDNSSyncSettings(DNSSyncSettings{CheckIntervalMinutes: 1}); err == nil {
		t.Fatal("expected rejection for check_interval_minutes < 5")
	}
	assertDNSSyncSettingsSaveRoundTrip(t, d)
}

func assertDNSSyncSettingsSaveRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if err := d.SetDNSSyncSettings(DNSSyncSettings{DefaultTTLSeconds: 5}); err == nil {
		t.Fatal("expected rejection for default_ttl_seconds < 30")
	}
	if err := d.SetDNSSyncSettings(DNSSyncSettings{RunRetentionDays: 9999}); err == nil {
		t.Fatal("expected rejection for run_retention_days > 3650")
	}
	if err := d.SetDNSSyncSettings(DNSSyncSettings{Enabled: true, CheckIntervalMinutes: 30, DefaultTTLSeconds: 600, RunRetentionDays: 14}); err != nil {
		t.Fatalf("valid settings failed: %v", err)
	}
	updated, _, gErr := d.GetDNSSyncSettings()
	if gErr != nil || !updated.Enabled || updated.CheckIntervalMinutes != 30 || updated.DefaultTTLSeconds != 600 || updated.RunRetentionDays != 14 {
		t.Fatalf("unexpected updated settings: err=%v st=%+v", gErr, updated)
	}
}

func TestDNSSyncPolicyHostileInputsAndProviderDetach(t *testing.T) {
	d := NewSQL(openTestDB(t))
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	domName := fmt.Sprintf("dnssync-%d.example", time.Now().UnixNano())
	domID, err := d.CreateDomain(domName, "/tmp/dnssync-dom")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, delErr := d.PurgeDomain(domID, false); delErr != nil {
			t.Logf("cleanup domain: %v", delErr)
		}
	})
	assertHostileDNSSyncPolicies(t, d, domID)
	assertDNSSyncProviderLifecycle(t, d, domID, domName)
}

func assertHostileDNSSyncPolicies(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	assertHostileDNSSyncFields(t, d, domID)
	assertAcmeDNSProviderRejected(t, d, domID)
}

func assertHostileDNSSyncFields(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	if ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{DomainID: domID, Mode: "yolo"}); err == nil || ok {
		t.Fatalf("expected error for invalid mode, got ok=%v err=%v", ok, err)
	}
	if ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{DomainID: domID, Mode: DNSSyncModeDetectOnly, RecordGroups: []string{"mx", "bogus"}}); err == nil || ok {
		t.Fatalf("expected error for invalid record group, got ok=%v err=%v", ok, err)
	}
	if ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{DomainID: domID, Mode: DNSSyncModeDetectOnly, ZoneName: "bad zone!"}); err == nil || ok {
		t.Fatalf("expected error for invalid zone_name, got ok=%v err=%v", ok, err)
	}
	missingProv := int64(99999999)
	if ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{DomainID: domID, Mode: DNSSyncModeDetectOnly, ProviderID: &missingProv}); err == nil || ok {
		t.Fatalf("expected error for missing provider id, got ok=%v err=%v", ok, err)
	}
}

func assertAcmeDNSProviderRejected(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	acmeID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name:        fmt.Sprintf("acme-only-%d", time.Now().UnixNano()),
		Provider:    ACMEDNSProviderAcmeDNS,
		Enabled:     true,
		Config:      map[string]string{"server_url": "https://auth.example.com"},
		Credentials: map[string]string{"username": "u", "password": "p", "subdomain": "sub"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, dErr := d.DeleteACMEDNSProvider(acmeID); dErr != nil {
			t.Logf("cleanup acmedns: %v", dErr)
		}
	})
	if ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{DomainID: domID, Mode: DNSSyncModeDetectOnly, ProviderID: &acmeID}); err == nil || ok || !strings.Contains(err.Error(), "acmedns") {
		t.Fatalf("expected acmedns rejection, got ok=%v err=%v", ok, err)
	}
}

func assertDNSSyncProviderLifecycle(t *testing.T, d *SQLDirectory, domID int64, domName string) {
	t.Helper()
	provID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name:     fmt.Sprintf("wh-sync-%d", time.Now().UnixNano()),
		Provider: ACMEDNSProviderWebhook,
		Enabled:  true,
		Config:   map[string]string{"endpoint": "https://dns-hook.example.com/api"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := d.SetDomainDNSSyncPolicy(DomainDNSSyncPolicy{
		DomainID:             domID,
		Mode:                 DNSSyncModeAutoRepair,
		ProviderID:           &provID,
		ZoneName:             domName,
		RecordGroups:         []string{DNSSyncGroupMX, DNSSyncGroupSPF, DNSSyncGroupDKIM},
		TTLSeconds:           600,
		CheckIntervalMinutes: 15,
	})
	if err != nil || !ok {
		t.Fatalf("set policy failed: ok=%v err=%v", ok, err)
	}
	assertPolicyRunsStatsAndDetach(t, d, domID, provID, domName)
}

func assertPolicyRunsStatsAndDetach(t *testing.T, d *SQLDirectory, domID, provID int64, domName string) {
	t.Helper()
	now := time.Now().UnixMilli()
	if err := d.UpdateDomainDNSSyncState(domID, DNSSyncStatusDrift, 3, "mx drifted", now, 0); err != nil {
		t.Fatal(err)
	}
	oldID, err := d.InsertDNSSyncRun(DNSSyncRun{
		DomainID: domID, DomainName: domName, ProviderID: provID, TriggerKind: DNSSyncTriggerScheduled,
		Mode: DNSSyncModeDetectOnly, DryRun: true, Status: DNSSyncStatusFailed, ErrorCount: 1,
		DetailsJSON: `[{"action":"error"}]`, ErrorMessage: "boom", StartedAt: now - 10_000, FinishedAt: now - 9_000,
	})
	if err != nil || oldID <= 0 {
		t.Fatalf("insert run failed: id=%d err=%v", oldID, err)
	}
	assertStatsAndPrune(t, d, now)
	assertProviderDetach(t, d, domID, provID)
}

func assertStatsAndPrune(t *testing.T, d *SQLDirectory, now int64) {
	t.Helper()
	stats, err := d.GetDNSSyncStats()
	if err != nil || stats.EnabledDomains < 1 || stats.DriftDomains < 1 || stats.DriftRecords < 3 {
		t.Fatalf("unexpected stats: %+v err=%v", stats, err)
	}
	fails, err := d.CountFailedDNSSyncRunsSince(now - 20_000)
	if err != nil || fails < 1 {
		t.Fatalf("expected >=1 failed run, got %d err=%v", fails, err)
	}
	pruned, err := d.PruneDNSSyncRuns(now)
	if err != nil || pruned < 1 {
		t.Fatalf("expected prune >= 1, got %d err=%v", pruned, err)
	}
}

func assertProviderDetach(t *testing.T, d *SQLDirectory, domID, provID int64) {
	t.Helper()
	deleted, err := d.DeleteACMEDNSProvider(provID)
	if err != nil || !deleted {
		t.Fatalf("delete provider failed: deleted=%v err=%v", deleted, err)
	}
	pol, found, err := d.GetDomainDNSSyncPolicy(domID)
	if err != nil || !found || pol.ProviderID != nil {
		t.Fatalf("expected provider detached after delete, got found=%v pol=%+v err=%v", found, pol, err)
	}
}
