package directory

import (
	"testing"
	"time"
)

func TestDNSBLSettingsValidationAndDefaults(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	def, err := d.GetDNSBLMonitorSettings()
	mustNoErr(t, "get default dnsbl settings", err)
	wantEq(t, "default enabled", def.Enabled, true)
	wantEq(t, "default interval", def.IntervalMinutes, 30)
	wantEq(t, "default verify rfc5782", def.VerifyRFC5782, true)
	wantEq(t, "default prevent last ip", def.PreventPauseLastIP, true)
	wantEq(t, "default auto resume off", def.AutoResumeOnDelist, false)

	assertDNSBLSettingsRejected(t, d, DNSBLMonitorSettings{IntervalMinutes: 2, DNSTimeoutSec: 5, AutoPauseMinHits: 1, HistoryRetentionDays: 30})
	assertDNSBLSettingsRejected(t, d, DNSBLMonitorSettings{IntervalMinutes: 30, DNSTimeoutSec: 5, AutoPauseMinHits: 1, HistoryRetentionDays: 30, ExtraIPs: []string{"not-an-ip"}})
	assertDNSBLSettingsRejected(t, d, DNSBLMonitorSettings{IntervalMinutes: 30, DNSTimeoutSec: 99, AutoPauseMinHits: 1, HistoryRetentionDays: 30})

	custom := DefaultDNSBLMonitorSettings()
	custom.IntervalMinutes = 15
	custom.ExtraIPs = []string{"203.0.113.10", "2001:db8::10"}
	custom.AutoResumeOnDelist = true
	custom.AlertTargetIDs = []int64{3, 7}
	mustNoErr(t, "save dnsbl settings", d.SetDNSBLMonitorSettings(custom))
	mustNoErr(t, "update last sweep", d.UpdateDNSBLMonitorLastSweep(1700000000))

	got, err := d.GetDNSBLMonitorSettings()
	mustNoErr(t, "reload dnsbl settings", err)
	wantEq(t, "interval updated", got.IntervalMinutes, 15)
	wantEq(t, "extra ip count", len(got.ExtraIPs), 2)
	wantEq(t, "auto resume updated", got.AutoResumeOnDelist, true)
	wantEq(t, "last sweep updated", got.LastSweepAt, int64(1700000000))
}

func assertDNSBLSettingsRejected(t *testing.T, d *SQLDirectory, cfg DNSBLMonitorSettings) {
	t.Helper()
	if err := d.SetDNSBLMonitorSettings(cfg); err == nil {
		t.Fatalf("expected invalid dnsbl settings %+v to fail validation", cfg)
	}
}

func TestDNSBLProviderCRUDAndHostileInputs(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	assertInvalidDNSBLProvider(t, d, DNSBLProvider{Zone: "not a zone!", Name: "Bad"})
	assertInvalidDNSBLProvider(t, d, DNSBLProvider{Zone: "bl.example.test", Name: "BadURL", InfoURL: "javascript:alert(1)"})
	assertInvalidDNSBLProvider(t, d, DNSBLProvider{Zone: "bl.example.test", Name: "BadCode", ExpectedCodes: []string{"192.0.2.1"}})

	id, err := d.CreateDNSBLProvider(DNSBLProvider{
		Zone:          "RBL.Example.Test.",
		Name:          "Example RBL",
		InfoURL:       "https://rbl.example.test/lookup",
		Enabled:       true,
		Weight:        80,
		IPv6Supported: true,
		ExpectedCodes: []string{"127.0.0.2", "127.0.0.4"},
	})
	mustNoErr(t, "create provider", err)
	if id <= 0 {
		t.Fatalf("expected positive provider id, got %d", id)
	}
	got, found, err := d.GetDNSBLProvider(id)
	mustNoErr(t, "get provider", err)
	wantEq(t, "provider found", found, true)
	wantEq(t, "zone normalized", got.Zone, "rbl.example.test")
	wantEq(t, "expected codes count", len(got.ExpectedCodes), 2)

	got.Enabled = false
	got.Name = "Example RBL Disabled"
	updated, err := d.UpdateDNSBLProvider(got)
	mustNoErr(t, "update provider", err)
	wantEq(t, "provider updated", updated, true)
	mustNoErr(t, "update provider health", d.UpdateDNSBLProviderHealth(id, DNSBLHealthUnhealthy, "wildcard 127.0.0.1 listed", 1700000100))

	list, err := d.ListDNSBLProviders()
	mustNoErr(t, "list providers", err)
	wantEq(t, "list count", len(list), 1)
	wantEq(t, "health saved", list[0].LastHealth, DNSBLHealthUnhealthy)

	deleted, err := d.DeleteDNSBLProvider(id)
	mustNoErr(t, "delete provider", err)
	wantEq(t, "provider deleted", deleted, true)
}

func assertInvalidDNSBLProvider(t *testing.T, d *SQLDirectory, p DNSBLProvider) {
	t.Helper()
	if _, err := d.CreateDNSBLProvider(p); err == nil {
		t.Fatalf("expected invalid provider %+v to fail", p)
	}
}

func TestDNSBLStatusStatsAndRunPruning(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	now := time.Now().UTC().Unix()
	mustNoErr(t, "upsert listed status", d.UpsertDNSBLIPStatus(DNSBLIPStatus{
		IP:            "198.51.100.10",
		Sources:       []string{"egress:default"},
		EgressIPIDs:   []int64{11},
		Status:        DNSBLIPStatusListed,
		HitCount:      1,
		ListedZones:   []DNSBLZoneHit{{Zone: "zen.spamhaus.org", Name: "Spamhaus ZEN", Codes: []string{"127.0.0.2"}, Weight: 100}},
		AutoPaused:    true,
		LastListedAt:  now,
		LastCheckedAt: now,
	}))
	st, found, err := d.GetDNSBLIPStatus("198.51.100.10")
	mustNoErr(t, "get ip status", err)
	wantEq(t, "status found", found, true)
	wantEq(t, "status listed", st.Status, DNSBLIPStatusListed)
	wantEq(t, "auto paused", st.AutoPaused, true)

	_, err = d.CreateDNSBLProvider(DNSBLProvider{Zone: "bad.example.test", Name: "Bad", Enabled: true, Weight: 10})
	mustNoErr(t, "create bad provider", err)
	list, err := d.ListDNSBLProviders()
	mustNoErr(t, "list providers", err)
	mustNoErr(t, "mark unhealthy", d.UpdateDNSBLProviderHealth(list[0].ID, DNSBLHealthUnhealthy, "dead", now))

	stats, err := d.GetDNSBLMonitorStats()
	mustNoErr(t, "get stats", err)
	wantEq(t, "listed count", stats.ListedIPs, 1)
	wantEq(t, "paused count", stats.AutoPausedIPs, 1)
	wantEq(t, "unhealthy count", stats.UnhealthyProviders, 1)

	oldRunID, err := d.InsertDNSBLCheckRun(DNSBLCheckRun{
		TriggerType: "scheduled", Status: DNSBLRunStatusClean, StartedAt: now - 3600, FinishedAt: now - 3590, ResultsJSON: "[]",
	})
	mustNoErr(t, "insert old run", err)
	newRunID, err := d.InsertDNSBLCheckRun(DNSBLCheckRun{
		TriggerType: "manual", Actor: "postmaster@hermesdns.com", Status: DNSBLRunStatusPaused,
		IPsChecked: 1, IPsListed: 1, IPsAutoPaused: 1, StartedAt: now, FinishedAt: now + 5, ResultsJSON: `[{"ip":"198.51.100.10"}]`,
	})
	mustNoErr(t, "insert new run", err)
	pruned, err := d.PruneDNSBLCheckRuns(now - 60)
	mustNoErr(t, "prune runs", err)
	wantEq(t, "pruned count", pruned, int64(1))
	runs, err := d.ListDNSBLCheckRuns(10)
	mustNoErr(t, "list runs", err)
	wantEq(t, "remaining runs", len(runs), 1)
	wantEq(t, "remaining run id", runs[0].ID, newRunID)
	_, oldFound, err := d.GetDNSBLCheckRun(oldRunID)
	mustNoErr(t, "get pruned run", err)
	wantEq(t, "old run removed", oldFound, false)
}
