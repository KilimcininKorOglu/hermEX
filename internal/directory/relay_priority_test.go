package directory

import "testing"

func TestRelaySettingsPriorityLanesAndDomainDefault(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil test db")
	}
	root := t.TempDir()
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "prio.test")
	if homedir == "" || maildir == "" {
		t.Fatalf("empty seeded domain paths: %q %q", homedir, maildir)
	}

	mustNoErr(t, "save relay settings", d.SetRelaySettings(RelaySettings{
		BackoffSeconds:     240,
		MaxAttempts:        8,
		DSNDelaySeconds:    3600,
		LaneHighWeight:     70,
		LaneNormalWeight:   20,
		LaneBulkWeight:     10,
		HighBackoffSeconds: 45,
		BulkBackoffSeconds: 1200,
	}))
	got, found, err := d.GetRelaySettings()
	mustNoErr(t, "get relay settings", err)
	wantEq(t, "settings found", found, true)
	wantEq(t, "high weight", got.LaneHighWeight, 70)
	wantEq(t, "normal weight", got.LaneNormalWeight, 20)
	wantEq(t, "bulk weight", got.LaneBulkWeight, 10)
	wantEq(t, "high backoff", got.HighBackoffSeconds, 45)
	wantEq(t, "bulk backoff", got.BulkBackoffSeconds, 1200)

	if err := d.SetRelaySettings(RelaySettings{
		BackoffSeconds: 60, MaxAttempts: 5, LaneHighWeight: -1,
	}); err == nil {
		t.Fatal("expected error for negative lane weight")
	}

	prio := 6
	ok, err := d.UpdateDomain(domID, DomainUpdate{DefaultRelayPriority: &prio})
	mustNoErr(t, "update domain default priority", err)
	wantEq(t, "domain updated", ok, true)
	dd, dfound, err := d.GetDomain(domID)
	mustNoErr(t, "get domain", err)
	wantEq(t, "domain found", dfound, true)
	if dd.DefaultRelayPriority == nil || *dd.DefaultRelayPriority != 6 {
		t.Fatalf("unexpected default_relay_priority: %v", dd.DefaultRelayPriority)
	}
	dp, dpFound, err := d.DomainDefaultRelayPriority("prio.test")
	mustNoErr(t, "lookup default priority", err)
	wantEq(t, "default priority found", dpFound, true)
	wantEq(t, "default priority value", dp, 6)

	badPrio := 10
	if _, berr := d.UpdateDomain(domID, DomainUpdate{DefaultRelayPriority: &badPrio}); berr == nil {
		t.Fatal("expected error for out-of-range domain default_relay_priority")
	}
}

func TestTransportRuleSetMTPriorityValidation(t *testing.T) {
	pOK := 5
	err := ValidateTransportRule(TransportRule{
		Name: "Urgent OTP", ScopeType: RuleScopeGlobal, Priority: 10, Enabled: true, Direction: RuleDirOutbound,
		Actions: TransportRuleActions{SetMTPriority: &pOK},
	})
	mustNoErr(t, "valid set_mt_priority rule", err)

	pBad := 12
	if berr := ValidateTransportRule(TransportRule{
		Name: "Invalid Prio", ScopeType: RuleScopeGlobal, Priority: 10, Enabled: true, Direction: RuleDirOutbound,
		Actions: TransportRuleActions{SetMTPriority: &pBad},
	}); berr == nil {
		t.Fatal("expected error for out-of-range set_mt_priority")
	}
}
