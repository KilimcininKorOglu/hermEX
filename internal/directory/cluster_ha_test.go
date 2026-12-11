package directory

import (
	"path/filepath"
	"testing"
)

func TestClusterHASettingsValidationAndRoundTrip(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	gotDef, err := d.GetClusterHASettings()
	mustNoErr(t, "default get ha settings", err)
	wantEq(t, "default probe interval", gotDef.ProbeIntervalSeconds, 10)
	wantEq(t, "default failure threshold", gotDef.FailureThreshold, 3)

	badCases := []ClusterHASettings{
		{ProbeIntervalSeconds: 1, ProbeTimeoutMS: 1000, FailureThreshold: 3, RecoveryCooldownSeconds: 30, HalfOpenMaxProbes: 1, RebalanceThresholdPct: 20, RebalanceCooldownSeconds: 60, RebalanceMaxConcurrent: 1},
		{ProbeIntervalSeconds: 10, ProbeTimeoutMS: 50, FailureThreshold: 3, RecoveryCooldownSeconds: 30, HalfOpenMaxProbes: 1, RebalanceThresholdPct: 20, RebalanceCooldownSeconds: 60, RebalanceMaxConcurrent: 1},
		{ProbeIntervalSeconds: 10, ProbeTimeoutMS: 1000, FailureThreshold: 0, RecoveryCooldownSeconds: 30, HalfOpenMaxProbes: 1, RebalanceThresholdPct: 20, RebalanceCooldownSeconds: 60, RebalanceMaxConcurrent: 1},
		{ProbeIntervalSeconds: 10, ProbeTimeoutMS: 1000, FailureThreshold: 3, RecoveryCooldownSeconds: 30, HalfOpenMaxProbes: 1, MaxFailoverLagSeconds: -1, RebalanceThresholdPct: 20, RebalanceCooldownSeconds: 60, RebalanceMaxConcurrent: 1},
		{ProbeIntervalSeconds: 10, ProbeTimeoutMS: 1000, FailureThreshold: 3, RecoveryCooldownSeconds: 30, HalfOpenMaxProbes: 1, RebalanceThresholdPct: 2, RebalanceCooldownSeconds: 60, RebalanceMaxConcurrent: 1},
	}
	for idx, bc := range badCases {
		if sErr := d.SetClusterHASettings(bc); sErr == nil {
			t.Fatalf("case %d: expected validation error, got nil", idx)
		}
	}

	want := ClusterHASettings{
		ProbeIntervalSeconds:     15,
		ProbeTimeoutMS:           3500,
		FailureThreshold:         4,
		RecoveryCooldownSeconds:  45,
		HalfOpenMaxProbes:        3,
		AutoFailoverEnabled:      true,
		MaxFailoverLagSeconds:    90,
		AutoRebalanceEnabled:     true,
		RebalanceThresholdPct:    25,
		RebalanceCooldownSeconds: 1800,
		RebalanceMaxConcurrent:   3,
	}
	mustNoErr(t, "save ha settings", d.SetClusterHASettings(want))
	mustNoErr(t, "stamp last rebalance", d.RecordLastRebalanceAt(1700001234))

	got, err := d.GetClusterHASettings()
	mustNoErr(t, "get saved ha settings", err)
	wantEq(t, "probe interval", got.ProbeIntervalSeconds, 15)
	wantEq(t, "auto failover", got.AutoFailoverEnabled, true)
	wantEq(t, "auto rebalance", got.AutoRebalanceEnabled, true)
	wantEq(t, "last rebalance", got.LastRebalanceAt, int64(1700001234))
}

func TestClusterNodeHealthAndAssignments(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()

	mustNoErr(t, "upsert health", d.UpsertClusterNodeHealth(ClusterNodeHealth{
		NodeID: 1, State: "open", ConsecutiveFailures: 5, LastProbeAt: 100, LastLatencyMS: 2500, OpenedUntil: 130, LastError: "dial refused", ReportedBy: 0,
	}))
	if err := d.UpsertClusterNodeHealth(ClusterNodeHealth{NodeID: 256, State: "healthy"}); err == nil {
		t.Fatal("expected error for node_id 256")
	}
	list, err := d.ListClusterNodeHealth()
	mustNoErr(t, "list health", err)
	wantEq(t, "health count", len(list), 1)
	wantEq(t, "health state", list[0].State, "open")
	wantEq(t, "failures", list[0].ConsecutiveFailures, 5)

	seedDomain(t, d, root, "ha.test")
	seedUser(t, d, root, "zeta@ha.test", "StrongPass!123")
	seedUser(t, d, root, "alpha@ha.test", "StrongPass!123")
	if _, err := d.CreateContact("ext@ha.test", "Ext", "ha.test"); err != nil {
		t.Fatalf("create contact: %v", err)
	}
	assigns, err := d.ListNodeMailboxAssignments()
	mustNoErr(t, "list assignments", err)
	wantEq(t, "assignment count (excludes contacts without maildir)", len(assigns), 2)
	wantEq(t, "sorted first", assigns[0].Username, "alpha@ha.test")
	wantEq(t, "sorted second", assigns[1].Username, filepath.Base("zeta@ha.test"))
}
