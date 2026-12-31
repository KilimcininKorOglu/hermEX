package directory

import (
	"os"
	"strings"
	"testing"
)

func TestSettingsEpochMonotonic(t *testing.T) {
	d, _ := freshDirectory(t)
	ep1, err := d.GetSettingsEpoch()
	mustNoErr(t, "get initial epoch", err)
	if ep1.Epoch < 1 {
		t.Fatalf("initial epoch = %d, want >= 1", ep1.Epoch)
	}
	ep2, err := d.BumpSettingsEpoch("policy-update", "postmaster@hermex.test")
	mustNoErr(t, "bump epoch", err)
	if ep2.Epoch <= ep1.Epoch {
		t.Fatalf("epoch did not advance: %d -> %d", ep1.Epoch, ep2.Epoch)
	}
	if ep2.Reason != "policy-update" || ep2.UpdatedBy != "postmaster@hermex.test" {
		t.Fatalf("unexpected epoch metadata: %+v", ep2)
	}
	ep3, err := d.BumpSettingsEpoch("second", "admin")
	mustNoErr(t, "second bump", err)
	if ep3.Epoch != ep2.Epoch+1 {
		t.Fatalf("expected monotonic increment %d, got %d", ep2.Epoch+1, ep3.Epoch)
	}
}

func TestReadReplicaRoutingAndSanitizedStatus(t *testing.T) {
	d, _ := freshDirectory(t)
	defer func() {
		if err := d.CloseReadReplica(); err != nil {
			t.Errorf("close replica: %v", err)
		}
	}()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	mustNoErr(t, "set read replica", d.SetReadReplicaDSN(dsn))

	st := d.ReadReplicaStatus()
	if !st.Enabled || !st.Connected || !st.Configured {
		t.Fatalf("expected connected replica: %+v", st)
	}
	if strings.Contains(st.Target, "hermexstack") || strings.Contains(st.Target, "root:") {
		t.Fatalf("replica target leaked credentials: %q", st.Target)
	}

	assertReplicaQueries(t, d)
	assertReplicaResetAndRejectInvalid(t, d)
}

func assertReplicaResetAndRejectInvalid(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if err := d.SetReadReplicaDSN("bad-dsn-value"); err == nil {
		t.Fatalf("expected error for invalid DSN")
	}
	if !d.ReadReplicaStatus().Enabled {
		t.Fatalf("invalid DSN must keep previous active replica")
	}
	mustNoErr(t, "clear replica", d.SetReadReplicaDSN(""))
	st := d.ReadReplicaStatus()
	if st.Enabled || st.Configured {
		t.Fatalf("expected replica cleared: %+v", st)
	}
}

func assertReplicaQueries(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, _, err := d.ListAuditEvents(AuditFilter{AllScopes: true, Limit: 10}); err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	if _, _, err := d.ListMessageTraces(MessageTraceFilter{AllScopes: true, Limit: 10}); err != nil {
		t.Fatalf("list message traces: %v", err)
	}
	if _, err := d.ListEDiscoveryCases(); err != nil {
		t.Fatalf("list ediscovery cases: %v", err)
	}
	if _, err := d.ListLoginHistory(LoginHistoryFilter{Limit: 10}); err != nil {
		t.Fatalf("list login history: %v", err)
	}
	if got := d.ReadReplicaStatus().Queries; got < 4 {
		t.Fatalf("expected >=4 replica queries, got %d", got)
	}
}
