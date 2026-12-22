package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestTransactionalCLIFlagParsing(t *testing.T) {
	assertCreateTxFlags(t)
	assertUpdateTxFlags(t)
}

func assertCreateTxFlags(t *testing.T) {
	t.Helper()
	var in directory.TransactionalKeyCreateInput
	expDays := 0
	flags := []string{
		"--name=CI Alerts",
		"--scope=domain",
		"--scope-id=3",
		"--senders=noreply@example.com, *@alerts.example.com",
		"--hourly-quota=250",
		"--priority=5",
		"--expires-days=30",
	}
	for _, f := range flags {
		if err := applyCreateTxFlag(f, &in, &expDays); err != nil {
			t.Fatalf("applyCreateTxFlag(%q) failed: %v", f, err)
		}
	}
	if in.Name != "CI Alerts" || in.ScopeType != "domain" {
		t.Fatalf("unexpected identity fields: %+v", in)
	}
	if in.ScopeID != 3 || len(in.AllowedSenders) != 2 {
		t.Fatalf("unexpected scope/senders: %+v", in)
	}
	assertCreateTxNumericFlags(t, in, expDays)
}

func assertCreateTxNumericFlags(t *testing.T, in directory.TransactionalKeyCreateInput, expDays int) {
	t.Helper()
	if in.HourlyQuota != 250 || in.DefaultPriority != 5 || expDays != 30 {
		t.Fatalf("unexpected numeric fields: %+v expDays=%d", in, expDays)
	}
	if err := applyCreateTxFlag("--bad=1", &in, &expDays); err == nil {
		t.Fatal("expected unknown option error")
	}
}

func assertUpdateTxFlags(t *testing.T) {
	t.Helper()
	var upd directory.TransactionalKeyUpdateInput
	if err := applyUpdateTxFlag("--enabled=false", &upd); err != nil {
		t.Fatalf("update enabled flag failed: %v", err)
	}
	if upd.Enabled == nil || *upd.Enabled {
		t.Fatalf("expected enabled=false, got %+v", upd.Enabled)
	}
	if err := applyUpdateTxFlag("--hourly-quota=50", &upd); err != nil {
		t.Fatalf("update quota flag failed: %v", err)
	}
	if upd.HourlyQuota == nil || *upd.HourlyQuota != 50 {
		t.Fatalf("expected hourly_quota=50, got %+v", upd.HourlyQuota)
	}
}
