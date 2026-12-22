package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApprovalCLIFlags(t *testing.T) {
	// Source: CLI parity spec for four-eyes approval settings, filter, and decision flags.
	assertApprovalSettingFlags(t)
	assertApprovalListAndDecisionFlags(t)
}

func assertApprovalSettingFlags(t *testing.T) {
	t.Helper()
	cfg := directory.DefaultApprovalSettings()
	for _, arg := range []string{"--enabled=true", "--ttl-hours=48", "--min-reason-len=8", "--actions=domain_delete,archive_purge"} {
		if err := applyApprovalSettingFlag(arg, &cfg); err != nil {
			t.Fatalf("applyApprovalSettingFlag(%q): %v", arg, err)
		}
	}
	if !cfg.Enabled || cfg.TTLHours != 48 || cfg.MinReasonLen != 8 || len(cfg.RequiredActions) != 2 {
		t.Fatalf("parsed settings mismatch: %+v", cfg)
	}
	if err := applyApprovalSettingFlag("--bogus=1", &cfg); err == nil {
		t.Fatal("expected unknown setting flag rejected")
	}
}

func assertApprovalListAndDecisionFlags(t *testing.T) {
	t.Helper()
	var f directory.ApprovalFilter
	for _, arg := range []string{"--status=pending", "--action=domain_delete", "--limit=25"} {
		if err := applyApprovalListFlag(arg, &f); err != nil {
			t.Fatalf("applyApprovalListFlag(%q): %v", arg, err)
		}
	}
	if f.Status != "pending" || f.Action != "domain_delete" || f.Limit != 25 {
		t.Fatalf("parsed filter mismatch: %+v", f)
	}
	actor, note, err := parseApprovalDecisionFlags([]string{"--approver=admin2@example.com", "--note=ok"}, "--approver=")
	if err != nil || actor != "admin2@example.com" || note != "ok" {
		t.Fatalf("parseApprovalDecisionFlags mismatch: actor=%q note=%q err=%v", actor, note, err)
	}
	if _, _, err := parseApprovalDecisionFlags([]string{"--bad=1"}, "--approver="); err == nil {
		t.Fatal("expected unknown decision flag rejected")
	}
}
