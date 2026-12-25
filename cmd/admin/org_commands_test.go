package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestOrgCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-orgs", "create-org", "delete-org", "attach-org-domain", "detach-org-domain",
		"show-org-quotas", "set-org-quotas",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseOrgQuotaFlags(t *testing.T) {
	var q directory.OrgQuotas
	err := parseOrgQuotaFlags([]string{
		"--max-users=10", "--max-domains=3", "--max-shared=2",
		"--max-mlists=4", "--max-storage-mb=512", "--max-daily-sends=1000",
	}, &q)
	if err != nil {
		t.Fatalf("valid flags failed: %v", err)
	}
	want := directory.OrgQuotas{
		MaxUsers: 10, MaxDomains: 3, MaxSharedMailboxes: 2,
		MaxMLists: 4, MaxStorageMB: 512, MaxDailySends: 1000,
	}
	if q != want {
		t.Fatalf("got %+v, want %+v", q, want)
	}
	if err := parseOrgQuotaFlags([]string{"--max-users=-1"}, &q); err == nil {
		t.Error("negative quota must fail")
	}
	if err := parseOrgQuotaFlags([]string{"--unknown=1"}, &q); err == nil {
		t.Error("unknown quota flag must fail")
	}
	if err := parseOrgQuotaFlags([]string{"--max-users=0"}, &q); err != nil || q.MaxUsers != 0 {
		t.Fatalf("reset to 0 failed: %v, %+v", err, q)
	}
}
