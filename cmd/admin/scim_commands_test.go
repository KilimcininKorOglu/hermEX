package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseCreateSCIMTokenArgs(t *testing.T) {
	opts, err := parseCreateSCIMTokenArgs([]string{"Entra", "--scope=domain", "--domain=hermesdns.com", "--delete-mode=hard_delete", "--expires-days=90"})
	if err != nil {
		t.Fatalf("parseCreateSCIMTokenArgs: %v", err)
	}
	if opts.name != "Entra" || opts.scopeType != directory.SCIMScopeDomain || opts.domainName != "hermesdns.com" || opts.deleteMode != directory.SCIMDeleteModeHardDelete || opts.expiresDays != 90 {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if _, err := parseCreateSCIMTokenArgs([]string{"Bad", "--scope=invalid"}); err == nil {
		t.Fatal("expected error for invalid scope")
	}
	if _, err := parseCreateSCIMTokenArgs([]string{"Bad", "--scope=system", "--delete-mode=wipe"}); err == nil {
		t.Fatal("expected error for invalid delete mode")
	}
	if _, err := parseCreateSCIMTokenArgs([]string{"Bad", "--scope=system", "--expires-days=-5"}); err == nil {
		t.Fatal("expected error for negative expires-days")
	}
}

func TestParseSCIMTokenStatus(t *testing.T) {
	en, err := parseSCIMTokenStatus("enabled")
	if err != nil || !en {
		t.Fatalf("enabled failed: %v %v", en, err)
	}
	dis, err := parseSCIMTokenStatus("disabled")
	if err != nil || dis {
		t.Fatalf("disabled failed: %v %v", dis, err)
	}
	if _, err := parseSCIMTokenStatus("paused"); err == nil {
		t.Fatal("expected error for invalid status")
	}
}
