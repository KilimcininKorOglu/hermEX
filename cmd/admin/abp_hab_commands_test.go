package main

import (
	"slices"
	"testing"

	"hermex/internal/directory"
)

func TestABPHABCLICommandsRegisteredAndFlags(t *testing.T) {
	want := []string{
		"list-abps", "create-abp", "update-abp", "delete-abp", "preview-abp",
		"set-domain-default-abp", "assign-user-abp", "clear-user-abp",
		"list-hab-groups", "create-hab-group", "delete-hab-group", "set-hab-members",
		"set-user-hierarchy", "show-hab-tree",
	}
	names := make([]string, 0, len(commands))
	for _, cmd := range commands {
		names = append(names, cmd.name)
	}
	for _, w := range want {
		if !slices.Contains(names, w) {
			t.Fatalf("missing CLI command %q", w)
		}
	}
	testABPFlagParsing(t)
	testHABFlagParsing(t)
}

func testABPFlagParsing(t *testing.T) {
	t.Helper()
	var in directory.AddressBookPolicyInput
	flags := []string{
		"--name=Eng ABP", "--scope-type=domain", "--scope-id=7", "--enabled=true",
		"--gal-domains=a.test, b.test", "--gal-depts=Engineering,Security",
		"--gal-offices=HQ", "--gal-companies=Hermex", "--gal-filter=dept == 'Eng'",
		"--room-domains=a.test", "--room-depts=Facilities", "--room-offices=HQ",
		"--room-filter=office == 'HQ'", "--block-cross-fb=true", "--note=ok",
	}
	if err := applyABPFlags(&in, flags); err != nil {
		t.Fatalf("applyABPFlags: %v", err)
	}
	if in.Name != "Eng ABP" || in.ScopeID != 7 || !in.BlockCrossABPFreeBusy || len(in.GALDomains) != 2 {
		t.Fatalf("unexpected parsed ABP input: %+v", in)
	}
	copyBack := abpInputFromPolicy(directory.AddressBookPolicy{Name: in.Name, ScopeID: in.ScopeID, BlockCrossABPFreeBusy: true})
	if copyBack.Name != "Eng ABP" || !copyBack.BlockCrossABPFreeBusy {
		t.Fatalf("abpInputFromPolicy mismatch: %+v", copyBack)
	}
	if err := applyABPFlags(&in, []string{"--bogus=1"}); err == nil {
		t.Fatalf("expected error on unknown ABP flag")
	}
	if err := applyABPFlags(&in, []string{"--scope-id=nope"}); err == nil {
		t.Fatalf("expected error on invalid --scope-id")
	}
}

func testHABFlagParsing(t *testing.T) {
	t.Helper()
	var in directory.HABGroupInput
	flags := []string{
		"--parent-id=12", "--email=eng@a.test", "--auto-dept=Engineering",
		"--seniority=90", "--description=Core", "--enabled=false",
	}
	if err := applyHABGroupFlags(&in, flags); err != nil {
		t.Fatalf("applyHABGroupFlags: %v", err)
	}
	if in.ParentID == nil || *in.ParentID != 12 || in.SeniorityIndex != 90 || in.Enabled {
		t.Fatalf("unexpected parsed HAB input: %+v", in)
	}
	if err := applyHABGroupFlags(&in, []string{"--seniority=bad"}); err == nil {
		t.Fatalf("expected error on invalid --seniority")
	}
	if err := applyHABGroupFlags(&in, []string{"noequals"}); err == nil {
		t.Fatalf("expected error on malformed flag")
	}
}
