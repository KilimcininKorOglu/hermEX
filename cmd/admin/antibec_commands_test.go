package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseAntiBECPolicyAndVIPArgs(t *testing.T) {
	assertParseAntiBECScope(t)
	assertParseSetAntiBECPolicy(t)
	assertParseAddAntiBECVIP(t)
}

func assertParseAntiBECScope(t *testing.T) {
	t.Helper()
	sc, err := parseAntiBECScopeArgs([]string{"--scope=domain", "--scope-id=5", "--effective", "--json"})
	if err != nil || sc.scopeType != "domain" || sc.scopeID != 5 || !sc.effective || !sc.asJSON {
		t.Fatalf("parseAntiBECScopeArgs valid failed: %+v err=%v", sc, err)
	}
	if bad, bErr := parseAntiBECScopeArgs([]string{"--scope=global", "--scope-id=2"}); bErr == nil {
		t.Fatalf("expected invalid global scope error, got %+v", bad)
	}
}

func assertParseSetAntiBECPolicy(t *testing.T) {
	t.Helper()
	pol, err := parseSetAntiBECPolicyArgs([]string{
		"--scope=domain", "--scope-id=5", "--external-banner=true",
		"--vip-action=quarantine", "--lookalike-action=reject", "--max-distance=2",
		"--allowlist=*.partner.test,a@b.test",
	}, directory.DefaultAntiBECPolicy())
	if err != nil || !pol.ExternalBannerEnabled || pol.VIPAction != "quarantine" || pol.LookalikeMaxDistance != 2 || len(pol.Allowlist) != 2 {
		t.Fatalf("parseSetAntiBECPolicyArgs failed: %+v err=%v", pol, err)
	}
	if bad, bErr := parseSetAntiBECPolicyArgs([]string{"--vip-action=invalid"}, directory.DefaultAntiBECPolicy()); bErr == nil {
		t.Fatalf("expected invalid vip action error, got %+v", bad)
	}
}

func assertParseAddAntiBECVIP(t *testing.T) {
	t.Helper()
	vip, vErr := parseAddAntiBECVIPArgs([]string{"--name=Jane CEO", "--scope=domain", "--scope-id=5", "--email=jane@acme.test", "--aliases=CEO,Chief"})
	if vErr != nil || vip.DisplayName != "Jane CEO" || len(vip.Aliases) != 2 {
		t.Fatalf("parseAddAntiBECVIPArgs failed: %+v err=%v", vip, vErr)
	}
}

func TestParseAntiBECEventsAndTestArgs(t *testing.T) {
	assertParseAntiBECEvents(t)
	assertParseTestAntiBEC(t)
}

func assertParseAntiBECEvents(t *testing.T) {
	t.Helper()
	evOpts, err := parseAntiBECEventsArgs([]string{"--match-type=vip_impersonation", "--action=tag", "--limit=20", "--offset=5", "--json"})
	if err != nil || !evOpts.asJSON || evOpts.filter.Limit != 20 || evOpts.filter.MatchType != "vip_impersonation" {
		t.Fatalf("parseAntiBECEventsArgs failed: %+v err=%v", evOpts, err)
	}
	if bad, bErr := parseAntiBECEventsArgs([]string{"--limit=999"}); bErr == nil {
		t.Fatalf("expected limit error, got %+v", bad)
	}
}

func assertParseTestAntiBEC(t *testing.T) {
	t.Helper()
	sim, sErr := parseTestAntiBECArgs([]string{"--domain-id=3", "--from=CEO <x@evil.test>", "--envelope-from=x@evil.test", "--subject=Wire", "--json"})
	if sErr != nil || sim.domainID != 3 || !sim.asJSON || sim.fromHdr == "" {
		t.Fatalf("parseTestAntiBECArgs failed: %+v err=%v", sim, sErr)
	}
	if bad, bErr := parseTestAntiBECArgs([]string{"--domain-id=3"}); bErr == nil {
		t.Fatalf("expected missing sender error, got %+v", bad)
	}
}
