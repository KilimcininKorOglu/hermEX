package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseACMEDNSFlags(t *testing.T) {
	var p directory.ACMEDNSProvider
	var clearCreds, hasEnabled bool
	args := []string{
		"--patterns=*.example.com,example.org",
		"--override-domain=_acme-auth.delegate.example",
		"--resolvers=1.1.1.1:53,8.8.8.8:53",
		"--ttl=90",
		"--delay=5",
		"--timeout=180",
		"--default",
		`--config-json={"zone_id":"Z123"}`,
		`--creds-json={"api_token":"tok"}`,
	}
	if err := parseACMEDNSFlags(args, &p, &clearCreds, &hasEnabled); err != nil {
		t.Fatalf("parseACMEDNSFlags failed: %v", err)
	}
	if !p.IsDefault || p.TTLSeconds != 90 || p.PropagationDelaySeconds != 5 || p.PropagationTimeoutSeconds != 180 {
		t.Fatalf("unexpected parsed provider numbers/default: %+v", p)
	}
	if len(p.DomainPatterns) != 2 || p.OverrideDomain != "_acme-auth.delegate.example" {
		t.Fatalf("unexpected parsed patterns/override: %+v", p)
	}
	if p.Config["zone_id"] != "Z123" || p.Credentials["api_token"] != "tok" {
		t.Fatalf("unexpected parsed config/creds: %+v", p)
	}
}

func TestParseDomainACMEDNSArgs(t *testing.T) {
	provID, wild, err := parseDomainACMEDNSArgs([]string{"--provider-id=7", "--wildcard=true"}, nil, nil)
	if err != nil {
		t.Fatalf("parseDomainACMEDNSArgs failed: %v", err)
	}
	if provID == nil || *provID != 7 || wild == nil || !*wild {
		t.Fatalf("unexpected domain args: provID=%v wild=%v", provID, wild)
	}
	clearedProv, clearedWild, err := parseDomainACMEDNSArgs([]string{"--clear-provider", "--clear-wildcard"}, provID, wild)
	if err != nil || clearedProv != nil || clearedWild != nil {
		t.Fatalf("expected cleared nil pointers, got (%v, %v, %v)", clearedProv, clearedWild, err)
	}
}
