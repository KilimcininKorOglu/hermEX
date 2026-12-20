package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestRoutingMatrixCLIFlagsAndRegistration(t *testing.T) {
	expected := []string{
		"list-routing-rules", "create-routing-rule", "update-routing-rule",
		"delete-routing-rule", "simulate-routing-rule", "list-routing-hits",
		"routing-matrix-stats",
	}
	for i := range expected {
		if cmd, ok := lookup(expected[i]); !ok || cmd.name == "" {
			t.Fatalf("missing CLI command %q", expected[i])
		}
	}
	rule := directory.RecipientRoutingRule{AddHeadersJSON: "{}"}
	err := applyRoutingRuleFlags(&rule, []string{
		"--name=Subdomain Wildcard", "--priority=25", "--enabled=true",
		"--domain-mode=wildcard_single", "--domain-pattern=*.example.com",
		"--local-mode=regex", `--local-pattern=^inv-([0-9]+)$`,
		"--apply-to-existing=true", "--delivery-mode=copy",
		"--target-type=mailbox", "--target-value=team@example.com",
		"--target-folder=Invoices/$1", "--relay-priority=-5",
		`--headers-json={"X-Sub":"${subdomain}"}`, "--stop=false",
	})
	if err != nil {
		t.Fatalf("applyRoutingRuleFlags: %v", err)
	}
	assertParsedRoutingRule(t, rule)
	assertBadRoutingFlags(t, &rule)
}

func assertParsedRoutingRule(t *testing.T, r directory.RecipientRoutingRule) {
	t.Helper()
	if r.Name != "Subdomain Wildcard" || r.Priority != 25 || !r.ApplyToExisting || r.DeliveryMode != "copy" {
		t.Fatalf("unexpected rule scalars: %+v", r)
	}
	if r.RelayPriority == nil || *r.RelayPriority != -5 || r.StopProcessing {
		t.Fatalf("unexpected relay/stop flags: %+v", r)
	}
}

func assertBadRoutingFlags(t *testing.T, r *directory.RecipientRoutingRule) {
	t.Helper()
	for _, flag := range []string{"--unknown=1", "badflag", "--headers-json=not-json", "--priority=abc"} {
		if err := applyRoutingRuleFlags(r, []string{flag}); err == nil {
			t.Fatalf("expected error for flag %q", flag)
		}
	}
}
