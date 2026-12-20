package routingmatrix

import (
	"testing"

	"hermex/internal/directory"
)

func TestEvaluateWildcardAndRegexSpecificity(t *testing.T) {
	rules := []directory.RecipientRoutingRule{
		{
			ID: 1, DomainID: 1, DomainName: "example.com", Name: "multi",
			Priority: 50, Enabled: true,
			DomainMatchMode: directory.RoutingDomainModeWildcardMulti,
			DomainPattern:   "**.example.com",
			LocalMatchMode:  directory.RoutingLocalModeAny, LocalPattern: "*",
			TargetType: directory.RoutingTargetMailbox, TargetValue: "ops@example.com",
			TargetFolder: "Multi/${subdomain}", StopProcessing: true,
		},
		{
			ID: 2, DomainID: 1, DomainName: "example.com", Name: "single",
			Priority: 10, Enabled: true,
			DomainMatchMode: directory.RoutingDomainModeWildcardSingle,
			DomainPattern:   "*.example.com",
			LocalMatchMode:  directory.RoutingLocalModeRegex, LocalPattern: `^inv-([0-9]+)$`,
			TargetType: directory.RoutingTargetMailbox, TargetValue: "fin@example.com",
			TargetFolder:   "Invoices/$1/${subdomain}",
			AddHeadersJSON: `{"X-Invoice":"$1","X-Sub":"${subdomain}"}`,
			StopProcessing: true,
		},
		{
			ID: 3, DomainID: 1, DomainName: "example.com", Name: "regex-dom",
			Priority: 20, Enabled: true,
			DomainMatchMode: directory.RoutingDomainModeRegex,
			DomainPattern:   `^(eu|us)-([a-z]+)$`,
			LocalMatchMode:  directory.RoutingLocalModeGlob, LocalPattern: "alert*",
			TargetType: directory.RoutingTargetInboundWebhook, TargetValue: "hook",
			TargetFolder:   "Regions/${d1}",
			StopProcessing: true,
		},
	}
	assertSingleWildcardCapture(t, rules)
	assertMultiLevelAndRegex(t, rules)
	assertTenantIsolation(t, rules)
}

func assertSingleWildcardCapture(t *testing.T, rules []directory.RecipientRoutingRule) {
	t.Helper()
	// Exact local regex on single-level subdomain must match rule 2.
	m := Evaluate(rules, EvalInput{Recipient: "inv-2026@eu.example.com", Sender: "vendor@ext.test"})
	if len(m) != 1 || m[0].Rule.ID != 2 {
		t.Fatalf("matches = %+v, want rule 2", m)
	}
	if m[0].ExpandedFolder != "Invoices/2026/eu" {
		t.Fatalf("folder = %q, want Invoices/2026/eu", m[0].ExpandedFolder)
	}
	if m[0].ExpandedHeaders["X-Invoice"] != "2026" || m[0].ExpandedHeaders["X-Sub"] != "eu" {
		t.Fatalf("headers = %+v, unexpected", m[0].ExpandedHeaders)
	}
}

func assertMultiLevelAndRegex(t *testing.T, rules []directory.RecipientRoutingRule) {
	t.Helper()
	// Multi-level subdomain skips single-level wildcard and hits rule 1.
	m := Evaluate(rules, EvalInput{Recipient: "ops@a.b.example.com", Sender: "x@y.test"})
	if len(m) != 1 || m[0].Rule.ID != 1 || m[0].ExpandedFolder != "Multi/a.b" {
		t.Fatalf("multi matches = %+v, want rule 1 Multi/a.b", m)
	}
	// Existing recipient skips rules without apply_to_existing.
	if got := Evaluate(rules, EvalInput{Recipient: "inv-2026@eu.example.com", IsExisting: true}); len(got) != 0 {
		t.Fatalf("existing recipient matched unexpectedly: %+v", got)
	}
}

func assertTenantIsolation(t *testing.T, rules []directory.RecipientRoutingRule) {
	t.Helper()
	for _, rcpt := range []string{"inv-1@eu.other.com", "inv-1@evilexample.com", "inv-1@a..example.com"} {
		if got := Evaluate(rules, EvalInput{Recipient: rcpt}); len(got) != 0 {
			t.Fatalf("cross-tenant or invalid rcpt %q matched: %+v", rcpt, got)
		}
	}
}

func TestSanitizeFolderAndHeadersBlockTraversalAndCRLF(t *testing.T) {
	gotFolder := SanitizeFolderPath(`../../Inbox\Sub\..\Deep/1/2/3/4`)
	if gotFolder != "Inbox/Sub/Deep/1" {
		t.Fatalf("SanitizeFolderPath = %q, want Inbox/Sub/Deep/1", gotFolder)
	}
	gotHdr := SanitizeHeaderValue("ok\r\nBcc: evil@attacker.test\x00")
	if gotHdr != "okBcc: evil@attacker.test" {
		t.Fatalf("SanitizeHeaderValue = %q, CRLF not stripped", gotHdr)
	}
}

func TestIsWildcardDomainRule(t *testing.T) {
	if IsWildcardDomainRule(directory.RecipientRoutingRule{DomainMatchMode: directory.RoutingDomainModeExact}) {
		t.Fatal("exact mode must not be flagged wildcard")
	}
	for _, mode := range []string{
		directory.RoutingDomainModeWildcardSingle,
		directory.RoutingDomainModeWildcardMulti,
		directory.RoutingDomainModeRegex,
	} {
		if !IsWildcardDomainRule(directory.RecipientRoutingRule{DomainMatchMode: mode}) {
			t.Fatalf("mode %q must be flagged wildcard", mode)
		}
	}
}
