package directory

import (
	"slices"
	"testing"
	"time"
)

func TestRoutingMatrixCandidateParents(t *testing.T) {
	got := CandidateParentDomains("a.b.example.com.")
	want := []string{"a.b.example.com", "b.example.com", "example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("CandidateParentDomains = %v, want %v", got, want)
	}
	if len(CandidateParentDomains("localhost")) != 0 {
		t.Fatal("single-label host must yield no parents")
	}
}

func TestRoutingMatrixCRUDValidationAndHits(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "matrixa.test")
	seedDomain(t, d, root, "matrixb.test")
	domA, okA, err := d.DomainID("matrixa.test")
	mustNoErr(t, "DomainID matrixa", err)
	domB, okB, err := d.DomainID("matrixb.test")
	mustNoErr(t, "DomainID matrixb", err)
	if !okA || !okB {
		t.Fatalf("missing seeded domains: okA=%t okB=%t", okA, okB)
	}
	seedUser(t, d, root, "team@matrixa.test", "secret-pw1")
	seedUser(t, d, root, "bob@matrixb.test", "secret-pw1")

	assertRoutingMatrixRejectsHostile(t, d, domA, domB)
	rule := mustCreateRoutingRule(t, d, domA)
	assertRoutingMatrixParentLookupAndWildcard(t, d, rule)
	assertRoutingMatrixHitsStatsAndDelete(t, d, domA, rule)
}

func assertRoutingMatrixRejectsHostile(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	bad := []RecipientRoutingRule{
		{DomainID: domA, Name: "cross-mbx", DomainMatchMode: RoutingDomainModeExact, TargetType: RoutingTargetMailbox, TargetValue: "bob@matrixb.test"},
		{DomainID: domA, Name: "cross-dom", DomainMatchMode: RoutingDomainModeWildcardSingle, DomainPattern: "*.matrixb.test", TargetType: RoutingTargetDrop},
		{DomainID: domA, Name: "bad-regex", DomainMatchMode: RoutingDomainModeRegex, DomainPattern: "[broken", TargetType: RoutingTargetDrop},
		{DomainID: domA, Name: "bad-folder", DomainMatchMode: RoutingDomainModeExact, TargetType: RoutingTargetMailbox, TargetValue: "team@matrixa.test", TargetFolder: "../escape"},
		{DomainID: domA, Name: "bad-hdr", DomainMatchMode: RoutingDomainModeExact, TargetType: RoutingTargetDrop, AddHeadersJSON: `{"X-Bad":"a\r\nb"}`},
		{DomainID: domB, Name: "missing-hook", DomainMatchMode: RoutingDomainModeExact, TargetType: RoutingTargetInboundWebhook},
		{DomainID: domA, Name: "bad-relay-prio", DomainMatchMode: RoutingDomainModeExact, TargetType: RoutingTargetRelay, TargetValue: "out@ext.test", RelayPriority: intPtr(20)},
	}
	for i := range bad {
		if _, err := d.CreateRecipientRoutingRule(bad[i]); err == nil {
			t.Errorf("case %s: expected validation error", bad[i].Name)
		}
	}
}

func mustCreateRoutingRule(t *testing.T, d *SQLDirectory, domID int64) RecipientRoutingRule {
	t.Helper()
	rule, err := d.CreateRecipientRoutingRule(RecipientRoutingRule{
		DomainID: domID, Name: "wc-team", Priority: 10, Enabled: true,
		DomainMatchMode: RoutingDomainModeWildcardSingle, DomainPattern: "*.matrixa.test",
		LocalMatchMode: RoutingLocalModeRegex, LocalPattern: `^inv-([0-9]+)$`,
		TargetType: RoutingTargetMailbox, TargetValue: "team@matrixa.test",
		TargetFolder: "Invoices/$1", AddHeadersJSON: `{"X-Sub":"${subdomain}"}`,
		StopProcessing: true, Note: "seed",
	})
	mustNoErr(t, "CreateRecipientRoutingRule", err)
	if rule.ID <= 0 || rule.DomainName != "matrixa.test" {
		t.Fatalf("unexpected rule: %+v", rule)
	}
	return rule
}

func assertRoutingMatrixParentLookupAndWildcard(t *testing.T, d *SQLDirectory, rule RecipientRoutingRule) {
	t.Helper()
	hasWC, err := d.HasWildcardRoutingForDomain("matrixa.test")
	mustNoErr(t, "HasWildcardRoutingForDomain", err)
	if !hasWC {
		t.Fatal("expected HasWildcardRoutingForDomain=true")
	}
	list, err := d.ListActiveRecipientRoutingRulesForDomain("eu.matrixa.test")
	mustNoErr(t, "ListActiveRecipientRoutingRulesForDomain", err)
	if len(list) != 1 || list[0].ID != rule.ID {
		t.Fatalf("parent lookup = %+v, want rule %d", list, rule.ID)
	}
	rule.Priority = 5
	upd, ok, err := d.UpdateRecipientRoutingRule(rule)
	mustNoErr(t, "UpdateRecipientRoutingRule", err)
	if !ok || upd.Priority != 5 {
		t.Fatalf("unexpected updated rule: ok=%v %+v", ok, upd)
	}
}

func assertRoutingMatrixHitsStatsAndDelete(t *testing.T, d *SQLDirectory, domID int64, rule RecipientRoutingRule) {
	t.Helper()
	now := time.Now().UTC().Unix()
	if _, err := d.RecordRecipientRoutingHit(RecipientRoutingHit{
		RuleID: rule.ID, RuleName: rule.Name, DomainID: domID, DomainName: rule.DomainName,
		EnvelopeFrom: "vendor@ext.test", OriginalRecipient: "inv-1@eu.matrixa.test",
		ResolvedTarget: "team@matrixa.test", TargetType: RoutingTargetMailbox,
		TargetFolder: "Invoices/1", Action: "deliver", RemoteIP: "198.51.100.5", OccurredAt: now,
	}); err != nil {
		t.Fatalf("RecordRecipientRoutingHit: %v", err)
	}
	hits, err := d.ListRecipientRoutingHits(RecipientRoutingHitFilter{AllScopes: true, RuleID: rule.ID, Limit: 10})
	mustNoErr(t, "ListRecipientRoutingHits", err)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	stats, err := d.GetRecipientRoutingStats(true, nil, now-3600)
	mustNoErr(t, "GetRecipientRoutingStats", err)
	if stats.WildcardRules != 1 || stats.MailboxHits != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	pruned, err := d.PruneRecipientRoutingHits(now + 10)
	mustNoErr(t, "PruneRecipientRoutingHits", err)
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1", pruned)
	}
	deleted, err := d.DeleteRecipientRoutingRule(rule.ID)
	mustNoErr(t, "DeleteRecipientRoutingRule", err)
	if !deleted {
		t.Fatal("expected DeleteRecipientRoutingRule=true")
	}
	hasWC, err := d.HasWildcardRoutingForDomain("matrixa.test")
	mustNoErr(t, "HasWildcardRoutingForDomain after delete", err)
	if hasWC {
		t.Fatal("expected HasWildcardRoutingForDomain=false after delete")
	}
}
