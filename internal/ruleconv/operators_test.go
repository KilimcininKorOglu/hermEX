package ruleconv

import (
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestRulesToSievePreservesOperators(t *testing.T) {
	eqCond, ok := objectstore.RuleTextMatch(mapi.PrSubject, "equals", "exact title")
	if !ok {
		t.Fatal("failed to build equals restriction")
	}
	pfxCond, ok := objectstore.RuleTextMatch(mapi.PrSubject, "startsWith", "INV*2026")
	if !ok {
		t.Fatal("failed to build startsWith restriction")
	}
	hdrRe, ok := objectstore.RuleTextMatch(mapi.PrTransportMessageHeaders, "matches", `X-Env:[[:space:]]*prod`)
	if !ok {
		t.Fatal("failed to build header regex restriction")
	}
	rules := []objectstore.Rule{
		{Name: "op-test", Sequence: 1, State: mapi.RuleStateEnabled, Condition: objectstore.RuleAll(eqCond, pfxCond, hdrRe), Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMarkReadAction()}}},
	}
	res, err := RulesToSieve(rules, RulesToSieveOptions{})
	if err != nil {
		t.Fatalf("RulesToSieve: %v", err)
	}
	for _, want := range []string{
		`header :is "Subject" "exact title"`,
		`header :matches "Subject" "INV\\*2026*"`,
		`header :regex ["Subject", "From", "To", "Cc", "Reply-To", "List-Id", "X-Mailer", "Auto-Submitted"] "X-Env:[[:space:]]*prod"`,
	} {
		if !strings.Contains(res.Script, want) {
			t.Fatalf("expected %s in generated script:\n%s", want, res.Script)
		}
	}
}
