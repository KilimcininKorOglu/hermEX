package directory

import (
	"strings"
	"testing"
)

func TestValidateJournalRuleRejectsAdversarialInputs(t *testing.T) {
	valid := JournalRule{
		Name:         "Archive All",
		ScopeType:    RuleScopeGlobal,
		ScopeID:      0,
		Enabled:      true,
		JournalEmail: "archive@compliance.test",
		JournalScope: JournalScopeAll,
	}
	if err := ValidateJournalRule(valid); err != nil {
		t.Fatalf("valid journal rule failed: %v", err)
	}

	cases := []struct {
		name string
		edit func(r *JournalRule)
	}{
		{"empty_name", func(r *JournalRule) { r.Name = "   " }},
		{"crlf_name", func(r *JournalRule) { r.Name = "Bad\r\nName" }},
		{"long_name", func(r *JournalRule) { r.Name = strings.Repeat("x", maxRuleNameLen+1) }},
		{"bad_scope_type", func(r *JournalRule) { r.ScopeType = "mailbox" }},
		{"global_with_scope_id", func(r *JournalRule) { r.ScopeID = 42 }},
		{"org_missing_scope_id", func(r *JournalRule) { r.ScopeType = RuleScopeOrg; r.ScopeID = 0 }},
		{"domain_missing_scope_id", func(r *JournalRule) { r.ScopeType = RuleScopeDomain; r.ScopeID = 0 }},
		{"invalid_journal_email", func(r *JournalRule) { r.JournalEmail = "Archive <archive@compliance.test>" }},
		{"crlf_journal_email", func(r *JournalRule) { r.JournalEmail = "a@b.test\r\n" }},
		{"bad_recipient_filter_email", func(r *JournalRule) { r.RecipientFilter = "bad@@domain.test" }},
		{"bad_recipient_filter_domain", func(r *JournalRule) { r.RecipientFilter = "invalid domain" }},
		{"direct_self_loop", func(r *JournalRule) { r.RecipientFilter = "archive@compliance.test" }},
		{"bad_journal_scope", func(r *JournalRule) { r.JournalScope = "bounce" }},
	}

	for i := range cases {
		r := valid
		cases[i].edit(&r)
		if err := ValidateJournalRule(r); err == nil {
			t.Errorf("%s: expected validation error, got nil", cases[i].name)
		}
	}
}

func TestJournalRuleCRUDScopingAndAliasLoopGuard(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("LegalOrg", "")
	mustNoErr(t, "create org", err)
	dom1 := mustCreateDomain(t, d, root, "legal.test")
	dom2 := mustCreateDomain(t, d, root, "other.test")
	assigned, err := d.AssignDomainToOrg(dom1, orgID)
	mustNoErr(t, "assign dom1", err)
	wantEq(t, "assigned dom1", assigned, true)

	mustCreateUser(t, d, root, "archive@legal.test", "StrongPass!123")
	mustNoErr(t, "create alias", d.CreateAlias("journal-alias@legal.test", "archive@legal.test"))

	// Alias pointing to the same canonical mailbox as journal_email must fail self-loop guard.
	if _, err := d.CreateJournalRule(JournalRule{
		Name:            "Self Loop Alias",
		ScopeType:       RuleScopeDomain,
		ScopeID:         dom1,
		Enabled:         true,
		JournalEmail:    "archive@legal.test",
		RecipientFilter: "journal-alias@legal.test",
		JournalScope:    JournalScopeAll,
	}); err == nil {
		t.Fatal("expected alias self-loop error, got nil")
	}

	// Missing org/domain scope must be rejected.
	if _, err := d.CreateJournalRule(JournalRule{
		Name:         "Missing Domain",
		ScopeType:    RuleScopeDomain,
		ScopeID:      999999,
		Enabled:      true,
		JournalEmail: "archive@legal.test",
	}); err == nil {
		t.Fatal("expected missing scope error, got nil")
	}

	rDom, err := d.CreateJournalRule(JournalRule{
		Name:            "Dom Rule",
		ScopeType:       RuleScopeDomain,
		ScopeID:         dom1,
		Enabled:         true,
		JournalEmail:    "archive@legal.test",
		RecipientFilter: "legal.test",
		JournalScope:    JournalScopeExternal,
	})
	mustNoErr(t, "create domain journal rule", err)

	rOrg, err := d.CreateJournalRule(JournalRule{
		Name:         "Org Rule",
		ScopeType:    RuleScopeOrg,
		ScopeID:      orgID,
		Enabled:      true,
		JournalEmail: "archive@legal.test",
		JournalScope: JournalScopeInternal,
	})
	mustNoErr(t, "create org journal rule", err)

	rGlob, err := d.CreateJournalRule(JournalRule{
		Name:         "Disabled Global",
		ScopeType:    RuleScopeGlobal,
		ScopeID:      0,
		Enabled:      false,
		JournalEmail: "archive@legal.test",
		JournalScope: JournalScopeAll,
	})
	mustNoErr(t, "create disabled global rule", err)

	active, err := d.ListActiveJournalRules()
	mustNoErr(t, "list active journal rules", err)
	wantEq(t, "active count", len(active), 2)
	wantEq(t, "active first (org before domain)", active[0].ID, rOrg)
	wantEq(t, "active second", active[1].ID, rDom)

	scoped, err := d.ListJournalRulesForScopes(false, []int64{orgID}, []int64{dom1})
	mustNoErr(t, "list scoped1", err)
	wantEq(t, "scoped1 count", len(scoped), 2)

	scopedOther, err := d.ListJournalRulesForScopes(false, nil, []int64{dom2})
	mustNoErr(t, "list scoped2", err)
	wantEq(t, "scoped2 count", len(scopedOther), 0)

	got, ok, err := d.GetJournalRule(rGlob)
	mustNoErr(t, "get disabled rule", err)
	wantEq(t, "found disabled rule", ok, true)
	got.Enabled = true
	got.JournalScope = JournalScopeExternal
	updated, err := d.UpdateJournalRule(got)
	mustNoErr(t, "update journal rule", err)
	wantEq(t, "updated bool", updated, true)

	active, err = d.ListActiveJournalRules()
	mustNoErr(t, "list active after enable", err)
	wantEq(t, "active count after enable", len(active), 3)
	wantEq(t, "global evaluated first", active[0].ID, rGlob)

	deleted, err := d.DeleteJournalRule(rDom)
	mustNoErr(t, "delete rule", err)
	wantEq(t, "deleted bool", deleted, true)
	all, err := d.ListJournalRules()
	mustNoErr(t, "list all after delete", err)
	wantEq(t, "remaining count", len(all), 2)
}
