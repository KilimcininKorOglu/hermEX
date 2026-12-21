package directory

import (
	"strings"
	"testing"
)

func TestValidateTransportRuleRejectsAdversarialInputs(t *testing.T) {
	validBase := TransportRule{
		Name:      "Block exe",
		ScopeType: RuleScopeGlobal,
		ScopeID:   0,
		Priority:  10,
		Enabled:   true,
		Direction: RuleDirInbound,
		Conditions: TransportRuleConditions{
			AttachmentExtensions: []string{"exe"},
		},
		Actions: TransportRuleActions{Block: true, RejectReason: "executable blocked"},
	}
	if err := ValidateTransportRule(validBase); err != nil {
		t.Fatalf("valid rule failed: %v", err)
	}

	cases := []struct {
		name string
		edit func(r *TransportRule)
	}{
		{"empty_name", func(r *TransportRule) { r.Name = "  " }},
		{"bad_scope_type", func(r *TransportRule) { r.ScopeType = "tenant" }},
		{"global_with_scope_id", func(r *TransportRule) { r.ScopeID = 5 }},
		{"org_without_scope_id", func(r *TransportRule) { r.ScopeType = RuleScopeOrg; r.ScopeID = 0 }},
		{"domain_without_scope_id", func(r *TransportRule) { r.ScopeType = RuleScopeDomain; r.ScopeID = 0 }},
		{"bad_direction", func(r *TransportRule) { r.Direction = "sideways" }},
		{"bad_regex", func(r *TransportRule) { r.Conditions.SubjectRegex = "[unclosed" }},
		{"huge_regex", func(r *TransportRule) { r.Conditions.BodyRegex = strings.Repeat("a", maxRuleRegexLen+1) }},
		{"bad_size_range", func(r *TransportRule) { r.Conditions.MinSizeBytes = 100; r.Conditions.MaxSizeBytes = 50 }},
		{"no_action", func(r *TransportRule) { r.Actions = TransportRuleActions{} }},
		{"block_and_moderate", func(r *TransportRule) { r.Actions = TransportRuleActions{Block: true, Moderate: true} }},
		{"block_and_redirect", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Block: true, RedirectTo: []string{"a@b.test"}}
		}},
		{"header_crlf_injection", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "X-Tag", Value: "ok\r\nBcc: evil@x.test"}}}
		}},
		{"invalid_header_name", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "X Tag:", Value: "1"}}}
		}},
		{"protected_received_header", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "Received", Value: "forged"}}}
		}},
		{"protected_dkim_header", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "DKIM-Signature", Value: "forged"}}}
		}},
		{"protected_arc_header", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "ARC-Seal", Value: "forged"}}}
		}},
		{"protected_internal_header", func(r *TransportRule) {
			r.Actions = TransportRuleActions{AddHeaders: []HeaderOp{{Name: "X-HermEX-Transport-Hop", Value: "99"}}}
		}},
		{"invalid_redirect_addr", func(r *TransportRule) {
			r.Actions = TransportRuleActions{RedirectTo: []string{"not an address"}}
		}},
		{"invalid_expire_hours", func(r *TransportRule) {
			tooHigh := maxRuleExpireHour + 1
			r.Actions = TransportRuleActions{Moderate: true, ExpireHours: &tooHigh}
		}},
		{"block_and_disclaimer", func(r *TransportRule) {
			r.Actions = TransportRuleActions{
				Block:      true,
				Disclaimer: &DisclaimerOp{HTML: "<p>Legal</p>"},
			}
		}},
		{"empty_disclaimer_html", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: "   "}}
		}},
		{"huge_disclaimer_html", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: strings.Repeat("a", maxDisclaimerHTMLLen+1)}}
		}},
		{"disclaimer_script_xss", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: "<p>ok</p><script>alert(1)</script>"}}
		}},
		{"disclaimer_iframe_xss", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: "<IFRAME src=https://evil.test>"}}
		}},
		{"disclaimer_js_uri", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: `<a href="javascript:alert(1)">x</a>`}}
		}},
		{"bad_disclaimer_location", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{Location: "middle", HTML: "<p>x</p>"}}
		}},
		{"bad_disclaimer_fallback", func(r *TransportRule) {
			r.Actions = TransportRuleActions{Disclaimer: &DisclaimerOp{HTML: "<p>x</p>", FallbackAction: "bounce"}}
		}},
		{"bad_apply_irm_template", func(r *TransportRule) {
			r.Actions = TransportRuleActions{ApplyIRMTemplate: "not-a-uuid!"}
		}},
	}

	for i := range cases {
		r := validBase
		cases[i].edit(&r)
		if err := ValidateTransportRule(r); err == nil {
			t.Errorf("%s: expected validation error, got nil", cases[i].name)
		}
	}
}

func TestTransportRuleCRUDOrderingAndScoping(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("AcmeOrg", "")
	mustNoErr(t, "create org", err)
	dom1 := mustCreateDomain(t, d, root, "acme.test")
	dom2 := mustCreateDomain(t, d, root, "other.test")
	ok, err := d.AssignDomainToOrg(dom1, orgID)
	mustNoErr(t, "assign dom1", err)
	wantEq(t, "assigned dom1", ok, true)

	rDom, err := d.CreateTransportRule(TransportRule{
		Name: "Domain Rule", ScopeType: RuleScopeDomain, ScopeID: dom1,
		Priority: 1, Enabled: true, Direction: RuleDirOutbound,
		Actions: TransportRuleActions{AddHeaders: []HeaderOp{{Name: "X-Scope", Value: "domain"}}},
	})
	mustNoErr(t, "create domain rule", err)

	rOrg, err := d.CreateTransportRule(TransportRule{
		Name: "Org Rule", ScopeType: RuleScopeOrg, ScopeID: orgID,
		Priority: 20, Enabled: true, Direction: RuleDirAny,
		Actions: TransportRuleActions{BccTo: []string{"audit@acme.test"}},
	})
	mustNoErr(t, "create org rule", err)

	rGlob, err := d.CreateTransportRule(TransportRule{
		Name: "Global Rule", ScopeType: RuleScopeGlobal, ScopeID: 0,
		Priority: 50, Enabled: true, Direction: RuleDirInbound,
		Actions: TransportRuleActions{AddHeaders: []HeaderOp{{Name: "X-Scope", Value: "global"}}},
	})
	mustNoErr(t, "create global rule", err)

	rDisabled, err := d.CreateTransportRule(TransportRule{
		Name: "Disabled Rule", ScopeType: RuleScopeGlobal, ScopeID: 0,
		Priority: 5, Enabled: false, Direction: RuleDirAny,
		Actions: TransportRuleActions{Drop: true},
	})
	mustNoErr(t, "create disabled rule", err)

	active, err := d.ListActiveTransportRules()
	mustNoErr(t, "list active rules", err)
	if len(active) != 3 {
		t.Fatalf("active rules len = %d, want 3", len(active))
	}
	wantEq(t, "first evaluated", active[0].ID, rGlob)
	wantEq(t, "second evaluated", active[1].ID, rOrg)
	wantEq(t, "third evaluated", active[2].ID, rDom)

	// Missing org/domain scope must be rejected.
	if badID, badErr := d.CreateTransportRule(TransportRule{
		Name: "Bad Domain", ScopeType: RuleScopeDomain, ScopeID: 999999,
		Actions: TransportRuleActions{Drop: true},
	}); badErr == nil || badID != 0 {
		t.Errorf("expected error for missing domain scope, got id=%d err=%v", badID, badErr)
	}

	// Scope filtering for non-system admins.
	scoped1, err := d.ListTransportRulesForScopes(false, []int64{orgID}, []int64{dom1})
	mustNoErr(t, "list org+dom1", err)
	wantEq(t, "scoped1 count", len(scoped1), 2)

	scoped2, err := d.ListTransportRulesForScopes(false, nil, []int64{dom2})
	mustNoErr(t, "list dom2", err)
	wantEq(t, "scoped2 count", len(scoped2), 0)

	gotDom, gotOrg, found, err := d.DomainScope("acme.test")
	mustNoErr(t, "domain scope", err)
	wantEq(t, "found", found, true)
	wantEq(t, "dom", gotDom, dom1)
	wantEq(t, "org", gotOrg, orgID)

	orgDoms, err := d.OrgDomainIDs(orgID)
	mustNoErr(t, "org domain ids", err)
	if len(orgDoms) != 1 || orgDoms[0] != dom1 {
		t.Errorf("org domain ids = %v, want [%d]", orgDoms, dom1)
	}

	fetched, ok, err := d.GetTransportRule(rDisabled)
	mustNoErr(t, "get rule", err)
	wantEq(t, "fetched ok", ok, true)
	fetched.Enabled = true
	fetched.Name = "Re-enabled Rule"
	updated, err := d.UpdateTransportRule(fetched)
	mustNoErr(t, "update rule", err)
	wantEq(t, "updated ok", updated, true)

	deleted, err := d.DeleteTransportRule(rDisabled)
	mustNoErr(t, "delete rule", err)
	wantEq(t, "deleted ok", deleted, true)
}

func TestTransportRuleDisclaimerCRUD(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("LegalOrg", "")
	mustNoErr(t, "create org", err)
	domID := mustCreateDomain(t, d, root, "legal.test")
	ok, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "assign dom", err)
	wantEq(t, "assigned", ok, true)

	rule := NormalizeTransportRule(TransportRule{
		Name: "Org Disclaimer", ScopeType: RuleScopeOrg, ScopeID: orgID,
		Priority: 10, Enabled: true, Direction: RuleDirOutbound,
		Actions: TransportRuleActions{
			Disclaimer: &DisclaimerOp{
				HTML: "<p>Sent by {name} ({title} - {company})</p>",
			},
		},
	})
	wantEq(t, "default location", rule.Actions.Disclaimer.Location, DisclaimerAppend)
	wantEq(t, "default fallback", rule.Actions.Disclaimer.FallbackAction, DisclaimerFallbackIgnore)

	id, err := d.CreateTransportRule(rule)
	mustNoErr(t, "create disclaimer rule", err)
	got, found, err := d.GetTransportRule(id)
	mustNoErr(t, "get disclaimer rule", err)
	wantEq(t, "found", found, true)
	if got.Actions.Disclaimer == nil {
		t.Fatal("expected Disclaimer to survive round-trip")
	}
	wantEq(t, "location", got.Actions.Disclaimer.Location, DisclaimerAppend)
	wantEq(t, "fallback", got.Actions.Disclaimer.FallbackAction, DisclaimerFallbackIgnore)
	wantEq(t, "html", got.Actions.Disclaimer.HTML, "<p>Sent by {name} ({title} - {company})</p>")
}
