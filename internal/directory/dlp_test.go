package directory

import (
	"strings"
	"testing"
	"time"
)

func validDLPRuleForTest() DLPRule {
	return DLPRule{
		Name:           "Outbound PCI Shield",
		ScopeType:      RuleScopeGlobal,
		ScopeID:        0,
		Priority:       50,
		Enabled:        true,
		Direction:      RuleDirOutbound,
		StopProcessing: true,
		Detectors: DLPDetectors{
			Builtin:         []string{DLPDetectorCreditCard, DLPDetectorIBAN},
			Keywords:        []string{"gizli", "confidential"},
			MinMatches:      1,
			ScanAttachments: true,
		},
		Action:        DLPActionWarn,
		PolicyTip:     "Card or IBAN data detected",
		AllowOverride: true,
	}
}

func TestValidateDLPRuleRejectsInvalidInputs(t *testing.T) {
	base := validDLPRuleForTest()
	mustNoErr(t, "valid dlp rule", ValidateDLPRule(base))

	cases := []struct {
		name string
		edit func(r *DLPRule)
	}{
		{"empty_name", func(r *DLPRule) { r.Name = "   " }},
		{"crlf_name", func(r *DLPRule) { r.Name = "Rule\r\nName" }},
		{"trailing_lf_name", func(r *DLPRule) { r.Name = "Rule\n" }},
		{"nul_policy_tip", func(r *DLPRule) { r.PolicyTip = "Tip\x00Text" }},
		{"crlf_keyword", func(r *DLPRule) { r.Detectors.Keywords = []string{"secret\nline"} }},
		{"crlf_regex", func(r *DLPRule) { r.Detectors.Regexes = []string{"foo\rbar"} }},
		{"bad_scope_type", func(r *DLPRule) { r.ScopeType = "user" }},
		{"global_nonzero_scope_id", func(r *DLPRule) { r.ScopeID = 5 }},
		{"org_zero_scope_id", func(r *DLPRule) { r.ScopeType = RuleScopeOrg; r.ScopeID = 0 }},
		{"bad_priority_high", func(r *DLPRule) { r.Priority = 10001 }},
		{"bad_direction", func(r *DLPRule) { r.Direction = "inbound" }},
		{"no_detectors", func(r *DLPRule) { r.Detectors = DLPDetectors{} }},
		{"unknown_builtin", func(r *DLPRule) { r.Detectors.Builtin = []string{"passport_mars"} }},
		{"invalid_regex", func(r *DLPRule) { r.Detectors.Regexes = []string{"[unclosed"} }},
		{"bad_action", func(r *DLPRule) { r.Action = "drop" }},
		{"long_reject_reason", func(r *DLPRule) { r.RejectReason = strings.Repeat("a", maxRuleReasonLen+1) }},
		{"long_policy_tip", func(r *DLPRule) { r.PolicyTip = strings.Repeat("b", maxDLPPolicyTipLen+1) }},
		{"bad_notify_email", func(r *DLPRule) { r.NotifyEmails = []string{"Sec <sec@acme.test>"} }},
		{"bad_moderator_email", func(r *DLPRule) { r.Moderators = []string{"not-an-email"} }},
		{"bad_exception_pattern", func(r *DLPRule) { r.Exceptions.SenderDomains = []string{"bad domain"} }},
		{"bad_expire_hours", func(r *DLPRule) { r.ExpireHours = maxRuleExpireHour + 1 }},
	}

	for i := range cases {
		r := validDLPRuleForTest()
		cases[i].edit(&r)
		if err := ValidateDLPRule(r); err == nil {
			t.Errorf("%s: expected validation error, got nil", cases[i].name)
		}
	}
}

func TestDLPRuleCRUDScopingAndOrdering(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("FinanceOrg", "")
	mustNoErr(t, "create org", err)
	dom1 := mustCreateDomain(t, d, root, "fin.test")
	dom2 := mustCreateDomain(t, d, root, "sub.test")
	assigned, err := d.AssignDomainToOrg(dom1, orgID)
	mustNoErr(t, "assign domain", err)
	wantEq(t, "assigned dom1", assigned, true)

	if badID, cErr := d.CreateDLPRule(DLPRule{
		Name:      "Bad Domain",
		ScopeType: RuleScopeDomain,
		ScopeID:   999999,
		Detectors: DLPDetectors{Builtin: []string{DLPDetectorTRTCKN}},
		Action:    DLPActionBlock,
	}); cErr == nil {
		t.Fatalf("expected missing scope failure, got id=%d", badID)
	}

	rDom, err := d.CreateDLPRule(DLPRule{
		Name:      "Domain TCKN",
		ScopeType: RuleScopeDomain,
		ScopeID:   dom1,
		Priority:  20,
		Enabled:   true,
		Detectors: DLPDetectors{Builtin: []string{DLPDetectorTRTCKN}},
		Action:    DLPActionBlock,
	})
	mustNoErr(t, "create domain dlp rule", err)

	rOrg, err := d.CreateDLPRule(DLPRule{
		Name:      "Org IBAN",
		ScopeType: RuleScopeOrg,
		ScopeID:   orgID,
		Priority:  10,
		Enabled:   true,
		Detectors: DLPDetectors{Builtin: []string{DLPDetectorIBAN}},
		Action:    DLPActionModerate,
	})
	mustNoErr(t, "create org dlp rule", err)

	rGlob, err := d.CreateDLPRule(DLPRule{
		Name:      "Global Card",
		ScopeType: RuleScopeGlobal,
		Priority:  30,
		Enabled:   false,
		Detectors: DLPDetectors{Builtin: []string{DLPDetectorCreditCard}},
		Action:    DLPActionWarn,
	})
	mustNoErr(t, "create global dlp rule", err)

	allRules, err := d.ListDLPRules()
	mustNoErr(t, "list all dlp rules", err)
	wantEq(t, "all rules count", len(allRules), 3)
	wantEq(t, "order 0 scope", allRules[0].ScopeType, RuleScopeGlobal)
	wantEq(t, "order 1 scope", allRules[1].ScopeType, RuleScopeOrg)
	wantEq(t, "order 2 scope", allRules[2].ScopeType, RuleScopeDomain)

	active, err := d.ListActiveDLPRules()
	mustNoErr(t, "list active dlp rules", err)
	wantEq(t, "active count", len(active), 2)

	scoped, err := d.ListDLPRulesForScopes(false, []int64{orgID}, []int64{dom2})
	mustNoErr(t, "scoped list", err)
	wantEq(t, "scoped count", len(scoped), 1)
	wantEq(t, "scoped id", scoped[0].ID, rOrg)

	got, found, err := d.GetDLPRule(rGlob)
	mustNoErr(t, "get global", err)
	wantEq(t, "found", found, true)
	got.Enabled = true
	got.PolicyTip = "Updated policy tip"
	updated, err := d.UpdateDLPRule(got)
	mustNoErr(t, "update dlp rule", err)
	wantEq(t, "updated", updated, true)

	activeAfter, err := d.ListActiveDLPRules()
	mustNoErr(t, "active after update", err)
	wantEq(t, "active after update", len(activeAfter), 3)

	deleted, err := d.DeleteDLPRule(rDom)
	mustNoErr(t, "delete dlp rule", err)
	wantEq(t, "deleted", deleted, true)
}

func TestDLPIncidentRecordListScopeAndPurge(t *testing.T) {
	d := freshSQL(t)
	now := time.Now().Unix()
	id1, err := d.RecordDLPIncident(DLPIncident{
		RuleID:    1,
		RuleName:  "PCI Block",
		ScopeType: RuleScopeDomain,
		ScopeID:   10,
		DomainID:  10,
		OrgID:     1,
		Direction: RuleDirOutbound,
		Action:    DLPActionBlock,
		Sender:    "alice@fin.test",
		Recipients: []string{
			"ext@other.test",
		},
		Subject: "Payroll",
		Matches: []DLPIncidentMatch{
			{Type: DLPDetectorCreditCard, Source: "body", MaskedPreview: "4532 **** **** 0366", Count: 1},
		},
		TotalMatches: 1,
		CreatedAt:    now - 7200,
	})
	mustNoErr(t, "record incident 1", err)

	id2, err := d.RecordDLPIncident(DLPIncident{
		RuleID:         2,
		RuleName:       "IBAN Warn",
		ScopeType:      RuleScopeDomain,
		ScopeID:        20,
		DomainID:       20,
		OrgID:          2,
		Direction:      RuleDirOutbound,
		Action:         DLPActionOverride,
		Sender:         "bob@sub.test",
		Recipients:     []string{"vendor@ext.test"},
		Subject:        "Invoice",
		Matches:        []DLPIncidentMatch{{Type: DLPDetectorIBAN, Source: "attachment:inv.csv", MaskedPreview: "TR33 **** **** 1326", Count: 1}},
		TotalMatches:   1,
		OverrideReason: "Approved accounting transfer",
		CreatedAt:      now,
	})
	mustNoErr(t, "record incident 2", err)

	got2, ok, err := d.GetDLPIncident(id2)
	mustNoErr(t, "get incident 2", err)
	wantEq(t, "incident found", ok, true)
	wantEq(t, "override reason", got2.OverrideReason, "Approved accounting transfer")

	blocked, err := d.ListDLPIncidents(DLPActionBlock, true, nil, nil, 50)
	mustNoErr(t, "list blocked incidents", err)
	wantEq(t, "blocked count", len(blocked), 1)
	wantEq(t, "blocked id", blocked[0].ID, id1)

	scoped, err := d.ListDLPIncidents("", false, []int64{2}, nil, 50)
	mustNoErr(t, "list org 2 incidents", err)
	wantEq(t, "org 2 count", len(scoped), 1)
	wantEq(t, "org 2 id", scoped[0].ID, id2)

	purged, err := d.PurgeDLPIncidents(now - 3600)
	mustNoErr(t, "purge old incidents", err)
	wantEq(t, "purged rows", purged, int64(1))

	rem, err := d.ListDLPIncidents("", true, nil, nil, 50)
	mustNoErr(t, "list remaining incidents", err)
	wantEq(t, "remaining count", len(rem), 1)
	wantEq(t, "remaining id", rem[0].ID, id2)
}
