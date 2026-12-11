package rop

import (
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/ruleconv"
)

func TestROPRulesRoundTripThroughSieve(t *testing.T) {
	dir := provisionedDir(t)
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	sess, folderH := openFolderSession(t, dir, nil, mapi.PrivateFIDInbox)
	applyModifyRules(t, sess, folderH, 0, []permDataRow{
		ruleAddRow("rop-billing", "invoice", mapi.RuleStateEnabled|mapi.RuleStateExitLevel, 1),
	})
	roundTripDirViaSieve(t, dir)
	assertROPRuleTableMatch(t, sess, folderH, "RoundTrip 1", int32(mapi.RuleStateEnabled|mapi.RuleStateExitLevel))
}

func roundTripDirViaSieve(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer mustClose(t, st)
	sieveRes, err := ruleconv.ConvertMailboxRulesToSieve(st, ruleconv.MailboxRulesToSieveReq{DryRun: true})
	if err != nil {
		t.Fatalf("ConvertMailboxRulesToSieve: %v", err)
	}
	ruleRes, err := ruleconv.ConvertMailboxSieveToRules(st, ruleconv.MailboxSieveToRulesReq{
		Script:         sieveRes.Script,
		Mode:           ruleconv.ApplyModeReplace,
		RuleNamePrefix: "RoundTrip",
	})
	if err != nil || ruleRes.RuleCount != 1 {
		t.Fatalf("ConvertMailboxSieveToRules = (%+v, %v)", ruleRes, err)
	}
}

func assertROPRuleTableMatch(t *testing.T, sess *Session, folderH uint32, wantName string, wantState int32) {
	t.Helper()
	rows := readRuleRows(t, sess, folderH)
	if len(rows) != 1 {
		t.Fatalf("GetRulesTable after round-trip returned %d rules, want 1", len(rows))
	}
	for ruleID, row := range rows {
		gotName, ok := row.Get(mapi.PrRuleName)
		if !ok || gotName != wantName {
			t.Fatalf("rule %d PR_RULE_NAME = %v, want %s", ruleID, gotName, wantName)
		}
		gotState, ok := row.Get(mapi.PrRuleState)
		if !ok || gotState != wantState {
			t.Fatalf("rule %d PR_RULE_STATE = %v, want %d", ruleID, gotState, wantState)
		}
	}
}
