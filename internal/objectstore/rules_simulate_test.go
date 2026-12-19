package objectstore

import (
	"testing"

	"hermex/internal/mapi"
)

func TestSimulateInboxRulesReadOnlyAndExitLevel(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	inbox := int64(mapi.PrivateFIDInbox)
	junk := int64(mapi.PrivateFIDJunk)
	addSimTestRules(t, st, inbox, junk)

	beforeMsgs, err := st.ListMessages(inbox)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: billing@vendor.test\r\nTo: alice@acme.test\r\nSubject: Monthly Invoice\r\n\r\nAttached invoice.\r\n")
	sim, err := st.SimulateInboxRules(raw, []string{"alice@acme.test"}, 1700000000)
	if err != nil {
		t.Fatalf("SimulateInboxRules: %v", err)
	}
	assertSimResult(t, sim)

	afterMsgs, err := st.ListMessages(inbox)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeMsgs) != len(afterMsgs) {
		t.Fatalf("dry-run modified Inbox message count: before=%d after=%d", len(beforeMsgs), len(afterMsgs))
	}
}

func addSimTestRules(t *testing.T, st *Store, inbox, junk int64) {
	t.Helper()
	if _, err := st.AddRule(Rule{
		FolderID: inbox, Name: "Disabled Rule", Sequence: 1, State: 0,
		Condition: RuleSubjectContains("invoice"), Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{RuleDeleteAction()}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddRule(Rule{
		FolderID: inbox, Name: "Move Invoice", Sequence: 2,
		State:     mapi.RuleStateEnabled | mapi.RuleStateExitLevel,
		Condition: RuleSubjectContains("invoice"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{RuleMarkReadAction(), RuleMoveAction(junk)}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddRule(Rule{
		FolderID: inbox, Name: "Should Skip After Exit", Sequence: 3,
		State:     mapi.RuleStateEnabled,
		Condition: RuleSubjectContains("invoice"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{RuleDeleteAction()}},
	}); err != nil {
		t.Fatal(err)
	}
}

func assertSimResult(t *testing.T, sim InboxRuleSimulation) {
	t.Helper()
	if sim.RuleCount != 3 || sim.MatchedCount != 1 {
		t.Fatalf("unexpected rule counts: %+v", sim)
	}
	if sim.FinalFolder != "Junk Email" || sim.Deleted {
		t.Fatalf("unexpected final folder/deleted: %+v", sim)
	}
	if sim.Entries[0].SkippedReason != "disabled" {
		t.Fatalf("entry 0 skip reason = %q, want disabled", sim.Entries[0].SkippedReason)
	}
	if !sim.Entries[1].Matched || !sim.Entries[1].Terminal {
		t.Fatalf("entry 1 expected matched and terminal: %+v", sim.Entries[1])
	}
	if sim.Entries[2].SkippedReason != "stopped_by_earlier_rule" {
		t.Fatalf("entry 2 skip reason = %q, want stopped_by_earlier_rule", sim.Entries[2].SkippedReason)
	}
}
