package mta

import (
	"net/mail"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeSieveDir struct {
	mu          sync.Mutex
	settings    directory.SieveSettings
	domainModes map[string]string
	plusDomain  map[string]bool
}

func newFakeSieveDir(mode string) *fakeSieveDir {
	return &fakeSieveDir{
		settings: directory.SieveSettings{
			RuleMode:       mode,
			MaxScriptBytes: 64 * 1024,
			MaxScripts:     16,
			MaxActions:     32,
			MaxRedirects:   4,
		},
		domainModes: map[string]string{},
		plusDomain:  map[string]bool{},
	}
}

func (f *fakeSieveDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, true, nil
}

func (f *fakeSieveDir) EffectiveSieveRuleMode(domain string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m := f.domainModes[strings.ToLower(domain)]; m != "" {
		return m, nil
	}
	if f.settings.RuleMode != "" {
		return f.settings.RuleMode, nil
	}
	return directory.SieveRuleModeSieveFirst, nil
}

func (f *fakeSieveDir) PlusAddressingEnabled(domain string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.plusDomain[strings.ToLower(domain)]; ok {
		return v
	}
	return true
}

type privCheckDir struct {
	*fakeSieveDir
	allowSieve bool
}

func (p *privCheckDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	if user == "" {
		return directory.ServicePrivileges{}, false
	}
	return directory.ServicePrivileges{Sieve: p.allowSieve}, true
}

func setupSieveTestAccount(t *testing.T, addr string) (directory.StaticAccounts, string, *objectstore.Store) {
	t.Helper()
	mbox := filepath.Join(t.TempDir(), "user")
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open mailbox", err)
	accounts := directory.StaticAccounts{
		strings.ToLower(addr): {MailboxPath: mbox},
	}
	return accounts, mbox, st
}

func installSieveScript(t *testing.T, st *objectstore.Store, name, src string) {
	t.Helper()
	if _, err := st.PutSieveScript(name, src, 16, 65536); err != nil {
		t.Fatalf("PutSieveScript(%q): %v", name, err)
	}
	if err := st.SetActiveSieveScript(name); err != nil {
		t.Fatalf("SetActiveSieveScript(%q): %v", name, err)
	}
}

func folderMessageCount(t *testing.T, st *objectstore.Store, folderID int64) int {
	t.Helper()
	msgs, err := st.ListMessages(folderID)
	mustNoErr(t, "ListMessages", err)
	return len(msgs)
}

func captureOutboundHooks(t *testing.T) (*[][]byte, *[][]byte) {
	t.Helper()
	var fwds, sends [][]byte
	prevF, prevS := OnRuleForward, OnRuleSend
	OnRuleForward = func(owner string, to []string, raw []byte) {
		if owner != "" && len(to) > 0 {
			fwds = append(fwds, raw)
		}
	}
	OnRuleSend = func(owner string, to []string, raw []byte) {
		if owner != "" && len(to) > 0 {
			sends = append(sends, raw)
		}
	}
	t.Cleanup(func() { OnRuleForward, OnRuleSend = prevF, prevS })
	return &fwds, &sends
}

func TestSieveModesAndInboxRuleInteraction(t *testing.T) {
	dir := newFakeSieveDir(directory.SieveRuleModeSieveFirst)
	EnableSieve(dir, nil)
	t.Cleanup(func() { EnableSieve(nil, nil) })

	accounts, mbox, st := setupSieveTestAccount(t, "alice@alpha.test")
	alertsFID, err := st.CreateFolder(nil, "Alerts")
	mustNoErr(t, "create Alerts", err)
	rulesFID, err := st.CreateFolder(nil, "InboxRules")
	mustNoErr(t, "create InboxRules", err)

	ruleID, err := st.AddRule(objectstore.Rule{
		FolderID:  int64(mapi.PrivateFIDInbox),
		Name:      "move rule",
		State:     mapi.RuleStateEnabled,
		Condition: objectstore.RuleSubjectContains("Route"),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
			objectstore.RuleMoveAction(rulesFID),
		}},
	})
	mustNoErr(t, "add inbox rule", err)
	if ruleID == 0 {
		t.Fatal("expected rule ID")
	}

	installSieveScript(t, st, "main", `
require ["fileinto", "imap4flags", "copy"];
if header :contains "Subject" "SieveWins" {
	fileinto :flags "\\Seen \\Flagged" "Alerts";
	stop;
}
if header :contains "Subject" "KeepAndPass" {
	keep :flags "\\Flagged";
}
`)
	mustClose(t, st)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mustDeliverLocal(t, accounts, "sender@ext.test", "alice@alpha.test",
		"From: sender@ext.test\r\nTo: alice@alpha.test\r\nSubject: Route SieveWins\r\n\r\nhi\r\n", now)
	mustDeliverLocal(t, accounts, "sender@ext.test", "alice@alpha.test",
		"From: sender@ext.test\r\nTo: alice@alpha.test\r\nSubject: Route KeepAndPass\r\n\r\nhi\r\n", now)

	// Switch alpha.test dynamically to sieve_only: inbox rule must be skipped.
	dir.mu.Lock()
	dir.domainModes["alpha.test"] = directory.SieveRuleModeSieveOnly
	dir.mu.Unlock()
	mustDeliverLocal(t, accounts, "sender@ext.test", "alice@alpha.test",
		"From: sender@ext.test\r\nTo: alice@alpha.test\r\nSubject: Route KeepAndPass\r\n\r\nhi\r\n", now)

	verifyModeDeliveryResults(t, mbox, alertsFID, rulesFID)
}

func verifyModeDeliveryResults(t *testing.T, mbox string, alertsFID, rulesFID int64) {
	t.Helper()
	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st2)

	alertsMsgs, err := st2.ListMessages(alertsFID)
	mustNoErr(t, "list Alerts", err)
	wantFlags := objectstore.FlagSeen | objectstore.FlagFlagged
	if len(alertsMsgs) != 1 || alertsMsgs[0].Flags&wantFlags != wantFlags {
		t.Fatalf("Alerts msgs = %+v, want 1 msg with \\Seen \\Flagged", alertsMsgs)
	}
	if n := folderMessageCount(t, st2, rulesFID); n != 1 {
		t.Fatalf("InboxRules count = %d, want 1 (sieve_only skipped rule)", n)
	}
	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDInbox)); n != 1 {
		t.Fatalf("Inbox count = %d, want 1 (sieve_only kept in Inbox)", n)
	}
}

func mustDeliverLocal(t *testing.T, accounts directory.Accounts, from, rcpt, raw string, at time.Time) {
	t.Helper()
	unres, err := Deliver(accounts, from, []string{rcpt}, []byte(raw), at)
	if err != nil || len(unres) != 0 {
		t.Fatalf("Deliver(%q): unres=%v err=%v", from, unres, err)
	}
}

func TestSieveRulesFirstOrder(t *testing.T) {
	dir := newFakeSieveDir(directory.SieveRuleModeRulesFirst)
	EnableSieve(dir, nil)
	t.Cleanup(func() { EnableSieve(nil, nil) })

	accounts, mbox, st := setupSieveTestAccount(t, "alice@alpha.test")
	ruleDest, err := st.CreateFolder(nil, "RuleDest")
	mustNoErr(t, "create RuleDest", err)
	sieveDest, err := st.CreateFolder(nil, "SieveDest")
	mustNoErr(t, "create SieveDest", err)

	rID, err := st.AddRule(objectstore.Rule{
		FolderID:  int64(mapi.PrivateFIDInbox),
		Name:      "move urgent",
		State:     mapi.RuleStateEnabled,
		Condition: objectstore.RuleSubjectContains("RuleTake"),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
			objectstore.RuleMoveAction(ruleDest),
		}},
	})
	mustNoErr(t, "add rule", err)
	if rID == 0 {
		t.Fatal("expected rule ID")
	}

	installSieveScript(t, st, "main", `
require ["fileinto", "editheader"];
addheader "X-Sieve-Ran" "yes";
fileinto "SieveDest";
`)
	mustClose(t, st)

	now := time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC)
	mustDeliverLocal(t, accounts, "sender@ext.test", "alice@alpha.test",
		"From: sender@ext.test\r\nTo: alice@alpha.test\r\nSubject: RuleTake item\r\n\r\nhi\r\n", now)
	mustDeliverLocal(t, accounts, "sender@ext.test", "alice@alpha.test",
		"From: sender@ext.test\r\nTo: alice@alpha.test\r\nSubject: Normal item\r\n\r\nhi\r\n", now)

	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st2)

	if n := folderMessageCount(t, st2, ruleDest); n != 1 {
		t.Fatalf("RuleDest count = %d, want 1", n)
	}
	sieveMsgs, err := st2.ListMessages(sieveDest)
	mustNoErr(t, "list SieveDest", err)
	if len(sieveMsgs) != 1 {
		t.Fatalf("SieveDest count = %d, want 1", len(sieveMsgs))
	}
	raw, err := st2.GetMessageRaw(sieveDest, sieveMsgs[0].UID)
	mustNoErr(t, "read stored msg", err)
	if !strings.Contains(string(raw), "X-Sieve-Ran: yes") {
		t.Fatalf("expected editheader X-Sieve-Ran in stored msg:\n%s", string(raw))
	}
	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDInbox)); n != 0 {
		t.Fatalf("Inbox count = %d, want 0", n)
	}
}

func TestSieveActionsCreateSpecialUseRejectRedirectVacationAndFailOpen(t *testing.T) {
	dir := newFakeSieveDir(directory.SieveRuleModeSieveFirst)
	EnableSieve(dir, nil)
	t.Cleanup(func() { EnableSieve(nil, nil) })

	fwds, sends := captureOutboundHooks(t)
	accounts, mbox, st := setupSieveTestAccount(t, "alice@alpha.test")
	mustNoErr(t, "enable OOF too", st.SetOOFSettings(objectstore.OOFSettings{
		Enabled:         true,
		ExternalEnabled: true,
		ExternalReply:   "OOF fallback should stay suppressed when Sieve vacation runs",
	}))
	installSieveScript(t, st, "suite", `
require ["fileinto", "mailbox", "special-use", "reject", "copy", "vacation", "editheader"];
if header :contains "Subject" "RejectMe" {
	reject "No unsolicited bulk";
	stop;
}
if header :contains "Subject" "DiscardMe" {
	discard;
	stop;
}
if header :contains "Subject" "VacationTest" {
	vacation :days 3 :subject "OOO Sieve" "Out of office via Sieve";
	redirect :copy "backup@ext.test";
	fileinto :create :specialuse "\\Junk" "Auto/Created/Sub";
	stop;
}
`)
	mustClose(t, st)

	now := time.Date(2026, 6, 1, 14, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		from string
		subj string
		at   time.Time
	}{
		{"bob@ext.test", "RejectMe", now},
		{"bob@ext.test", "DiscardMe", now},
		{"carol@ext.test", "VacationTest 1", now},
		{"carol@ext.test", "VacationTest 2", now.Add(24 * time.Hour)},
		{"carol@ext.test", "VacationTest 3", now.Add(4 * 24 * time.Hour)},
	} {
		mustDeliverLocal(t, accounts, tc.from, "alice@alpha.test",
			"From: "+tc.from+"\r\nTo: alice@alpha.test\r\nSubject: "+tc.subj+"\r\n\r\nhi\r\n", tc.at)
	}

	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st2)

	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDInbox)); n != 0 {
		t.Fatalf("Inbox count = %d, want 0", n)
	}
	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDJunk)); n != 3 {
		t.Fatalf("Junk special-use count = %d, want 3", n)
	}
	if len(*fwds) != 3 {
		t.Fatalf("redirect forwards count = %d, want 3", len(*fwds))
	}
	fwdMsg, perr := mail.ReadMessage(strings.NewReader(string((*fwds)[0])))
	mustNoErr(t, "parse forwarded msg", perr)
	if fwdMsg.Header.Get(forwardMarkerHeader) == "" {
		t.Fatal("redirect forward missing loop marker header")
	}
	// Expect 1 reject bounce + 2 Sieve vacation replies (no duplicate OOF!).
	if len(*sends) != 3 {
		t.Fatalf("OnRuleSend count = %d, want 3 (1 bounce + 2 Sieve vacation, OOF suppressed)", len(*sends))
	}
}

func TestSieveCreatePathDisabledAndFailOpenGuards(t *testing.T) {
	dir := newFakeSieveDir(directory.SieveRuleModeSieveFirst)
	EnableSieve(dir, nil)
	t.Cleanup(func() { EnableSieve(nil, nil) })

	fwds, sends := captureOutboundHooks(t)
	accounts, mbox, st := setupSieveTestAccount(t, "alice@alpha.test")
	installSieveScript(t, st, "s1", `
require ["fileinto", "mailbox", "copy", "reject", "vacation"];
vacation :days 1 "Away";
redirect :copy "ext@other.test";
fileinto :create "Vendors/Acme";
`)
	mustClose(t, st)

	now := time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC)
	// Auto-Submitted: auto-replied suppresses vacation and redirect loops while still filing.
	mustDeliverLocal(t, accounts, "bot@ext.test", "alice@alpha.test",
		"From: bot@ext.test\r\nAuto-Submitted: auto-replied\r\nSubject: loop\r\n\r\nhi\r\n", now)
	if len(*fwds) != 0 || len(*sends) != 0 {
		t.Fatalf("expected suppressed forward/vacation on Auto-Submitted, got fwds=%d sends=%d", len(*fwds), len(*sends))
	}

	// Revoking user Sieve privilege bypasses Sieve and files into Inbox.
	accounts["alice@alpha.test"] = directory.Account{MailboxPath: mbox}
	privDir := &privCheckDir{fakeSieveDir: dir, allowSieve: false}
	EnableSieve(privDir, nil)
	mustDeliverLocal(t, accounts, "real@ext.test", "alice@alpha.test",
		"From: real@ext.test\r\nSubject: normal\r\n\r\nhi\r\n", now)

	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st2)

	fid, ok, err := st2.ResolveFolderPath("Vendors/Acme")
	mustNoErr(t, "resolve created folder", err)
	if !ok {
		t.Fatal("Vendors/Acme folder was not created")
	}
	if n := folderMessageCount(t, st2, fid); n != 1 {
		t.Fatalf("Vendors/Acme count = %d, want 1", n)
	}
	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDInbox)); n != 1 {
		t.Fatalf("Inbox count when disabled = %d, want 1", n)
	}
}

func TestSieveDiscardPreservesUnderHold(t *testing.T) {
	dir := newFakeSieveDir(directory.SieveRuleModeSieveFirst)
	EnableSieve(dir, nil)
	t.Cleanup(func() { EnableSieve(nil, nil) })

	accounts, mbox, st := setupSieveTestAccount(t, "held@alpha.test")
	defer objectstore.RegisterHoldResolver(nil)
	objectstore.RegisterHoldResolver(func(storeDir string, doc kql.Document) objectstore.HoldDecision {
		if storeDir == mbox {
			return objectstore.HoldDecision{Protected: true}
		}
		return objectstore.HoldDecision{}
	})
	installSieveScript(t, st, "discard-all", "discard;\n")
	mustClose(t, st)

	mustDeliverLocal(t, accounts, "sender@ext.test", "held@alpha.test",
		"From: sender@ext.test\r\nTo: held@alpha.test\r\nSubject: Discarded Under Hold\r\n\r\nevidence payload\r\n",
		time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC))

	st2, err := objectstore.OpenExisting(mbox)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st2)

	if n := folderMessageCount(t, st2, int64(mapi.PrivateFIDInbox)); n != 0 {
		t.Fatalf("Inbox live count = %d, want 0 after sieve discard", n)
	}
	held, err := st2.ListHeldItems(20)
	mustNoErr(t, "list held items", err)
	if len(held) != 1 || held[0].Subject != "Discarded Under Hold" {
		t.Fatalf("held items = %+v, want discarded email preserved under hold", held)
	}
}
