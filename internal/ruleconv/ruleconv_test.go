package ruleconv

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

func openTestMailboxStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(t.TempDir())
	if err != nil {
		t.Fatalf("objectstore.Open: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("store close: %v", cerr)
		}
	})
	return st
}

func hasWarningCode(warnings []Warning, code string) bool {
	for _, w := range warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func assertSieveParityMoveFlag(t *testing.T, script string, raw []byte, wantFolder string, wantSeen bool) {
	t.Helper()
	sc, err := sieve.Parse(script)
	if err != nil {
		t.Fatalf("sieve.Parse: %v\nscript:\n%s", err, script)
	}
	out := sieve.Evaluate(sc, sieve.Input{
		Raw: raw,
		Now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	})
	if out.RuntimeErr != nil {
		t.Fatalf("sieve.Evaluate error: %v", out.RuntimeErr)
	}
	if len(out.FileInto) != 1 || out.FileInto[0].Mailbox != wantFolder {
		t.Fatalf("FileInto = %+v, want [%s]", out.FileInto, wantFolder)
	}
	gotSeen := strings.Contains(strings.ToLower(strings.Join(out.FileInto[0].Flags, " ")), `\seen`)
	if gotSeen != wantSeen {
		t.Fatalf("FileInto flags = %v, want Seen=%t", out.FileInto[0].Flags, wantSeen)
	}
}

func TestRulesToSieveTranslationAndRuntimeParity(t *testing.T) {
	st := openTestMailboxStore(t)
	seedBillingMoveRule(t, st)
	resp, err := ConvertMailboxRulesToSieve(st, MailboxRulesToSieveReq{DryRun: true, OwnerAddrs: []string{"alice@example.com"}})
	if err != nil {
		t.Fatalf("ConvertMailboxRulesToSieve: %v", err)
	}
	rawMsg := []byte("From: Billing <ap@billing.example>\r\nTo: alice@example.com\r\nSubject: Monthly Invoice #42\r\nContent-Length: 100\r\n\r\nPlease pay the attached monthly invoice promptly to avoid service interruption. Thank you!\r\n")
	sc, perr := sieve.Parse(resp.Script)
	if perr != nil {
		t.Fatalf("sieve.Parse: %v", perr)
	}
	out := sieve.Evaluate(sc, sieve.Input{Raw: rawMsg})
	assertSliceLen(t, "FileInto", len(out.FileInto), 2)
	assertSliceLen(t, "Redirects", len(out.Redirects), 1)
	if out.FileInto[0].Mailbox != "Invoices" || out.FileInto[1].Mailbox != "AuditCopy" || out.Redirects[0].Address != "archive@example.com" {
		t.Fatalf("unexpected outcome: FileInto=%+v Redirects=%+v", out.FileInto, out.Redirects)
	}
	if _, found, gerr := st.GetActiveSieveScript(); gerr != nil || found {
		t.Fatalf("dryRun must not persist scripts: found=%t err=%v", found, gerr)
	}
	assertSieveParityMoveFlag(t, `require ["fileinto", "imap4flags"]; if header :contains "Subject" "receipt" { addflag "\\Seen"; fileinto "Invoices"; }`,
		[]byte("Subject: receipt\r\n\r\nhi\r\n"), "Invoices", true)
}

func seedBillingMoveRule(t *testing.T, st *objectstore.Store) {
	t.Helper()
	invoicesID := mustCreateFolder(t, st, "Invoices")
	ccCopyID := mustCreateFolder(t, st, "AuditCopy")
	if _, err := st.AddRule(objectstore.Rule{
		FolderID: int64(mapi.PrivateFIDInbox),
		Name:     "Move Billing",
		Sequence: 1,
		State:    mapi.RuleStateEnabled | mapi.RuleStateExitLevel,
		Condition: objectstore.RuleAll(
			objectstore.RuleSubjectContains("invoice"),
			objectstore.RuleFromContains("@billing.example"),
			objectstore.RuleSizeAtLeast(100),
		),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
			objectstore.RuleMarkReadAction(),
			objectstore.RuleMoveAction(invoicesID),
			objectstore.RuleCopyAction(ccCopyID),
			objectstore.RuleForwardWithFlavorAction(mapi.ForwardFlavorRedirect, []mapi.RecipientBlock{
				{PropVals: []mapi.TaggedPropVal{{Tag: mapi.PrSmtpAddress, Value: "archive@example.com"}}},
			}),
		}},
	}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
}

func mustCreateFolder(t *testing.T, st *objectstore.Store, name string) int64 {
	t.Helper()
	id, err := st.CreateFolder(nil, name)
	if err != nil {
		t.Fatalf("CreateFolder %s: %v", name, err)
	}
	return id
}

func assertSliceLen(t *testing.T, label string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s len = %d, want %d", label, got, want)
	}
}

func TestRulesToSieveWarningsAndStrictMode(t *testing.T) {
	rules := []objectstore.Rule{
		{
			ID:        1,
			Name:      "Disabled",
			State:     0,
			Condition: objectstore.RuleSubjectContains("skip"),
			Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMarkReadAction()}},
		},
		{
			ID:        2,
			Name:      "OOF Categorize",
			State:     mapi.RuleStateEnabled | mapi.RuleStateOnlyWhenOOF,
			Condition: objectstore.RuleHasAttachments(),
			Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
				objectstore.RuleTagAction(mapi.PropTag(0x8001101F), "Finance"),
			}},
		},
	}
	res, err := RulesToSieve(rules, RulesToSieveOptions{
		KeywordsTag:     mapi.PropTag(0x8001101F),
		HasKeywordsTag:  true,
		IncludeDisabled: true,
	})
	if err != nil {
		t.Fatalf("best-effort RulesToSieve failed: %v", err)
	}
	for _, code := range []string{"disabled_rule_skipped", "oof_only_rule_unsupported", "has_attachments_unsupported", "assign_categories_unsupported"} {
		if !hasWarningCode(res.Warnings, code) {
			t.Errorf("expected warning code %q, got %+v", code, res.Warnings)
		}
	}
	if !strings.Contains(res.Script, "# Disabled rule: Disabled") {
		t.Errorf("expected disabled comment in script:\n%s", res.Script)
	}
	_, strictErr := RulesToSieve(rules, RulesToSieveOptions{Strict: true})
	if !errors.Is(strictErr, ErrStrictConversion) {
		t.Fatalf("expected ErrStrictConversion, got %v", strictErr)
	}
}

func TestSieveToRulesElsifExclusionAndDeliveryParity(t *testing.T) {
	st := openTestMailboxStore(t)
	script := `
require ["fileinto", "mailbox", "copy", "imap4flags", "reject", "vacation"];

if header :contains "Subject" "VIP" {
  addflag "\\Seen";
  fileinto :create "Priority";
  stop;
} elsif address :domain :is "From" "vendor.com" {
  redirect "forward@example.org";
} else {
  fileinto :copy "Archive";
}
`
	resp, err := ConvertMailboxSieveToRules(st, MailboxSieveToRulesReq{
		Script: script, Mode: ApplyModeReplace, CreateMissingFolders: true, SyncWebmailFilters: true,
	})
	if err != nil {
		t.Fatalf("ConvertMailboxSieveToRules: %v", err)
	}
	assertConvertedElsifResp(t, resp)
	verifyVIPPriorityMove(t, st)
	verifyVendorBareRedirect(t, st)
}

func assertConvertedElsifResp(t *testing.T, resp MailboxSieveToRulesResp) {
	t.Helper()
	if resp.RuleCount != 3 || !resp.Applied || !resp.WebmailSynced {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if !hasWarningCode(resp.Warnings, "bare_redirect_cancels_keep") {
		t.Fatalf("expected bare_redirect_cancels_keep warning, got %+v", resp.Warnings)
	}
}

func verifyVIPPriorityMove(t *testing.T, st *objectstore.Store) {
	t.Helper()
	prioFID, ok, err := st.ResolveFolderPath("Priority")
	if err != nil || !ok {
		t.Fatalf("expected Priority folder to be created, ok=%t err=%v", ok, err)
	}
	vipInfo := mustAppendInbox(t, st, "From: boss@vendor.com\r\nTo: alice@example.com\r\nSubject: VIP Notice\r\n\r\nhi\r\n")
	if _, err := st.ApplyInboxRules(vipInfo, time.Now().Unix()); err != nil {
		t.Fatalf("ApplyInboxRules vip: %v", err)
	}
	prioMsgs, err := st.ListMessages(prioFID)
	if err != nil || len(prioMsgs) != 1 || prioMsgs[0].Flags&objectstore.FlagSeen == 0 {
		t.Fatalf("VIP should move once to Priority with FlagSeen; got %+v err=%v", prioMsgs, err)
	}
	if archMsgs, err := st.ListMessages(int64(mapi.PrivateFIDArchive)); err != nil || len(archMsgs) != 0 {
		t.Fatalf("VIP should not match else branch; Archive=%+v err=%v", archMsgs, err)
	}
}

func verifyVendorBareRedirect(t *testing.T, st *objectstore.Store) {
	t.Helper()
	vendorInfo := mustAppendInbox(t, st, "From: billing@vendor.com\r\nSubject: Normal invoice\r\n\r\nhi\r\n")
	acts, err := st.ApplyInboxRules(vendorInfo, time.Now().Unix())
	if err != nil {
		t.Fatalf("ApplyInboxRules vendor: %v", err)
	}
	if len(acts.Forwards) != 1 || acts.Forwards[0].To[0] != "forward@example.org" {
		t.Fatalf("expected redirect to forward@example.org, got %+v", acts.Forwards)
	}
	if left, err := st.ListMessages(int64(mapi.PrivateFIDInbox)); err != nil || len(left) != 0 {
		t.Fatalf("bare redirect should permanently delete inbox copy; left=%d err=%v", len(left), err)
	}
}

func mustAppendInbox(t *testing.T, st *objectstore.Store, raw string) objectstore.MessageInfo {
	t.Helper()
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	return mi
}

func TestSieveToRulesUnsupportedAndWarnings(t *testing.T) {
	script := `
require ["variables", "editheader", "envelope", "reject", "vacation"];
set "tag" "promo";
if envelope :is "from" "bounce@example.com" {
  discard;
}
if header :contains "Subject" "spam ${tag}" {
  addheader "X-Tag" "spam";
  reject "No spam here";
}
`
	res, err := SieveToRules(script, SieveToRulesOptions{
		Folders: NewFolderResolver(nil),
	})
	if err != nil {
		t.Fatalf("best-effort SieveToRules failed: %v", err)
	}
	for _, code := range []string{"variable_interpolation_unsupported", "sieve_test_unsupported", "sieve_action_unsupported", "reject_ews_notsupported"} {
		if !hasWarningCode(res.Warnings, code) {
			t.Errorf("expected warning %q in %+v", code, res.Warnings)
		}
	}
	_, strictErr := SieveToRules(script, SieveToRulesOptions{
		Folders: NewFolderResolver(nil),
		Strict:  true,
	})
	if !errors.Is(strictErr, ErrStrictConversion) {
		t.Fatalf("expected ErrStrictConversion, got %v", strictErr)
	}
}

func TestConvertPreservesWebmailSettingsAndHonorsAppendMode(t *testing.T) {
	st := openTestMailboxStore(t)
	seedWebmailSettings(t, st, `{"composeFormat":"html","categories":["Red"]}`)
	if err := SyncWebmailFilters(st, []WebmailFilter{{ID: "f1", Name: "First", Enabled: true}}, ApplyModeReplace); err != nil {
		t.Fatalf("SyncWebmailFilters replace: %v", err)
	}
	if _, err := ConvertMailboxSieveToRules(st, MailboxSieveToRulesReq{
		Script: `if header :contains "Subject" "news" { bad_stmt: discard; }`, Mode: ApplyModeAppend, SyncWebmailFilters: true,
	}); err == nil {
		t.Fatal("expected syntax error for invalid Sieve label")
	}
	resp, err := ConvertMailboxSieveToRules(st, MailboxSieveToRulesReq{
		Script: `if header :contains "Subject" "news" { discard; }`, Mode: ApplyModeAppend, SyncWebmailFilters: true,
	})
	if err != nil || resp.RuleCount != 1 || !resp.Applied || !resp.WebmailSynced {
		t.Fatalf("unexpected append response: %+v err=%v", resp, err)
	}
	assertWebmailFiltersPreserved(t, st)
	assertSaveWithoutActivate(t, st)
}

func seedWebmailSettings(t *testing.T, st *objectstore.Store, blob string) {
	t.Helper()
	var pv mapi.PropertyValues
	pv.Set(mapi.PrWebmailSettings, blob)
	if err := st.SetStoreProperties(pv); err != nil {
		t.Fatalf("SetStoreProperties: %v", err)
	}
}

func assertWebmailFiltersPreserved(t *testing.T, st *objectstore.Store) {
	t.Helper()
	m, err := readWebmailSettingsMap(st)
	if err != nil {
		t.Fatalf("readWebmailSettingsMap: %v", err)
	}
	if string(m["composeFormat"]) != `"html"` {
		t.Fatalf("unrelated setting composeFormat lost: %s", string(m["composeFormat"]))
	}
	var wf []WebmailFilter
	if err := json.Unmarshal(m["webmailFilters"], &wf); err != nil {
		t.Fatalf("unmarshal webmailFilters: %v", err)
	}
	if len(wf) != 2 || wf[0].ID != "f1" || wf[1].Priority != 1 {
		t.Fatalf("expected 2 appended webmail filters with sequential priorities, got %+v", wf)
	}
}

func assertSaveWithoutActivate(t *testing.T, st *objectstore.Store) {
	t.Helper()
	rResp, err := ConvertMailboxRulesToSieve(st, MailboxRulesToSieveReq{DryRun: false, Activate: false})
	if err != nil {
		t.Fatalf("ConvertMailboxRulesToSieve apply: %v", err)
	}
	if !rResp.Applied || rResp.Activated || rResp.ScriptName != defaultConvertedScriptName {
		t.Fatalf("unexpected save result: %+v", rResp)
	}
	if _, found, err := st.GetActiveSieveScript(); err != nil || found {
		t.Fatalf("script should NOT be active when Activate=false (found=%t err=%v)", found, err)
	}
}
