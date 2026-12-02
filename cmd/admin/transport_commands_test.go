package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestCLITransportRulesAndModeration(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clirule.test")
	env.capture(runCreateUser, "create-user", "alice@clirule.test", "StrongPass!1", "--name=Alice")
	env.capture(runCreateUser, "create-user", "bob@clirule.test", "StrongPass!1", "--name=Bob")

	domID, ok, err := env.dir.DomainID("clirule.test")
	if err != nil || !ok || domID == 0 {
		t.Fatalf("DomainID: ok=%v err=%v", ok, err)
	}

	ruleIDStr, ruleID := assertCLIRuleCRUD(t, env, domID)
	assertCLIDisclaimerRule(t, env, domID)
	assertCLIModerationWorkflow(t, env, domID, ruleID)
	delOut := env.capture(runDeleteTransportRule, "delete-transport-rule", ruleIDStr)
	assertContainsAll(t, "delete-transport-rule", delOut, "deleted")
	assertBobInboxCount(t, env, 1)
	assertBobInboxContains(t, env, "Legal CLI Footer")
}

func assertCLIDisclaimerRule(t *testing.T, env *cliTestEnv, domID int64) {
	t.Helper()
	ruleJSON := `{"name":"Legal Disclaimer","scope_type":"domain","scope_id":` + strconv.FormatInt(domID, 10) + `,"priority":20,"enabled":true,"direction":"outbound","actions":{"disclaimer":{"location":"append","html":"<p>Legal CLI</p>","fallback_action":"wrap"}}}`
	createOut := env.capture(runCreateTransportRule, "create-transport-rule", ruleJSON)
	assertContainsAll(t, "create disclaimer rule", createOut, "created")

	rules, err := env.dir.ListTransportRules()
	if err != nil || len(rules) < 2 {
		t.Fatalf("ListTransportRules disclaimer: len=%d err=%v", len(rules), err)
	}
	discIDStr := strconv.FormatInt(rules[len(rules)-1].ID, 10)
	showOut := env.capture(runShowTransportRule, "show-transport-rule", discIDStr)
	assertContainsAll(t, "show disclaimer rule", showOut, "Legal CLI", "wrap")

	updOut := env.capture(runUpdateTransportRule, "update-transport-rule", discIDStr, `{"actions":{"disclaimer":{"location":"prepend","html":"<p>Top Banner</p>","fallback_action":"ignore"}}}`)
	assertContainsAll(t, "update disclaimer rule", updOut, "updated")
	delOut := env.capture(runDeleteTransportRule, "delete-transport-rule", discIDStr)
	assertContainsAll(t, "delete disclaimer rule", delOut, "deleted")
}

func assertCLIRuleCRUD(t *testing.T, env *cliTestEnv, domID int64) (string, int64) {
	t.Helper()
	ruleJSON := `{"name":"Hold Internal","scope_type":"domain","scope_id":` + strconv.FormatInt(domID, 10) + `,"priority":5,"enabled":true,"direction":"internal","actions":{"moderate":true}}`
	createOut := env.capture(runCreateTransportRule, "create-transport-rule", ruleJSON)
	assertContainsAll(t, "create-transport-rule", createOut, "created")

	listOut := env.capture(runListTransportRules, "list-transport-rules", "domain", strconv.FormatInt(domID, 10))
	assertContainsAll(t, "list-transport-rules", listOut, "Hold Internal", "enabled")

	rules, err := env.dir.ListTransportRules()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListTransportRules: len=%d err=%v", len(rules), err)
	}
	idStr := strconv.FormatInt(rules[0].ID, 10)
	showOut := env.capture(runShowTransportRule, "show-transport-rule", idStr)
	assertContainsAll(t, "show-transport-rule", showOut, "Hold Internal")

	updOut := env.capture(runUpdateTransportRule, "update-transport-rule", idStr, `{"priority":15,"enabled":false}`)
	assertContainsAll(t, "update-transport-rule", updOut, "updated")
	return idStr, rules[0].ID
}

func assertCLIModerationWorkflow(t *testing.T, env *cliTestEnv, domID, ruleID int64) {
	t.Helper()
	env.capture(runSetModerationSettings, "set-moderation-settings", "12")
	readSetOut := env.capture(runSetModerationSettings, "set-moderation-settings")
	assertContainsAll(t, "set-moderation-settings read", readSetOut, "default_expire_hours=12")

	modID1 := seedCLIModerationItem(t, env, domID, ruleID, "bob@clirule.test")
	modID2 := seedCLIModerationItem(t, env, domID, ruleID, "bob@clirule.test")
	modListOut := env.capture(runListModeration, "list-moderation", "pending")
	assertContainsAll(t, "list-moderation", modListOut, "Hold Internal", "alice@clirule.test")

	modShowOut := env.capture(runShowModeration, "show-moderation", strconv.FormatInt(modID1, 10))
	assertContainsAll(t, "show-moderation", modShowOut, "alice@clirule.test", "CLI Preview Body")

	appOut := env.capture(runApproveModeration, "approve-moderation", strconv.FormatInt(modID1, 10), "approved by cli")
	assertContainsAll(t, "approve-moderation", appOut, "approved")
	rejOut := env.capture(runRejectModeration, "reject-moderation", strconv.FormatInt(modID2, 10), "rejected by cli")
	assertContainsAll(t, "reject-moderation", rejOut, "rejected")

	assertCLIModerationBackup(t, env, domID, ruleID)
}

func assertCLIModerationBackup(t *testing.T, env *cliTestEnv, domID, ruleID int64) {
	t.Helper()
	destBackup := filepath.Join(t.TempDir(), "bak")
	if mkErr := os.MkdirAll(destBackup, 0o700); mkErr != nil {
		t.Fatal(mkErr)
	}
	modID3 := seedCLIModerationItem(t, env, domID, ruleID, "bob@clirule.test")
	if !backupSharedArtifacts(env.cfg, destBackup) {
		t.Error("backupSharedArtifacts returned false")
	}
	if info, statErr := os.Stat(filepath.Join(destBackup, "moderation", strconv.FormatInt(modID3, 10)+".eml")); statErr != nil || info.Size() == 0 {
		t.Errorf("moderation backup file missing: err=%v info=%v", statErr, info)
	}
}

func assertBobInboxCount(t *testing.T, env *cliTestEnv, want int) {
	t.Helper()
	bobDir, resolved := env.dir.Resolve("bob@clirule.test")
	if !resolved {
		t.Fatal("bob mailbox not resolved")
	}
	st, err := objectstore.OpenExisting(bobDir)
	if err != nil {
		t.Fatalf("open bob store: %v", err)
	}
	defer closeLogged("bob store", st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != want {
		t.Errorf("bob inbox count after CLI approve = %d, err=%v", len(msgs), err)
	}
}

func assertBobInboxContains(t *testing.T, env *cliTestEnv, needle string) {
	t.Helper()
	bobDir, resolved := env.dir.Resolve("bob@clirule.test")
	if !resolved {
		t.Fatal("bob mailbox not resolved")
	}
	st, err := objectstore.OpenExisting(bobDir)
	if err != nil {
		t.Fatalf("open bob store: %v", err)
	}
	defer closeLogged("bob store", st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) == 0 {
		t.Fatalf("list bob inbox: len=%d err=%v", len(msgs), err)
	}
	eml, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), msgs[0].UID)
	if err != nil {
		t.Fatalf("GetMessageRaw bob msg: %v", err)
	}
	assertContainsAll(t, "bob moderated message", string(eml), needle)
}

func seedCLIModerationItem(t *testing.T, env *cliTestEnv, domID, ruleID int64, rcpt string) int64 {
	t.Helper()
	now := time.Now().Unix()
	id, err := env.dir.EnqueueModeration(directory.ModerationEntry{
		RuleID: ruleID, RuleName: "Hold Internal", ScopeType: directory.RuleScopeDomain, ScopeID: domID,
		DomainID: domID, Direction: directory.RuleDirInternal, AuthUser: "alice@clirule.test",
		MailFrom: "alice@clirule.test", Recipients: []string{rcpt}, Subject: "CLI Held",
		Disclaimers: []directory.AppliedDisclaimer{{
			RuleID: ruleID, RuleName: "CLI Disclaimer",
			Op: directory.DisclaimerOp{Location: directory.DisclaimerAppend, HTML: "<p>Legal CLI Footer</p>"},
		}},
		CreatedAt: now, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatalf("EnqueueModeration: %v", err)
	}
	p := env.cfg.ModerationPath(id)
	if mkErr := os.MkdirAll(filepath.Dir(p), 0o700); mkErr != nil {
		t.Fatal(mkErr)
	}
	raw := "From: alice@clirule.test\r\nTo: " + rcpt + "\r\nSubject: CLI Held\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nCLI Preview Body\r\n"
	if wErr := os.WriteFile(p, []byte(raw), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	return id
}
