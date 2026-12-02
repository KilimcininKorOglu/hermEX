package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestCLIComplianceJournalAndLitigationHold(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clicomp.test")
	env.capture(runCreateUser, "create-user", "alice@clicomp.test", "StrongPass!1", "--name=Alice")
	env.capture(runCreateUser, "create-user", "archive@clicomp.test", "StrongPass!1", "--name=Archive")

	domID, ok, err := env.dir.DomainID("clicomp.test")
	if err != nil || !ok || domID == 0 {
		t.Fatalf("DomainID: ok=%v err=%v", ok, err)
	}

	assertCLIJournalRuleCRUD(t, env, domID)
	msgID := seedCLIHeldMailboxItem(t, env, "alice@clicomp.test")
	assertCLILitigationHoldAndEDiscovery(t, env, msgID)
}

func assertCLIJournalRuleCRUD(t *testing.T, env *cliTestEnv, domID int64) {
	t.Helper()
	jJSON := `{"name":"CLI Archive","scope_type":"domain","scope_id":` + strconv.FormatInt(domID, 10) + `,"enabled":true,"journal_email":"archive@clicomp.test","journal_scope":"all"}`
	createOut := env.capture(runCreateJournalRule, "create-journal-rule", jJSON)
	assertContainsAll(t, "create-journal-rule", createOut, "created")

	listOut := env.capture(runListJournalRules, "list-journal-rules", "domain", strconv.FormatInt(domID, 10))
	assertContainsAll(t, "list-journal-rules", listOut, "CLI Archive", "archive@clicomp.test")

	jRules, err := env.dir.ListJournalRules()
	if err != nil || len(jRules) != 1 {
		t.Fatalf("ListJournalRules len=%d err=%v", len(jRules), err)
	}
	jIDStr := strconv.FormatInt(jRules[0].ID, 10)
	showOut := env.capture(runShowJournalRule, "show-journal-rule", jIDStr)
	assertContainsAll(t, "show-journal-rule", showOut, "CLI Archive")

	updOut := env.capture(runUpdateJournalRule, "update-journal-rule", jIDStr, `{"enabled":false,"journal_scope":"external"}`)
	assertContainsAll(t, "update-journal-rule", updOut, "updated")

	delOut := env.capture(runDeleteJournalRule, "delete-journal-rule", jIDStr)
	assertContainsAll(t, "delete-journal-rule", delOut, "deleted")
}

func seedCLIHeldMailboxItem(t *testing.T, env *cliTestEnv, email string) int64 {
	t.Helper()
	user, found, err := env.dir.GetUser(email)
	if err != nil || !found {
		t.Fatalf("GetUser %s: found=%v err=%v", email, found, err)
	}
	st, err := objectstore.OpenExisting(user.Maildir)
	if err != nil {
		t.Fatalf("OpenExisting %s: %v", email, err)
	}
	msgInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: bob@ext.test\r\nTo: alice@clicomp.test\r\nSubject: CLI Evidence\r\n\r\nevidence text\r\n"), time.Now(), 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.SoftDeleteMessage(int64(mapi.PrivateFIDInbox), msgInfo.UID); err != nil {
		t.Fatalf("SoftDeleteMessage: %v", err)
	}
	if err := st.PurgeToHold(int64(mapi.PrivateFIDInbox), msgInfo.ID); err != nil {
		t.Fatalf("PurgeToHold: %v", err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatalf("Close store: %v", cerr)
	}
	return msgInfo.ID
}

func assertCLILitigationHoldAndEDiscovery(t *testing.T, env *cliTestEnv, msgID int64) {
	t.Helper()
	hCreate := env.capture(runCreateLitigationHold, "create-litigation-hold", "user", "alice@clicomp.test", "Legal Audit")
	assertContainsAll(t, "create-litigation-hold", hCreate, "created")

	hList := env.capture(runListLitigationHolds, "list-litigation-holds")
	assertContainsAll(t, "list-litigation-holds", hList, "alice@clicomp.test", "active", "Legal Audit")

	chkOut := env.capture(runCheckLitigationHold, "check-litigation-hold", "alice@clicomp.test")
	assertContainsAll(t, "check-litigation-hold", chkOut, "litigation hold active")

	holds, err := env.dir.ListLitigationHolds()
	if err != nil || len(holds) != 1 {
		t.Fatalf("ListLitigationHolds len=%d err=%v", len(holds), err)
	}
	hIDStr := strconv.FormatInt(holds[0].ID, 10)
	hShow := env.capture(runShowLitigationHold, "show-litigation-hold", hIDStr)
	assertContainsAll(t, "show-litigation-hold", hShow, "Legal Audit")

	edList := env.capture(runListHeldItems, "list-held-items", "alice@clicomp.test", "10")
	assertContainsAll(t, "list-held-items", edList, "purges", "CLI Evidence")

	outEML := filepath.Join(t.TempDir(), "exported.eml")
	edExp := env.capture(runExportHeldItem, "export-held-item", "alice@clicomp.test", strconv.FormatInt(msgID, 10), outEML)
	assertContainsAll(t, "export-held-item", edExp, "exported message")
	emlBytes, err := os.ReadFile(outEML)
	if err != nil || !strings.Contains(string(emlBytes), "evidence text") {
		t.Fatalf("exported file invalid: err=%v body=%s", err, emlBytes)
	}

	hUpd := env.capture(runUpdateLitigationHold, "update-litigation-hold", hIDStr, `{"enabled":false,"reason":"Closed"}`)
	assertContainsAll(t, "update-litigation-hold", hUpd, "updated")
	chkAfter := env.capture(runCheckLitigationHold, "check-litigation-hold", "alice@clicomp.test")
	assertContainsAll(t, "check-litigation-hold off", chkAfter, "no active litigation hold")

	hDel := env.capture(runDeleteLitigationHold, "delete-litigation-hold", hIDStr)
	assertContainsAll(t, "delete-litigation-hold", hDel, "deleted")
}
