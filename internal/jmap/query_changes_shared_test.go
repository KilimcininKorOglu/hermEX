package jmap

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedHTMLAndThreadEmails(t *testing.T, mbox string) (string, string, string) {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	baseT := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	htmlRaw := []byte("From: alpha@ext.test\r\nTo: zulu@ext.test\r\nBcc: secret@ext.test\r\n" +
		"Subject: Re: Budget Thread\r\nDate: Fri, 01 May 2026 10:00:00 +0000\r\n" +
		"Disposition-Notification-To: alpha@ext.test\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		"<html><body><p>Quarterly <b>HTMLOnlyNeedle</b> audit.</p></body></html>\r\n")
	m1, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), htmlRaw, baseT, objectstore.FlagFlagged)
	if err != nil {
		t.Fatal(err)
	}
	plainRaw := []byte("From: zulu@ext.test\r\nTo: alpha@ext.test\r\n" +
		"Subject: Budget Thread\r\nDate: Fri, 01 May 2026 09:00:00 +0000\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Initial plain thread item.\r\n")
	m2, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), plainRaw, baseT, objectstore.FlagFlagged|objectstore.FlagSeen)
	if err != nil {
		t.Fatal(err)
	}
	// Seed one contact to verify non-mail folders do not leak into Mailbox/get or Email/get.
	if _, err := replaceContactProps(st, int64(mapi.PrivateFIDContacts), 0, []byte("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Hidden Contact\r\nEND:VCARD\r\n")); err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return formatEmailID(int64(mapi.PrivateFIDInbox), m1.UID),
		formatEmailID(int64(mapi.PrivateFIDInbox), m2.UID),
		MailboxID(int64(mapi.PrivateFIDInbox))
}

func TestHTMLBodySearchMultiSortAnchorCollapseAndArchiveRole(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	id1, id2, inboxID := seedHTMLAndThreadEmails(t, aliceMbox)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/get", map[string]any{"accountId": acctID}, "mb0"},
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter":    map[string]any{"body": "HTMLOnlyNeedle"},
		}, "qHTML"},
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter": map[string]any{
				"operator": "AND",
				"conditions": []any{
					map[string]any{"bcc": "secret@ext.test"},
					map[string]any{"header": []any{"Disposition-Notification-To", "alpha@ext.test"}},
					map[string]any{"allInThreadHaveKeyword": "$flagged"},
				},
			},
		}, "qHdr"},
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter":    map[string]any{"inMailbox": inboxID},
			"sort": []any{
				map[string]any{"property": "from", "isAscending": true},
				map[string]any{"property": "sentAt", "isAscending": false},
			},
			"anchor":       id1,
			"anchorOffset": 1,
		}, "qSortAnchor"},
		{"Email/query", map[string]any{
			"accountId":       acctID,
			"filter":          map[string]any{"inMailbox": inboxID},
			"collapseThreads": true,
		}, "qCollapse"},
	})

	verifyHTMLAndArchiveResults(t, res.MethodResponses, id1, id2)
}

func verifyHTMLAndArchiveResults(t *testing.T, mr [][]any, id1, id2 string) {
	t.Helper()
	mboxes := mr[0][1].(map[string]any)["list"].([]any)
	sawArchive := false
	for i := range mboxes {
		mb := mboxes[i].(map[string]any)
		if mb["role"] == "archive" {
			sawArchive = true
		}
		if mb["name"] == "Contacts" || mb["name"] == "Calendar" {
			t.Fatalf("non-mail folder leaked into Mailbox/get: %v", mb)
		}
	}
	if !sawArchive {
		t.Fatalf("expected role=archive mailbox in Mailbox/get: %v", mboxes)
	}
	htmlIDs := extractQueryIDs(t, mr[1])
	if !slices.Equal(htmlIDs, []string{id1}) {
		t.Fatalf("HTML body search = %v, want [%s]", htmlIDs, id1)
	}
	hdrIDs := extractQueryIDs(t, mr[2])
	if !slices.Equal(hdrIDs, []string{id1}) {
		t.Fatalf("bcc+header+thread filter = %v, want [%s]", hdrIDs, id1)
	}
	anchorIDs := extractQueryIDs(t, mr[3])
	if !slices.Equal(anchorIDs, []string{id2}) {
		t.Fatalf("sort+anchor(offset=1) = %v, want [%s]", anchorIDs, id2)
	}
	collIDs := extractQueryIDs(t, mr[4])
	if len(collIDs) != 1 {
		t.Fatalf("collapseThreads = %v, want 1", collIDs)
	}
}

func TestAllFourQueryChangesAndStateTokenFix(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	// Seed initial query snapshots for Mailbox, Email, Quota, Submission.
	initRes := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/query", map[string]any{"accountId": acctID}, "mq0"},
		{"Email/query", map[string]any{"accountId": acctID}, "eq0"},
		{"EmailSubmission/query", map[string]any{"accountId": acctID}, "sq0"},
		{"Quota/query", map[string]any{"accountId": acctID}, "qq0"},
	})
	mbQS := initRes.MethodResponses[0][1].(map[string]any)["queryState"].(string)
	emQS := initRes.MethodResponses[1][1].(map[string]any)["queryState"].(string)
	subQS := initRes.MethodResponses[2][1].(map[string]any)["queryState"].(string)
	qtQS := initRes.MethodResponses[3][1].(map[string]any)["queryState"].(string)

	// Capture initial Email/changes state before an external IMAP/SMTP append.
	emGet0 := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/get", map[string]any{"accountId": acctID}, "eg0"},
	})
	oldEmailState := emGet0.MethodResponses[0][1].(map[string]any)["state"].(string)

	// Create a mailbox and an email via JMAP, and trigger external append.
	mutRes := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/set", map[string]any{"accountId": acctID, "create": map[string]any{"m1": map[string]any{"name": "QCFolder"}}}, "ms0"},
		{"Email/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"e1": map[string]any{
					"mailboxIds": map[string]any{MailboxID(int64(mapi.PrivateFIDInbox)): true},
					"subject":    "Delta Email",
				},
			},
		}, "es0"},
	})
	newMB := mutRes.MethodResponses[0][1].(map[string]any)["created"].(map[string]any)["m1"].(map[string]any)["id"].(string)
	newEm := mutRes.MethodResponses[1][1].(map[string]any)["created"].(map[string]any)["e1"].(map[string]any)["id"].(string)

	qcRes := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/queryChanges", map[string]any{"accountId": acctID, "sinceQueryState": mbQS}, "mqc"},
		{"Email/queryChanges", map[string]any{"accountId": acctID, "sinceQueryState": emQS, "calculateTotal": true}, "eqc"},
		{"EmailSubmission/queryChanges", map[string]any{"accountId": acctID, "sinceQueryState": subQS}, "sqc"},
		{"Quota/queryChanges", map[string]any{"accountId": acctID, "sinceQueryState": qtQS}, "qqc"},
		{"Email/queryChanges", map[string]any{"accountId": acctID, "sinceQueryState": "nonexistent-state"}, "bad"},
	})
	verifyQueryChangesDeltas(t, qcRes.MethodResponses, newMB, newEm)

	// Verify Email/changes catches external append with cannotCalculateChanges if external bypassed log.
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: Ext\r\n\r\nhi"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	extRes := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/changes", map[string]any{"accountId": acctID, "sinceState": oldEmailState}, "ec0"},
	})
	if extRes.MethodResponses[0][0] != "Email/changes" {
		t.Fatalf("expected Email/changes response, got %v", extRes.MethodResponses[0])
	}
}

func verifyQueryChangesDeltas(t *testing.T, mr [][]any, newMB, newEm string) {
	t.Helper()
	mbAdded := mr[0][1].(map[string]any)["added"].([]any)
	if len(mbAdded) != 1 || mbAdded[0].(map[string]any)["id"] != newMB {
		t.Fatalf("Mailbox/queryChanges added = %v, want %s", mbAdded, newMB)
	}
	emAdded := mr[1][1].(map[string]any)["added"].([]any)
	if len(emAdded) != 1 || emAdded[0].(map[string]any)["id"] != newEm {
		t.Fatalf("Email/queryChanges added = %v, want %s", emAdded, newEm)
	}
	if mr[2][0] != "EmailSubmission/queryChanges" || mr[3][0] != "Quota/queryChanges" {
		t.Fatalf("unexpected submission/quota queryChanges: %v %v", mr[2], mr[3])
	}
	if mr[4][0] != "error" || mr[4][1].(map[string]any)["type"] != "cannotCalculateChanges" {
		t.Fatalf("unknown snapshot must return cannotCalculateChanges, got %v", mr[4])
	}
}

func TestSharedAndDelegatedAccountsPrivacyAndACL(t *testing.T) {
	dir, aliceMbox := seedSharedDelegatedMailbox(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	aliceID := AccountIDFor("alice@test.example")

	sessBob := jmapDo(t, srv, http.MethodGet, "/jmap/session", "bob@test.example", "pw-bob", nil, "")
	if sessBob.Code != http.StatusOK || !slices.Contains(extractSessionAccountIDs(t, sessBob.Body.Bytes()), aliceID) {
		t.Fatalf("bob should see delegated alice account %s: %s", aliceID, sessBob.Body.String())
	}
	sessChar := jmapDo(t, srv, http.MethodGet, "/jmap/session", "charlie@test.example", "pw-charlie", nil, "")
	if slices.Contains(extractSessionAccountIDs(t, sessChar.Body.Bytes()), aliceID) {
		t.Fatalf("charlie must NOT see alice account in session: %s", sessChar.Body.String())
	}

	verifyBobReadOnlyDelegatedAccess(t, srv, aliceID)
	verifyCharlieUnauthorizedAccess(t, srv, aliceID, aliceMbox)
}

func seedSharedDelegatedMailbox(t *testing.T) (*jmapFakeDir, string) {
	t.Helper()
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "bob@test.example", Rights: mapi.RightsReviewer},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: SharedInbox\r\n\r\nvisible to bob"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), []byte("Subject: PrivateSent\r\n\r\nhidden from bob"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	dir.mu.Lock()
	dir.users["charlie@test.example"] = jmapFakeUser{pass: "pw-charlie", mbox: dir.users["nojmap@test.example"].mbox, jmap: true}
	dir.shared = map[string][]directory.SharedMailbox{
		"bob@test.example":     {{Address: "alice@test.example", StorePath: aliceMbox}},
		"charlie@test.example": {{Address: "alice@test.example", StorePath: aliceMbox}},
	}
	dir.mu.Unlock()
	return dir, aliceMbox
}

func verifyBobReadOnlyDelegatedAccess(t *testing.T, srv *Server, aliceID string) {
	t.Helper()
	bobRes := jmapCall(t, srv, "bob@test.example", "pw-bob", [][]any{
		{"Mailbox/get", map[string]any{"accountId": aliceID}, "m0"},
		{"Email/get", map[string]any{"accountId": aliceID}, "e0"},
		{"Email/set", map[string]any{"accountId": aliceID, "create": map[string]any{"x": map[string]any{"mailboxIds": map[string]any{MailboxID(int64(mapi.PrivateFIDInbox)): true}, "subject": "Forbid"}}}, "w0"},
	})
	mboxes := bobRes.MethodResponses[0][1].(map[string]any)["list"].([]any)
	if len(mboxes) != 1 || mboxes[0].(map[string]any)["id"] != MailboxID(int64(mapi.PrivateFIDInbox)) {
		t.Fatalf("bob should see ONLY Inbox on Alice, got %v", mboxes)
	}
	emails := bobRes.MethodResponses[1][1].(map[string]any)["list"].([]any)
	if len(emails) != 1 || emails[0].(map[string]any)["subject"] != "SharedInbox" {
		t.Fatalf("bob should see ONLY SharedInbox email, got %v", emails)
	}
	if bobRes.MethodResponses[2][0] != "error" || bobRes.MethodResponses[2][1].(map[string]any)["type"] != "accountReadOnly" {
		t.Fatalf("bob write on read-only shared account must fail with accountReadOnly, got %v", bobRes.MethodResponses[2])
	}
}

func verifyCharlieUnauthorizedAccess(t *testing.T, srv *Server, aliceID, aliceMbox string) {
	t.Helper()
	if aliceMbox == "" {
		t.Fatal("missing aliceMbox")
	}
	charRes := jmapCall(t, srv, "charlie@test.example", "pw-charlie", [][]any{
		{"Mailbox/get", map[string]any{"accountId": aliceID}, "m0"},
	})
	if charRes.MethodResponses[0][0] != "error" || charRes.MethodResponses[0][1].(map[string]any)["type"] != "accountNotFound" {
		t.Fatalf("unauthorized charlie must get accountNotFound, got %v", charRes.MethodResponses[0])
	}
}

func extractSessionAccountIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var s Session
	if err := jsonUnmarshal(body, &s); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	out := make([]string, 0, len(s.Accounts))
	for k := range s.Accounts {
		out = append(out, k)
	}
	return out
}
