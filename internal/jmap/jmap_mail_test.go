package jmap

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestJMAPMailboxesThreadsEmailsAndSearchSnippets(t *testing.T) {
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	if bobMbox == "" {
		t.Fatal("empty bob mailbox")
	}
	srv := NewServer(dir, dir, dir, "mail.test.example")

	// Seed one incoming email into Inbox so initial query/get/search/thread work.
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	if appInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: sender@ext.test\r\nTo: alice@test.example\r\nSubject: Q4 Budget\r\nMessage-ID: <m1@ext.test>\r\n\r\nQuarterly revenue target matched.\r\n"),
		time.Now(), 0); err != nil || appInfo.UID == 0 {
		t.Fatalf("AppendMessage err=%v info=%+v", err, appInfo)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}

	acctID := AccountIDFor("alice@test.example")
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/get", map[string]any{"accountId": acctID}, "m0"},
		{"Mailbox/set", map[string]any{
			"accountId": acctID,
			"create":    map[string]any{"mbCustom": map[string]any{"name": "JMAPFolder"}},
		}, "m1"},
		{"Email/query", map[string]any{"accountId": acctID, "filter": map[string]any{"text": "Quarterly revenue"}}, "q0"},
		{"Email/get", map[string]any{
			"accountId":  acctID,
			"#ids":       map[string]any{"resultOf": "q0", "name": "Email/query", "path": "/ids"},
			"properties": []string{"id", "subject", "preview", "threadId", "mailboxIds", "keywords"},
		}, "e0"},
		{"SearchSnippet/get", map[string]any{
			"accountId": acctID,
			"filter":    map[string]any{"text": "Quarterly"},
			"#emailIds": map[string]any{"resultOf": "q0", "name": "Email/query", "path": "/ids"},
		}, "s0"},
	})
	verifyQueryAndSnippetResponse(t, res)
}

func verifySnoozedMailboxPresent(t *testing.T, resp []any) {
	t.Helper()
	mboxes, mOk := resp[1].(map[string]any)["list"].([]any)
	if !mOk {
		t.Fatalf("Mailbox/get list missing: %v", resp[1])
	}
	for i := range mboxes {
		mb, mbOk := mboxes[i].(map[string]any)
		if mbOk && mb["role"] == "snoozed" && mb["name"] == "Snoozed" {
			return
		}
	}
	t.Fatalf("Mailbox/get missing role=snoozed mailbox: %v", mboxes)
}

func verifyEmailAndSnippet(t *testing.T, emailResp, snippetResp []any) {
	t.Helper()
	emails, ok := emailResp[1].(map[string]any)["list"].([]any)
	if !ok || len(emails) != 1 {
		t.Fatalf("Email/get list = %v, want 1", emailResp[1])
	}
	firstEmail, ok := emails[0].(map[string]any)
	if !ok || firstEmail["subject"] != "Q4 Budget" {
		t.Fatalf("subject = %v", firstEmail)
	}
	snippets, ok := snippetResp[1].(map[string]any)["list"].([]any)
	if !ok || len(snippets) != 1 || !strings.Contains(snippets[0].(map[string]any)["preview"].(string), "<mark>") {
		t.Fatalf("SearchSnippet = %v, want highlighted snippet", snippetResp[1])
	}
}

func verifyQueryAndSnippetResponse(t *testing.T, res Response) {
	t.Helper()
	if len(res.MethodResponses) != 5 {
		t.Fatalf("responses=%d, want 5", len(res.MethodResponses))
	}
	verifySnoozedMailboxPresent(t, res.MethodResponses[0])
	verifyEmailAndSnippet(t, res.MethodResponses[3], res.MethodResponses[4])
}

func TestJMAPSubmissionSendAsFailClosedVacationSieveAndQuota(t *testing.T) {
	dir, _, bobMbox := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	// Unauthorized send-as identity MUST fail closed without sending mail.
	verifyUnauthorizedSubmissionRefused(t, srv, acctID, bobMbox)
	// Authorized submission delivers real message to Bob and updates Draft -> Sent.
	verifyAuthorizedSubmissionDelivers(t, srv, acctID, bobMbox)

	// Upload a Sieve script blob, validate & activate via RFC 9661 SieveScript/set, set VacationResponse, inspect Quota.
	up := jmapDo(t, srv, http.MethodPost, "/jmap/upload/"+acctID, "alice@test.example", "pw-alice",
		[]byte("require \"fileinto\";\nfileinto \"Sent Items\";\n"), "application/sieve")
	if up.Code != http.StatusCreated && up.Code != http.StatusOK {
		t.Fatalf("upload sieve blob=%d", up.Code)
	}
	blobID := extractJSONString(t, up.Body.Bytes(), "blobId")

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"SieveScript/validate", map[string]any{"accountId": acctID, "blobId": blobID}, "sv0"},
		{"SieveScript/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"s1": map[string]any{"name": "default", "blobId": blobID},
			},
			"onSuccessActivateScript": "#s1",
		}, "sv1"},
		{"VacationResponse/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				"singleton": map[string]any{"isEnabled": true, "subject": "Away", "textBody": "Back soon"},
			},
		}, "v0"},
		{"VacationResponse/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "v1"},
		{"Quota/get", map[string]any{"accountId": acctID}, "qt0"},
	})
	if res.MethodResponses[0][0] == "error" || res.MethodResponses[1][0] == "error" {
		t.Fatalf("SieveScript failed: %+v", res.MethodResponses[:2])
	}
	vacList, ok := res.MethodResponses[3][1].(map[string]any)["list"].([]any)
	if !ok || len(vacList) != 1 || vacList[0].(map[string]any)["isEnabled"] != true {
		t.Fatalf("VacationResponse/get = %v", res.MethodResponses[3][1])
	}
	qtList, ok := res.MethodResponses[4][1].(map[string]any)["list"].([]any)
	if !ok || len(qtList) == 0 {
		t.Fatalf("Quota/get empty: %v", res.MethodResponses[4][1])
	}
}

func verifyUnauthorizedSubmissionRefused(t *testing.T, srv *Server, acctID, bobMbox string) {
	t.Helper()
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"d1": map[string]any{
					"mailboxIds": map[string]bool{MailboxID(int64(mapi.PrivateFIDDraft)): true},
					"from":       []map[string]string{{"email": "spoofed@test.example"}},
					"to":         []map[string]string{{"email": "bob@test.example"}},
					"subject":    "Forged sender",
					"bodyValues": map[string]any{"t1": map[string]any{"value": "test"}},
					"textBody":   []map[string]string{{"partId": "t1"}},
				},
			},
		}, "e0"},
		{"EmailSubmission/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"sub1": map[string]any{
					"identityId": "id-spoofed",
					"emailId":    "#d1",
					"envelope": map[string]any{
						"mailFrom": map[string]any{"email": "spoofed@test.example"},
						"rcptTo":   []map[string]any{{"email": "bob@test.example"}},
					},
				},
			},
		}, "s0"},
	})
	notCreated, ok := res.MethodResponses[1][1].(map[string]any)["notCreated"].(map[string]any)
	if !ok || notCreated["sub1"] == nil {
		t.Fatalf("expected forbidden EmailSubmission refusal, got %v", res.MethodResponses[1][1])
	}
	stBob, err := objectstore.OpenExisting(bobMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := stBob.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	msgs, err := stBob.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("Bob received %d unauthorized messages, want 0", len(msgs))
	}
}

func verifyAuthorizedSubmissionDelivers(t *testing.T, srv *Server, acctID, bobMbox string) {
	t.Helper()
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Identity/get", map[string]any{"accountId": acctID}, "i0"},
		{"Email/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"d2": map[string]any{
					"mailboxIds": map[string]bool{MailboxID(int64(mapi.PrivateFIDDraft)): true},
					"from":       []map[string]string{{"email": "alice@test.example"}},
					"to":         []map[string]string{{"email": "bob@test.example"}},
					"subject":    "Authorized JMAP Send",
					"bodyValues": map[string]any{"t1": map[string]any{"value": "hello bob via jmap"}},
					"textBody":   []map[string]string{{"partId": "t1"}},
				},
			},
		}, "e1"},
		{"EmailSubmission/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"sub2": map[string]any{
					"identityId": identityIDFor("alice@test.example"),
					"emailId":    "#d2",
				},
			},
			"onSuccessDestroyEmail": []string{"#d2"},
		}, "s1"},
	})
	if len(res.MethodResponses) != 3 {
		t.Fatalf("responses = %d, want 3", len(res.MethodResponses))
	}
	subCreated, ok := res.MethodResponses[2][1].(map[string]any)["created"].(map[string]any)
	if !ok || subCreated["sub2"] == nil {
		t.Fatalf("authorized submission not created: %v", res.MethodResponses[2][1])
	}
	stBob, err := objectstore.OpenExisting(bobMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := stBob.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	msgs, err := stBob.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Subject != "Authorized JMAP Send" {
		t.Fatalf("Bob Inbox msgs = %+v, want 1 authorized JMAP delivery", msgs)
	}
}

func TestJMAPEmailDestroyMovesToRecoverableItems(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@ext.test\r\nTo: alice@test.example\r\nSubject: Hold Protected JMAP Email\r\n\r\nevidence\r\n"),
		time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	eid := formatEmailID(int64(mapi.PrivateFIDInbox), info.UID)
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}

	acctID := AccountIDFor("alice@test.example")
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/set", map[string]any{"accountId": acctID, "destroy": []string{eid}}, "d0"},
	})
	destroyed, ok := res.MethodResponses[0][1].(map[string]any)["destroyed"].([]any)
	if !ok || len(destroyed) != 1 {
		t.Fatalf("expected email destroyed in response, got %v", res.MethodResponses[0][1])
	}
	assertSoftDeletedInInbox(t, aliceMbox, info.ID)
}

func assertSoftDeletedInInbox(t *testing.T, maildir string, wantMsgID int64) {
	t.Helper()
	stAfter, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := stAfter.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	soft, err := stAfter.ListSoftDeleted(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(soft) != 1 || soft[0].MessageID != wantMsgID {
		t.Fatalf("soft deleted = %+v, want message %d preserved in Recoverable Items", soft, wantMsgID)
	}
}
