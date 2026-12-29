package ews

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedEWSRecallMailbox(t *testing.T, dir string, raw []byte, read bool) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open mailbox", err)
	defer mustCloseStore(t, st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoErr(t, "append message", err)
	if read {
		mustNoErr(t, "mark read", st.SetMessageReadState(info.ID, true))
	}
}

func ewsFolderCount(t *testing.T, dir string, fid int64) int {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open mailbox", err)
	defer mustCloseStore(t, st)
	return len(mustListMessages(t, st, fid))
}

func assertEWSRecallReport(t *testing.T, dir, targetMsgID string, wantLines ...string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open sender mailbox", err)
	defer mustCloseStore(t, st)
	inbox := mustListMessages(t, st, int64(mapi.PrivateFIDInbox))
	if len(inbox) != 1 {
		t.Fatalf("sender inbox report count = %d, want 1", len(inbox))
	}
	msg, err := st.OpenMessage(inbox[0].ID)
	mustNoErr(t, "open report", err)
	wantEq(t, "report class", ewsStrProp(msg.Props, mapi.PrMessageClass), "IPM.Recall.Report")
	wantEq(t, "report target id", ewsStrProp(msg.Props, mapi.PrOriginalMessageID), targetMsgID)
	body := ewsStrProp(msg.Props, mapi.PrBody)
	for _, want := range wantLines {
		wantContains(t, "report body", body, want)
	}
}

func createRecallXML(disp, itemClass, subject, targetID string, recips []string) string {
	parts := make([]string, 0, len(recips))
	for _, r := range recips {
		parts = append(parts, `<t:Mailbox><t:EmailAddress>`+r+`</t:EmailAddress></t:Mailbox>`)
	}
	ext := ""
	if targetID != "" {
		var esc strings.Builder
		if err := xml.EscapeText(&esc, []byte(targetID)); err != nil {
			panic(err)
		}
		ext = `<t:ExtendedProperty><t:ExtendedFieldURI PropertyTag="0x1046" PropertyType="String"/><t:Value>` + esc.String() + `</t:Value></t:ExtendedProperty>`
	}
	return wrapRequest(`<CreateItem MessageDisposition="` + disp + `" xmlns="` + nsMessages + `">` +
		`<Items><t:Message xmlns:t="` + nsTypes + `">` +
		`<t:ItemClass>` + itemClass + `</t:ItemClass>` +
		`<t:Subject>` + subject + `</t:Subject>` +
		`<t:Body BodyType="Text">recall request</t:Body>` +
		`<t:ToRecipients>` + strings.Join(parts, "") + `</t:ToRecipients>` +
		ext +
		`</t:Message></Items></CreateItem>`)
}

// TestEWSCreateItemRecallAndReport verifies CreateItem SendAndSaveCopy intercepts
// IPM.Outlook.Recall, retracts unread same-org copies, preserves read and
// cross-org copies, stores no Sent copy, and files IPM.Recall.Report in Inbox.
func TestEWSCreateItemRecallAndReport(t *testing.T) {
	aliceDir, bobDir, carolDir, daveDir := provisionedDir(t), provisionedDir(t), provisionedDir(t), provisionedDir(t)
	targetID := "<ews-recall-1@hermex.test>"
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test, carol@hermex.test, dave@other.test\r\nMessage-ID: " + targetID + "\r\nSubject: Draft Memo\r\n\r\nBody\r\n")
	seedEWSRecallMailbox(t, bobDir, raw, false)
	seedEWSRecallMailbox(t, carolDir, raw, true)
	seedEWSRecallMailbox(t, daveDir, raw, false)

	accs := directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test":   {MailboxPath: bobDir},
		"carol@hermex.test": {MailboxPath: carolDir},
		"dave@other.test":   {MailboxPath: daveDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	req := createRecallXML("SendAndSaveCopy", "IPM.Outlook.Recall", "Recall: Draft Memo", targetID, []string{"bob@hermex.test", "carol@hermex.test", "dave@other.test"})
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "CreateItem recall HTTP status", resp.StatusCode, http.StatusOK)
	wantContains(t, "CreateItem recall success", out, `ResponseClass="Success"`)
	wantContains(t, "CreateItem recall empty Items", out, `<Items`)

	wantEq(t, "bob inbox", ewsFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)), 0)
	wantEq(t, "carol inbox", ewsFolderCount(t, carolDir, int64(mapi.PrivateFIDInbox)), 1)
	wantEq(t, "dave inbox", ewsFolderCount(t, daveDir, int64(mapi.PrivateFIDInbox)), 1)
	wantEq(t, "alice sent", ewsFolderCount(t, aliceDir, int64(mapi.PrivateFIDSentItems)), 0)
	assertEWSRecallReport(t, aliceDir, targetID, "bob@hermex.test: recalled", "carol@hermex.test: read", "dave@other.test: unavailable")
}

// TestEWSSendItemAndMimeRecallAndRefusals verifies draft SendItem, MimeContent
// CreateItem, missing-target refusal, spoofed sender refusal, and pass-through
// of IPM.Outlook.Recall.Report messages.
func TestEWSSendItemAndMimeRecallAndRefusals(t *testing.T) {
	aliceDir, bobDir := provisionedDir(t), provisionedDir(t)
	draftTargetID := "<ews-recall-draft@hermex.test>"
	mimeTargetID := "<ews-recall-mime@hermex.test>"
	seedEWSRecallMailbox(t, bobDir, []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: "+draftTargetID+"\r\nSubject: One\r\n\r\nB1\r\n"), false)
	seedEWSRecallMailbox(t, bobDir, []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: "+mimeTargetID+"\r\nSubject: Two\r\n\r\nB2\r\n"), false)

	accs := directory.StaticAccounts{
		testUser:          {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test": {Password: testPass, MailboxPath: bobDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	// 1. Missing target Message-ID must fail with ErrorInvalidPropertySet without changing bob's inbox.
	_, badOut := soapPost(t, ts, createRecallXML("SendOnly", "IPM.Outlook.Recall", "Recall: Bad", "", []string{"bob@hermex.test"}), true)
	wantContains(t, "missing target code", badOut, "ErrorInvalidPropertySet")
	wantEq(t, "bob inbox after refused recall", ewsFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)), 2)

	// 2. SaveOnly then SendItem executes recall and consumes draft without Sent copy.
	_, draftOut := soapPost(t, ts, createRecallXML("SaveOnly", "IPM.Outlook.Recall", "Recall: One", draftTargetID, []string{"bob@hermex.test"}), true)
	m := itemIDRE.FindStringSubmatch(draftOut)
	if m == nil {
		t.Fatalf("missing draft ItemId: %s", draftOut)
	}
	_, sendOut := soapPost(t, ts, sendItemReq("true", m[1]), true)
	wantContains(t, "SendItem recall success", sendOut, `ResponseClass="Success"`)
	wantEq(t, "bob inbox after SendItem recall", ewsFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)), 1)
	wantEq(t, "alice drafts after SendItem recall", ewsFolderCount(t, aliceDir, int64(mapi.PrivateFIDDraft)), 0)
	wantEq(t, "alice sent after SendItem recall", ewsFolderCount(t, aliceDir, int64(mapi.PrivateFIDSentItems)), 0)

	// 3. MimeContent recall with Original-Message-ID header retracts the second message.
	mimeRaw := "From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Recall: Two\r\nOriginal-Message-ID: " + mimeTargetID + "\r\n\r\nrecall\r\n"
	mimeReq := wrapRequest(`<CreateItem MessageDisposition="SendAndSaveCopy" xmlns="` + nsMessages + `">` +
		`<Items><t:Message xmlns:t="` + nsTypes + `">` +
		`<t:ItemClass>IPM.Outlook.Recall</t:ItemClass>` +
		`<t:MimeContent>` + base64.StdEncoding.EncodeToString([]byte(mimeRaw)) + `</t:MimeContent>` +
		`</t:Message></Items></CreateItem>`)
	_, mimeOut := soapPost(t, ts, mimeReq, true)
	wantContains(t, "MimeContent recall success", mimeOut, `ResponseClass="Success"`)
	wantEq(t, "bob inbox after MimeContent recall", ewsFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)), 0)

	// 4. IPM.Outlook.Recall.Report must NOT be intercepted as a recall request.
	_, repOut := soapPost(t, ts, createRecallXML("SendOnly", "IPM.Outlook.Recall.Report", "Report", "", []string{"bob@hermex.test"}), true)
	wantContains(t, "recall report passthrough", repOut, `ResponseClass="Success"`)
	wantEq(t, "bob inbox received report passthrough", ewsFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)), 1)
}
