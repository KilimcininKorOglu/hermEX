package rop

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedROPRecallMailbox(t *testing.T, dir string, raw []byte, read bool) objectstore.MessageInfo {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if read {
		if err := st.SetMessageReadState(info.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	return info
}

func ropFolderCount(t *testing.T, dir string, fid int64) int {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		t.Fatal(err)
	}
	return len(objs)
}

func composeAndSaveROP(t *testing.T, sess *Session, logonH uint32, props mapi.PropertyValues, recips []string) uint32 {
	t.Helper()
	h := dispatchOK(t, sess, buildCreateMessage(0, 1, uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDDraft))), ropCreateMessage, "CreateMessage", logonH, 0xFFFFFFFF)
	msgH := h[1]
	ropOK(t, dispatchOn(sess, buildSetProperties(0, props), msgH), ropSetProperties, "SetProperties")
	if len(recips) > 0 {
		rows := make([][]byte, 0, len(recips))
		for i, addr := range recips {
			rows = append(rows, buildSMTPRecipientRow(uint32(i), mapi.RecipTo, addr, addr))
		}
		ropOK(t, dispatchOn(sess, buildModifyRecipients(0, []mapi.PropTag{mapi.PrSmtpAddress}, rows...), msgH), ropModifyRecipients, "ModifyRecipients")
	}
	ropOK(t, dispatchOn(sess, buildSaveChangesMessage(0, 1), logonH, msgH), ropSaveChangesMessage, "SaveChangesMessage")
	return msgH
}

func assertROPInboxReport(t *testing.T, dir, targetMsgID string, wantLines ...string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("sender inbox count = %d, want 1 recall report", len(msgs))
	}
	rep, err := st.OpenMessage(msgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := stringProp(rep.Props, mapi.PrMessageClass); got != "IPM.Recall.Report" {
		t.Fatalf("report PrMessageClass = %q, want IPM.Recall.Report", got)
	}
	if got := stringProp(rep.Props, mapi.PrOriginalMessageID); got != targetMsgID {
		t.Fatalf("report PrOriginalMessageID = %q, want %q", got, targetMsgID)
	}
	body := stringProp(rep.Props, mapi.PrBody)
	for _, want := range wantLines {
		if !ropContains(body, want) {
			t.Errorf("report body missing %q:\n%s", want, body)
		}
	}
}

func ropContains(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

// TestSubmitRecallInterceptsAndReports verifies RopSubmitMessage intercepts
// IPM.Outlook.Recall, retracts unread same-org copies, preserves read and
// cross-org copies, files no Sent copy, consumes the draft, and writes an
// IPM.Recall.Report into the sender's Inbox.
func TestSubmitRecallInterceptsAndReports(t *testing.T) {
	aliceDir, bobDir, carolDir, daveDir := provisionedDir(t), provisionedDir(t), provisionedDir(t), provisionedDir(t)
	targetID := "<rop-recall-1@hermex.test>"
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test, carol@hermex.test, dave@other.test\r\nMessage-ID: " + targetID + "\r\nSubject: Secret Plan\r\n\r\nBody\r\n")
	seedROPRecallMailbox(t, bobDir, raw, false)
	seedROPRecallMailbox(t, carolDir, raw, true)
	seedROPRecallMailbox(t, daveDir, raw, false)

	accounts := directory.StaticAccounts{
		"alice@hermex.test": {MailboxPath: aliceDir},
		"bob@hermex.test":   {MailboxPath: bobDir},
		"carol@hermex.test": {MailboxPath: carolDir},
		"dave@other.test":   {MailboxPath: daveDir},
	}
	sess := NewSession(aliceDir, accounts, "alice@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]

	msgH := composeAndSaveROP(t, sess, logonH, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Outlook.Recall"},
		{Tag: mapi.PrSubject, Value: "Recall: Secret Plan"},
		{Tag: mapi.PrOriginalMessageID, Value: targetID},
	}, []string{"bob@hermex.test", "carol@hermex.test", "dave@other.test"})
	ropOK(t, dispatchOn(sess, buildSubmitMessage(0), msgH), ropSubmitMessage, "SubmitMessage")

	if got := ropFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)); got != 0 {
		t.Errorf("bob inbox = %d, want 0 (unread copy recalled and no recall mail delivered)", got)
	}
	if got := ropFolderCount(t, carolDir, int64(mapi.PrivateFIDInbox)); got != 1 {
		t.Errorf("carol inbox = %d, want 1 (read copy kept and no recall mail delivered)", got)
	}
	if got := ropFolderCount(t, daveDir, int64(mapi.PrivateFIDInbox)); got != 1 {
		t.Errorf("dave inbox = %d, want 1 (other org kept and no recall mail delivered)", got)
	}
	if got := ropFolderCount(t, aliceDir, int64(mapi.PrivateFIDSentItems)); got != 0 {
		t.Errorf("alice sent = %d, want 0 (recall control command files no Sent copy)", got)
	}
	if got := ropFolderCount(t, aliceDir, int64(mapi.PrivateFIDDraft)); got != 0 {
		t.Errorf("alice drafts = %d, want 0 (recall draft consumed)", got)
	}
	assertROPInboxReport(t, aliceDir, targetID, "bob@hermex.test: recalled", "carol@hermex.test: read", "dave@other.test: unavailable")
}

// TestSubmitRecallRefusesMissingTargetAndSpoofedSender verifies hostile
// IPM.Outlook.Recall submissions fail closed without deleting messages or
// delivering recall requests.
func TestSubmitRecallRefusesMissingTargetAndSpoofedSender(t *testing.T) {
	aliceDir, bobDir, carolDir := provisionedDir(t), provisionedDir(t), provisionedDir(t)
	targetID := "<rop-recall-sec@hermex.test>"
	raw := []byte("From: alice@hermex.test\r\nTo: carol@hermex.test\r\nMessage-ID: " + targetID + "\r\nSubject: Note\r\n\r\nBody\r\n")
	seedROPRecallMailbox(t, carolDir, raw, false)

	accounts := directory.StaticAccounts{
		"alice@hermex.test": {MailboxPath: aliceDir},
		"bob@hermex.test":   {MailboxPath: bobDir},
		"carol@hermex.test": {MailboxPath: carolDir},
	}
	sess := NewSession(bobDir, accounts, "bob@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]

	missingH := composeAndSaveROP(t, sess, logonH, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Outlook.Recall"},
		{Tag: mapi.PrSubject, Value: "Recall: Missing Target"},
	}, []string{"carol@hermex.test"})
	wantEC(t, dispatchOn(sess, buildSubmitMessage(0), missingH), ropSubmitMessage, ecInvalidParam, "missing target id")

	spoofH := composeAndSaveROP(t, sess, logonH, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Outlook.Recall"},
		{Tag: mapi.PrSubject, Value: "Recall: Spoof"},
		{Tag: mapi.PrOriginalMessageID, Value: targetID},
		{Tag: mapi.PrSentRepresentingSmtpAddress, Value: "alice@hermex.test"},
	}, []string{"carol@hermex.test"})
	wantEC(t, dispatchOn(sess, buildSubmitMessage(0), spoofH), ropSubmitMessage, ecAccessDenied, "spoofed representing sender")

	if got := ropFolderCount(t, carolDir, int64(mapi.PrivateFIDInbox)); got != 1 {
		t.Errorf("carol inbox = %d, want 1 (refused recalls keep inbox unchanged)", got)
	}
	if got := ropFolderCount(t, bobDir, int64(mapi.PrivateFIDDraft)); got != 2 {
		t.Errorf("bob drafts = %d, want 2 (refused recall drafts preserved)", got)
	}
}

// TestTransportSendRecallIntercepts verifies RopTransportSend shares the same
// IPM.Outlook.Recall interception, draft cleanup, and report generation.
func TestTransportSendRecallIntercepts(t *testing.T) {
	aliceDir, bobDir := provisionedDir(t), provisionedDir(t)
	targetID := "<rop-transport-recall@hermex.test>"
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: " + targetID + "\r\nSubject: Oops\r\n\r\nBody\r\n")
	seedROPRecallMailbox(t, bobDir, raw, false)

	accounts := directory.StaticAccounts{
		"alice@hermex.test": {MailboxPath: aliceDir},
		"bob@hermex.test":   {MailboxPath: bobDir},
	}
	sess := NewSession(aliceDir, accounts, "alice@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]

	msgH := composeAndSaveROP(t, sess, logonH, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Outlook.Recall"},
		{Tag: mapi.PrSubject, Value: "Recall: Oops"},
		{Tag: mapi.PrInReplyToID, Value: targetID},
	}, []string{"bob@hermex.test"})
	ropOK(t, dispatchOn(sess, buildTransportHeaderOnly(ropTransportSend, 0), msgH), ropTransportSend, "TransportSend recall")

	if got := ropFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox)); got != 0 {
		t.Errorf("bob inbox = %d, want 0", got)
	}
	if got := ropFolderCount(t, aliceDir, int64(mapi.PrivateFIDDraft)); got != 0 {
		t.Errorf("alice drafts = %d, want 0", got)
	}
	assertROPInboxReport(t, aliceDir, targetID, "bob@hermex.test: recalled")
}
