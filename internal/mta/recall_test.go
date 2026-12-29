package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestRecallClassAndTargetExtraction(t *testing.T) {
	if !IsRecallClass("IPM.Outlook.Recall") || !IsRecallClass("  ipm.outlook.recall ") {
		t.Errorf("IsRecallClass rejected valid IPM.Outlook.Recall")
	}
	for _, other := range []string{"", "IPM.Note", "IPM.Outlook.Recall.Report", "IPM.Recall.Report"} {
		if IsRecallClass(other) {
			t.Errorf("IsRecallClass(%q) = true, want false", other)
		}
	}
	if got := ExtractRecallTargetID(mapi.PropertyValues{{Tag: mapi.PrOriginalMessageID, Value: " <orig@h.test> "}}, nil); got != "<orig@h.test>" {
		t.Errorf("PrOriginalMessageID = %q", got)
	}
	if got := ExtractRecallTargetID(mapi.PropertyValues{{Tag: mapi.PrInReplyToID, Value: "<reply@h.test>"}}, nil); got != "<reply@h.test>" {
		t.Errorf("PrInReplyToID = %q", got)
	}
	raw := []byte("From: a@h.test\r\nOriginal-Message-ID: <hdr-orig@h.test>\r\nIn-Reply-To: <hdr-irt@h.test>\r\n\r\nbody\r\n")
	if got := ExtractRecallTargetID(nil, raw); got != "<hdr-orig@h.test>" {
		t.Errorf("MIME Original-Message-ID = %q", got)
	}
	rawIRT := []byte("From: a@h.test\r\nIn-Reply-To: <hdr-irt@h.test>\r\n\r\nbody\r\n")
	if got := ExtractRecallTargetID(nil, rawIRT); got != "<hdr-irt@h.test>" {
		t.Errorf("MIME In-Reply-To = %q", got)
	}
	if got := ExtractRecallTargetID(nil, []byte("not headers")); got != "" {
		t.Errorf("malformed raw = %q, want empty", got)
	}
}

func seedMTARecallInbox(t *testing.T, dir string, raw []byte) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := st.AppendMessage(mapi.PrivateFIDInbox, raw, time.Now(), 0); err != nil || info.ID == 0 {
		t.Fatalf("seed append id=%d err=%v", info.ID, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertMTARecallReport(t *testing.T, st *objectstore.Store) {
	t.Helper()
	msgs, err := st.ListMessages(mapi.PrivateFIDInbox)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("report count = %d err=%v, want 1", len(msgs), err)
	}
	rep, err := st.OpenMessage(msgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	gotClass, okClass := rep.Props.Get(mapi.PrMessageClass)
	if !okClass || gotClass != RecallReportClass {
		t.Errorf("report class = %v, want %s", gotClass, RecallReportClass)
	}
	gotSubj, okSubj := rep.Props.Get(mapi.PrSubject)
	if !okSubj || gotSubj != "Message Recall Report: Proposal" {
		t.Errorf("report subject = %v, want Message Recall Report: Proposal", gotSubj)
	}
}

func TestExecuteRecallAndFileReport(t *testing.T) {
	aliceDir, bobDir, daveDir := t.TempDir(), t.TempDir(), t.TempDir()
	targetID := "<mta-recall-1@hermex.test>"
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test, dave@other.test\r\nMessage-ID: " + targetID + "\r\nSubject: Proposal\r\n\r\nBody\r\n")
	seedMTARecallInbox(t, bobDir, raw)
	seedMTARecallInbox(t, daveDir, raw)

	aliceSt, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := aliceSt.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()

	accounts := directory.StaticAccounts{
		"alice@hermex.test": {MailboxPath: aliceDir},
		"bob@hermex.test":   {MailboxPath: bobDir},
		"dave@other.test":   {MailboxPath: daveDir},
	}
	results, recalled := ExecuteRecall(accounts, "alice@hermex.test", targetID, []string{
		"bob@hermex.test", "BOB@hermex.test", "dave@other.test", "ext@external.invalid",
	}, RecallOptions{})
	if recalled != 1 || len(results) != 3 {
		t.Fatalf("ExecuteRecall = (%d, %+v), want (1, 3 deduped results)", recalled, results)
	}
	if results[0].Status != "recalled" || results[1].Status != "unavailable" || results[2].Status != "unavailable" {
		t.Errorf("unexpected results = %+v", results)
	}
	if err := BuildAndFileRecallReport(aliceSt, "alice@hermex.test", "Recall: Proposal", targetID, results, recalled, time.Now()); err != nil {
		t.Fatal(err)
	}
	assertMTARecallReport(t, aliceSt)
}
