package objectstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func seedZAPTestMessage(t *testing.T, st *Store, fid int64, raw string, when time.Time, read bool) MessageInfo {
	t.Helper()
	var flags int64
	if read {
		flags = FlagSeen
	}
	info, err := st.AppendMessage(fid, []byte(raw), when, flags)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	return info
}

func TestExecuteZAPCriteriaExclusionsAndRollback(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	now := time.Now().UTC()
	payload := "evil-bin-data"
	attSum := sha256.Sum256([]byte(payload))
	attHex := hex.EncodeToString(attSum[:])

	inboxRaw := "Message-ID: <phish-1@evil.test>\r\nFrom: attacker@evil.test\r\nTo: alice@local.test\r\nSubject: Verify\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nClick https://login.bad-domain.test/reset\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"inv.bin\"\r\n\r\n" + payload + "\r\n--B--\r\n"
	sentRaw := "Message-ID: <phish-1@evil.test>\r\nFrom: alice@local.test\r\nTo: bob@local.test\r\nSubject: Forwarded\r\n\r\nKeep sent\r\n"

	seedZAPTestMessage(t, st, mapi.PrivateFIDInbox, inboxRaw, now, true)
	seedZAPTestMessage(t, st, mapi.PrivateFIDSentItems, sentRaw, now, true)

	assertZAPCriteriaMatches(t, st, attHex, now)
	assertZAPQuarantineAndRollback(t, st, attHex)
	assertZAPMoveToJunkAndRollback(t, st, now)
}

func assertZAPCriteriaMatches(t *testing.T, st *Store, attHex string, now time.Time) {
	t.Helper()
	cases := []struct {
		name string
		opts ZAPScanOpts
	}{
		{"message_id", ZAPScanOpts{DryRun: true, MessageIDs: []string{"<phish-1@evil.test>"}}},
		{"sender_domain", ZAPScanOpts{DryRun: true, Senders: []string{"evil.test"}}},
		{"url_domain", ZAPScanOpts{DryRun: true, URLs: []string{"bad-domain.test"}}},
		{"attachment_sha256", ZAPScanOpts{DryRun: true, AttachmentSHA: []string{attHex}}},
		{"clamav", ZAPScanOpts{DryRun: true, UseClamAV: true}},
	}
	avFn := func([]byte) (ZAPAVResult, error) { return ZAPAVResult{Infected: true, VirusName: "Eicar-Test"}, nil }
	for i := range cases {
		res, err := st.ExecuteZAP(context.Background(), cases[i].opts, avFn)
		if err != nil || res.MessagesMatched != 1 || res.MessagesPurged != 0 || res.MessagesScanned != 1 {
			t.Fatalf("%s dry-run = %+v err=%v, want scanned=1 matched=1 purged=0", cases[i].name, res, err)
		}
	}
	oldRes, err := st.ExecuteZAP(context.Background(), ZAPScanOpts{DryRun: true, Senders: []string{"evil.test"}, LookbackSince: now.Add(time.Hour)}, nil)
	if err != nil || oldRes.MessagesScanned != 0 {
		t.Fatalf("lookback filter failed: %+v err=%v", oldRes, err)
	}
}

func assertZAPQuarantineAndRollback(t *testing.T, st *Store, attHex string) {
	t.Helper()
	res, err := st.ExecuteZAP(context.Background(), ZAPScanOpts{Action: ZAPActionQuarantine, AttachmentSHA: []string{attHex}}, nil)
	if err != nil || res.MessagesPurged != 1 || len(res.Items[0].RawEML) == 0 {
		t.Fatalf("quarantine execute = %+v err=%v", res, err)
	}
	if msgs, lErr := st.ListMessages(mapi.PrivateFIDInbox); lErr != nil || len(msgs) != 0 {
		t.Fatalf("inbox not emptied after quarantine: len=%d err=%v", len(msgs), lErr)
	}
	it := res.Items[0]
	if err := st.RollbackZAPItem(it.OrigFolderID, it.MessageID, it.NewMessageID, ZAPActionQuarantine); err != nil {
		t.Fatalf("RollbackZAPItem quarantine: %v", err)
	}
	if msgs, lErr := st.ListMessages(mapi.PrivateFIDInbox); lErr != nil || len(msgs) != 1 {
		t.Fatalf("inbox not restored after rollback: len=%d err=%v", len(msgs), lErr)
	}
}

func assertZAPMoveToJunkAndRollback(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	res, err := st.ExecuteZAP(context.Background(), ZAPScanOpts{Action: ZAPActionMoveToJunk, Senders: []string{"attacker@evil.test"}, LookbackSince: now.Add(-time.Hour)}, nil)
	if err != nil || res.MessagesPurged != 1 || res.Items[0].NewMessageID <= 0 {
		t.Fatalf("move_to_junk execute = %+v err=%v", res, err)
	}
	if junkMsgs, lErr := st.ListMessages(mapi.PrivateFIDJunk); lErr != nil || len(junkMsgs) != 1 {
		t.Fatalf("junk missing moved msg: len=%d err=%v", len(junkMsgs), lErr)
	}
	it := res.Items[0]
	if err := st.RollbackZAPItem(it.OrigFolderID, it.MessageID, it.NewMessageID, ZAPActionMoveToJunk); err != nil {
		t.Fatalf("RollbackZAPItem move_to_junk: %v", err)
	}
	inboxMsgs, err := st.ListMessages(mapi.PrivateFIDInbox)
	if err != nil || len(inboxMsgs) != 1 {
		t.Fatalf("inbox missing restored junk msg: len=%d err=%v", len(inboxMsgs), err)
	}
	raw := "Content-Type: multipart/mixed; boundary=\"X\"\r\n\r\n--X\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\n\r\nhello\r\n--X--\r\n"
	if hashes := ExtractAttachmentSHA256s([]byte(raw)); len(hashes) != 1 {
		t.Fatalf("ExtractAttachmentSHA256s = %v, want 1 hash", hashes)
	}
}
