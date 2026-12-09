package meeting

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

type routingHarness struct {
	bossDir string
	del1Dir string
	del2Dir string
	accs    directory.StaticAccounts
}

func newRoutingHarness(t *testing.T, mode string, del1Copies bool) routingHarness {
	t.Helper()
	root := t.TempDir()
	h := routingHarness{
		bossDir: filepath.Join(root, "boss"),
		del1Dir: filepath.Join(root, "del1"),
		del2Dir: filepath.Join(root, "del2"),
	}
	h.accs = directory.StaticAccounts{
		"boss@hermex.test": {MailboxPath: h.bossDir},
		"del1@hermex.test": {MailboxPath: h.del1Dir},
		"del2@hermex.test": {MailboxPath: h.del2Dir},
	}
	for i := range []string{h.bossDir, h.del1Dir, h.del2Dir} {
		dir := []string{h.bossDir, h.del1Dir, h.del2Dir}[i]
		st, err := objectstore.Open(dir)
		if err != nil {
			t.Fatalf("open %s: %v", dir, err)
		}
		mustClose(t, st, "init mailbox")
	}
	st, err := objectstore.Open(h.bossDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetDelegates([]string{"del1@hermex.test", "del2@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	err = st.SetDelegateSettings(objectstore.DelegateSettings{
		DeliverMeetingRequests: mode,
		Flags: map[string]objectstore.DelegateFlags{
			"del1@hermex.test": {ReceiveCopiesOfMeetingMessages: del1Copies},
			"del2@hermex.test": {ReceiveCopiesOfMeetingMessages: false},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st, "boss settings")
	useDeliveryHooks(t)
	return h
}

func sampleMeetingInviteRaw(extraHdr string) []byte {
	return []byte("From: organizer@hermex.test\r\n" +
		"To: boss@hermex.test\r\n" +
		"Subject: Delegate Meeting\r\n" +
		extraHdr +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\n" +
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n" +
		"UID:del-route-1\r\nDTSTART:20260710T100000Z\r\nDTEND:20260710T110000Z\r\n" +
		"ORGANIZER:mailto:organizer@hermex.test\r\nATTENDEE:mailto:boss@hermex.test\r\n" +
		"SUMMARY:Delegate Meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
}

func inboxMessagesOf(t *testing.T, dir string) []objectstore.MessageInfo {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st, "list inbox")
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	return msgs
}

func deliverMeetingToBoss(t *testing.T, h routingHarness, extraHdr string) {
	t.Helper()
	unres, err := mta.Deliver(h.accs, "organizer@hermex.test", []string{"boss@hermex.test"}, sampleMeetingInviteRaw(extraHdr), time.Now().UTC())
	if err != nil || len(unres) != 0 {
		t.Fatalf("Deliver: unres=%v err=%v", unres, err)
	}
}

func TestDelegateMeetingRoutingNoForwardAndMe(t *testing.T) {
	hNo := newRoutingHarness(t, objectstore.DeliverNoForward, true)
	deliverMeetingToBoss(t, hNo, "")
	if got := len(inboxMessagesOf(t, hNo.bossDir)); got != 1 {
		t.Fatalf("NoForward boss inbox=%d, want 1", got)
	}
	if got := len(inboxMessagesOf(t, hNo.del1Dir)); got != 0 {
		t.Fatalf("NoForward del1 inbox=%d, want 0", got)
	}

	hMe := newRoutingHarness(t, objectstore.DeliverDelegatesAndMe, true)
	deliverMeetingToBoss(t, hMe, "")
	bossMsgs := inboxMessagesOf(t, hMe.bossDir)
	del1Msgs := inboxMessagesOf(t, hMe.del1Dir)
	if len(bossMsgs) != 1 || len(del1Msgs) != 1 || len(inboxMessagesOf(t, hMe.del2Dir)) != 0 {
		t.Fatalf("counts mismatch: boss=%d del1=%d del2=%d", len(bossMsgs), len(del1Msgs), len(inboxMessagesOf(t, hMe.del2Dir)))
	}
	assertRoutedHeaderAndClass(t, hMe.bossDir, bossMsgs[0].ID, "IPM.Schedule.Meeting.Request")
	assertRoutedCopyHeader(t, hMe.del1Dir, del1Msgs[0].UID)
}

func TestDelegateMeetingRoutingSendInfoMode(t *testing.T) {
	h := newRoutingHarness(t, objectstore.DeliverDelegatesAndSendInfo, true)
	deliverMeetingToBoss(t, h, "")
	bossMsgs := inboxMessagesOf(t, h.bossDir)
	if len(bossMsgs) != 1 || len(inboxMessagesOf(t, h.del1Dir)) != 1 {
		t.Fatalf("unexpected delivery counts: boss=%d del1=%d", len(bossMsgs), len(inboxMessagesOf(t, h.del1Dir)))
	}
	assertRoutedHeaderAndClass(t, h.bossDir, bossMsgs[0].ID, "IPM.Note")
}

func TestDelegateMeetingRoutingDelegatesOnlyAndLoopGuard(t *testing.T) {
	hOnly := newRoutingHarness(t, objectstore.DeliverDelegatesOnly, true)
	deliverMeetingToBoss(t, hOnly, "")
	if got := len(inboxMessagesOf(t, hOnly.bossDir)); got != 0 {
		t.Fatalf("boss inbox=%d, want 0 (soft-deleted)", got)
	}
	if got := len(inboxMessagesOf(t, hOnly.del1Dir)); got != 1 {
		t.Fatalf("del1 inbox=%d, want 1", got)
	}

	hFall := newRoutingHarness(t, objectstore.DeliverDelegatesOnly, false)
	deliverMeetingToBoss(t, hFall, "")
	if got := len(inboxMessagesOf(t, hFall.bossDir)); got != 1 {
		t.Fatalf("boss inbox=%d, want 1 fallback copy", got)
	}

	hLoop := newRoutingHarness(t, objectstore.DeliverDelegatesAndMe, true)
	deliverMeetingToBoss(t, hLoop, "X-Hermex-Delegate-Routed: 1\r\n")
	if got := len(inboxMessagesOf(t, hLoop.del1Dir)); got != 0 {
		t.Fatalf("del1 inbox=%d, want 0 with loop-guard header", got)
	}
}

func assertRoutedHeaderAndClass(t *testing.T, dir string, msgID int64, wantCls string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st, "check class")
	props, err := st.GetMessageProperties(msgID, mapi.PrMessageClass)
	if err != nil {
		t.Fatal(err)
	}
	if got := propStr(props, mapi.PrMessageClass); got != wantCls {
		t.Errorf("PrMessageClass = %q, want %q", got, wantCls)
	}
}

func assertRoutedCopyHeader(t *testing.T, dir string, uid uint32) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st, "check routed hdr")
	raw, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), uid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("X-Hermex-Delegate-Routed: 1")) {
		t.Errorf("delegate copy missing loop-guard header:\n%s", raw)
	}
}
