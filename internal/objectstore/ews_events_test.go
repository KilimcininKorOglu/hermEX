package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func openTestEventStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	return st
}

func mustNoObjErr(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func TestEWSEventMoveCopyNewMail(t *testing.T) {
	st := openTestEventStore(t)
	baseSeq, err := st.LatestEWSEventSeq()
	mustNoObjErr(t, "latest seq", err)

	raw := []byte("From: bob@example.org\r\nTo: alice@hermex.test\r\nSubject: Event Mail\r\n\r\nBody")
	inInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoObjErr(t, "append inbox", err)

	events, seq1, err := st.ListEWSEventsSince(baseSeq, 50)
	mustNoObjErr(t, "list inbox events", err)
	if seq1 < baseSeq {
		t.Fatalf("seq1 = %d < baseSeq %d", seq1, baseSeq)
	}
	if !hasEventType(events, EWSEventCreated, inInfo.ID) || !hasEventType(events, EWSEventNewMail, inInfo.ID) {
		t.Fatalf("expected CreatedEvent + NewMailEvent, got %+v", events)
	}

	dstFolder, err := st.CreateFolder(nil, "DestEvents")
	mustNoObjErr(t, "create folder", err)

	seqBeforeCopy, err := st.LatestEWSEventSeq()
	mustNoObjErr(t, "seq before copy", err)
	copied, err := st.CopyMessage(int64(mapi.PrivateFIDInbox), inInfo.UID, dstFolder)
	mustNoObjErr(t, "copy msg", err)
	copyEvents, seqCopy, err := st.ListEWSEventsSince(seqBeforeCopy, 50)
	mustNoObjErr(t, "list copy events", err)
	if seqCopy <= seqBeforeCopy {
		t.Fatalf("seqCopy = %d <= seqBeforeCopy %d", seqCopy, seqBeforeCopy)
	}
	if !hasMoveCopyEvent(copyEvents, EWSEventCopied, copied.ID, dstFolder, inInfo.ID, int64(mapi.PrivateFIDInbox)) {
		t.Fatalf("expected CopiedEvent with old refs, got %+v", copyEvents)
	}

	seqBeforeMove, err := st.LatestEWSEventSeq()
	mustNoObjErr(t, "seq before move", err)
	moved, err := st.MoveMessage(dstFolder, copied.UID, int64(mapi.PrivateFIDDeletedItems))
	mustNoObjErr(t, "move msg", err)
	moveEvents, seqMove, err := st.ListEWSEventsSince(seqBeforeMove, 50)
	mustNoObjErr(t, "list move events", err)
	if seqMove <= seqBeforeMove {
		t.Fatalf("seqMove = %d <= seqBeforeMove %d", seqMove, seqBeforeMove)
	}
	if !hasMoveCopyEvent(moveEvents, EWSEventMoved, moved.ID, int64(mapi.PrivateFIDDeletedItems), copied.ID, dstFolder) {
		t.Fatalf("expected MovedEvent with old refs, got %+v", moveEvents)
	}
}

func TestEWSEventCalendarFreeBusyAndWatermark(t *testing.T) {
	st := openTestEventStore(t)
	seqBeforeCal, err := st.LatestEWSEventSeq()
	mustNoObjErr(t, "seq before cal", err)

	calID, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
			{Tag: mapi.PrSubject, Value: "Cal Busy"},
		},
	})
	mustNoObjErr(t, "create cal", err)
	calEvents, latestSeq, err := st.ListEWSEventsSince(seqBeforeCal, 50)
	mustNoObjErr(t, "list cal events", err)
	if !hasEventType(calEvents, EWSEventFreeBusyChanged, calID) {
		t.Fatalf("expected FreeBusyChangedEvent, got %+v", calEvents)
	}
	assertWatermarkChecks(t, st, latestSeq)
}

func assertWatermarkChecks(t *testing.T, st *Store, latestSeq int64) {
	t.Helper()
	okValid, err := st.ValidateEWSEventSeq(latestSeq)
	if err != nil || !okValid {
		t.Fatalf("valid latest seq %d returned ok=%v err=%v", latestSeq, okValid, err)
	}
	okFuture, err := st.ValidateEWSEventSeq(latestSeq + 100)
	if err != nil || okFuture {
		t.Fatalf("future seq should be invalid, got ok=%v err=%v", okFuture, err)
	}
	okNeg, err := st.ValidateEWSEventSeq(-1)
	if err != nil || okNeg {
		t.Fatalf("negative seq should be invalid, got ok=%v err=%v", okNeg, err)
	}
}

func hasEventType(events []EWSEvent, typ string, itemID int64) bool {
	for i := range events {
		ev := events[i]
		if ev.EventType == typ && ev.ItemID == itemID {
			return true
		}
	}
	return false
}

func hasMoveCopyEvent(events []EWSEvent, typ string, itemID, folderID, oldItemID, oldFolderID int64) bool {
	for i := range events {
		ev := events[i]
		if ev.EventType == typ && ev.ItemID == itemID && ev.FolderID == folderID &&
			ev.OldItemID == oldItemID && ev.OldFolderID == oldFolderID {
			return true
		}
	}
	return false
}

func TestDelegateSettingsStorage(t *testing.T) {
	st := openTestEventStore(t)
	err := st.SetDelegateSettings(DelegateSettings{
		DeliverMeetingRequests: DeliverDelegatesOnly,
		Flags: map[string]DelegateFlags{
			"Bob@Hermex.Test": {ReceiveCopiesOfMeetingMessages: true, ViewPrivateItems: true},
		},
	})
	mustNoObjErr(t, "set delegate settings", err)
	got, err := st.GetDelegateSettings()
	mustNoObjErr(t, "get delegate settings", err)
	if got.DeliverMeetingRequests != DeliverDelegatesOnly {
		t.Fatalf("DeliverMeetingRequests = %q, want %q", got.DeliverMeetingRequests, DeliverDelegatesOnly)
	}
	canPrivate, err := st.DelegateCanViewPrivate("bob@hermex.test")
	if err != nil || !canPrivate {
		t.Fatalf("DelegateCanViewPrivate = %v, %v; want true", canPrivate, err)
	}
}

func TestFollowupFlagStartDueClear(t *testing.T) {
	st := openTestEventStore(t)
	raw := []byte("From: a@example.org\r\nTo: b@example.org\r\nSubject: Flagged\r\n\r\nBody")
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoObjErr(t, "append", err)

	start := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)
	due := time.Date(2026, 7, 2, 17, 0, 0, 0, time.UTC)
	mustNoObjErr(t, "set flag", st.SetFollowupFlag(mi.ID, FollowupFlag{
		Status: FlagStatusFlagged, Color: FlagColorRed, Request: "Follow up", Start: start, DueBy: due,
	}))
	flg, err := st.GetFollowupFlag(mi.ID)
	mustNoObjErr(t, "get flag", err)
	if flg.Status != FlagStatusFlagged || !flg.Start.Equal(start) || !flg.DueBy.Equal(due) {
		t.Fatalf("GetFollowupFlag = %+v", flg)
	}
	mustNoObjErr(t, "clear flag", st.ClearFollowupFlag(mi.ID))
	cleared, err := st.GetFollowupFlag(mi.ID)
	mustNoObjErr(t, "get cleared flag", err)
	if cleared.Status != FlagStatusNone || !cleared.Start.IsZero() || !cleared.DueBy.IsZero() {
		t.Fatalf("ClearFollowupFlag left stale fields: %+v", cleared)
	}
}
