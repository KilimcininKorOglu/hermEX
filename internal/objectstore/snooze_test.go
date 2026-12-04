package objectstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func mustSnooze(t *testing.T, st *Store, fid int64, uid uint32, until time.Time) SnoozedMessage {
	t.Helper()
	sn, err := st.SnoozeMessage(fid, uid, until)
	if err != nil {
		t.Fatalf("SnoozeMessage(fid=%d, uid=%d): %v", fid, uid, err)
	}
	return sn
}

func assertRestoredMetadata(t *testing.T, st *Store, msgID int64) {
	t.Helper()
	cats, err := st.GetCategories(msgID)
	if err != nil || len(cats) != 1 || cats[0] != "Urgent" {
		t.Errorf("categories after unsnooze = %v, err=%v", cats, err)
	}
	fl, err := st.GetFollowupFlag(msgID)
	if err != nil || fl.Status != FlagStatusFlagged || fl.Color != FlagColorBlue {
		t.Errorf("followup after unsnooze = %+v, err=%v", fl, err)
	}
}

func assertManualUnsnoozeRestored(t *testing.T, st *Store, uid uint32, origTime time.Time) {
	t.Helper()
	restored, dst, err := st.UnsnoozeMessage(uid, false, time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	if err != nil || dst != int64(mapi.PrivateFIDInbox) {
		t.Fatalf("UnsnoozeMessage err=%v dst=%d, want Inbox", err, dst)
	}
	if restored.Flags&FlagSeen == 0 || !restored.InternalDate.Equal(origTime) {
		t.Fatalf("manual unsnooze flags=%d date=%v, want seen and %v", restored.Flags, restored.InternalDate, origTime)
	}
	assertRestoredMetadata(t, st, restored.ID)
}

func seedUrgentMessage(t *testing.T, st *Store, origTime time.Time) MessageInfo {
	t.Helper()
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: <s1@hermex.test>\r\nSubject: Snooze test\r\n\r\nhello\r\n")
	info := mustAppendMessage(t, st, mapi.PrivateFIDInbox, raw, origTime, FlagSeen)
	if err := st.SetCategories(info.ID, []string{"Urgent"}); err != nil {
		t.Fatalf("SetCategories: %v", err)
	}
	if err := st.SetFollowupFlag(info.ID, FollowupFlag{Status: FlagStatusFlagged, Color: FlagColorBlue, Request: "Follow up"}); err != nil {
		t.Fatalf("SetFollowupFlag: %v", err)
	}
	return info
}

func TestSnoozeRescheduleAndManualUnsnooze(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	origTime := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	info := seedUrgentMessage(t, st, origTime)

	until1 := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	sn := mustSnooze(t, st, int64(mapi.PrivateFIDInbox), info.UID, until1)
	if sn.OrigFolderID != int64(mapi.PrivateFIDInbox) || !sn.SnoozeUntil.Equal(until1) {
		t.Errorf("got orig=%d until=%v", sn.OrigFolderID, sn.SnoozeUntil)
	}
	if len(mustListMessages(t, st, mapi.PrivateFIDInbox)) != 0 {
		t.Fatal("expected Inbox empty after snooze")
	}

	until2 := time.Date(2026, 5, 2, 8, 0, 0, 0, time.UTC)
	sn2 := mustSnooze(t, st, int64(mapi.PrivateFIDSnoozed), sn.Info.UID, until2)
	if sn2.OrigFolderID != int64(mapi.PrivateFIDInbox) {
		t.Errorf("rescheduled OrigFolderID = %d, want Inbox", sn2.OrigFolderID)
	}
	list, err := st.ListSnoozedMessages()
	if err != nil || len(list) != 1 || !list[0].SnoozeUntil.Equal(until2) {
		t.Fatalf("ListSnoozedMessages = %+v, err=%v", list, err)
	}
	assertManualUnsnoozeRestored(t, st, sn2.Info.UID, origTime)
}

func assertAwakenedProcessDueFolders(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	inbox := mustListMessages(t, st, mapi.PrivateFIDInbox)
	if len(inbox) != 1 || inbox[0].Subject != "First" {
		t.Fatalf("inbox after awaken = %+v, want First", inbox)
	}
	if inbox[0].Flags&FlagSeen != 0 || !inbox[0].InternalDate.Equal(now) {
		t.Errorf("awakened inbox flags=%d date=%v, want unread and %v", inbox[0].Flags, inbox[0].InternalDate, now)
	}
	arch := mustListMessages(t, st, mapi.PrivateFIDArchive)
	if len(arch) != 1 || arch[0].Subject != "Second" || arch[0].Flags&FlagSeen != 0 {
		t.Fatalf("archive after awaken = %+v", arch)
	}
	rem := mustListMessages(t, st, mapi.PrivateFIDSnoozed)
	if len(rem) != 1 || rem[0].Subject != "Future" {
		t.Fatalf("remaining snoozed = %+v, want Future", rem)
	}
}

func TestSnoozeProcessDueAwakensUnreadTopAndFallsBackWhenOrigDeleted(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	parent := int64(mapi.PrivateFIDIPMSubtree)
	customFID, err := st.CreateFolder(&parent, "Projects")
	if err != nil {
		t.Fatal(err)
	}
	oldDate := time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC)
	dueSoon := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	dueLater := time.Date(2026, 5, 1, 18, 0, 0, 0, time.UTC)

	m1 := mustAppendMessage(t, st, customFID, []byte("From: a@t\r\nSubject: First\r\n\r\n1\r\n"), oldDate, FlagSeen)
	m2 := mustAppendMessage(t, st, mapi.PrivateFIDArchive, []byte("From: b@t\r\nSubject: Second\r\n\r\n2\r\n"), oldDate, FlagSeen)
	m3 := mustAppendMessage(t, st, mapi.PrivateFIDInbox, []byte("From: c@t\r\nSubject: Future\r\n\r\n3\r\n"), oldDate, FlagSeen)

	mustSnooze(t, st, customFID, m1.UID, dueSoon)
	mustSnooze(t, st, int64(mapi.PrivateFIDArchive), m2.UID, dueSoon)
	mustSnooze(t, st, int64(mapi.PrivateFIDInbox), m3.UID, dueLater)

	if err := st.DeleteFolder(customFID); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 5, 1, 12, 1, 0, 0, time.UTC)
	stats, err := st.ProcessDueSnoozes(context.Background(), now)
	if err != nil || stats.Scanned != 3 || stats.Awakened != 2 || stats.Failed != 0 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
	assertAwakenedProcessDueFolders(t, st, now)
}

func TestSnoozeAwakenOnThreadReply(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	rootRaw := []byte("From: a@t\r\nTo: b@t\r\nMessage-ID: <root@t>\r\nSubject: Thread\r\n\r\nhello\r\n")
	rootInfo := mustAppendMessage(t, st, mapi.PrivateFIDInbox, rootRaw, time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC), FlagSeen)
	mustSnooze(t, st, int64(mapi.PrivateFIDInbox), rootInfo.UID, time.Date(2026, 5, 10, 9, 0, 0, 0, time.UTC))

	replyRaw := []byte("From: a@t\r\nTo: b@t\r\nMessage-ID: <reply@t>\r\nIn-Reply-To: <root@t>\r\nReferences: <root@t>\r\nSubject: Re: Thread\r\n\r\nreply\r\n")
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	replyInfo := mustAppendMessage(t, st, mapi.PrivateFIDInbox, replyRaw, now, 0)

	awakened, err := st.AwakenSnoozedThread(replyInfo, now)
	if err != nil || awakened != 1 {
		t.Fatalf("AwakenSnoozedThread awakened=%d err=%v, want 1", awakened, err)
	}
	if len(mustListMessages(t, st, mapi.PrivateFIDSnoozed)) != 0 {
		t.Fatal("snoozed folder should be empty after thread reply awaken")
	}
	if len(mustListMessages(t, st, mapi.PrivateFIDInbox)) != 2 {
		t.Fatal("inbox len want 2")
	}
}

func TestSnoozeRejectsUnsupportedFolders(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	fids := []int64{mapi.PrivateFIDOutbox, mapi.PrivateFIDDraft, mapi.PrivateFIDDeletedItems}
	for i := range fids {
		m := mustAppendMessage(t, st, fids[i], []byte("From: a@t\r\nSubject: X\r\n\r\nhi\r\n"), time.Now().UTC(), 0)
		if res, err := st.SnoozeMessage(fids[i], m.UID, time.Now().UTC().Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "cannot snooze") || res.Info.UID != 0 {
			t.Errorf("fid %#x SnoozeMessage res=%+v err=%v, want cannot snooze error", fids[i], res, err)
		}
	}
}
