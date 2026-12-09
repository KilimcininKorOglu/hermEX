package objectstore

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

// TestFollowupFlagRoundTrip checks that a flagged follow-up (status + color +
// request text + due date) round-trips, and that a flagged status sets the IMAP
// \Flagged bit so IMAP clients still see the message as flagged.
func TestFollowupFlagRoundTrip(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	info, err := s.AppendMessage(inbox, []byte("From: a@b.test\r\nSubject: x\r\n\r\nbody"), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}

	due := time.Unix(1800000000, 0).UTC()
	if err := s.SetFollowupFlag(info.ID, FollowupFlag{Status: FlagStatusFlagged, Color: FlagColorRed, Request: "Follow up", DueBy: due}); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetFollowupFlag(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != FlagStatusFlagged || got.Color != FlagColorRed || got.Request != "Follow up" {
		t.Errorf("flag = %+v, want flagged/red/\"Follow up\"", got)
	}
	if !got.DueBy.Equal(due) {
		t.Errorf("DueBy = %v, want %v", got.DueBy, due)
	}
	if !messageFlagged(t, s, inbox, info.ID) {
		t.Error("flagged status did not set the IMAP \\Flagged bit")
	}
}

// TestFollowupFlagCompleteAndClear checks that completing a flag records a
// complete time and clears \Flagged, and that clearing returns the message to no
// flag with \Flagged still clear.
func TestFollowupFlagCompleteAndClear(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	info := mustAppendMessage(t, s, inbox, []byte("From: a@b.test\r\nSubject: y\r\n\r\nbody"), time.Unix(1700000000, 0), 0)

	mustNoErr(t, "set followup flag",
		s.SetFollowupFlag(info.ID, FollowupFlag{Status: FlagStatusFlagged, Color: FlagColorBlue}))
	mustNoErr(t, "complete followup flag",
		s.SetFollowupFlag(info.ID, FollowupFlag{Status: FlagStatusComplete}))
	got := mustFollowupFlag(t, s, info.ID)
	wantEq(t, "status", got.Status, FlagStatusComplete)
	if got.Complete.IsZero() {
		t.Error("complete time not recorded")
	}
	wantEq(t, `\Flagged after completing a flag`, messageFlagged(t, s, inbox, info.ID), false)

	mustNoErr(t, "clear followup flag", s.ClearFollowupFlag(info.ID))
	wantEq(t, "status after clear", mustFollowupFlag(t, s, info.ID).Status, FlagStatusNone)
	wantEq(t, `\Flagged after clearing a flag`, messageFlagged(t, s, inbox, info.ID), false)
}

// TestFollowupAndCategoriesOnAMissingMessage proves a flag or category write
// aimed at a message id the store does not hold (a stale or forged client id) is
// refused with ErrNotFound and creates no property row.
func TestFollowupAndCategoriesOnAMissingMessage(t *testing.T) {
	s := openSeededStore(t)
	const missing = int64(987654)
	before := countRows(t, s, `SELECT COUNT(*) FROM message_properties`)
	if err := s.SetFollowupFlag(missing, FollowupFlag{Status: FlagStatusFlagged}); !errors.Is(err, ErrNotFound) {
		t.Errorf("flag on a missing message: err = %v, want ErrNotFound", err)
	}
	if err := s.SetCategories(missing, []string{"Work"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("categories on a missing message: err = %v, want ErrNotFound", err)
	}
	// A delete-only edit goes through the same write and is refused the same way.
	if err := s.ModifyMessageProperties(missing, nil, mapi.PrSubject); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete-only edit on a missing message: err = %v, want ErrNotFound", err)
	}
	wantEq(t, "property rows after the refused writes", countRows(t, s, `SELECT COUNT(*) FROM message_properties`), before)
}

// mustFollowupFlag reads a message's follow-up flag.
func mustFollowupFlag(t *testing.T, s *Store, messageID int64) FollowupFlag {
	t.Helper()
	f, err := s.GetFollowupFlag(messageID)
	mustNoErr(t, "get followup flag", err)
	return f
}

// TestCategoriesRoundTrip checks the PidNameKeywords category list round-trips,
// and a message with no categories reads back as none.
func TestCategoriesRoundTrip(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	info, err := s.AppendMessage(inbox, []byte("From: a@b.test\r\nSubject: z\r\n\r\nbody"), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}

	if cats, err := s.GetCategories(info.ID); err != nil || cats != nil {
		t.Fatalf("fresh message categories = %v, %v; want nil, nil", cats, err)
	}
	want := []string{"Work", "Personal"}
	if err := s.SetCategories(info.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCategories(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "Work" || got[1] != "Personal" {
		t.Errorf("categories = %v, want %v", got, want)
	}
}

// TestCategoriesOfReadsSeveralMessages checks the batch read the message list
// uses: every labelled message maps to its own labels, and a message without
// labels, or with a cleared list, has no entry.
func TestCategoriesOfReadsSeveralMessages(t *testing.T) {
	s := openSeededStore(t)
	ids := appendPlainMessages(t, s, 3)
	if got, err := s.CategoriesOf(ids); err != nil || len(got) != 0 {
		t.Fatalf("categories before any label = %v, %v; want none", got, err)
	}
	for i, cats := range [][]string{{"Work"}, {}, {"Red", "Blue"}} {
		if err := s.SetCategories(ids[i], cats); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.CategoriesOf(ids)
	if err != nil {
		t.Fatal(err)
	}
	summary := fmt.Sprintf("%d %s %s", len(got), strings.Join(got[ids[0]], ","), strings.Join(got[ids[2]], ","))
	if summary != "2 Work Red,Blue" {
		t.Errorf("categories = %v, want Work on %d and Red,Blue on %d only", got, ids[0], ids[2])
	}
}

// appendPlainMessages files n minimal messages in the inbox and returns their ids.
func appendPlainMessages(t *testing.T, s *Store, n int) []int64 {
	t.Helper()
	ids := make([]int64, 0, n)
	for range n {
		info, err := s.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@b.test\r\nSubject: z\r\n\r\nbody"), time.Unix(1700000000, 0), 0)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, info.ID)
	}
	return ids
}

// messageFlagged reports the IMAP \Flagged bit for a message id, read back
// through the index.
func messageFlagged(t *testing.T, s *Store, folderID, messageID int64) bool {
	t.Helper()
	msgs, err := s.ListMessages(folderID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.ID == messageID {
			return m.Flags&FlagFlagged != 0
		}
	}
	t.Fatalf("message %d not found in folder %d", messageID, folderID)
	return false
}

func TestFollowupFlagReminderAndCompletedDates(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	info := mustAppendMessage(t, s, inbox, []byte("From: a@b.test\r\nSubject: orig\r\n\r\nbody"), time.Unix(1700000000, 0), 0)

	beforeMS, err := s.FolderHighestModSeq(inbox)
	mustNoErr(t, "before modseq", err)

	start := time.Unix(1800000000, 0).UTC()
	due := time.Unix(1800086400, 0).UTC()
	rem := time.Unix(1800043200, 0).UTC()
	done := time.Unix(1800050000, 0).UTC()
	mustNoErr(t, "SetFollowupFlag full", s.SetFollowupFlag(info.ID, FollowupFlag{
		Status:       FlagStatusFlagged,
		Color:        FlagColorRed,
		Request:      "Call back",
		Subject:      "Follow up call",
		Start:        start,
		DueBy:        due,
		ReminderSet:  true,
		ReminderTime: rem,
	}))

	got := mustFollowupFlag(t, s, info.ID)
	wantEq(t, "Subject", got.Subject, "Follow up call")
	wantEq(t, "ReminderSet", got.ReminderSet, true)
	if !got.ReminderTime.Equal(rem) || !got.Start.Equal(start) || !got.DueBy.Equal(due) {
		t.Fatalf("dates mismatch: got=%+v", got)
	}

	afterMS, err := s.FolderHighestModSeq(inbox)
	mustNoErr(t, "after modseq", err)
	if afterMS <= beforeMS {
		t.Fatalf("modseq did not advance: before=%d after=%d", beforeMS, afterMS)
	}

	mustNoErr(t, "SetFollowupFlag complete", s.SetFollowupFlag(info.ID, FollowupFlag{
		Status:        FlagStatusComplete,
		Complete:      done,
		DateCompleted: done,
	}))
	gotDone := mustFollowupFlag(t, s, info.ID)
	wantEq(t, "Status", gotDone.Status, FlagStatusComplete)
	if !gotDone.DateCompleted.Equal(done) {
		t.Fatalf("DateCompleted = %v, want %v", gotDone.DateCompleted, done)
	}

	mustNoErr(t, "ClearFollowupFlag", s.ClearFollowupFlag(info.ID))
	cleared := mustFollowupFlag(t, s, info.ID)
	wantEq(t, "cleared ReminderSet", cleared.ReminderSet, false)
	wantEq(t, "cleared Subject", cleared.Subject, "")
}
