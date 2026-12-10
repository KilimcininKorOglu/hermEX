package objectstore

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func openTestMailStore(t *testing.T, name string) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatalf("Open(%s): %v", name, err)
	}
	t.Cleanup(func() { mustClose(t, s) })
	return s
}

func isObjectIDChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func isValidObjectID(id string) bool {
	if id == "" || len(id) > 255 || strings.EqualFold(id, "NIL") {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !isObjectIDChar(id[i]) {
			return false
		}
	}
	return true
}

func TestObjectIDCopyAndMovePreserveEmailID(t *testing.T) {
	s := openTestMailStore(t, "alice")
	raw := []byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: ID Test\r\n\r\nHello\r\n")
	past := time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)

	src, err := s.AppendMessage(int64(mapi.PrivateFIDInbox), raw, past, 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if !isValidObjectID(src.EmailID) || src.SaveDate.IsZero() {
		t.Fatalf("invalid initial metadata: emailID=%q saveDate=%v", src.EmailID, src.SaveDate)
	}

	copied, err := s.CopyMessage(int64(mapi.PrivateFIDInbox), src.UID, int64(mapi.PrivateFIDSentItems))
	if err != nil {
		t.Fatalf("CopyMessage: %v", err)
	}
	if copied.EmailID != src.EmailID {
		t.Errorf("RFC 8474 §5.1 CopyMessage EmailID mismatch: got %q, want %q", copied.EmailID, src.EmailID)
	}
	if !copied.InternalDate.Equal(past) {
		t.Errorf("CopyMessage InternalDate = %v, want %v", copied.InternalDate, past)
	}

	moved, err := s.MoveMessage(int64(mapi.PrivateFIDInbox), src.UID, int64(mapi.PrivateFIDArchive))
	if err != nil {
		t.Fatalf("MoveMessage: %v", err)
	}
	if moved.EmailID != src.EmailID {
		t.Errorf("RFC 8474 §5.1 MoveMessage EmailID mismatch: got %q, want %q", moved.EmailID, src.EmailID)
	}
	if moved.SaveDate.IsZero() {
		t.Errorf("MoveMessage SaveDate is zero")
	}
}

func TestObjectIDCrossStorePreservesEmailID(t *testing.T) {
	srcStore := openTestMailStore(t, "alice")
	dstStore := openTestMailStore(t, "archive")
	raw := []byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: Cross\r\n\r\nPayload\r\n")
	past := time.Date(2023, 5, 2, 12, 0, 0, 0, time.UTC)

	src, err := srcStore.AppendMessage(int64(mapi.PrivateFIDInbox), raw, past, FlagSeen)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	dst, err := CopyMessageCrossStore(srcStore, dstStore, int64(mapi.PrivateFIDInbox), src.ID, int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatalf("CopyMessageCrossStore: %v", err)
	}
	if dst.EmailID != src.EmailID {
		t.Errorf("RFC 8474 §5.1 CopyMessageCrossStore EmailID mismatch: got %q, want %q", dst.EmailID, src.EmailID)
	}
	if dst.SaveDate.IsZero() || !dst.InternalDate.Equal(past) {
		t.Errorf("CrossStore dates wrong: saveDate=%v internalDate=%v", dst.SaveDate, dst.InternalDate)
	}
}

func TestSaveDateUpdatedOnCopyAndImmutableOnFlags(t *testing.T) {
	s := openTestMailStore(t, "alice")
	raw := []byte("From: a@example.com\r\nSubject: SaveDate\r\n\r\nBody\r\n")
	oldArrival := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

	src, err := s.AppendMessage(int64(mapi.PrivateFIDInbox), raw, oldArrival, 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	// RFC 8514 §3: SAVEDATE cannot be backdated to client-supplied INTERNALDATE.
	if src.SaveDate.Before(time.Now().Add(-time.Minute)) {
		t.Errorf("SaveDate = %v should reflect server append time, not %v", src.SaveDate, oldArrival)
	}
	if err := s.SetMessageFlags(int64(mapi.PrivateFIDInbox), src.UID, FlagSeen|FlagFlagged); err != nil {
		t.Fatalf("SetMessageFlags: %v", err)
	}
	afterFlags, err := s.MessageByUID(int64(mapi.PrivateFIDInbox), src.UID)
	if err != nil {
		t.Fatalf("MessageByUID: %v", err)
	}
	if !afterFlags.SaveDate.Equal(src.SaveDate) || afterFlags.EmailID != src.EmailID {
		t.Errorf("flags mutation changed SaveDate or EmailID: before=(%v,%q) after=(%v,%q)",
			src.SaveDate, src.EmailID, afterFlags.SaveDate, afterFlags.EmailID)
	}
}

func TestMailboxObjectIDStableAcrossRenameAndStores(t *testing.T) {
	s1 := openTestMailStore(t, "alice")
	s2 := openTestMailStore(t, "bob")

	fid, err := s1.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	idBefore := s1.MailboxObjectID(fid)
	if !isValidObjectID(idBefore) {
		t.Fatalf("invalid MailboxObjectID: %q", idBefore)
	}
	if err := s1.RenameFolder(fid, nil, "Projects2026"); err != nil {
		t.Fatalf("RenameFolder: %v", err)
	}
	if idAfter := s1.MailboxObjectID(fid); idAfter != idBefore {
		t.Errorf("RFC 8474 §4 MailboxObjectID changed on rename: %q -> %q", idBefore, idAfter)
	}
	in1 := s1.MailboxObjectID(int64(mapi.PrivateFIDInbox))
	in2 := s2.MailboxObjectID(int64(mapi.PrivateFIDInbox))
	if in1 == in2 {
		t.Errorf("MailboxObjectID collided across stores: %q", in1)
	}
}
