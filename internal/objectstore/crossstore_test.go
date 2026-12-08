package objectstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func mustOpenSecondStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "archive"))
	mustNoErr(t, "open second store", err)
	t.Cleanup(func() { mustNoErr(t, "close second store", st.Close()) })
	return st
}

func TestCrossStoreEnsureFolderPathAndMovePreservesMetadata(t *testing.T) {
	src := openSeededStore(t)
	dst := mustOpenSecondStore(t)

	projectsFID := mustCreateFolder(t, src, nil, "Projects")
	subFID := mustCreateFolder(t, src, &projectsFID, "2026")
	rel, err := src.FolderRelPath(subFID)
	mustNoErr(t, "rel path", err)
	wantEq(t, "rel path depth", len(rel), 2)
	wantEq(t, "rel path 0", rel[0], "Projects")
	wantEq(t, "rel path 1", rel[1], "2026")

	dstFID, err := dst.EnsureArchiveFolderPath(rel)
	mustNoErr(t, "ensure folder path", err)
	dstFID2, err := dst.EnsureArchiveFolderPath(rel)
	mustNoErr(t, "ensure folder path idempotent", err)
	wantEq(t, "idempotent folder id", dstFID, dstFID2)

	when := time.Unix(1700001000, 0).UTC()
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Cross-Store Move\r\n\r\nHello archive\r\n")
	info, err := src.AppendMessage(subFID, raw, when, FlagSeen|FlagFlagged)
	mustNoErr(t, "append source", err)
	mustNoErr(t, "set category", src.SetCategories(info.ID, []string{"Finance", "VIP"}))

	moved, err := MoveMessageCrossStore(src, dst, subFID, info.ID, dstFID, 1024*1024)
	mustNoErr(t, "move cross store", err)
	wantEq(t, "moved flags", moved.Flags&(FlagSeen|FlagFlagged), FlagSeen|FlagFlagged)
	wantEq(t, "moved subject", moved.Subject, "Cross-Store Move")

	cats, err := dst.GetCategories(moved.ID)
	mustNoErr(t, "dst categories", err)
	wantEq(t, "dst category count", len(cats), 2)

	// Source message must no longer exist; destination raw wire bytes must serve cleanly.
	if _, err := src.OpenMessage(info.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("source message survived move: %v", err)
	}
	gotRaw, err := dst.GetMessageRaw(dstFID, moved.UID)
	mustNoErr(t, "dst raw bytes", err)
	wantContains(t, "dst raw subject", string(gotRaw), "Cross-Store Move")
}

func TestCrossStoreMoveEnforcesQuotaFailClosed(t *testing.T) {
	src := openSeededStore(t)
	dst := mustOpenSecondStore(t)

	inbox := int64(mapi.PrivateFIDInbox)
	raw := []byte("From: a@hermex.test\r\nTo: b@hermex.test\r\nSubject: Over Quota\r\n\r\npayload over tiny quota\r\n")
	info, err := src.AppendMessage(inbox, raw, time.Now().UTC(), 0)
	mustNoErr(t, "append", err)

	_, err = MoveMessageCrossStore(src, dst, inbox, info.ID, inbox, 1)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	// Source message must stay intact when destination rejects due to quota.
	if _, openErr := src.OpenMessage(info.ID); openErr != nil {
		t.Fatalf("source message lost on quota error: %v", openErr)
	}
}
