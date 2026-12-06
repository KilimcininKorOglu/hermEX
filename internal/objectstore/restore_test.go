package objectstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestRestoreRotatesREPLGUIDAndBumpsUIDValidity(t *testing.T) {
	liveDir := t.TempDir()
	backupDir := t.TempDir()

	st, err := Open(liveDir)
	if err != nil {
		t.Fatalf("open live store: %v", err)
	}

	preRaw := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: pre-backup subject\r\nDate: Wed, 15 Nov 2023 10:13:20 +0000\r\n\r\n" + strings.Repeat("offloaded body ", 256) + "\r\n")
	if _, err := st.AppendMessage(mapi.PrivateFIDInbox, preRaw, time.Unix(1700000000, 0), 0); err != nil {
		t.Fatalf("append pre-backup message: %v", err)
	}
	origGUID, origSig, origUV := readStoreIdentity(t, st)

	if err := st.Backup(backupDir); err != nil {
		t.Fatalf("backup live store: %v", err)
	}

	postRaw := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: post-backup diverging\r\nDate: Wed, 15 Nov 2023 10:15:00 +0000\r\n\r\nnewer\r\n")
	if _, err := st.AppendMessage(mapi.PrivateFIDInbox, postRaw, time.Unix(1700000100, 0), 0); err != nil {
		t.Fatalf("append post-backup message: %v", err)
	}

	// Refuse restore while a daemon still holds the mailbox open.
	if _, err := Restore(backupDir, liveDir); !errors.Is(err, ErrMailboxBusy) {
		t.Fatalf("Restore while open = %v, want ErrMailboxBusy", err)
	}
	mustClose(t, st)

	res, err := Restore(backupDir, liveDir)
	if err != nil {
		t.Fatalf("restore closed mailbox: %v", err)
	}
	verifyRestoreIdentityTransition(t, res, origGUID, origSig)
	verifyRestoredStoreState(t, liveDir, res, origUV)
}

func readStoreIdentity(t *testing.T, st *Store) (string, string, uint32) {
	t.Helper()
	g, err := st.StoreGUID()
	if err != nil {
		t.Fatalf("StoreGUID: %v", err)
	}
	sig, err := st.MappingSignature()
	if err != nil {
		t.Fatalf("MappingSignature: %v", err)
	}
	uv, err := st.UIDValidity(mapi.PrivateFIDInbox)
	if err != nil {
		t.Fatalf("UIDValidity: %v", err)
	}
	return g.String(), sig.String(), uv
}

func verifyRestoreIdentityTransition(t *testing.T, res RestoreResult, origGUID, origSig string) {
	t.Helper()
	if res.OldStoreGUID != origGUID {
		t.Fatalf("OldStoreGUID = %q, want %q", res.OldStoreGUID, origGUID)
	}
	if res.NewStoreGUID == "" || res.NewStoreGUID == res.OldStoreGUID {
		t.Fatalf("NewStoreGUID not rotated: %+v", res)
	}
	if res.NewMappingSig == "" || res.NewMappingSig == origSig {
		t.Fatalf("NewMappingSig not rotated: %+v", res)
	}
	if res.FoldersUpdated == 0 {
		t.Fatal("FoldersUpdated = 0, want > 0")
	}
}

func verifyRestoredStoreState(t *testing.T, liveDir string, res RestoreResult, origUV uint32) {
	t.Helper()
	restored, err := OpenExisting(liveDir)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer mustClose(t, restored)

	gotGUID, err := restored.StoreGUID()
	if err != nil {
		t.Fatalf("read restored StoreGUID: %v", err)
	}
	if gotGUID.String() != res.NewStoreGUID {
		t.Fatalf("restored StoreGUID = %q, want %q", gotGUID.String(), res.NewStoreGUID)
	}
	gotUV, err := restored.UIDValidity(mapi.PrivateFIDInbox)
	if err != nil {
		t.Fatalf("read restored UIDValidity: %v", err)
	}
	if gotUV == origUV {
		t.Fatalf("restored UIDValidity unchanged (%d), want bumped per RFC 3501", gotUV)
	}
	verifyRestoredREPLGUIDMap(t, restored, res.OldStoreGUID)
	verifyRestoredMessages(t, restored)
}

func verifyRestoredREPLGUIDMap(t *testing.T, restored *Store, oldGUID string) {
	t.Helper()
	var count int
	if err := restored.objdb.QueryRow(`SELECT COUNT(*) FROM replguidmap WHERE replguid = ?`, oldGUID).Scan(&count); err != nil {
		t.Fatalf("query replguidmap: %v", err)
	}
	if count != 1 {
		t.Fatalf("old GUID rows in replguidmap = %d, want 1", count)
	}
}

func verifyRestoredMessages(t *testing.T, restored *Store) {
	t.Helper()
	idxRows, err := restored.ListMessages(mapi.PrivateFIDInbox)
	if err != nil {
		t.Fatalf("list restored messages: %v", err)
	}
	if len(idxRows) != 1 || idxRows[0].Subject != "pre-backup subject" {
		t.Fatalf("restored inbox rows = %+v, want single pre-backup message", idxRows)
	}
}

func TestRestoreRejectsCorruptOrEmptyBackupSource(t *testing.T) {
	emptySrc := t.TempDir()
	dest := t.TempDir()
	if _, err := Restore(emptySrc, dest); !errors.Is(err, ErrNotProvisioned) {
		t.Fatalf("Restore(empty) = %v, want ErrNotProvisioned", err)
	}

	// Corrupt backup objects DB must be rejected before overwriting dest.
	badSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(badSrc, objectsDBName), []byte("not-sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badSrc, indexDBName), []byte("not-sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(badSrc, dest); err == nil {
		t.Fatal("Restore(corrupt) succeeded, want error")
	}
}
