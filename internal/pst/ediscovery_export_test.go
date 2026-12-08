package pst

import (
	"os"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestExportEDiscoveryPSTSplitAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := openTestEDiscoveryStore(t, dir)
	m1, m2 := seedTestEDiscoveryItems(t, st)
	entries := []EDiscoveryPSTEntry{
		{Mailbox: "alice@edisc.test", StorePath: dir, StoreKind: "primary", FolderPath: "Inbox", State: objectstore.DeletedStateLive, MessageID: m1.ID, SizeEstimate: m1.Size},
		{Mailbox: "alice@edisc.test", StorePath: dir, StoreKind: "archive", FolderPath: "Inbox", State: objectstore.DeletedStateDiscoveryHold, MessageID: m2.ID, SizeEstimate: m2.Size},
	}

	outDir := t.TempDir()
	// Force split at 67 KiB so 2 items produce 2 _partNNN.pst files.
	files, err := ExportEDiscoveryPSTSplit(outDir, "matter_alpha", 67*1024, true, entries, func(ent EDiscoveryPSTEntry) (EDiscoveryLoadedItem, error) {
		msg, _, _, oErr := st.OpenEDiscoveryMessage(ent.MessageID)
		if oErr != nil {
			return EDiscoveryLoadedItem{}, oErr
		}
		return EDiscoveryLoadedItem{
			Msg: msg,
			NamedProp: func(pid uint16) (mapi.PropertyName, bool) {
				pn, ok, nErr := st.NamedPropName(pid)
				return pn, nErr == nil && ok
			},
		}, nil
	})
	if err != nil {
		t.Fatalf("ExportEDiscoveryPSTSplit failed: %v", err)
	}
	if len(files) != 2 || files[0].Filename != "matter_alpha_part001.pst" || files[1].Filename != "matter_alpha_part002.pst" {
		t.Fatalf("unexpected exported files: %+v", files)
	}
	for _, pf := range files {
		verifyExportedPSTFile(t, pf, 1)
	}
}

func openTestEDiscoveryStore(t *testing.T, dir string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	})
	return st
}

func seedTestEDiscoveryItems(t *testing.T, st *objectstore.Store) (objectstore.MessageInfo, objectstore.MessageInfo) {
	t.Helper()
	payload := strings.Repeat("EVIDENCE_DATA_", 128)
	m1, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@edisc.test\r\nTo: b@edisc.test\r\nSubject: Item One\r\n\r\n"+payload+"\r\n"),
		time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@edisc.test\r\nTo: b@edisc.test\r\nSubject: Item Two Deleted\r\n\r\n"+payload+"\r\n"),
		time.Unix(1700000100, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SoftDeleteMessage(int64(mapi.PrivateFIDInbox), m2.UID); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeToDiscoveryHold(int64(mapi.PrivateFIDInbox), m2.ID); err != nil {
		t.Fatal(err)
	}
	return m1, m2
}

func verifyExportedPSTFile(t *testing.T, pf ExportedPSTFile, wantMsgs int) {
	t.Helper()
	if len(pf.SHA256) != 64 || pf.SizeBytes == 0 {
		t.Fatalf("invalid exported pst metadata: %+v", pf)
	}
	f, oErr := os.Open(pf.Path)
	if oErr != nil {
		t.Fatal(oErr)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	fi, sErr := f.Stat()
	if sErr != nil {
		t.Fatal(sErr)
	}
	ndb, nErr := openNDB(f, fi.Size())
	if nErr != nil {
		t.Fatalf("openNDB(%s): %v", pf.Filename, nErr)
	}
	arch, rErr := readArchive(ndb)
	if rErr != nil {
		t.Fatalf("readArchive(%s): %v", pf.Filename, rErr)
	}
	if len(arch.messages) != wantMsgs {
		t.Fatalf("%s message count = %d, want %d", pf.Filename, len(arch.messages), wantMsgs)
	}
}
