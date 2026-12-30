package pst

import (
	"bytes"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestBuildParitySnapshotRoundTripWithStore(t *testing.T) {
	// Source: MS-PST export followed by BuildParitySnapshot must preserve folder key, Message-ID, and canonical digest.
	st, pstBytes := exportSampleInboxPST(t)
	pstSnap, err := BuildParitySnapshot(bytes.NewReader(pstBytes), int64(len(pstBytes)), true)
	if err != nil {
		t.Fatalf("BuildParitySnapshot: %v", err)
	}
	if len(pstSnap.Messages) != 1 || pstSnap.Messages[0].MessageID != "msgid:pst-par-1@example.test" || pstSnap.Messages[0].FolderKey != "inbox" {
		t.Fatalf("unexpected PST snapshot messages: %+v", pstSnap.Messages)
	}
	storeSnap, err := st.BuildParitySnapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	if pstSnap.Messages[0].Digest != storeSnap.Messages[0].Digest {
		t.Fatalf("digest mismatch between PST and store: pst=%+v store=%+v", pstSnap.Messages[0], storeSnap.Messages[0])
	}
}

func exportSampleInboxPST(t *testing.T) (*objectstore.Store, []byte) {
	t.Helper()
	st, err := objectstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
	})
	raw := []byte("Message-ID: <pst-par-1@example.test>\r\nFrom: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: PST Parity\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nPST round-trip body.\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := ExportMailbox(st, &buf); err != nil {
		t.Fatalf("ExportMailbox: %v", err)
	}
	return st, buf.Bytes()
}

func TestBuildParitySnapshotRejectsCorruptPST(t *testing.T) {
	if _, err := BuildParitySnapshot(bytes.NewReader([]byte("not-a-pst")), 9, false); err == nil {
		t.Fatal("expected corrupt PST bytes to return an error")
	}
}

func TestExportMailboxSetsRealMessageSize(t *testing.T) {
	// Source: [MS-OXPROPS] PrMessageSize must reflect exported message content rather than a hardcoded 256-byte placeholder.
	st, err := objectstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
	})
	body := bytes.Repeat([]byte("Size check line.\r\n"), 150)
	raw := append([]byte("Message-ID: <pst-sz-1@example.test>\r\nFrom: alice@example.test\r\nSubject: Size Check\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\n"), body...)
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := ExportMailbox(st, &buf); err != nil {
		t.Fatalf("ExportMailbox: %v", err)
	}
	snap, err := BuildParitySnapshot(bytes.NewReader(buf.Bytes()), int64(buf.Len()), true)
	if err != nil {
		t.Fatalf("BuildParitySnapshot: %v", err)
	}
	if len(snap.Messages) != 1 || snap.Messages[0].Size < int64(len(body)) {
		t.Fatalf("expected exported PST message size >= %d, got %+v", len(body), snap.Messages)
	}
}
