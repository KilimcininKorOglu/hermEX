package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestParityNormalizationAndDigestStability(t *testing.T) {
	// Source: Shadow Parity canonical digest spec (localized folder aliases, whitespace/case folding, body hash sensitivity).
	if got := NormalizeParityFolderPath("Sent Items"); got != "sent" {
		t.Fatalf("Sent Items -> %q, want sent", got)
	}
	if got := NormalizeParityFolderPath("Gönderilenler/Proje A"); got != "sent/proje a" {
		t.Fatalf("Gönderilenler/Proje A -> %q, want sent/proje a", got)
	}
	if got := NormalizeParityAddress("Alice Kaya <ALICE@Example.COM>"); got != "alice@example.com" {
		t.Fatalf("addr -> %q, want alice@example.com", got)
	}
	rawA := []byte("Message-ID: <M1@EXAMPLE.COM>\r\nSubject: Hello   World\r\nFrom: Alice <alice@example.com>\r\nDate: Mon, 02 Jan 2006 15:04:05 +0000\r\nContent-Type: text/plain\r\n\r\nLine 1\r\nLine 2\r\n")
	rawB := []byte("Message-ID: <m1@example.com>\nSubject: hello world\nFrom: alice@example.com\nDate: Mon, 02 Jan 2006 16:04:05 +0100\nContent-Type: text/plain\n\nLine 1   Line 2\n")
	a := ExtractEMLParityMeta("INBOX", rawA, true)
	b := ExtractEMLParityMeta("Inbox", rawB, true)
	if a.Digest != b.Digest || a.BodyHash != b.BodyHash {
		t.Fatalf("expected identical canonical digest across formatting/TZ: a=%+v b=%+v", a, b)
	}
	rawC := []byte("Message-ID: <m1@example.com>\nSubject: hello world\nFrom: alice@example.com\nDate: Mon, 02 Jan 2006 15:04:05 +0000\nContent-Type: text/plain\n\nTAMPERED BODY\n")
	c := ExtractEMLParityMeta("INBOX", rawC, true)
	if c.Digest == a.Digest || c.BodyHash == a.BodyHash {
		t.Fatal("expected deep body hash to detect altered body text")
	}
}

func TestStoreBuildParitySnapshotReadOnly(t *testing.T) {
	// Source: Shadow Parity snapshot must enumerate mail folders, skip PIM folders, and keep store read-only.
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
	}()
	raw := []byte("Message-ID: <snap-1@example.test>\r\nFrom: Bob <bob@example.test>\r\nTo: alice@example.test\r\nSubject: Parity Check\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nBody text.\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		t.Fatal(err)
	}
	snap, err := st.BuildParitySnapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	assertSnapshotMessageAndNoPIM(t, snap)
}

func assertSnapshotMessageAndNoPIM(t *testing.T, snap ParitySnapshot) {
	t.Helper()
	if len(snap.Messages) != 1 || snap.Messages[0].FolderKey != "inbox" || snap.Messages[0].MessageID != "msgid:snap-1@example.test" {
		t.Fatalf("unexpected snapshot messages: %+v", snap.Messages)
	}
	if snap.Messages[0].BodyHash == "" || snap.Messages[0].Digest == "" || snap.TotalBytes <= 0 {
		t.Fatalf("expected populated body hash, digest, and size: %+v", snap)
	}
	assertNoPIMFoldersInSnapshot(t, snap.Folders)
}

func assertNoPIMFoldersInSnapshot(t *testing.T, folders []ParityFolder) {
	t.Helper()
	for _, f := range folders {
		if f.Key == "calendar" || f.Key == "contacts" || f.Key == "tasks" {
			t.Fatalf("non-mail PIM folder leaked into mail parity snapshot: %+v", f)
		}
	}
}
