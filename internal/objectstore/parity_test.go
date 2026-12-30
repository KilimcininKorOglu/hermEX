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

func TestExtractEMLParityMetaDecodesTransferEncodings(t *testing.T) {
	// Source: RFC 2045 Section 6 transfer encodings must decode before canonical body hashing and attachment size tokens.
	qpRaw := []byte("Message-ID: <qp-1@example.test>\r\nFrom: alice@example.test\r\nSubject: =?utf-8?q?T=C3=BCrk=C3=A7e?=\r\nDate: Tue, 01 Dec 2026 18:43:42 +0000\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nMerhaba.=20\r\n.Dot-stuffing sat=C4=B1r=C4=B1.\r\n")
	qpMeta := ExtractEMLParityMeta("INBOX", qpRaw, true)
	wantQPHash := CanonicalBodyHashFromParts("Merhaba.\n.Dot-stuffing satırı.", nil)
	if qpMeta.BodyHash != wantQPHash {
		t.Fatalf("quoted-printable body hash mismatch: got %s want %s", qpMeta.BodyHash, wantQPHash)
	}
	mpRaw := []byte("Message-ID: <mp-1@example.test>\r\nFrom: alice@example.test\r\nSubject: Att\r\nDate: Mon, 30 Nov 2026 18:12:18 +0000\r\nContent-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n--bnd\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nEWS CreateItem E2E body.\r\n--bnd\r\nContent-Disposition: attachment; filename=\"e2e.txt\"\r\nContent-Transfer-Encoding: base64\r\nContent-Type: application/octet-stream; name=\"e2e.txt\"\r\n\r\naGVsbG8gZXdz\r\n--bnd--\r\n")
	mpMeta := ExtractEMLParityMeta("Drafts", mpRaw, true)
	wantMPHash := CanonicalBodyHashFromParts("EWS CreateItem E2E body.", []string{"e2e.txt:9"})
	if mpMeta.BodyHash != wantMPHash {
		t.Fatalf("multipart base64 attachment hash mismatch: got %s want %s", mpMeta.BodyHash, wantMPHash)
	}
}

func TestBuildParitySnapshotMAPIModeMatchesWrapperAttachments(t *testing.T) {
	// Source: MAPI/PST parity mode must hash native MAPI body and attachment tokens (including wrapper filenames like GpgOL_MIME_structure.mime) and reject unknown modes.
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
	})
	raw := []byte("Message-ID: <wrap-1@example.test>\r\nFrom: alice@example.test\r\nSubject: Enc\r\nDate: Sun, 06 Dec 2026 15:19:34 +0000\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\nCIPHER\r\n--b--\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1796570374, 0).UTC(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildParitySnapshotMode(true, "bogus"); err == nil {
		t.Fatal("expected unsupported parity mode rejection")
	}
	assertMAPIModeDiffersFromMIMEMode(t, st)
}

func assertMAPIModeDiffersFromMIMEMode(t *testing.T, st *Store) {
	t.Helper()
	mapiSnap, err := st.BuildParitySnapshotMode(true, ParityModeMAPI)
	if err != nil || len(mapiSnap.Messages) != 1 || mapiSnap.Messages[0].BodyHash == "" {
		t.Fatalf("BuildParitySnapshotMode(mapi) unexpected: %+v err=%v", mapiSnap, err)
	}
	mimeSnap, err := st.BuildParitySnapshotMode(true, ParityModeMIME)
	if err != nil || len(mimeSnap.Messages) != 1 {
		t.Fatalf("BuildParitySnapshotMode(mime) unexpected: %+v err=%v", mimeSnap, err)
	}
	if mapiSnap.Messages[0].BodyHash == mimeSnap.Messages[0].BodyHash {
		t.Fatalf("expected mapi mode native attachment hash to differ from mime mode wrapper parse: %s", mapiSnap.Messages[0].BodyHash)
	}
}
