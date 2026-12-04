package mbox

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func openTestMailbox(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "mbox"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close store: %v", cerr)
		}
	})
	return st
}

func mustAppendSample(t *testing.T, st *objectstore.Store, fid int64, raw string, flags int64) {
	t.Helper()
	if _, err := st.AppendMessage(fid, []byte(raw), time.Unix(1700000100, 0).UTC(), flags); err != nil {
		t.Fatalf("append sample: %v", err)
	}
}

func mustReadNext(t *testing.T, rd *Reader) *Message {
	t.Helper()
	m, err := rd.Next()
	if err != nil || m == nil {
		t.Fatalf("Next: m=%v err=%v", m, err)
	}
	return m
}

func TestMBOXRoundTripEscapingAndHostileLimits(t *testing.T) {
	var buf bytes.Buffer
	mw := NewWriter(&buf)
	raw1 := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: From Line Test\r\nMessage-ID: <m1@hermex.test>\r\n\r\nFrom the desk of Alice\r\n>From indented line\r\nEnd.\r\n")
	raw2 := []byte("From: bob@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Second UTF-8: Türkçe\r\nMessage-ID: <m2@hermex.test>\r\n\r\nMerhaba dünya.\r\n")

	if err := mw.WriteMessage(raw1, time.Date(2026, 3, 1, 10, 15, 0, 0, time.UTC), "alice@hermex.test"); err != nil {
		t.Fatalf("WriteMessage 1: %v", err)
	}
	if err := mw.WriteMessage(raw2, time.Date(2026, 3, 2, 11, 20, 0, 0, time.UTC), "bob@hermex.test"); err != nil {
		t.Fatalf("WriteMessage 2: %v", err)
	}

	rd := NewReader(bytes.NewReader(buf.Bytes()), DefaultMaxMessageBytes)
	m1 := mustReadNext(t, rd)
	if !strings.Contains(string(m1.Raw), "\r\nFrom the desk of Alice\r\n>From indented line\r\n") {
		t.Fatalf("MBOXRD unescaping altered body:\n%s", m1.Raw)
	}
	m2 := mustReadNext(t, rd)
	if !strings.Contains(string(m2.Raw), "Merhaba dünya.") {
		t.Fatalf("second message lost UTF-8 body:\n%s", m2.Raw)
	}
	if m3, err := rd.Next(); err != nil || m3 != nil {
		t.Fatalf("expected EOF, got m=%v err=%v", m3, err)
	}
}

func TestMBOXHostileInputsAndSizeCap(t *testing.T) {
	var buf bytes.Buffer
	mw := NewWriter(&buf)
	raw := []byte("From: alice@hermex.test\r\nSubject: Big\r\n\r\n" + strings.Repeat("A", 128) + "\r\n")
	if err := mw.WriteMessage(raw, time.Unix(1700000100, 0).UTC(), "alice@hermex.test"); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	smallRd := NewReader(bytes.NewReader(buf.Bytes()), 32)
	if _, err := smallRd.Next(); err == nil {
		t.Fatal("oversized message accepted under 32-byte cap")
	}
	badRd := NewReader(strings.NewReader("Not an mbox file\nrandom lines\n"), DefaultMaxMessageBytes)
	if _, err := badRd.Next(); err == nil {
		t.Fatal("invalid mbox without From separator was accepted")
	}
}

func mustExportMailbox(t *testing.T, st *objectstore.Store) []byte {
	t.Helper()
	var exported bytes.Buffer
	expStats, err := ExportMailbox(st, &exported)
	if err != nil {
		t.Fatalf("ExportMailbox: %v", err)
	}
	if expStats.Copied != 2 {
		t.Fatalf("ExportMailbox copied=%d, want 2", expStats.Copied)
	}
	return exported.Bytes()
}

func mustImportExpect(t *testing.T, st *objectstore.Store, raw []byte, opts ImportOptions, wantCopied, wantSkipped int64) {
	t.Helper()
	res, err := Import(st, 0, bytes.NewReader(raw), opts)
	if err != nil {
		t.Fatalf("Import(%+v): %v", opts, err)
	}
	if res.Copied != wantCopied || res.Skipped != wantSkipped {
		t.Fatalf("Import(%+v) = %+v, want Copied=%d Skipped=%d", opts, res, wantCopied, wantSkipped)
	}
}

func TestMBOXStoreExportImportFolderRestoreAndDedup(t *testing.T) {
	src := openTestMailbox(t)
	dst := openTestMailbox(t)

	mustAppendSample(t, src, int64(mapi.PrivateFIDInbox),
		"From: a@t.test\r\nTo: b@t.test\r\nSubject: Inbox One\r\nMessage-ID: <in1@t.test>\r\n\r\nHello Inbox\r\n", objectstore.FlagSeen)
	subFID, err := src.EnsureMigrationFolder([]string{"Archive", "2026"}, "", mapi.ContainerClassNote)
	if err != nil {
		t.Fatalf("create sub folder: %v", err)
	}
	mustAppendSample(t, src, subFID,
		"From: c@t.test\r\nTo: b@t.test\r\nSubject: Sub Two\r\nMessage-ID: <sub2@t.test>\r\n\r\nHello Sub\r\n", 0)

	exported := mustExportMailbox(t, src)
	mustImportExpect(t, dst, exported, ImportOptions{DryRun: true}, 2, 0)
	if msgs, mErr := dst.ListMessages(int64(mapi.PrivateFIDInbox)); mErr != nil || len(msgs) != 0 {
		t.Fatalf("DryRun mutated dst inbox: len=%d err=%v", len(msgs), mErr)
	}
	mustImportExpect(t, dst, exported, ImportOptions{}, 2, 0)
	mustImportExpect(t, dst, exported, ImportOptions{}, 0, 2)

	dstSubFID, ok, err := dst.ResolveFolderPath("Archive/2026")
	if err != nil || !ok {
		t.Fatalf("Archive/2026 not restored: ok=%v err=%v", ok, err)
	}
	subMsgs, err := dst.ListMessages(dstSubFID)
	if err != nil || len(subMsgs) != 1 {
		t.Fatalf("restored Archive/2026 count = %d, err=%v", len(subMsgs), err)
	}
	if subMsgs[0].Subject != "Sub Two" {
		t.Fatalf("restored Archive/2026 subject = %q", subMsgs[0].Subject)
	}
}
