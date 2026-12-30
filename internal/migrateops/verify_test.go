package migrateops

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/pst"
)

func openVerifyTestStore(t *testing.T, eml []byte, ts time.Time) *objectstore.Store {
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
	if len(eml) > 0 {
		if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), eml, ts, 0); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestVerifyMigrationPSTAndDriftDetection(t *testing.T) {
	// Source: Shadow Parity verification across PST, folder drift, Message-ID mismatch, digest mismatch, and size tolerance.
	ts := time.Unix(1735732800, 0).UTC()
	eml := []byte("Message-ID: <v-pst-1@example.test>\r\nFrom: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: Parity PST\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nHello PST parity.\r\n")
	srcStore := openVerifyTestStore(t, eml, ts)
	var buf bytes.Buffer
	if _, err := pst.ExportMailbox(srcStore, &buf); err != nil {
		t.Fatalf("ExportMailbox: %v", err)
	}
	rep, err := VerifyMigration(context.Background(), srcStore, VerifyOptions{
		SourceKind:         directory.MigrationVerifySourcePST,
		SourceRef:          "test.pst",
		TargetEmail:        "bob@example.test",
		Deep:               true,
		SizeToleranceBytes: 256,
		PSTReader:          bytes.NewReader(buf.Bytes()),
		PSTSize:            int64(buf.Len()),
	})
	if err != nil || !rep.Passed || rep.Status != directory.MigrationVerifyStatusPass || rep.MessagesMatched != 1 {
		t.Fatalf("PST parity expected pass, got rep=%+v err=%v", rep, err)
	}
	assertInboxFolderCount(t, rep, 1, 1)
	emptyStore := openVerifyTestStore(t, nil, ts)
	driftRep, err := VerifyMigration(context.Background(), emptyStore, VerifyOptions{
		SourceKind:  directory.MigrationVerifySourcePST,
		TargetEmail: "bob@example.test",
		PSTReader:   bytes.NewReader(buf.Bytes()),
		PSTSize:     int64(buf.Len()),
	})
	if err != nil || driftRep.Passed || driftRep.Status != directory.MigrationVerifyStatusDrift || driftRep.MessagesMissing != 1 {
		t.Fatalf("expected drift with 1 missing message, got rep=%+v err=%v", driftRep, err)
	}
}

func TestVerifyMigrationRejectsUnsupportedSourceAndBadTolerance(t *testing.T) {
	st := openVerifyTestStore(t, nil, time.Now().UTC())
	if _, err := VerifyMigration(context.Background(), st, VerifyOptions{SourceKind: "exchange_ews"}); err == nil {
		t.Fatal("expected exchange_ews to be rejected")
	}
	if _, err := VerifyMigration(context.Background(), st, VerifyOptions{SourceKind: "imap", SizeTolerancePct: 101}); err == nil {
		t.Fatal("expected invalid size_tolerance_pct to be rejected")
	}
}

func TestVerifyMigrationIMAPMock(t *testing.T) {
	_, port := startMockIMAPServer(t, nil)
	st := openVerifyTestStore(t, nil, time.Now().UTC())
	cfg := IMAPSyncConfig{
		Host: "127.0.0.1", Port: port, TLSMode: "none", User: "mig@src.test", Pass: "Secret123!", AllowInternal: true,
	}
	if _, err := SyncIMAP(context.Background(), st, cfg, nil); err != nil {
		t.Fatalf("SyncIMAP: %v", err)
	}
	rep, err := VerifyMigration(context.Background(), st, VerifyOptions{
		SourceKind:         directory.MigrationVerifySourceIMAP,
		SourceRef:          "127.0.0.1",
		TargetEmail:        "bob@example.test",
		Deep:               true,
		SizeToleranceBytes: 512,
		IMAP:               cfg,
	})
	if err != nil {
		t.Fatalf("VerifyMigration IMAP err=%v", err)
	}
	if !rep.Passed || rep.MessagesMatched != 3 || rep.MessagesMissing != 0 || rep.MessagesExtra != 0 {
		t.Fatalf("expected IMAP pass with 3 matched messages, got %+v", rep)
	}
}

func TestVerifyMigrationGraphAndGoogleMocks(t *testing.T) {
	ts := time.Unix(1735732800, 0).UTC()
	eml := []byte("Message-ID: <cloud-v1@example.test>\r\nFrom: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: Cloud Verify\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nCloud verify body.\r\n")
	st := openVerifyTestStore(t, eml, ts)
	tp, err := NewTokenProvider(OAuthConfig{Mode: directory.MigrationAuthXOAUTH2, AccessToken: "tok", AllowInternal: true})
	if err != nil {
		t.Fatal(err)
	}
	graphSrv := startMockGraphVerifyServer(t, eml)
	defer graphSrv.Close()
	gRep, err := VerifyMigration(context.Background(), st, VerifyOptions{
		SourceKind:         directory.MigrationVerifySourceGraph,
		TargetEmail:        "bob@example.test",
		Deep:               true,
		SizeToleranceBytes: 512,
		Graph:              GraphConfig{BaseURL: graphSrv.URL, SourceUser: "alice@old.test", TokenSource: tp, AllowInternal: true},
	})
	if err != nil || !gRep.Passed || gRep.MessagesMatched != 1 {
		t.Fatalf("Graph verify failed: rep=%+v err=%v", gRep, err)
	}
	googleSrv := startMockGoogleVerifyServer(t, eml)
	defer googleSrv.Close()
	glRep, err := VerifyMigration(context.Background(), st, VerifyOptions{
		SourceKind:         directory.MigrationVerifySourceGoogle,
		TargetEmail:        "bob@example.test",
		Deep:               true,
		SizeToleranceBytes: 512,
		Google:             GoogleConfig{GmailBaseURL: googleSrv.URL, SourceUser: "alice@old.test", TokenSource: tp, AllowInternal: true},
	})
	if err != nil || !glRep.Passed || glRep.MessagesMatched != 1 {
		t.Fatalf("Google verify failed: rep=%+v err=%v", glRep, err)
	}
}

func startMockGraphVerifyServer(t *testing.T, eml []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/mailFolders/delta"):
			writeTestJSON(t, w, map[string]any{"value": []map[string]any{{"id": "f1", "displayName": "Inbox", "wellKnownName": "inbox"}}})
		case strings.HasSuffix(r.URL.Path, "/$value"):
			if _, err := w.Write(eml); err != nil {
				t.Logf("graph body write: %v", err)
			}
		case strings.Contains(r.URL.Path, "/messages"):
			writeTestJSON(t, w, map[string]any{"value": []map[string]any{{
				"id": "m1", "internetMessageId": "<cloud-v1@example.test>", "subject": "Cloud Verify",
				"receivedDateTime": "2025-01-01T12:00:00Z", "size": len(eml),
				"from": map[string]any{"emailAddress": map[string]string{"address": "alice@example.test"}},
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func startMockGoogleVerifyServer(t *testing.T, eml []byte) *httptest.Server {
	t.Helper()
	rawB64 := base64.RawURLEncoding.EncodeToString(eml)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/labels"):
			writeTestJSON(t, w, map[string]any{"labels": []map[string]string{{"id": "INBOX", "name": "INBOX"}}})
		case strings.HasSuffix(r.URL.Path, "/messages"):
			writeTestJSON(t, w, map[string]any{"messages": []map[string]string{{"id": "gm1"}}})
		case strings.Contains(r.URL.Path, "/messages/gm1"):
			writeTestJSON(t, w, map[string]any{
				"id": "gm1", "raw": rawB64, "labelIds": []string{"INBOX"},
				"internalDate": "1735732800000", "sizeEstimate": len(eml),
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Logf("encode mock json: %v", err)
	}
}

func TestCompareParitySnapshotsSizeToleranceAndHashMismatch(t *testing.T) {
	src := objectstore.ParitySnapshot{
		Folders:    []objectstore.ParityFolder{{Key: "inbox", Path: "INBOX", MessageCount: 1, TotalBytes: 1000}},
		Messages:   []objectstore.ParityMessage{{FolderKey: "inbox", MessageID: "msgid:m1@x", Subject: "a", Digest: "aaa", Size: 1000}},
		TotalBytes: 1000,
	}
	dst := objectstore.ParitySnapshot{
		Folders:    []objectstore.ParityFolder{{Key: "inbox", Path: "Inbox", MessageCount: 1, TotalBytes: 1050}},
		Messages:   []objectstore.ParityMessage{{FolderKey: "inbox", MessageID: "msgid:m1@x", Subject: "a", Digest: "aaa", Size: 1050}},
		TotalBytes: 1050,
	}
	assertParityToleranceCases(t, src, dst)
	assertParityFolderExtraCases(t, src, dst)
}

func assertParityToleranceCases(t *testing.T, src, dst objectstore.ParitySnapshot) {
	t.Helper()
	failRep := CompareParitySnapshots(src, dst, VerifyOptions{SourceKind: "imap", SizeToleranceBytes: 10})
	if failRep.Passed || failRep.SizeMismatches != 1 {
		t.Fatalf("expected size mismatch with 10-byte tolerance, got %+v", failRep)
	}
	passRep := CompareParitySnapshots(src, dst, VerifyOptions{SourceKind: "imap", SizeTolerancePct: 5})
	if !passRep.Passed || passRep.SizeMismatches != 0 {
		t.Fatalf("expected pass with 5%% tolerance, got %+v", passRep)
	}
	dst.Messages[0].Digest = "bbb"
	hashRep := CompareParitySnapshots(src, dst, VerifyOptions{SourceKind: "imap", SizeTolerancePct: 5})
	if hashRep.Passed || hashRep.HashMismatches != 1 {
		t.Fatalf("expected hash mismatch, got %+v", hashRep)
	}
}

func assertParityFolderExtraCases(t *testing.T, src, dst objectstore.ParitySnapshot) {
	t.Helper()
	dst.Messages[0].Digest = "aaa"
	src.Folders = append(src.Folders, objectstore.ParityFolder{Key: "parent/child", Path: "Parent/Child", MessageCount: 0})
	dst.Folders = append(dst.Folders,
		objectstore.ParityFolder{Key: "parent", Path: "Parent", MessageCount: 0},
		objectstore.ParityFolder{Key: "parent/child", Path: "Parent/Child", MessageCount: 0},
		objectstore.ParityFolder{Key: "sync issues/conflicts", Path: "Sync Issues/Conflicts", MessageCount: 0},
	)
	sysEmptyRep := CompareParitySnapshots(src, dst, VerifyOptions{SourceKind: "imap", SizeTolerancePct: 5})
	if !sysEmptyRep.Passed || sysEmptyRep.FoldersExtra != 0 {
		t.Fatalf("empty system/parent folder should not trigger extra-folder drift: %+v", sysEmptyRep)
	}
	dst.Folders = append(dst.Folders, objectstore.ParityFolder{Key: "rogue", Path: "Rogue", MessageCount: 0})
	extraRep := CompareParitySnapshots(src, dst, VerifyOptions{SourceKind: "imap", SizeTolerancePct: 5})
	if extraRep.Passed || extraRep.FoldersExtra != 1 {
		t.Fatalf("custom extra folder should trigger drift: %+v", extraRep)
	}
}

func assertInboxFolderCount(t *testing.T, rep ParityReport, wantSrc, wantDst int) {
	t.Helper()
	for _, fd := range rep.FolderDiffs {
		if fd.FolderKey == "inbox" {
			if fd.SourceCount != wantSrc || fd.TargetCount != wantDst {
				t.Fatalf("inbox count got src=%d dst=%d, want src=%d dst=%d", fd.SourceCount, fd.TargetCount, wantSrc, wantDst)
			}
			return
		}
	}
	t.Fatalf("inbox folder diff missing from report: %+v", rep.FolderDiffs)
}
