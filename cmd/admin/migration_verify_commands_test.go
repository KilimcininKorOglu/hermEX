package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/pst"
)

func TestCLIMigrateVerifyPSTPassDriftAndError(t *testing.T) {
	// Source: CLI exit code contract for `hermex-admin migrate verify` (0=pass, 1=drift, 2=error).
	env := newCLITestEnv(t)
	dir := env.dir
	if _, err := dir.CreateDomain("mig.test", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	maildir, pstPath := createSampleCLIPSTAndStore(t)
	email := "cli-verify@mig.test"
	if _, err := dir.CreateUser(email, "StrongPass!123", maildir); err != nil {
		t.Fatal(err)
	}
	ctx := &cmdContext{dir: dir}
	if code := executeCLIMigrateVerify(ctx, []string{"--email=" + email, "--pst-file=" + pstPath, "--deep", "--size-tolerance-bytes=512"}); code != 0 {
		t.Fatalf("expected exit 0 for matching PST, got %d", code)
	}
	driftEmail := createEmptyCLIVerifyUser(t, dir, "cli-drift@mig.test")
	if code := executeCLIMigrateVerify(ctx, []string{"--email=" + driftEmail, "--pst-file=" + pstPath}); code != 1 {
		t.Fatalf("expected exit 1 for drifting PST, got %d", code)
	}
	if code := executeCLIMigrateVerify(ctx, []string{"--email=" + email, "--source=exchange_ews"}); code != 2 {
		t.Fatalf("expected exit 2 for unsupported source, got %d", code)
	}
	rows, err := dir.ListMigrationVerifications(directory.MigrationVerificationFilter{AllDomains: true, TargetEmail: email})
	if err != nil || len(rows) < 1 || !rows[0].Passed {
		t.Fatalf("expected saved pass verification row, got %+v err=%v", rows, err)
	}
}

func createSampleCLIPSTAndStore(t *testing.T) (string, string) {
	t.Helper()
	maildir := t.TempDir()
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	eml := []byte("Message-ID: <cli-v1@mig.test>\r\nFrom: Alice <alice@mig.test>\r\nSubject: CLI Verify\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nCLI body.\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), eml, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		closeLogged("test", st)
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := pst.ExportMailbox(st, &buf); err != nil {
		closeLogged("test", st)
		t.Fatal(err)
	}
	closeLogged("test", st)
	pstPath := filepath.Join(t.TempDir(), "src.pst")
	if err := os.WriteFile(pstPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return maildir, pstPath
}

func createEmptyCLIVerifyUser(t *testing.T, dir *directory.SQLDirectory, email string) string {
	t.Helper()
	emptyDir := t.TempDir()
	emptySt, err := objectstore.Open(emptyDir)
	if err != nil {
		t.Fatal(err)
	}
	closeLogged("empty", emptySt)
	if _, err := dir.CreateUser(email, "StrongPass!123", emptyDir); err != nil {
		t.Fatal(err)
	}
	return email
}
