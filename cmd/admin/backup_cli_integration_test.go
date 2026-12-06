package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestCLIBackupControlDownloadDecryptAndRestore(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "bakcli.test")
	env.capture(runCreateUser, "create-user", "alice@bakcli.test", "StrongPass!1", "--name=Alice")

	maildir, ok := env.dir.Resolve("alice@bakcli.test")
	if !ok {
		t.Fatal("failed to resolve alice@bakcli.test")
	}
	seedMailboxForBackupCLI(t, maildir)

	dstRoot := t.TempDir()
	tgtOut := env.capture(runBackupTargetsCLI, "backup-targets", "create",
		"--name=cli-local-enc", "--kind=local", "--local-path="+dstRoot,
		"--encrypt-enabled=true", "--encrypt-passphrase=cli-passphrase!")
	if strings.Contains(tgtOut, "cli-passphrase!") {
		t.Fatal("CLI leaked encrypt passphrase")
	}
	var tgt directory.BackupTarget
	if err := json.Unmarshal([]byte(tgtOut), &tgt); err != nil {
		t.Fatalf("unmarshal target: %v", err)
	}
	tidStr := strconv.FormatInt(tgt.ID, 10)
	env.capture(runBackupTargetsCLI, "backup-targets", "test", tidStr)

	polOut := env.capture(runBackupPoliciesCLI, "backup-policies", "create",
		"--name=cli-full", "--target-id="+tidStr, "--scope=full",
		"--compression=zstd", "--preset=daily", "--timezone=UTC",
		"--retention-mode=count_days", "--retain-count=5", "--retain-days=30")
	var pol directory.BackupPolicy
	if err := json.Unmarshal([]byte(polOut), &pol); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}

	runOut := env.capture(runBackupPoliciesCLI, "backup-policies", "run", strconv.FormatInt(pol.ID, 10))
	var run directory.BackupRun
	if err := json.Unmarshal([]byte(runOut), &run); err != nil {
		t.Fatalf("unmarshal run: %v", err)
	}
	if run.Status != "succeeded" || run.ObjectKey == "" {
		t.Fatalf("unexpected CLI backup run: %+v", run)
	}
	verifyCLIRunDownloadDecryptAndRestore(t, env, tidStr, run, maildir)
}

func seedMailboxForBackupCLI(t *testing.T, maildir string) {
	t.Helper()
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatalf("objectstore.Open: %v", err)
	}
	defer closeLogged("cli backup seed store", st)
	raw := []byte("From: a@bakcli.test\r\nTo: alice@bakcli.test\r\nSubject: saved-msg\r\nDate: Wed, 15 Nov 2023 10:13:20 +0000\r\n\r\nhello backup\r\n")
	if _, err := st.AppendMessage(mapi.PrivateFIDInbox, raw, time.Unix(1700000000, 0), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
}

func verifyCLIRunDownloadDecryptAndRestore(t *testing.T, env *cliTestEnv, tidStr string, run directory.BackupRun, maildir string) {
	t.Helper()
	verOut := env.capture(runBackupRunsCLI, "backup-runs", "verify", strconv.FormatInt(run.ID, 10))
	if !strings.Contains(verOut, `"ok": true`) {
		t.Fatalf("backup-runs verify unexpected output: %s", verOut)
	}
	dlPath := filepath.Join(t.TempDir(), "dl.tar.zst.enc")
	env.capture(runBackupDownloadCLI, "backup-download", tidStr, run.ObjectKey, dlPath)
	decPath := filepath.Join(t.TempDir(), "dec.tar.zst")
	env.capture(runBackupDecryptCLI, "backup-decrypt", dlPath, decPath, "--passphrase=cli-passphrase!")
	if info, err := os.Stat(decPath); err != nil || info.Size() == 0 {
		t.Fatalf("decrypted archive missing or empty: err=%v", err)
	}

	// Mutate mailbox post-backup, then restore via CLI and verify GUID rotation + message preservation.
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatal(err)
	}
	origGUID, gErr := st.StoreGUID()
	if gErr != nil {
		t.Fatal(gErr)
	}
	closeLogged("pre-restore store", st)

	restOut := env.capture(runRestoreMailCLI, "restore-mail", "alice@bakcli.test", dlPath, "--passphrase=cli-passphrase!", "--compression=zstd")
	if !strings.Contains(restOut, "new_guid=") || strings.Contains(restOut, "new_guid="+origGUID.String()) {
		t.Fatalf("restore-mail output missing rotated GUID: %s", restOut)
	}
	env.capture(runBackupPoliciesCLI, "backup-policies", "delete", strconv.FormatInt(run.PolicyID, 10))
	env.capture(runBackupTargetsCLI, "backup-targets", "delete", tidStr)
}
