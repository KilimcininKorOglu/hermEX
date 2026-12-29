package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func TestCLIMigrationCommandsRegistered(t *testing.T) {
	want := []string{
		"start-imap-migration",
		"list-migrations",
		"show-migration",
		"cancel-migration",
		"resume-migration",
		"export-mbox",
		"import-mbox",
		"export-pst",
		"import-pst",
		"export-msg",
		"import-msg",
		"export-contacts",
		"import-contacts",
		"bulk-create-users",
		"bulk-create-aliases",
		"set-migration-settings",
	}
	for _, name := range want {
		if _, ok := lookup(name); !ok {
			t.Errorf("CLI command %q is not registered", name)
		}
	}
}

func TestCLIMigrationAndBulkLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	seedCLIMigrationEnv(t, env)
	tmp := t.TempDir()

	runCLICmd(t, env, "set-migration-settings", "--max-upload-mb=128", "--max-concurrent-jobs=3", "--imap-batch-size=75")
	sysOut := env.capture(runShowSystemSettings, "show-system-settings")
	assertContainsAll(t, "show-system-settings", sysOut, `"migration_settings"`)

	verifyCLIArchiveRoundtrip(t, env, tmp)
	verifyCLIBulkCSVAndJobs(t, env, tmp)
}

func seedCLIMigrationEnv(t *testing.T, env *cliTestEnv) {
	t.Helper()
	env.capture(runCreateDomain, "create-domain", "migrcli.test")
	env.capture(runCreateUser, "create-user", "src@migrcli.test", "StrongPass123!", "--name=Source User")
	env.capture(runCreateUser, "create-user", "dst@migrcli.test", "StrongPass123!", "--name=Dest User")
	env.capture(runProvisionMailboxes, "provision-mailboxes")

	uSrc, ok, err := env.dir.GetUser("src@migrcli.test")
	if err != nil || !ok {
		t.Fatalf("GetUser src: ok=%t err=%v", ok, err)
	}
	st, err := objectstore.Open(uSrc.Maildir)
	if err != nil {
		t.Fatalf("objectstore.Open src: %v", err)
	}
	raw := []byte("From: a@migrcli.test\r\nTo: src@migrcli.test\r\nSubject: CLI-Mig-Item\r\nMessage-ID: <cli-mig@migrcli.test>\r\n\r\nhello\r\n")
	msg, iErr := oxcmail.Import(raw, st.ExportOptions())
	var delErr error
	if iErr != nil {
		delErr = iErr
	} else {
		_, delErr = st.ImportMAPIMessage(int64(mapi.PrivateFIDInbox), msg, time.Now(), objectstore.FlagSeen)
	}
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close src store: %v", cErr)
	}
	if delErr != nil {
		t.Fatalf("Deliver src: %v", delErr)
	}
}

func verifyCLIArchiveRoundtrip(t *testing.T, env *cliTestEnv, tmp string) {
	t.Helper()
	mboxPath := filepath.Join(tmp, "out.mbox")
	pstPath := filepath.Join(tmp, "out.pst")
	expMbox := runCLICmd(t, env, "export-mbox", "src@migrcli.test", mboxPath)
	assertContainsAll(t, "export-mbox", expMbox, mboxPath)
	expPST := runCLICmd(t, env, "export-pst", "src@migrcli.test", pstPath)
	assertContainsAll(t, "export-pst", expPST, pstPath)

	impMbox := runCLICmd(t, env, "import-mbox", "dst@migrcli.test", mboxPath)
	assertContainsAll(t, "import-mbox", impMbox, "copied=1")
	impPST := runCLICmd(t, env, "import-pst", "dst@migrcli.test", pstPath, "--skip-dedup")
	assertContainsAll(t, "import-pst", impPST, "copied=1")
	verifyCLIMSGRoundtrip(t, env, tmp)

	vcfIn := filepath.Join(tmp, "contacts.vcf")
	if err := os.WriteFile(vcfIn, []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:CLI Contact\r\nEMAIL:cli@migrcli.test\r\nUID:cli-c-1\r\nEND:VCARD\r\n"), 0o600); err != nil {
		t.Fatalf("write contacts.vcf: %v", err)
	}
	impC := runCLICmd(t, env, "import-contacts", "src@migrcli.test", vcfIn, "--duplicate-policy=skip")
	assertContainsAll(t, "import-contacts", impC, "created=1")
	csvOut := filepath.Join(tmp, "contacts.csv")
	expC := runCLICmd(t, env, "export-contacts", "src@migrcli.test", csvOut, "--format=csv")
	assertContainsAll(t, "export-contacts", expC, "format=csv", "count=1")
	impDstC := runCLICmd(t, env, "import-contacts", "dst@migrcli.test", csvOut)
	assertContainsAll(t, "import-contacts csv", impDstC, "format=csv", "created=1")

	uDst, found, err := env.dir.GetUser("dst@migrcli.test")
	if err != nil || !found {
		t.Fatalf("GetUser dst: found=%t err=%v", found, err)
	}
	stDst, err := objectstore.OpenExisting(uDst.Maildir)
	if err != nil {
		t.Fatalf("OpenExisting dst: %v", err)
	}
	msgs, lErr := stDst.ListMessages(int64(mapi.PrivateFIDInbox))
	if cErr := stDst.Close(); cErr != nil {
		t.Errorf("close dst store: %v", cErr)
	}
	if lErr != nil || len(msgs) != 3 {
		t.Fatalf("dst inbox messages = %d err=%v, want 3", len(msgs), lErr)
	}
}

func verifyCLIMSGRoundtrip(t *testing.T, env *cliTestEnv, tmp string) {
	t.Helper()
	msgPath := filepath.Join(tmp, "out.msg")
	expMSG := runCLICmd(t, env, "export-msg", "src@migrcli.test", "Inbox", "1", msgPath)
	assertContainsAll(t, "export-msg", expMSG, msgPath)
	dedupMSG := runCLICmd(t, env, "import-msg", "dst@migrcli.test", msgPath, "--folder=Inbox", "--dry-run")
	assertContainsAll(t, "import-msg dry-run dedup", dedupMSG, "skipped=1")
	dryMSG := runCLICmd(t, env, "import-msg", "dst@migrcli.test", msgPath, "--folder=Inbox", "--dry-run", "--skip-dedup")
	assertContainsAll(t, "import-msg dry-run skip-dedup", dryMSG, "copied=1")
	impMSG := runCLICmd(t, env, "import-msg", "dst@migrcli.test", msgPath, "--folder=Inbox", "--skip-dedup")
	assertContainsAll(t, "import-msg", impMSG, "copied=1")
}

func verifyCLIBulkCSVAndJobs(t *testing.T, env *cliTestEnv, tmp string) {
	t.Helper()
	usersCSV := filepath.Join(tmp, "users.csv")
	if err := os.WriteFile(usersCSV, []byte("email,password,display_name,quota_mb\nbulk1@migrcli.test,StrongPass123!,Bulk One,128\n"), 0o600); err != nil {
		t.Fatalf("write users.csv: %v", err)
	}
	bulkU := runCLICmd(t, env, "bulk-create-users", usersCSV)
	assertContainsAll(t, "bulk-create-users", bulkU, "created=1")

	aliasesCSV := filepath.Join(tmp, "aliases.csv")
	if err := os.WriteFile(aliasesCSV, []byte("alias,main\nalias1@migrcli.test,bulk1@migrcli.test\n"), 0o600); err != nil {
		t.Fatalf("write aliases.csv: %v", err)
	}
	bulkA := runCLICmd(t, env, "bulk-create-aliases", aliasesCSV)
	assertContainsAll(t, "bulk-create-aliases", bulkA, "created=1")

	startOut := runCLICmd(t, env, "start-imap-migration", "--email=dst@migrcli.test", "--host=imap.example.test", "--user=dst", "--password=pw")
	assertContainsAll(t, "start-imap-migration", startOut, "job=")
	listOut := runCLICmd(t, env, "list-migrations")
	assertContainsAll(t, "list-migrations", listOut, "dst@migrcli.test")
	jobID := extractJobID(t, listOut)
	showOut := runCLICmd(t, env, "show-migration", jobID)
	assertContainsAll(t, "show-migration", showOut, "imap.example.test")
	cancelOut := runCLICmd(t, env, "cancel-migration", jobID)
	assertContainsAll(t, "cancel-migration", cancelOut, "cancelled")
	resumeOut := runCLICmd(t, env, "resume-migration", jobID, "--password=pw2")
	assertContainsAll(t, "resume-migration", resumeOut, "resumed")
}

func runCLICmd(t *testing.T, env *cliTestEnv, args ...string) string {
	t.Helper()
	cmd, ok := lookup(args[0])
	if !ok {
		t.Fatalf("CLI command %q not found", args[0])
	}
	return env.capture(cmd.run, args...)
}

func extractJobID(t *testing.T, out string) string {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] != "ID" && fields[0] != "id" {
			return strings.TrimPrefix(fields[0], "#")
		}
	}
	t.Fatalf("could not extract job ID from %q", out)
	return ""
}
