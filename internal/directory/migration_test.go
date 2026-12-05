package directory

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationSettingsValidationAndRoundTrip(t *testing.T) {
	d := freshSQL(t)
	if _, found, err := d.GetMigrationSettings(); err != nil || found {
		t.Fatalf("initial GetMigrationSettings = found:%v err:%v", found, err)
	}
	badCases := []MigrationSettings{
		{MaxUploadBytes: MinMigrationMaxUploadBytes - 1, MaxConcurrentJobs: 2, IMAPBatchSize: 50},
		{MaxUploadBytes: MaxMigrationMaxUploadBytes + 1, MaxConcurrentJobs: 2, IMAPBatchSize: 50},
		{MaxUploadBytes: DefaultMigrationMaxUploadBytes, MaxConcurrentJobs: 0, IMAPBatchSize: 50},
		{MaxUploadBytes: DefaultMigrationMaxUploadBytes, MaxConcurrentJobs: MaxMigrationMaxConcurrent + 1, IMAPBatchSize: 50},
		{MaxUploadBytes: DefaultMigrationMaxUploadBytes, MaxConcurrentJobs: 2, IMAPBatchSize: 0},
		{MaxUploadBytes: DefaultMigrationMaxUploadBytes, MaxConcurrentJobs: 2, IMAPBatchSize: MaxMigrationIMAPBatchSize + 1},
	}
	for _, bad := range badCases {
		if err := d.SetMigrationSettings(bad); err == nil {
			t.Errorf("SetMigrationSettings(%+v) succeeded, want error", bad)
		}
	}
	want := MigrationSettings{MaxUploadBytes: 256 << 20, MaxConcurrentJobs: 4, IMAPBatchSize: 100}
	mustNoErr(t, "save migration settings", d.SetMigrationSettings(want))
	got, found, err := d.GetMigrationSettings()
	mustNoErr(t, "read migration settings", err)
	wantEq(t, "settings found", found, true)
	wantEq(t, "settings", got, want)
}

func TestMigrationJobPasswordWrapClaimFinishAndJSON(t *testing.T) {
	d := freshSQL(t)
	d.SetKeySecret([]byte("migration-test-key-secret"))
	domID, err := d.CreateDomain("hermex.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	seedUser(t, d, t.TempDir(), "alice@hermex.test", "alice-pw123")

	if _, err := d.CreateMigrationJob(MigrationJob{Kind: "bad_kind", TargetEmail: "alice@hermex.test"}); err == nil {
		t.Fatal("CreateMigrationJob accepted invalid kind")
	}
	id, err := d.CreateMigrationJob(MigrationJob{
		Kind:        MigrationKindIMAPSync,
		DomainID:    domID,
		TargetEmail: "alice@hermex.test",
		SourceHost:  "imap.old.example",
		SourcePort:  993,
		SourceTLS:   "imaps",
		SourceUser:  "alice@old.example",
		SourcePass:  "top-secret-mig-pw",
		CreatedBy:   "postmaster@hermex.test",
	})
	mustNoErr(t, "create migration job", err)

	var rawPass string
	mustNoErr(t, "read stored pass", d.db.QueryRow(`SELECT source_pass_enc FROM migration_jobs WHERE id = ?`, id).Scan(&rawPass))
	if !strings.HasPrefix(rawPass, wrapPrefix) || strings.Contains(rawPass, "top-secret-mig-pw") {
		t.Fatalf("password stored unencrypted: %q", rawPass)
	}

	view, ok, err := d.GetMigrationJob(id)
	mustNoErr(t, "get migration job", err)
	wantEq(t, "job found", ok, true)
	wantEq(t, "redacted view password empty", view.SourcePass, "")
	wantEq(t, "password set flag", view.SourcePassSet, true)

	claimed, claimedOK, err := d.ClaimNextMigrationJob()
	mustNoErr(t, "claim job", err)
	wantEq(t, "claimed ok", claimedOK, true)
	wantEq(t, "claimed decrypted pass", claimed.SourcePass, "top-secret-mig-pw")

	blob, err := json.Marshal(claimed)
	mustNoErr(t, "marshal claimed job", err)
	if strings.Contains(string(blob), "top-secret-mig-pw") {
		t.Fatalf("JSON serialized SourcePass: %s", blob)
	}

	mustNoErr(t, "update progress", d.UpdateMigrationProgress(id, MigrationProgress{
		TotalItems: 10, CopiedItems: 6, SkippedItems: 2, FoldersTotal: 3, FoldersDone: 1, CurrentFolder: "INBOX",
	}))
	mustNoErr(t, "finish job", d.FinishMigrationJob(id, MigrationStatusDone, MigrationProgress{
		TotalItems: 10, CopiedItems: 8, SkippedItems: 2, FoldersTotal: 3, FoldersDone: 3,
	}, ""))

	mustNoErr(t, "read wiped pass", d.db.QueryRow(`SELECT source_pass_enc FROM migration_jobs WHERE id = ?`, id).Scan(&rawPass))
	wantEq(t, "finished job wipes password", rawPass, "")
}

func TestMigrationJobScopeCancelResumeAndStaleReset(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	d1, err := d.CreateDomain("a.test", root)
	mustNoErr(t, "create a.test", err)
	d2, err := d.CreateDomain("b.test", root)
	mustNoErr(t, "create b.test", err)

	j1, err := d.CreateMigrationJob(MigrationJob{Kind: MigrationKindIMAPSync, DomainID: d1, TargetEmail: "u@a.test", SourceHost: "s1", SourceUser: "u", SourcePass: "pw1"})
	mustNoErr(t, "create j1", err)
	j2, err := d.CreateMigrationJob(MigrationJob{Kind: MigrationKindMBOXImport, DomainID: d2, TargetEmail: "u@b.test"})
	mustNoErr(t, "create j2", err)

	scoped, err := d.ListMigrationJobs([]int64{d1}, false, 50)
	mustNoErr(t, "list scoped", err)
	wantEq(t, "scoped count", len(scoped), 1)
	wantEq(t, "scoped id", scoped[0].ID, j1)

	allJobs, err := d.ListMigrationJobs(nil, true, 50)
	mustNoErr(t, "list all", err)
	wantEq(t, "all count", len(allJobs), 2)

	_, ok, err := d.ClaimNextMigrationJob()
	mustNoErr(t, "claim j1", err)
	wantEq(t, "claimed j1", ok, true)
	wasRunning, found, err := d.CancelMigrationJob(j1)
	mustNoErr(t, "cancel running", err)
	wantEq(t, "cancel reports running", wasRunning && found, true)

	staleCount, err := d.ResetStaleRunningMigrations()
	mustNoErr(t, "reset stale", err)
	wantEq(t, "reset stale count", staleCount, int64(1))

	if _, err := d.ResumeMigrationJob(j1, ""); err != nil {
		t.Fatalf("resume paused job with kept secret failed: %v", err)
	}
	wasRun2, found2, err := d.CancelMigrationJob(j2)
	mustNoErr(t, "cancel pending j2", err)
	wantEq(t, "pending cancel not running", !wasRun2 && found2, true)
	gotJ2, _, err := d.GetMigrationJob(j2)
	mustNoErr(t, "get cancelled j2", err)
	wantEq(t, "j2 status", gotJ2.Status, MigrationStatusCancelled)
}

func TestMigrationJobHomeserverScopedClaimAndReset(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	domID, err := d.CreateDomain("hs.test", root)
	mustNoErr(t, "create hs.test", err)
	mustNoErr(t, "upsert srv 2", d.UpsertServer(Server{ID: 2, Name: "pod2", Enabled: true}))
	if _, uErr := d.UpdateDomain(domID, DomainUpdate{Status: 0, Homeserver: 2, MaxUser: 0}); uErr != nil {
		t.Fatalf("UpdateDomain: %v", uErr)
	}
	if _, uErr := d.CreateUser("u2@hs.test", "Secret123!", filepath.Join(root, "u2")); uErr != nil {
		t.Fatalf("CreateUser: %v", uErr)
	}
	jid, err := d.CreateMigrationJob(MigrationJob{
		Kind: MigrationKindIMAPSync, DomainID: domID, TargetEmail: "u2@hs.test",
		SourceHost: "s2", SourceUser: "u2", SourcePass: "pw2",
	})
	mustNoErr(t, "create jid", err)
	if _, ok0, err0 := d.ClaimNextMigrationJobForHomeserver(0); err0 != nil || ok0 {
		t.Fatalf("node 0 claimed remote job: (%v, %v)", ok0, err0)
	}
	claimed, ok2, err2 := d.ClaimNextMigrationJobForHomeserver(2)
	mustNoErr(t, "claim node 2", err2)
	wantEq(t, "claimed node 2", ok2 && claimed.ID == jid, true)

	if n0, err0 := d.ResetStaleRunningMigrationsForHomeserver(0); err0 != nil || n0 != 0 {
		t.Fatalf("node 0 reset count = (%d, %v), want 0", n0, err0)
	}
	if n2, err2 := d.ResetStaleRunningMigrationsForHomeserver(2); err2 != nil || n2 != 1 {
		t.Fatalf("node 2 reset count = (%d, %v), want 1", n2, err2)
	}
}
