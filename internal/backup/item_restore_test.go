package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func TestInspectBrowseExtractAndNestedPodArchive(t *testing.T) {
	fake := newFakeBackupDir()
	dst := t.TempDir()
	aliceSrc := filepath.Join(t.TempDir(), "src", "user", "example.com", "alice")
	mailID, calID := seedMailboxForBackupTest(t, aliceSrc, "Board Memo", "<memo-1@example.com>")
	bobSrc := filepath.Join(t.TempDir(), "src", "user", "example.com", "bob")
	seedMailboxForBackupTest(t, bobSrc, "Bob Secret", "<bob-1@example.com>")

	fake.targets[1] = directory.BackupTarget{
		ID: 1, Name: "item-local", Kind: "local", Enabled: true, LocalPath: dst,
	}
	fake.policies[1] = directory.BackupPolicy{
		ID: 1, Name: "Mail Only", TargetID: 1, Scope: ScopeMail,
		Compression: CompressGzip, SchedulePreset: PresetDaily, Timezone: "UTC",
		RetentionMode: RetentionCountDays, RetainCount: 3, RetainDays: 14, Enabled: true,
		DrillMode: DrillDisabled,
	}
	runner := NewRunner(RunnerDeps{
		Dir: fake,
		StageMail: func(_ context.Context, dest string) error {
			snapshotMailboxIntoStage(t, aliceSrc, filepath.Join(dest, "user", "example.com", "alice"))
			podStage := t.TempDir()
			snapshotMailboxIntoStage(t, bobSrc, filepath.Join(podStage, "user", "example.com", "bob"))
			_, err := PackageArchive(podStage, filepath.Join(dest, "pod-1.tar.gz"), CompressGzip, "")
			return err
		},
	})
	run, err := runner.RunPolicy(context.Background(), 1, "manual", time.Now().UTC())
	if err != nil {
		t.Fatalf("RunPolicy: %v", err)
	}
	verifyBrowseAndExtract(t, runner, run.ID, mailID, calID)
	verifyLocalDirExtractAndNoCrossTenantFallback(t, aliceSrc)
}

func verifyBrowseAndExtract(t *testing.T, runner *Runner, runID, mailID, calID int64) {
	t.Helper()
	ctx := context.Background()
	verifyBrowseMailboxes(t, ctx, runner, runID)
	bundle, err := runner.ExtractRunRestoreBundle(ctx, runID, ItemExtractRequest{
		SourceMailbox: "alice@example.com", Mode: objectstore.RestoreModeItems, MessageIDs: []int64{mailID, calID},
	})
	if err != nil || len(bundle.Items) != 2 {
		t.Fatalf("ExtractRunRestoreBundle: len=%d err=%v", len(bundle.Items), err)
	}
	if _, err := runner.BrowseRunMailbox(ctx, runID, "ghost@example.com", "", 0, "", "", 10); err == nil {
		t.Fatal("missing mailbox must fail instead of falling back to another account")
	}
}

func verifyBrowseMailboxes(t *testing.T, ctx context.Context, runner *Runner, runID int64) {
	t.Helper()
	mbs, err := runner.InspectRunMailboxes(ctx, runID)
	if err != nil || len(mbs) != 2 {
		t.Fatalf("InspectRunMailboxes: %+v err=%v", mbs, err)
	}
	browseAlice, err := runner.BrowseRunMailbox(ctx, runID, "alice@example.com", "", 0, "", "Board", 50)
	if err != nil || len(browseAlice.Items) != 1 || browseAlice.Items[0].Subject != "Board Memo" {
		t.Fatalf("BrowseRunMailbox alice: %+v err=%v", browseAlice, err)
	}
	browseBob, err := runner.BrowseRunMailbox(ctx, runID, "bob@example.com", "", 0, "", "Secret", 50)
	if err != nil || len(browseBob.Items) != 1 || browseBob.Items[0].Subject != "Bob Secret" {
		t.Fatalf("BrowseRunMailbox nested pod bob: %+v err=%v", browseBob, err)
	}
}

func verifyLocalDirExtractAndNoCrossTenantFallback(t *testing.T, aliceSrc string) {
	t.Helper()
	stage := filepath.Join(t.TempDir(), "user", "example.com", "alice")
	if err := os.MkdirAll(filepath.Dir(stage), 0o700); err != nil {
		t.Fatal(err)
	}
	snapshotMailboxIntoStage(t, aliceSrc, stage)
	root := filepath.Dir(filepath.Dir(filepath.Dir(stage)))
	if _, err := ExtractArchiveRestoreBundle(root, "", "", ItemExtractRequest{
		SourceMailbox: "other@example.com", Mode: objectstore.RestoreModeItems, MessageIDs: []int64{1},
	}); err == nil {
		t.Fatal("ExtractArchiveRestoreBundle must reject unknown mailbox")
	}
}
