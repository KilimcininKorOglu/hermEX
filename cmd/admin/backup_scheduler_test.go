package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"hermex/internal/admin"
	"hermex/internal/backup"
	"hermex/internal/directory"
)

type spyBackupExec struct {
	mu       sync.Mutex
	ranIDs   []int64
	triggers []string
	drillIDs []int64
}

func (s *spyBackupExec) RunPolicy(_ context.Context, policyID int64, triggerKind string) (directory.BackupRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ranIDs = append(s.ranIDs, policyID)
	s.triggers = append(s.triggers, triggerKind)
	return directory.BackupRun{PolicyID: policyID, Status: "succeeded"}, nil
}

func (s *spyBackupExec) VerifyRun(_ context.Context, _ int64) (bool, string, error) {
	return true, "", nil
}

func (s *spyBackupExec) RunRestoreDrill(_ context.Context, runID int64, _ string) (directory.BackupRestoreDrill, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drillIDs = append(s.drillIDs, runID)
	return directory.BackupRestoreDrill{RunID: runID, Status: "passed"}, nil
}

func (s *spyBackupExec) InspectRunMailboxes(_ context.Context, _ int64) ([]backup.BackupMailboxEntry, error) {
	return nil, nil
}

func (s *spyBackupExec) BrowseRunMailbox(_ context.Context, _ int64, _ string, _ int64, _, _ string, _ int) (backup.BackupBrowseResult, error) {
	return backup.BackupBrowseResult{}, nil
}

func (s *spyBackupExec) RestoreRunItems(_ context.Context, _ int64, _ string, _ admin.BackupItemRestoreRequest) (directory.BackupItemRestore, error) {
	return directory.BackupItemRestore{}, nil
}

func TestRunBackupScheduleTickRespectsDueAndEnabled(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	tid, err := env.dir.CreateBackupTarget(directory.BackupTarget{
		Name: "sched-local", Kind: "local", Enabled: true, LocalPath: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("CreateBackupTarget: %v", err)
	}
	dueID, err := env.dir.CreateBackupPolicy(directory.BackupPolicy{
		Name: "due-pol", TargetID: tid, Scope: backup.ScopeDB, Compression: backup.CompressZstd,
		SchedulePreset: backup.PresetHourly, CronExpr: "0 * * * *", Timezone: "UTC",
		RetentionMode: backup.RetentionCountDays, RetainCount: 3, Enabled: true, NextRunAt: now.Unix() - 10,
	})
	if err != nil {
		t.Fatalf("CreateBackupPolicy(due): %v", err)
	}
	if _, err := env.dir.CreateBackupPolicy(directory.BackupPolicy{
		Name: "future-pol", TargetID: tid, Scope: backup.ScopeDB, Compression: backup.CompressZstd,
		SchedulePreset: backup.PresetHourly, CronExpr: "0 * * * *", Timezone: "UTC",
		RetentionMode: backup.RetentionCountDays, RetainCount: 3, Enabled: true, NextRunAt: now.Unix() + 3600,
	}); err != nil {
		t.Fatalf("CreateBackupPolicy(future): %v", err)
	}
	if _, err := env.dir.CreateBackupPolicy(directory.BackupPolicy{
		Name: "disabled-due-pol", TargetID: tid, Scope: backup.ScopeDB, Compression: backup.CompressZstd,
		SchedulePreset: backup.PresetHourly, CronExpr: "0 * * * *", Timezone: "UTC",
		RetentionMode: backup.RetentionCountDays, RetainCount: 3, Enabled: false, NextRunAt: now.Unix() - 10,
	}); err != nil {
		t.Fatalf("CreateBackupPolicy(disabled): %v", err)
	}

	spy := &spyBackupExec{}
	runBackupScheduleTick(context.Background(), env.dir, spy, nil, now)
	if len(spy.ranIDs) != 1 || spy.ranIDs[0] != dueID || spy.triggers[0] != "scheduled" {
		t.Fatalf("ran policies = %+v triggers=%+v, want [%d scheduled]", spy.ranIDs, spy.triggers, dueID)
	}
	verifyScheduledDrillTick(t, env, tid, now)
}

func verifyScheduledDrillTick(t *testing.T, env *cliTestEnv, tid int64, now time.Time) {
	t.Helper()
	pid, err := env.dir.CreateBackupPolicy(directory.BackupPolicy{
		Name: "weekly-drill-pol", TargetID: tid, Scope: backup.ScopeDB, Compression: backup.CompressZstd,
		SchedulePreset: backup.PresetDaily, CronExpr: "0 2 * * *", Timezone: "UTC",
		RetentionMode: backup.RetentionCountDays, RetainCount: 3, Enabled: true,
		DrillMode: backup.DrillWeekly, DrillNextRunAt: now.Unix() - 5,
	})
	if err != nil {
		t.Fatalf("CreateBackupPolicy(drill): %v", err)
	}
	runID, err := env.dir.InsertBackupRun(directory.BackupRun{
		PolicyID: pid, PolicyName: "weekly-drill-pol", TargetID: tid, TargetName: "sched-local",
		Scope: backup.ScopeDB, TriggerKind: "scheduled", Status: "succeeded",
		ObjectKey: "weekly/r1.tar.zst", StartedAt: now.Unix() - 100, FinishedAt: now.Unix() - 90,
	})
	if err != nil {
		t.Fatalf("InsertBackupRun: %v", err)
	}
	spy := &spyBackupExec{}
	runBackupDrillScheduleTick(context.Background(), env.dir, spy, nil, now)
	if len(spy.drillIDs) != 1 || spy.drillIDs[0] != runID {
		t.Fatalf("drill runIDs = %+v, want [%d]", spy.drillIDs, runID)
	}
}
