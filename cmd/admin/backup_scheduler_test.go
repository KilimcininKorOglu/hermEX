package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"hermex/internal/backup"
	"hermex/internal/directory"
)

type spyBackupExec struct {
	mu       sync.Mutex
	ranIDs   []int64
	triggers []string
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
}
