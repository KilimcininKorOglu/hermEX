package directory

import (
	"testing"
	"time"
)

func seedMoveLockAccount(t *testing.T, d *SQLDirectory) {
	t.Helper()
	domID, err := d.CreateDomain("move.test", "/tmp/move.test")
	mustNoErr(t, "CreateDomain", err)
	_, err = d.CreateUser("alice@move.test", "StrongPass!1", "/tmp/move.test/alice")
	mustNoErr(t, "CreateUser", err)
	mustNoErr(t, "CreateAlias", d.CreateAlias("alias@move.test", "alice@move.test"))
	mustNoErr(t, "UpsertServer", d.UpsertServer(Server{ID: 1, Name: "pod-1", Enabled: true}))
	_, err = d.UpdateDomain(domID, DomainUpdate{PlusAddressing: true, SieveRuleMode: SieveRuleModeInherit})
	mustNoErr(t, "UpdateDomain", err)
}

func assertLockedVariants(t *testing.T, d *SQLDirectory, probes []string, want bool) {
	t.Helper()
	for _, probe := range probes {
		locked, err := d.IsMailboxLocked(probe)
		if err != nil || locked != want {
			t.Fatalf("IsMailboxLocked(%q) = (%t, %v), want (%t, nil)", probe, locked, err, want)
		}
	}
}

func TestMailboxMoveLockAndComplete(t *testing.T) {
	d := freshSQL(t)
	seedMoveLockAccount(t, d)

	mustNoErr(t, "AcquireMailboxMoveLock", d.AcquireMailboxMoveLock("alice@move.test", 10, 0, 1, time.Minute))
	if err := d.AcquireMailboxMoveLock("alice@move.test", 11, 0, 1, time.Minute); err == nil {
		t.Fatal("expected second active lock acquisition to fail")
	}
	assertLockedVariants(t, d, []string{"alice@move.test", "ALICE@move.test", "alias@move.test", "alice+tag@move.test"}, true)

	if err := d.CompleteMailboxMove("alice@move.test", 2, 1, 10); err == nil {
		t.Fatal("expected CompleteMailboxMove with mismatched source node to fail")
	}
	mustNoErr(t, "CompleteMailboxMove", d.CompleteMailboxMove("alice@move.test", 0, 1, 10))
	u, found, err := d.GetUser("alice@move.test")
	if err != nil || !found || u.Homeserver != 1 {
		t.Fatalf("GetUser after complete = (%+v, found=%t, err=%v), want homeserver=1", u, found, err)
	}
	assertLockedVariants(t, d, []string{"alice@move.test"}, false)
}

func assertPodMoveJobLifecycle(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	jobID, err := d.CreateMigrationJob(MigrationJob{
		Kind:        MigrationKindPodMove,
		DomainID:    domID,
		TargetEmail: "bob@active.test",
		SourceHost:  "pod-0 -> pod-1",
		CreatedBy:   "admin",
	})
	mustNoErr(t, "CreateMigrationJob(pod_move)", err)
	active, err := d.HasActivePodMove("BOB@active.test")
	if err != nil || !active {
		t.Fatalf("HasActivePodMove = (%t, %v), want (true, nil)", active, err)
	}
	mustNoErr(t, "FinishMigrationJob", d.FinishMigrationJob(jobID, MigrationStatusDone, MigrationProgress{}, ""))
	activeAfter, err := d.HasActivePodMove("bob@active.test")
	if err != nil || activeAfter {
		t.Fatalf("HasActivePodMove after finish = (%t, %v), want (false, nil)", activeAfter, err)
	}
}

func TestMailboxMoveActiveJobAndExpiredLockCleanup(t *testing.T) {
	d := freshSQL(t)
	domID, err := d.CreateDomain("active.test", "/tmp/active.test")
	mustNoErr(t, "CreateDomain", err)
	assertPodMoveJobLifecycle(t, d, domID)

	mustNoErr(t, "AcquireMailboxMoveLock(expired)", d.AcquireMailboxMoveLock("bob@active.test", 99, 0, 1, -10*time.Second))
	assertLockedVariants(t, d, []string{"bob@active.test"}, false)
	cleaned, err := d.CleanExpiredMailboxMoveLocks()
	if err != nil || cleaned != 1 {
		t.Fatalf("CleanExpiredMailboxMoveLocks = (%d, %v), want (1, nil)", cleaned, err)
	}
}
