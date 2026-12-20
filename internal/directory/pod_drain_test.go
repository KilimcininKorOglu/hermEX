package directory

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestPodDrainStatePreservationAndDefaultFallback(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	seedDrainServers(t, d)
	if err := d.SetServerDrainState(1, "invalid-state", "bad", "sys"); !errors.Is(err, ErrInvalidPodDrainState) {
		t.Fatalf("expected ErrInvalidPodDrainState, got %v", err)
	}
	if err := d.SetServerDrainState(99, PodDrainStateDraining, "missing", "sys"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for missing node, got %v", err)
	}
	mustNoErr(t, "SetServerDrainState draining", d.SetServerDrainState(1, PodDrainStateDraining, "kernel patch", "ops@hermex.test"))
	assertDrainMetadataPreservedOnUpsert(t, d)

	draining, maint, err := d.CountServersByDrainState()
	mustNoErr(t, "CountServersByDrainState", err)
	wantEq(t, "draining count", draining, 1)
	wantEq(t, "maintenance count", maint, 0)

	defID, err := d.DefaultHomeserver()
	mustNoErr(t, "DefaultHomeserver skips draining", err)
	wantEq(t, "fallback default node", defID, 0)

	mustNoErr(t, "SetServerDrainState active", d.SetServerDrainState(1, PodDrainStateActive, "", ""))
	defID, err = d.DefaultHomeserver()
	mustNoErr(t, "DefaultHomeserver restored", err)
	wantEq(t, "restored default node", defID, 1)
}

func seedDrainServers(t *testing.T, d *SQLDirectory) {
	t.Helper()
	mustNoErr(t, "upsert 0", d.UpsertServer(Server{ID: 0, Name: "pod-0", Hostname: "pod0.internal", Enabled: true, IsDefault: false, Weight: 100}))
	mustNoErr(t, "upsert 1", d.UpsertServer(Server{ID: 1, Name: "pod-1", Hostname: "pod1.internal", Enabled: true, IsDefault: true, Weight: 100}))
}

func assertDrainMetadataPreservedOnUpsert(t *testing.T, d *SQLDirectory) {
	t.Helper()
	mustNoErr(t, "update pod-1 notes", d.UpsertServer(Server{
		ID: 1, Name: "pod-1", Hostname: "pod1.internal", Enabled: true, IsDefault: true, Weight: 150, Notes: "updated",
	}))
	st, reason, found, err := d.GetServerDrainState(1)
	mustNoErr(t, "GetServerDrainState", err)
	wantEq(t, "found", found, true)
	wantEq(t, "drain state kept", st, PodDrainStateDraining)
	wantEq(t, "drain reason kept", reason, "kernel patch")
}

func TestPodDrainRunLifecycleAndQueueCounters(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	if _, err := db.Exec(`DELETE FROM admin_tasks`); err != nil {
		t.Fatalf("clean admin_tasks: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM admin_tasks`); err != nil {
			t.Logf("cleanup admin_tasks: %v", err)
		}
	})
	seedDrainServers(t, d)

	root := t.TempDir()
	seedDomain(t, d, root, "drain.test")
	seedUser(t, d, root, "u1@drain.test", "StrongPass!123")
	err := d.EnqueueUndoSend(UndoSendRecord{
		ID:             "undo-drain-1",
		UserEmail:      "u1@drain.test",
		MailboxPath:    filepath.Join(root, "u1"),
		NodeID:         1,
		Kind:           "mail",
		RecipientsJSON: `["bob@example.test"]`,
		RawBody:        []byte("Subject: hi\r\n\r\nbody"),
		DeliverAfterMS: time.Now().Add(time.Minute).UnixMilli(),
	}, 10)
	mustNoErr(t, "EnqueueUndoSend", err)
	_, err = d.CreateMigrationJob(MigrationJob{
		Kind:        MigrationKindPodMove,
		TargetEmail: "u1@drain.test",
		SourceHost:  "node-1 -> node-0",
		OptionsJSON: `{"source_node":1,"target_node":0}`,
	})
	mustNoErr(t, "CreateMigrationJob", err)
	_, err = d.CreateTask("bayes-retrain", "", "ops")
	mustNoErr(t, "CreateTask", err)

	assertDrainCountersAndRuns(t, d)
}

func assertDrainCountersAndRuns(t *testing.T, d *SQLDirectory) {
	t.Helper()
	undoCnt, err := d.CountPendingUndoSendsForNode(1)
	mustNoErr(t, "CountPendingUndoSendsForNode", err)
	wantEq(t, "undo count node 1", undoCnt, 1)
	migCnt, err := d.CountActiveMigrationsForNode(1)
	mustNoErr(t, "CountActiveMigrationsForNode", err)
	wantEq(t, "migration count node 1", migCnt, 1)
	taskCnt, err := d.CountPendingAdminTasks()
	mustNoErr(t, "CountPendingAdminTasks", err)
	wantEq(t, "admin tasks count", taskCnt, 1)

	runID, err := d.CreatePodDrainRun(PodDrainRun{
		NodeID: 1, Status: PodDrainStatusDraining, Reason: "upgrade", Actor: "ops", TimeoutSeconds: 120,
	})
	mustNoErr(t, "CreatePodDrainRun", err)
	run, ok, err := d.GetPodDrainRun(runID)
	mustNoErr(t, "GetPodDrainRun", err)
	wantEq(t, "run found", ok, true)
	run.Status = PodDrainStatusCompleted
	run.DAGSwitched = 3
	run.LastStep = "maintenance"
	run.FinishedAt = time.Now().Unix()
	mustNoErr(t, "UpdatePodDrainRun", d.UpdatePodDrainRun(run))

	n1 := 1
	list, err := d.ListPodDrainRuns(&n1, 10)
	mustNoErr(t, "ListPodDrainRuns", err)
	wantEq(t, "runs len", len(list), 1)
	wantEq(t, "dag switched", list[0].DAGSwitched, 3)

	mustNoErr(t, "MarkPodDrainRunsResumed", d.MarkPodDrainRunsResumed(1, time.Now().Unix()))
	after, ok, err := d.GetPodDrainRun(runID)
	mustNoErr(t, "GetPodDrainRun resumed", err)
	wantEq(t, "resumed found", ok, true)
	wantEq(t, "resumed status", after.Status, PodDrainStatusResumed)
}
