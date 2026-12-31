package objectstore

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintainMailboxHealthyFTSAndWALPassive(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.AppendMessage(1, []byte("Subject: hello\r\nFrom: a@x.test\r\nTo: b@x.test\r\n\r\nhi"), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rep, err := MaintainMailbox(context.Background(), dir, SQLiteMaintenanceOptions{
		CheckFTS: true, CheckContent: true, WALCheckpointMode: WALCheckpointPassive,
	})
	if err != nil {
		t.Fatalf("MaintainMailbox: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
	if !rep.FTSChecked || rep.FTSCorrupt || !rep.WALChecked {
		t.Fatalf("expected FTSChecked and WALChecked healthy, got %+v", rep)
	}
}

func TestMaintainMailboxDetectsAndRebuildsCorruptFTS(t *testing.T) {
	dir := seedMaintenanceMailbox(t, "Subject: alpha\r\nFrom: a@x.test\r\nTo: b@x.test\r\n\r\nsecret body")
	corruptFTSRow(t, filepath.Join(dir, indexDBName))

	rep1, err := MaintainMailbox(context.Background(), dir, SQLiteMaintenanceOptions{
		CheckFTS: true, CheckContent: true, WALCheckpointMode: WALCheckpointPassive,
	})
	if err != nil {
		t.Fatalf("MaintainMailbox read-only: %v", err)
	}
	if !rep1.FTSCorrupt || !hasFindingKind(rep1.Findings, FindingCorruptFTS) {
		t.Fatalf("expected corrupt-fts-index finding, got %+v", rep1)
	}

	rep2, err := MaintainMailbox(context.Background(), dir, SQLiteMaintenanceOptions{
		CheckFTS: true, CheckContent: true, WALCheckpointMode: WALCheckpointTruncate,
		AutoRebuildFTS: true, FTSOptimize: true,
	})
	if err != nil {
		t.Fatalf("MaintainMailbox rebuild: %v", err)
	}
	if !rep2.FTSRebuilt || !rep2.FTSOptimized || rep2.FTSCorrupt || len(rep2.Findings) != 0 {
		t.Fatalf("expected FTS rebuilt clean, got %+v", rep2)
	}
}

func seedMaintenanceMailbox(t *testing.T, raw string) string {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.AppendMessage(1, []byte(raw), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return dir
}

func TestMaintainMailboxSkipsBusyTruncateAndNeverAutoRecovers(t *testing.T) {
	unprov := t.TempDir()
	if _, err := MaintainMailbox(context.Background(), unprov, SQLiteMaintenanceOptions{}); !errors.Is(err, ErrNotProvisioned) {
		t.Fatalf("unprovisioned err = %v, want ErrNotProvisioned", err)
	}

	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer closeCheckedStore(st)
	repBusy, err := MaintainMailbox(context.Background(), dir, SQLiteMaintenanceOptions{
		CheckFTS: true, WALCheckpointMode: WALCheckpointTruncate,
	})
	if err != nil {
		t.Fatalf("MaintainMailbox busy: %v", err)
	}
	if !repBusy.Busy || !repBusy.WALBusy {
		t.Fatalf("expected Busy and WALBusy while Store is open, got %+v", repBusy)
	}
}

func TestMaintainMailboxAutoRepairsOrphanIndexRow(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	insertOrphanIndexRow(t, filepath.Join(dir, indexDBName))

	rep, err := MaintainMailbox(context.Background(), dir, SQLiteMaintenanceOptions{
		CheckFTS: true, CheckContent: true, WALCheckpointMode: WALCheckpointPassive, AutoRepair: true,
	})
	if err != nil {
		t.Fatalf("MaintainMailbox auto repair: %v", err)
	}
	if !rep.Repaired || len(rep.Findings) != 0 {
		t.Fatalf("expected orphan index row repaired clean, got %+v", rep)
	}
}

func corruptFTSRow(t *testing.T, idxPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", ftsCheckDSN(idxPath))
	if err != nil {
		t.Fatalf("open idx: %v", err)
	}
	defer closeChecked(db)
	if _, err := db.Exec(`DELETE FROM message_fts_content`); err != nil {
		t.Fatalf("corrupt message_fts_content: %v", err)
	}
}

func insertOrphanIndexRow(t *testing.T, idxPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", ftsCheckDSN(idxPath))
	if err != nil {
		t.Fatalf("open idx: %v", err)
	}
	defer closeChecked(db)
	if _, err := db.Exec(`INSERT INTO messages(message_id, folder_id, mid_string, uid, subject, sender, rcpt, size, received) VALUES (99999, 1, 'orphan-99999', 999, 's', 'a@x.test', 'b@x.test', 1, 0)`); err != nil {
		t.Fatalf("insert orphan index row: %v", err)
	}
}

func hasFindingKind(findings []Finding, kind FindingKind) bool {
	for _, f := range findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}
