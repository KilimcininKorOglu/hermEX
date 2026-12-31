package podbridge

import (
	"context"
	"testing"
	"time"

	"hermex/internal/objectstore"
)

func TestPodBridgeSQLiteMaintenanceOp(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	seedPodBridgeMailbox(t, bh)
	resp, err := bh.client.AdminOps(context.Background(), 1, AdminOpsReq{
		Op:      "sqlite_maintenance",
		Maildir: bh.bobDir,
		SQLiteMaint: &SQLiteMaintParams{
			CheckFTS: true, CheckContent: true, WALCheckpointMode: objectstore.WALCheckpointPassive,
		},
	})
	if err != nil {
		t.Fatalf("AdminOps sqlite_maintenance: %v", err)
	}
	if resp.SQLiteMaint == nil || resp.SQLiteMaint.MailboxesChecked != 1 || resp.SQLiteMaint.MailboxesHealthy != 1 || !isWALCheckpointed(resp.SQLiteMaint) {
		t.Fatalf("unexpected summary: %+v", resp.SQLiteMaint)
	}
	if _, badErr := bh.client.AdminOps(context.Background(), 1, AdminOpsReq{
		Op:      "sqlite_maintenance",
		Maildir: "/etc/passwd",
	}); badErr == nil {
		t.Fatal("expected invalid maildir path refusal")
	}
}

func seedPodBridgeMailbox(t *testing.T, bh *bridgeHarness) {
	t.Helper()
	if err := bh.client.ProvisionRemoteMailbox(1, bh.bobDir); err != nil {
		t.Fatalf("ProvisionRemoteMailbox: %v", err)
	}
	st, err := objectstore.OpenExisting(bh.bobDir)
	if err != nil {
		t.Fatalf("OpenExisting bob: %v", err)
	}
	if _, err := st.AppendMessage(1, []byte("Subject: maint\r\nFrom: a@x.test\r\nTo: b@x.test\r\n\r\nbody"), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func isWALCheckpointed(s *SQLiteMaintSummary) bool {
	return s.WALCheckpoints == 1 && s.FTSChecked == 1 && len(s.Findings) == 0 && len(s.Errors) == 0
}
