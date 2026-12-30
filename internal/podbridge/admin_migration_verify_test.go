package podbridge

import (
	"context"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestAdminMigrationSnapshotRPC(t *testing.T) {
	// Source: horizontal parity across pods via signed pod-bridge snapshot RPC, rejecting path traversal.
	bh := newBridgeHarness(t, 1)
	seedBridgeBobSnapshotStore(t, bh.bobDir)
	snap, err := bh.client.AdminMigrationSnapshot(context.Background(), 1, bh.bobDir, true, objectstore.ParityModeMAPI)
	if err != nil || len(snap.Messages) != 1 || snap.Messages[0].MessageID != "msgid:pod-snap-1@hermex.test" {
		t.Fatalf("AdminMigrationSnapshot unexpected: snap=%+v err=%v", snap, err)
	}
	if snap.Messages[0].BodyHash == "" || snap.Messages[0].Digest == "" {
		t.Fatalf("expected populated body hash and digest, got %+v", snap.Messages[0])
	}
	if _, err := bh.client.AdminMigrationSnapshot(context.Background(), 1, bh.bobDir+"/../../etc/passwd", false, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected traversal path rejected with 403, got %v", err)
	}
}

func seedBridgeBobSnapshotStore(t *testing.T, bobDir string) {
	t.Helper()
	st, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	eml := []byte("Message-ID: <pod-snap-1@hermex.test>\r\nFrom: Alice <alice@hermex.test>\r\nSubject: Remote Pod\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nRemote body.\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), eml, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}
