package objectstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestReplicationWatermarkDiffAndApplyStage(t *testing.T) {
	srcDir := filepath.Join(t.TempDir(), "src-mbox")
	dstDir := filepath.Join(t.TempDir(), "dst-mbox")

	src, err := Open(srcDir)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	rawLarge := "From: alice@ex.test\r\nTo: bob@ex.test\r\nSubject: Big\r\n\r\n" + strings.Repeat("A", 65536) + "\r\n"
	if _, aErr := src.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(rawLarge), time.Now(), 0); aErr != nil {
		t.Fatalf("append large: %v", aErr)
	}
	wm1, cids1, cidsDst := seedAndVerifyInitialReplica(t, src, dstDir)
	verifyDeltaReplicaAndIntegrity(t, src, dstDir, wm1, cids1, cidsDst)
}

func seedAndVerifyInitialReplica(t *testing.T, src *Store, dstDir string) (ReplicationWatermark, map[string]int64, map[string]int64) {
	t.Helper()
	wm1, err := src.ReplicationWatermark()
	if err != nil {
		t.Fatalf("wm1: %v", err)
	}
	cids1, err := src.ListCIDFiles()
	if err != nil || wm1.MaxCN == 0 || wm1.MessageCount == 0 || len(cids1) == 0 {
		t.Fatalf("expected non-zero watermark and cids: wm=%+v len=%d err=%v", wm1, len(cids1), err)
	}
	applyStoreSnapshotToDest(t, src, cids1, dstDir)
	wmDst, cidsDst, exists, err := InspectStoreManifest(dstDir)
	if err != nil || !exists || wmDst.Digest != wm1.Digest || len(cidsDst) != len(cids1) {
		t.Fatalf("dst mismatch: exists=%v err=%v src=%+v dst=%+v", exists, err, wm1, wmDst)
	}
	return wm1, cids1, cidsDst
}

func verifyDeltaReplicaAndIntegrity(
	t *testing.T,
	src *Store,
	dstDir string,
	wm1 ReplicationWatermark,
	cids1, cidsDst map[string]int64,
) {
	t.Helper()
	raw2 := "From: alice@ex.test\r\nTo: bob@ex.test\r\nSubject: Delta\r\n\r\n" + strings.Repeat("B", 65536) + "\r\n"
	if _, aErr := src.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw2), time.Now(), 0); aErr != nil {
		t.Fatalf("append delta: %v", aErr)
	}
	wm2, err := src.ReplicationWatermark()
	if err != nil || wm2.Digest == wm1.Digest {
		t.Fatalf("expected digest change: wm1=%s wm2=%s err=%v", wm1.Digest, wm2.Digest, err)
	}
	cids2, err := src.ListCIDFiles()
	if err != nil {
		t.Fatalf("list cids2: %v", err)
	}
	deltaCIDs := diffCIDMap(cids2, cidsDst)
	if len(deltaCIDs) == 0 || len(cids1) == 0 {
		t.Fatal("expected at least 1 new delta cid file")
	}
	applyStoreSnapshotToDest(t, src, deltaCIDs, dstDir)
	if closeErr := src.Close(); closeErr != nil {
		t.Fatalf("close src: %v", closeErr)
	}
	verifyReplicatedStoreCheckAndDigest(t, dstDir, wm2.Digest)
}

func verifyReplicatedStoreCheckAndDigest(t *testing.T, dstDir, wantDigest string) {
	t.Helper()
	findings, err := CheckMailbox(dstDir)
	if err != nil || len(findings) > 0 {
		t.Fatalf("replicated store check failed: err=%v findings=%v", err, findings)
	}
	wmFinal, _, _, err := InspectStoreManifest(dstDir)
	if err != nil || wmFinal.Digest != wantDigest {
		t.Fatalf("final digest=%s want=%s err=%v", wmFinal.Digest, wantDigest, err)
	}
}

func TestApplyReplicaStageRejectsCorruptDB(t *testing.T) {
	badDBDir := filepath.Join(t.TempDir(), "bad-dbs")
	if err := os.MkdirAll(badDBDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badDBDir, objectsDBName), []byte("corrupt-bytes"), 0o600); err != nil {
		t.Fatalf("write bad objdb: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badDBDir, indexDBName), []byte("corrupt-bytes"), 0o600); err != nil {
		t.Fatalf("write bad idxdb: %v", err)
	}
	if _, err := ApplyReplicaStage(t.TempDir(), badDBDir, ""); err == nil {
		t.Fatal("expected error applying corrupt sqlite stage")
	}
}

func applyStoreSnapshotToDest(t *testing.T, src *Store, onlyCIDs map[string]int64, dstDir string) {
	t.Helper()
	stageDB := filepath.Join(t.TempDir(), "db")
	stageCID := filepath.Join(t.TempDir(), "cid")
	if err := src.SnapshotDBsOnly(stageDB); err != nil {
		t.Fatalf("SnapshotDBsOnly: %v", err)
	}
	for rel := range onlyCIDs {
		if err := copyFile(filepath.Join(src.dir, "cid", filepath.FromSlash(rel)), filepath.Join(stageCID, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("stage cid %s: %v", rel, err)
		}
	}
	added, err := ApplyReplicaStage(dstDir, stageDB, stageCID)
	if err != nil {
		t.Fatalf("ApplyReplicaStage: %v", err)
	}
	if added != len(onlyCIDs) {
		t.Fatalf("added %d cids, want %d", added, len(onlyCIDs))
	}
}

func diffCIDMap(src, dst map[string]int64) map[string]int64 {
	out := make(map[string]int64)
	for k, sz := range src {
		if dSz, ok := dst[k]; !ok || dSz != sz {
			out[k] = sz
		}
	}
	return out
}
