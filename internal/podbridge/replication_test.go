package podbridge

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type dagBridgeRoots struct {
	root string
}

func (r dagBridgeRoots) MailboxRoots() []string          { return []string{r.root} }
func (r dagBridgeRoots) HomedirFor(domain string) string { return filepath.Join(r.root, "dom", domain) }

func TestPodBridgeDAGManifestSyncPullAndFence(t *testing.T) {
	srcRoot := t.TempDir()
	dstRoot := t.TempDir()
	srcDir := filepath.Join(srcRoot, "users", "alice")
	dstDir := filepath.Join(dstRoot, "users", "alice")
	src, wmSrc := seedPodBridgeDAGSource(t, srcDir)

	hookCalled := false
	client := startPodBridgeDAGClient(t, dstRoot, wmSrc, &hookCalled)
	assertPodBridgeDAGOperations(t, client, src, srcDir, dstDir, wmSrc, &hookCalled)
}

func seedPodBridgeDAGSource(t *testing.T, srcDir string) (*objectstore.Store, objectstore.ReplicationWatermark) {
	t.Helper()
	src, err := objectstore.Open(srcDir)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	raw := "From: a@ex.test\r\nTo: b@ex.test\r\nSubject: ReplicateMe\r\n\r\n" + strings.Repeat("Z", 65536) + "\r\n"
	if _, aErr := src.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0); aErr != nil {
		t.Fatalf("append msg: %v", aErr)
	}
	wmSrc, err := src.ReplicationWatermark()
	if err != nil {
		t.Fatalf("wm src: %v", err)
	}
	return src, wmSrc
}

func startPodBridgeDAGClient(t *testing.T, dstRoot string, wmSrc objectstore.ReplicationWatermark, hookCalled *bool) *Client {
	t.Helper()
	secret := []byte("bridge-dag-test-secret-key")
	h := NewHandler(HandlerConfig{
		Paths:  dagBridgeRoots{root: dstRoot},
		Secret: secret,
		NodeID: 1,
		DAGSyncHook: func(_ context.Context, storeKey string, targetNode int, _ bool) (uint64, uint64, error) {
			*hookCalled = storeKey == "user:alice@ex.test" && targetNode == 0
			return wmSrc.MaxCN, 1024, nil
		},
	})
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	lister := &dagFakeLister{srv: directory.Server{ID: 1, Name: "pod1", InternalHTTPURL: ts.URL, Enabled: true}}
	return NewClient(cluster.NewRouter(0, false, lister, nil, nil), secret, nil)
}

func assertPodBridgeDAGOperations(
	t *testing.T,
	client *Client,
	src *objectstore.Store,
	srcDir, dstDir string,
	wmSrc objectstore.ReplicationWatermark,
	hookCalled *bool,
) {
	t.Helper()
	ctx := context.Background()
	man, err := client.DAGManifest(ctx, 1, "user:alice@ex.test", dstDir)
	if err != nil || man.Exists {
		t.Fatalf("initial manifest = (%+v, %v), want Exists=false", man, err)
	}
	if _, bErr := client.DAGManifest(ctx, 1, "user:alice@ex.test", "/etc/passwd"); bErr == nil {
		t.Fatal("expected error for path outside MailboxRoots")
	}
	stageDir := stageSourceForPodBridge(t, src, srcDir)
	syncResp, err := streamDirToNode(ctx, client, 1, "user:alice@ex.test", dstDir, stageDir)
	if err != nil || !syncResp.OK || syncResp.Watermark.Digest != wmSrc.Digest {
		t.Fatalf("DAGSyncStream = (%+v, %v), want digest %s", syncResp, err, wmSrc.Digest)
	}
	assertDAGPullAndFence(t, ctx, client, dstDir, wmSrc.MaxCN, hookCalled)
}

func assertDAGPullAndFence(t *testing.T, ctx context.Context, client *Client, dstDir string, wantCN uint64, hookCalled *bool) {
	t.Helper()
	pullResp, err := client.DAGPull(ctx, 1, DAGPullReq{StoreKey: "user:alice@ex.test", TargetNode: 0})
	if err != nil || !*hookCalled || pullResp.SyncedCN != wantCN {
		t.Fatalf("DAGPull = (%+v, %v) hookCalled=%v", pullResp, err, *hookCalled)
	}
	if fErr := client.DAGFence(ctx, 1, DAGFenceReq{StoreKey: "user:alice@ex.test", StorePath: dstDir, Generation: 2, NewActive: 0}); fErr != nil {
		t.Fatalf("DAGFence: %v", fErr)
	}
}

func stageSourceForPodBridge(t *testing.T, src *objectstore.Store, srcDir string) string {
	t.Helper()
	stageDir := t.TempDir()
	if sErr := src.SnapshotDBsOnly(stageDir); sErr != nil {
		t.Fatalf("SnapshotDBsOnly: %v", sErr)
	}
	cids, cErr := src.ListCIDFiles()
	if cErr != nil {
		t.Fatalf("ListCIDFiles: %v", cErr)
	}
	copyCIDTreeForTest(t, filepath.Join(srcDir, "cid"), filepath.Join(stageDir, "cid"), cids)
	if closeErr := src.Close(); closeErr != nil {
		t.Fatalf("close src: %v", closeErr)
	}
	return stageDir
}

type dagFakeLister struct{ srv directory.Server }

func (d *dagFakeLister) ListServers() ([]directory.Server, error) {
	return []directory.Server{d.srv}, nil
}

func copyCIDTreeForTest(t *testing.T, srcCID, dstCID string, cids map[string]int64) {
	t.Helper()
	for rel := range cids {
		dst := filepath.Join(dstCID, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatalf("mkdir cid: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(srcCID, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read cid: %v", err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatalf("write cid: %v", err)
		}
	}
}

func streamDirToNode(ctx context.Context, client *Client, nodeID int, storeKey, dstDir, stageDir string) (DAGSyncResp, error) {
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		sErr := StreamDirTarGz(stageDir, pw)
		if cErr := pw.CloseWithError(sErr); cErr != nil && sErr == nil {
			sErr = cErr
		}
		errCh <- sErr
	}()
	resp, syncErr := client.DAGSyncStream(ctx, nodeID, storeKey, dstDir, pr)
	if cErr := pr.Close(); cErr != nil && syncErr == nil {
		syncErr = cErr
	}
	if sErr := <-errCh; sErr != nil && syncErr == nil {
		syncErr = sErr
	}
	return resp, syncErr
}
