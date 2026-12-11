package podbridge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

func (h *Handler) handleDAGManifest(w http.ResponseWriter, r *http.Request) {
	var req DAGManifestReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.StorePath)
	if !ok {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	wm, cids, exists, err := objectstore.InspectStoreManifest(clean)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, DAGManifestResp{Exists: exists, Watermark: wm, CIDFiles: cids})
}

func (h *Handler) handleDAGSyncStream(w http.ResponseWriter, r *http.Request) {
	clean, storeKey, ok := h.parseDAGSyncParams(w, r)
	if !ok {
		return
	}
	stageRoot, err := os.MkdirTemp("", "hermex-dag-stage-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.removeTempAll(stageRoot)
	if err := extractMoveTarGz(r.Body, stageRoot); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateDAGStageLayout(stageRoot); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.applyAndRespondDAGStage(w, clean, stageRoot, storeKey)
}

func (h *Handler) applyAndRespondDAGStage(w http.ResponseWriter, clean, stageRoot, storeKey string) {
	added, err := objectstore.ApplyReplicaStage(clean, stageRoot, filepath.Join(stageRoot, "cid"))
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, objectstore.ErrMailboxBusy) {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), code)
		return
	}
	wm, cids, exists, wErr := objectstore.InspectStoreManifest(clean)
	if wErr != nil || !exists || cids == nil {
		if wErr == nil {
			wErr = errors.New("replica store missing after stage apply")
		}
		http.Error(w, wErr.Error(), http.StatusInternalServerError)
		return
	}
	if h.cfg.Logger != nil {
		h.cfg.Logger.Emit(logging.Event{
			Level: logging.LevelInfo, Subsystem: logging.Store, Name: "dag.replica.applied",
			Fields: logging.Fields{"store_key": storeKey, "cid_added": added, "cn": wm.MaxCN},
		})
	}
	writeJSONResp(w, DAGSyncResp{OK: true, CIDAdded: added, Watermark: wm})
}

func (h *Handler) parseDAGSyncParams(w http.ResponseWriter, r *http.Request) (clean, storeKey string, ok bool) {
	q := r.URL.Query()
	clean, valid := h.validStorePath(q.Get("store_path"))
	if !valid {
		http.Error(w, "invalid store_path", http.StatusForbidden)
		return "", "", false
	}
	storeKey = strings.TrimSpace(q.Get("store_key"))
	if storeKey == "" {
		http.Error(w, "store_key is required", http.StatusBadRequest)
		return "", "", false
	}
	return clean, storeKey, true
}

func validateDAGStageLayout(stageRoot string) error {
	required := []string{"objects.sqlite3", "imapindex.sqlite3"}
	for idx := range required {
		st, err := os.Stat(filepath.Join(stageRoot, required[idx]))
		if err != nil || st == nil {
			return err
		}
	}
	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		return err
	}
	for idx := range entries {
		switch entries[idx].Name() {
		case "objects.sqlite3", "imapindex.sqlite3", "cid":
		default:
			return errors.New("unexpected archive entry in DAG sync stage: " + entries[idx].Name())
		}
	}
	return nil
}

func (h *Handler) handleDAGFence(w http.ResponseWriter, r *http.Request) {
	var req DAGFenceReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	if cleanPath, ok := h.validStorePath(req.StorePath); !ok || cleanPath == "" {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	if h.cfg.Logger != nil {
		h.cfg.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Store, Name: "dag.copy.fenced",
			Fields: logging.Fields{"store_key": req.StoreKey, "generation": req.Generation, "new_active": req.NewActive},
		})
	}
	writeJSONResp(w, map[string]bool{"ok": true})
}

func (h *Handler) handleDAGPull(w http.ResponseWriter, r *http.Request) {
	var req DAGPullReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	if h.cfg.DAGSyncHook == nil {
		http.Error(w, "dag sync hook unavailable on this node", http.StatusNotImplemented)
		return
	}
	cn, bytesN, err := h.cfg.DAGSyncHook(r.Context(), req.StoreKey, req.TargetNode, req.ForceSeed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, DAGPullResp{SyncedCN: cn, BytesTransferred: bytesN})
}

// DAGManifest queries a remote pod for a replica store's watermark and cid/ map.
func (c *Client) DAGManifest(ctx context.Context, nodeID int, storeKey, storePath string) (DAGManifestResp, error) {
	var resp DAGManifestResp
	err := c.postNodeJSON(ctx, nodeID, PathDAGManifest, DAGManifestReq{
		StoreKey: storeKey, StorePath: storePath,
	}, &resp)
	return resp, err
}

// DAGSyncStream streams a gzipped tar of DB snapshots and missing cid/ files to nodeID.
func (c *Client) DAGSyncStream(ctx context.Context, nodeID int, storeKey, storePath string, tgz io.Reader) (DAGSyncResp, error) {
	baseURL, err := c.resolveNodeBaseURL(nodeID)
	if err != nil {
		return DAGSyncResp{}, err
	}
	q := url.Values{}
	q.Set("store_key", storeKey)
	q.Set("store_path", storePath)
	endpoint := strings.TrimRight(baseURL, "/") + PathDAGSyncStream + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, tgz)
	if err != nil {
		return DAGSyncResp{}, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	if err := c.stampRequest(req); err != nil {
		return DAGSyncResp{}, err
	}
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return DAGSyncResp{}, err
	}
	defer c.closeBody(resp.Body, PathDAGSyncStream, nodeID)
	return decodeStreamJSONResp[DAGSyncResp](nodeID, resp)
}

// DAGFence notifies a recovered old active node that another pod has taken over StoreKey.
func (c *Client) DAGFence(ctx context.Context, nodeID int, req DAGFenceReq) error {
	return c.postNodeJSON(ctx, nodeID, PathDAGFence, req, nil)
}

// DAGPull instructs a healthy remote active pod to flush an immediate sync to targetNode.
func (c *Client) DAGPull(ctx context.Context, nodeID int, req DAGPullReq) (DAGPullResp, error) {
	var resp DAGPullResp
	err := c.postNodeJSON(ctx, nodeID, PathDAGPull, req, &resp)
	return resp, err
}
