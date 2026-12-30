package podbridge

import (
	"context"
	"net/http"

	"hermex/internal/objectstore"
)

// MigrationSnapshotReq requests a read-only Shadow Parity snapshot from a remote pod.
type MigrationSnapshotReq struct {
	StorePath string `json:"store_path"`
	Deep      bool   `json:"deep,omitempty"`
	Mode      string `json:"mode,omitempty"`
}

// AdminMigrationSnapshot returns a remote mailbox's read-only ParitySnapshot from nodeID.
func (c *Client) AdminMigrationSnapshot(ctx context.Context, nodeID int, storePath string, deep bool, mode string) (objectstore.ParitySnapshot, error) {
	var resp objectstore.ParitySnapshot
	req := MigrationSnapshotReq{StorePath: storePath, Deep: deep, Mode: mode}
	if err := c.postNodeJSON(ctx, nodeID, PathAdminMigrationSnapshot, req, &resp); err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	return resp, nil
}

func (h *Handler) handleAdminMigrationSnapshot(w http.ResponseWriter, r *http.Request) {
	var req MigrationSnapshotReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.StorePath)
	if !ok {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	st, err := objectstore.OpenExisting(clean)
	if err != nil {
		writeStoreOpenError(w, err)
		return
	}
	defer h.closeLogged(st, "podbridge.migration_snapshot.close", clean)
	snap, err := st.BuildParitySnapshotMode(req.Deep, req.Mode)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, snap)
}
