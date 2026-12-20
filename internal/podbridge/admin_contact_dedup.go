package podbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"hermex/internal/contactdedup"
	"hermex/internal/objectstore"
)

// ContactDedupReq wraps one contact deduplication or enrichment RPC targeting a remote mailbox store.
type ContactDedupReq struct {
	StorePath    string          `json:"store_path"`
	Action       string          `json:"action"`
	Caller       string          `json:"caller,omitempty"`
	PayloadJSON  json.RawMessage `json:"payload_json,omitempty"`
	SnapshotJSON json.RawMessage `json:"snapshot_json,omitempty"`
}

// ContactDedupResp carries the serialized result and optional undo snapshots from the target pod.
type ContactDedupResp struct {
	ResultJSON    json.RawMessage             `json:"result_json,omitempty"`
	SnapshotJSON  json.RawMessage             `json:"snapshot_json,omitempty"`
	SnapshotsJSON []contactdedup.UndoSnapshot `json:"snapshots,omitempty"`
}

// AdminContactDedup executes a contact deduplication/enrichment action on remote nodeID.
func (c *Client) AdminContactDedup(ctx context.Context, nodeID int, req ContactDedupReq) (ContactDedupResp, error) {
	var resp ContactDedupResp
	if err := c.postNodeJSON(ctx, nodeID, PathAdminContactDedup, req, &resp); err != nil {
		return ContactDedupResp{}, err
	}
	return resp, nil
}

func (h *Handler) handleAdminContactDedup(w http.ResponseWriter, r *http.Request) {
	var req ContactDedupReq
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
	defer h.closeLogged(st, "podbridge.contact_dedup.close", clean)

	resp, status, runErr := dispatchContactDedup(st, req)
	if runErr != nil {
		http.Error(w, runErr.Error(), status)
		return
	}
	writeJSONResp(w, resp)
}

func dispatchContactDedup(st *objectstore.Store, req ContactDedupReq) (ContactDedupResp, int, error) {
	switch req.Action {
	case "scan":
		return runPodDedupScan(st, req.PayloadJSON)
	case "merge":
		return runPodDedupMerge(st, req.PayloadJSON)
	case "batch_merge":
		return runPodDedupBatchMerge(st, req.PayloadJSON)
	case "undo":
		return runPodDedupUndo(st, req.SnapshotJSON)
	case "enrich_scan":
		return runPodEnrichScan(st, req.Caller, req.PayloadJSON)
	case "enrich_apply":
		return runPodEnrichApply(st, req.PayloadJSON)
	default:
		return ContactDedupResp{}, http.StatusBadRequest, errors.New("unknown contact dedup action")
	}
}

func runPodDedupScan(st *objectstore.Store, raw json.RawMessage) (ContactDedupResp, int, error) {
	var opt contactdedup.ScanOptions
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &opt); err != nil {
			return ContactDedupResp{}, http.StatusBadRequest, err
		}
	}
	res, err := contactdedup.Scan(st, opt)
	if err != nil {
		return ContactDedupResp{}, http.StatusInternalServerError, err
	}
	return encodeDedupResp(res, nil, nil)
}

func runPodDedupMerge(st *objectstore.Store, raw json.RawMessage) (ContactDedupResp, int, error) {
	var mr contactdedup.MergeRequest
	if err := json.Unmarshal(raw, &mr); err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	res, snap, err := contactdedup.Merge(st, mr)
	if err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	var snapRaw json.RawMessage
	if !mr.DryRun {
		b, mErr := json.Marshal(snap)
		if mErr != nil {
			return ContactDedupResp{}, http.StatusInternalServerError, mErr
		}
		snapRaw = b
	}
	return encodeDedupResp(res, snapRaw, nil)
}

func runPodDedupBatchMerge(st *objectstore.Store, raw json.RawMessage) (ContactDedupResp, int, error) {
	var br contactdedup.BatchMergeRequest
	if err := json.Unmarshal(raw, &br); err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	res, snaps, err := contactdedup.BatchMerge(st, br)
	if err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	return encodeDedupResp(res, nil, snaps)
}

func runPodDedupUndo(st *objectstore.Store, raw json.RawMessage) (ContactDedupResp, int, error) {
	var snap contactdedup.UndoSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	if err := contactdedup.Undo(st, snap); err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	return encodeDedupResp(map[string]bool{"ok": true}, nil, nil)
}

func runPodEnrichScan(st *objectstore.Store, caller string, raw json.RawMessage) (ContactDedupResp, int, error) {
	var opt contactdedup.EnrichScanOptions
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &opt); err != nil {
			return ContactDedupResp{}, http.StatusBadRequest, err
		}
	}
	res, err := contactdedup.ScanEnrichment(st, caller, nil, opt)
	if err != nil {
		return ContactDedupResp{}, http.StatusInternalServerError, err
	}
	return encodeDedupResp(res, nil, nil)
}

func runPodEnrichApply(st *objectstore.Store, raw json.RawMessage) (ContactDedupResp, int, error) {
	var body struct {
		Items []contactdedup.EnrichApplyItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	res, err := contactdedup.ApplyEnrichment(st, body.Items)
	if err != nil {
		return ContactDedupResp{}, http.StatusBadRequest, err
	}
	return encodeDedupResp(res, nil, nil)
}

func encodeDedupResp(result any, snapRaw json.RawMessage, snaps []contactdedup.UndoSnapshot) (ContactDedupResp, int, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return ContactDedupResp{}, http.StatusInternalServerError, err
	}
	return ContactDedupResp{
		ResultJSON:    b,
		SnapshotJSON:  snapRaw,
		SnapshotsJSON: snaps,
	}, http.StatusOK, nil
}
