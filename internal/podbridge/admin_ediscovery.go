package podbridge

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

var exportGUIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

func (h *Handler) handleAdminEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	var req EDiscoverySearchReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.StorePath)
	if !ok {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	st, err := objectstore.OpenExisting(clean)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		writeJSONResp(w, EDiscoverySearchResp{})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.ediscovery_search.close", clean)
	res, err := st.SearchEDiscovery(r.Context(), objectstore.EDiscoverySearchOpts{
		Query:              req.Query,
		IncludeRecoverable: req.IncludeRecoverable,
		IncludeVersions:    req.IncludeVersions,
		Limit:              req.Limit,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, EDiscoverySearchResp{Result: res})
}

func (h *Handler) handleAdminEDiscoveryItem(w http.ResponseWriter, r *http.Request) {
	var req EDiscoveryItemReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	if req.MessageID <= 0 {
		http.Error(w, "invalid message_id", http.StatusBadRequest)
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
	defer h.closeLogged(st, "podbridge.ediscovery_item.close", clean)
	resp, status, rErr := readEDiscoveryItemResp(st, req.MessageID)
	if rErr != nil {
		http.Error(w, rErr.Error(), status)
		return
	}
	writeJSONResp(w, resp)
}

func writeStoreOpenError(w http.ResponseWriter, err error) {
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		http.Error(w, objectstore.ErrNotProvisioned.Error(), http.StatusNotFound)
		return
	}
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func readEDiscoveryItemResp(st *objectstore.Store, messageID int64) (EDiscoveryItemResp, int, error) {
	raw, err := st.ExportEDiscoveryEML(messageID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, objectstore.ErrNotFound) {
			status = http.StatusNotFound
		}
		return EDiscoveryItemResp{}, status, err
	}
	msg, folderID, state, metaErr := st.OpenEDiscoveryMessage(messageID)
	if metaErr != nil {
		return EDiscoveryItemResp{}, http.StatusInternalServerError, metaErr
	}
	if msg == nil {
		return EDiscoveryItemResp{}, http.StatusInternalServerError, errors.New("ediscovery message missing")
	}
	return EDiscoveryItemResp{
		RawB64:   base64.StdEncoding.EncodeToString(raw),
		FolderID: folderID,
		State:    state,
	}, http.StatusOK, nil
}

func isValidExportGUID(guid string) bool {
	return exportGUIDPattern.MatchString(guid)
}

func confinedArtifactPath(dataDir, guid string) (string, bool) {
	trimmedDir := strings.TrimSpace(dataDir)
	if trimmedDir == "" || !isValidExportGUID(guid) {
		return "", false
	}
	base := filepath.Clean(filepath.Join(trimmedDir, "ediscovery"))
	target := filepath.Clean(filepath.Join(base, guid, "package.zip"))
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return target, true
}

func (h *Handler) handleAdminEDiscoveryArtifact(w http.ResponseWriter, r *http.Request) {
	var req EDiscoveryArtifactReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	if !isValidExportGUID(req.ExportGUID) {
		http.Error(w, "invalid export_guid", http.StatusBadRequest)
		return
	}
	target, ok := confinedArtifactPath(h.cfg.DataDir, req.ExportGUID)
	if !ok {
		http.Error(w, "ediscovery artifact root unavailable", http.StatusForbidden)
		return
	}
	// #nosec G304 -- target is validated via isValidExportGUID and filepath.Rel under DataDir/ediscovery
	f, err := os.Open(target)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && h.cfg.Logger != nil {
			h.cfg.Logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.System, Name: "podbridge.ediscovery_artifact.close", Err: cErr.Error(),
			})
		}
	}()
	w.Header().Set("Content-Type", "application/zip")
	if written, cErr := io.Copy(w, f); cErr != nil && h.cfg.Logger != nil {
		h.cfg.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "podbridge.ediscovery_artifact.copy",
			Fields: logging.Fields{"written": written}, Err: cErr.Error(),
		})
	}
}
