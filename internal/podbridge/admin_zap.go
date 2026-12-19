package podbridge

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/objectstore"
)

func (h *Handler) handleAdminZAPScan(w http.ResponseWriter, r *http.Request) {
	var req ZAPScanReq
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
		writeJSONResp(w, ZAPScanResp{})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.zap_scan.close", clean)
	opts := toObjectStoreZAPOpts(req)
	avScan := buildPodZAPAVScanner(h.cfg.ClamdAddr, req.UseClamAV)
	res, err := st.ExecuteZAP(r.Context(), opts, avScan)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, toZAPScanResp(res))
}

func toObjectStoreZAPOpts(req ZAPScanReq) objectstore.ZAPScanOpts {
	var since time.Time
	if req.LookbackUnix > 0 {
		since = time.Unix(req.LookbackUnix, 0).UTC()
	}
	return objectstore.ZAPScanOpts{
		Action:         req.Action,
		DryRun:         req.DryRun,
		MessageIDs:     req.MessageIDs,
		Senders:        req.Senders,
		URLs:           req.URLs,
		AttachmentSHA:  req.AttachmentSHA,
		MessageSHA256:  req.MessageSHA256,
		UseClamAV:      req.UseClamAV,
		LookbackSince:  since,
		IncludeDeleted: req.IncludeDeleted,
	}
}

func buildPodZAPAVScanner(clamdAddr string, useClamAV bool) objectstore.ZAPAVScanFunc {
	addr := strings.TrimSpace(clamdAddr)
	if !useClamAV || addr == "" {
		return nil
	}
	sc, err := antivirus.New(addr)
	if err != nil {
		return nil
	}
	return func(raw []byte) (objectstore.ZAPAVResult, error) {
		res, sErr := sc.Scan(raw)
		if sErr != nil {
			return objectstore.ZAPAVResult{}, sErr
		}
		if res.Clean {
			return objectstore.ZAPAVResult{}, nil
		}
		return objectstore.ZAPAVResult{Infected: true, VirusName: res.VirusName}, nil
	}
}

func toZAPScanResp(res objectstore.ZAPScanResult) ZAPScanResp {
	items := make([]ZAPScanItemDTO, len(res.Items))
	for i := range res.Items {
		it := res.Items[i]
		b64 := ""
		if len(it.RawEML) > 0 {
			b64 = base64.StdEncoding.EncodeToString(it.RawEML)
		}
		items[i] = ZAPScanItemDTO{
			OrigFolderID:   it.OrigFolderID,
			OrigFolderPath: it.OrigFolderPath,
			MessageID:      it.MessageID,
			NewMessageID:   it.NewMessageID,
			InternetMsgID:  it.InternetMsgID,
			Sender:         it.Sender,
			Subject:        it.Subject,
			MatchReason:    it.MatchReason,
			ActionTaken:    it.ActionTaken,
			RawEMLB64:      b64,
			SizeBytes:      it.SizeBytes,
			ErrText:        it.ErrText,
		}
	}
	return ZAPScanResp{
		MessagesScanned: res.MessagesScanned,
		MessagesMatched: res.MessagesMatched,
		MessagesPurged:  res.MessagesPurged,
		MessagesFailed:  res.MessagesFailed,
		Items:           items,
	}
}

func (h *Handler) handleAdminZAPRollback(w http.ResponseWriter, r *http.Request) {
	var req ZAPRollbackReq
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
	defer h.closeLogged(st, "podbridge.zap_rollback.close", clean)
	if err := st.RollbackZAPItem(req.OrigFolderID, req.MessageID, req.NewMessageID, req.Action); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, objectstore.ErrNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResp(w, ZAPRollbackResp{OK: true})
}
