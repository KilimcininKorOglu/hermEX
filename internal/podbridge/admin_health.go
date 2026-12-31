package podbridge

import (
	"net/http"
)

func (h *Handler) handleAdminHealth(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var discard struct{}
		if !decodeJSONReq(w, r, &discard) {
			return
		}
	}
	resp := HealthResp{NodeID: h.cfg.NodeID}
	if h.cfg.HealthProbe != nil {
		items, err := h.cfg.HealthProbe(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp.Results = items
	}
	writeJSONResp(w, resp)
}

func (h *Handler) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	var req ReloadReq
	if r.ContentLength != 0 && !decodeJSONReq(w, r, &req) {
		return
	}
	if h.cfg.ReloadConfig == nil {
		http.Error(w, "config reload unavailable", http.StatusNotImplemented)
		return
	}
	resp, err := h.cfg.ReloadConfig(r.Context(), req.Reason)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp.NodeID = h.cfg.NodeID
	writeJSONResp(w, resp)
}

func (h *Handler) handleAdminMetrics(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var discard struct{}
		if !decodeJSONReq(w, r, &discard) {
			return
		}
	}
	resp := MetricsResp{NodeID: h.cfg.NodeID}
	if h.cfg.MetricsScrape != nil {
		items, err := h.cfg.MetricsScrape(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp.Streams = items
	}
	writeJSONResp(w, resp)
}

func (h *Handler) handleAdminDrainStatus(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var discard struct{}
		if !decodeJSONReq(w, r, &discard) {
			return
		}
	}
	resp := DrainStatusResp{NodeID: h.cfg.NodeID}
	if h.cfg.DrainStatus != nil {
		total, pending, deferred, err := h.cfg.DrainStatus(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp.RelayTotal = total
		resp.RelayPending = pending
		resp.RelayDeferred = deferred
	}
	writeJSONResp(w, resp)
}

func (h *Handler) handleAdminDrainFlush(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var discard struct{}
		if !decodeJSONReq(w, r, &discard) {
			return
		}
	}
	resp := DrainFlushResp{NodeID: h.cfg.NodeID}
	if h.cfg.DrainFlush != nil {
		flushed, err := h.cfg.DrainFlush(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp.Flushed = flushed
	}
	writeJSONResp(w, resp)
}
