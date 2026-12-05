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
