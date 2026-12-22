package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/kql"
	"hermex/internal/logging"
)

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(dst); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) registerEDiscoveryRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/ediscovery/cases", s.protect(http.HandlerFunc(s.handleListEDiscoveryCases)))
	mux.Handle("POST /admin/ediscovery/cases", s.protect(http.HandlerFunc(s.handleCreateEDiscoveryCase)))
	mux.Handle("GET /admin/ediscovery/{seg1}/{seg2}", s.protect(http.HandlerFunc(s.handleGetEDiscoveryTwoSeg)))
	mux.Handle("PUT /admin/ediscovery/cases/{id}", s.protect(http.HandlerFunc(s.handleUpdateEDiscoveryCase)))
	mux.Handle("POST /admin/ediscovery/cases/{id}/status", s.protect(http.HandlerFunc(s.handleSetEDiscoveryCaseStatus)))
	mux.Handle("DELETE /admin/ediscovery/cases/{id}", s.protect(http.HandlerFunc(s.handleDeleteEDiscoveryCase)))

	mux.Handle("GET /admin/ediscovery/cases/{id}/custodians", s.protect(http.HandlerFunc(s.handleListEDiscoveryCustodians)))
	mux.Handle("POST /admin/ediscovery/cases/{id}/custodians", s.protect(http.HandlerFunc(s.handleAddEDiscoveryCustodian)))
	mux.Handle("DELETE /admin/ediscovery/cases/{id}/custodians/{cid}", s.protect(http.HandlerFunc(s.handleRemoveEDiscoveryCustodian)))

	mux.Handle("GET /admin/ediscovery/holds", s.protect(http.HandlerFunc(s.handleListEDiscoveryHolds)))
	mux.Handle("GET /admin/ediscovery/cases/{id}/holds", s.protect(http.HandlerFunc(s.handleListEDiscoveryHolds)))
	mux.Handle("POST /admin/ediscovery/cases/{id}/holds", s.protect(http.HandlerFunc(s.handleCreateEDiscoveryHold)))
	mux.Handle("PUT /admin/ediscovery/holds/{id}", s.protect(http.HandlerFunc(s.handleUpdateEDiscoveryHold)))
	mux.Handle("DELETE /admin/ediscovery/holds/{id}", s.protect(http.HandlerFunc(s.handleDeleteEDiscoveryHold)))

	mux.Handle("POST /admin/ediscovery/validate-kql", s.protect(http.HandlerFunc(s.handleValidateKQL)))
	mux.Handle("GET /admin/ediscovery/cases/{id}/searches", s.protect(http.HandlerFunc(s.handleListEDiscoverySearches)))
	mux.Handle("POST /admin/ediscovery/cases/{id}/searches", s.protect(http.HandlerFunc(s.handleCreateEDiscoverySearch)))
	mux.Handle("POST /admin/ediscovery/searches/{id}/run", s.protect(http.HandlerFunc(s.handleRunEDiscoverySearch)))
	mux.Handle("POST /admin/ediscovery/searches/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelEDiscoverySearch)))
	mux.Handle("DELETE /admin/ediscovery/searches/{id}", s.protect(http.HandlerFunc(s.handleDeleteEDiscoverySearch)))
	mux.Handle("GET /admin/ediscovery/searches/{id}/preview/{mailbox}/{mid}", s.protect(http.HandlerFunc(s.handlePreviewEDiscoveryItem)))

	mux.Handle("GET /admin/ediscovery/cases/{id}/exports", s.protect(http.HandlerFunc(s.handleListEDiscoveryExports)))
	mux.Handle("POST /admin/ediscovery/cases/{id}/exports", s.protect(http.HandlerFunc(s.handleCreateEDiscoveryExport)))
	mux.Handle("DELETE /admin/ediscovery/exports/{id}", s.protect(http.HandlerFunc(s.handleDeleteEDiscoveryExport)))
	mux.Handle("GET /admin/ediscovery/exports/{id}/download", s.protect(http.HandlerFunc(s.handleDownloadEDiscoveryExport)))
	mux.Handle("GET /admin/ediscovery/exports/{id}/manifest", s.protect(http.HandlerFunc(s.handleGetEDiscoveryExportManifest)))

	mux.Handle("GET /admin/ediscovery/settings", s.protect(http.HandlerFunc(s.handleGetEDiscoverySettings)))
	mux.Handle("PUT /admin/ediscovery/settings", s.protect(http.HandlerFunc(s.handleSetEDiscoverySettings)))

	s.registerEDiscoveryUIRoutes(mux)
}

func (s *Server) handleGetEDiscoveryTwoSeg(w http.ResponseWriter, r *http.Request) {
	seg1 := r.PathValue("seg1")
	seg2 := r.PathValue("seg2")
	if seg2 == "items" {
		r.SetPathValue("email", seg1)
		s.handleListHeldItems(w, r)
		return
	}
	r.SetPathValue("id", seg2)
	switch seg1 {
	case "cases":
		s.handleGetEDiscoveryCase(w, r)
	case "holds":
		s.handleGetEDiscoveryHold(w, r)
	case "searches":
		s.handleGetEDiscoverySearch(w, r)
	case "exports":
		s.handleGetEDiscoveryExport(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) requireDiscovery(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl := claimsOf(r)
	if !s.hasDiscoveryAccess(cl.UserID) {
		http.Error(w, "forbidden: requires DiscoveryManagement or SystemAdmin role", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) ediscoveryEngine() *ediscovery.Manager {
	return ediscovery.NewManager(s.dir, s.paths, s.bridge, s.nodeID, s.logger)
}

func (s *Server) auditEDiscovery(r *http.Request, actor, action, target string, fields logging.Fields) {
	if fields == nil {
		fields = logging.Fields{}
	}
	fields["target"] = target
	s.auditSettingChangeReq(r, actor, action, fields)
}

// --- Cases ---

func (s *Server) handleListEDiscoveryCases(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDiscovery(w, r); !ok {
		return
	}
	cases, err := s.dir.ListEDiscoveryCases()
	if err != nil {
		s.fail(w, "could not list cases", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(cases))
}

func (s *Server) handleGetEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDiscovery(w, r); !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	c, found, err := s.dir.GetEDiscoveryCase(id)
	if err != nil {
		s.fail(w, "could not load case", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "case not found", http.StatusNotFound)
		return
	}
	writeJSON(w, c)
}

func (s *Server) handleCreateEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	var in directory.EDiscoveryCase
	if !readJSON(w, r, &in) {
		return
	}
	in.CreatedBy = cl.Login
	id, err := s.dir.CreateEDiscoveryCase(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, found, gErr := s.dir.GetEDiscoveryCase(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload case", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.create", created.Name, logging.Fields{"case_id": id})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var in directory.EDiscoveryCase
	if !readJSON(w, r, &in) {
		return
	}
	in.ID = id
	updated, err := s.dir.UpdateEDiscoveryCase(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "case not found", http.StatusNotFound)
		return
	}
	c, found, gErr := s.dir.GetEDiscoveryCase(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload case", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.update", c.Name, logging.Fields{"case_id": id})
	writeJSON(w, c)
}

func (s *Server) handleSetEDiscoveryCaseStatus(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	updated, err := s.dir.SetEDiscoveryCaseStatus(id, body.Status, cl.Login)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "case not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.status", body.Status, logging.Fields{"case_id": id, "status": body.Status})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	deleted, err := s.dir.DeleteEDiscoveryCase(id)
	if err != nil {
		s.fail(w, "could not delete case", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "case not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.delete", fmt.Sprintf("case:%d", id), logging.Fields{"case_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// --- Custodians ---

func (s *Server) handleListEDiscoveryCustodians(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	list, err := s.dir.ListEDiscoveryCustodians(caseID)
	if err != nil {
		s.fail(w, "could not list custodians", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(list))
}

func (s *Server) handleAddEDiscoveryCustodian(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var in directory.EDiscoveryCustodian
	if !readJSON(w, r, &in) {
		return
	}
	in.CaseID = caseID
	in.AddedBy = cl.Login
	id, err := s.dir.AddEDiscoveryCustodian(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_custodian.add", in.TargetLabel, logging.Fields{"case_id": caseID, "custodian_id": id})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id, "case_id": caseID})
}

func (s *Server) handleRemoveEDiscoveryCustodian(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	caseID, ok1 := parsePathInt64(w, r, "id", "case id")
	cid, ok2 := parsePathInt64(w, r, "cid", "custodian id")
	if !ok1 || !ok2 {
		return
	}
	deleted, err := s.dir.RemoveEDiscoveryCustodian(caseID, cid)
	if err != nil {
		s.fail(w, "could not remove custodian", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "custodian not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_custodian.remove", fmt.Sprintf("custodian:%d", cid), logging.Fields{"case_id": caseID, "custodian_id": cid})
	w.WriteHeader(http.StatusNoContent)
}

// --- Query-based In-Place Holds ---

func (s *Server) handleListEDiscoveryHolds(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	var caseID int64
	if raw := strings.TrimSpace(r.PathValue("id")); raw != "" {
		parsed, idOK := parsePathInt64(w, r, "id", "case id")
		if !idOK {
			return
		}
		caseID = parsed
	}
	list, err := s.dir.ListEDiscoveryHolds(caseID)
	if err != nil {
		s.fail(w, "could not list holds", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(list))
}

func (s *Server) handleGetEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	h, found, err := s.dir.GetEDiscoveryHold(id)
	if err != nil {
		s.fail(w, "could not load hold", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "hold not found", http.StatusNotFound)
		return
	}
	writeJSON(w, h)
}

func (s *Server) handleCreateEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var in directory.EDiscoveryHold
	if !readJSON(w, r, &in) {
		return
	}
	in.CaseID = &caseID
	in.CreatedBy = cl.Login
	id, err := s.dir.CreateEDiscoveryHold(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, found, gErr := s.dir.GetEDiscoveryHold(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload hold", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_hold.create", created.HoldGUID, logging.Fields{"case_id": caseID, "hold_id": id, "query": created.Query})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	var in directory.EDiscoveryHold
	if !readJSON(w, r, &in) {
		return
	}
	in.ID = id
	if s.maybeQueueEDiscoveryHoldUpdate(w, r, cl, id, in) {
		return
	}
	updated, err := s.dir.UpdateEDiscoveryHold(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "hold not found", http.StatusNotFound)
		return
	}
	h, found, gErr := s.dir.GetEDiscoveryHold(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload hold", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_hold.update", h.HoldGUID, logging.Fields{"hold_id": id})
	writeJSON(w, h)
}

func (s *Server) maybeQueueEDiscoveryHoldUpdate(w http.ResponseWriter, r *http.Request, cl claims, id int64, in directory.EDiscoveryHold) bool {
	cur, found, err := s.dir.GetEDiscoveryHold(id)
	if err != nil {
		s.fail(w, "could not load hold", err, http.StatusInternalServerError)
		return true
	}
	if !found {
		http.Error(w, "hold not found", http.StatusNotFound)
		return true
	}
	if !holdUpdateWeakens(cur.Enabled, cur.ExpiresAt, in.Enabled, in.ExpiresAt) {
		return false
	}
	return s.maybeQueueApprovalREST(w, r, cl, approvalSpec{
		Action:      directory.ApprovalActionLitigationHoldRemove,
		TargetType:  "ediscovery_hold",
		TargetLabel: cur.Name,
		Payload:     directory.ApprovalHoldRemovePayload{Kind: "ediscovery_update", HoldID: id, EDiscoveryHold: &in},
	})
}

func (s *Server) handleDeleteEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	cur, found, gErr := s.dir.GetEDiscoveryHold(id)
	if gErr != nil {
		s.fail(w, "could not load hold", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "hold not found", http.StatusNotFound)
		return
	}
	if s.maybeQueueApprovalREST(w, r, cl, approvalSpec{
		Action:      directory.ApprovalActionLitigationHoldRemove,
		TargetType:  "ediscovery_hold",
		TargetLabel: cur.Name,
		Payload:     directory.ApprovalHoldRemovePayload{Kind: "ediscovery_delete", HoldID: id},
	}) {
		return
	}
	deleted, err := s.dir.DeleteEDiscoveryHold(id)
	if err != nil {
		s.fail(w, "could not delete hold", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "hold not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_hold.delete", fmt.Sprintf("hold:%d", id), logging.Fields{"hold_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// --- KQL Validation & Searches ---

func (s *Server) handleValidateKQL(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	var body struct {
		Query string `json:"query"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	parsed, err := kql.Parse(body.Query)
	if err != nil {
		writeJSON(w, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"valid": true, "keywords": parsed.Keywords})
}

func (s *Server) handleListEDiscoverySearches(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	list, err := s.dir.ListEDiscoverySearches(caseID)
	if err != nil {
		s.fail(w, "could not list searches", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(list))
}

func (s *Server) handleCreateEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var in directory.EDiscoverySearch
	if !readJSON(w, r, &in) {
		return
	}
	in.CaseID = &caseID
	in.CreatedBy = cl.Login
	id, err := s.dir.CreateEDiscoverySearch(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	created, found, gErr := s.dir.GetEDiscoverySearch(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload search", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_search.create", created.SearchGUID, logging.Fields{"case_id": caseID, "search_id": id, "query": created.Query})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleGetEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "search id")
	if !idOK {
		return
	}
	sr, found, err := s.dir.GetEDiscoverySearch(id)
	if err != nil {
		s.fail(w, "could not load search", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "search not found", http.StatusNotFound)
		return
	}
	writeJSON(w, sr)
}

func (s *Server) handleRunEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "search id")
	if !idOK {
		return
	}
	requeued, err := s.dir.RequeueEDiscoverySearch(id)
	if err != nil {
		s.fail(w, "could not requeue search", err, http.StatusInternalServerError)
		return
	}
	if !requeued {
		http.Error(w, "search not found or already running", http.StatusNotFound)
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_search.run", fmt.Sprintf("search:%d", id), logging.Fields{"search_id": id})
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleCancelEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "search id")
	if !idOK {
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.CancelSearch(id)
	}
	cancelled, err := s.dir.CancelEDiscoverySearch(id)
	if err != nil {
		s.fail(w, "could not cancel search", err, http.StatusInternalServerError)
		return
	}
	if !cancelled {
		http.Error(w, "search not pending or running", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_search.cancel", fmt.Sprintf("search:%d", id), logging.Fields{"search_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "search id")
	if !idOK {
		return
	}
	deleted, err := s.dir.DeleteEDiscoverySearch(id)
	if err != nil {
		s.fail(w, "could not delete search", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "search not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_search.delete", fmt.Sprintf("search:%d", id), logging.Fields{"search_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePreviewEDiscoveryItem(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	searchID, ok1 := parsePathInt64(w, r, "id", "search id")
	mid, ok2 := parsePathInt64(w, r, "mid", "message id")
	if !ok1 || !ok2 {
		return
	}
	sr, found, err := s.dir.GetEDiscoverySearch(searchID)
	if err != nil || !found {
		http.Error(w, "search not found", http.StatusNotFound)
		return
	}
	item, itemOK := findMatchedPreviewItem(sr.ResultsJSON, r.PathValue("mailbox"), mid)
	if !itemOK {
		http.Error(w, "matched item not found in search", http.StatusNotFound)
		return
	}
	raw, _, _, fErr := s.ediscoveryEngine().FetchItemEML(r.Context(), item.StorePath, item.NodeID, item.MessageID)
	if fErr != nil {
		s.fail(w, "could not read matched message", fErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_item.preview", item.Mailbox, logging.Fields{"search_id": searchID, "message_id": mid})
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeRawBytes(w, raw)
}

func findMatchedPreviewItem(resultsJSON, mailbox string, mid int64) (ediscovery.MatchedItem, bool) {
	if strings.TrimSpace(resultsJSON) == "" {
		return ediscovery.MatchedItem{}, false
	}
	var payload ediscovery.SearchResultsPayload
	if err := json.Unmarshal([]byte(resultsJSON), &payload); err != nil {
		return ediscovery.MatchedItem{}, false
	}
	for _, it := range payload.Items {
		if strings.EqualFold(it.Mailbox, mailbox) && it.MessageID == mid {
			return it, true
		}
	}
	return ediscovery.MatchedItem{}, false
}

// --- Legal Exports & Settings ---

func (s *Server) handleListEDiscoveryExports(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	list, err := s.dir.ListEDiscoveryExports(caseID)
	if err != nil {
		s.fail(w, "could not list exports", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(list))
}

func (s *Server) handleCreateEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var in directory.EDiscoveryExport
	if !readJSON(w, r, &in) {
		return
	}
	in.CaseID = &caseID
	in.CreatedBy = cl.Login
	if s.maybeQueueApprovalREST(w, r, cl, approvalSpec{
		Action:      directory.ApprovalActionEDiscoveryExport,
		TargetType:  "case",
		TargetLabel: fmt.Sprintf("case:%d/%s", caseID, strings.TrimSpace(in.Name)),
		Payload:     in,
	}) {
		return
	}
	id, err := s.dir.CreateEDiscoveryExport(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	created, found, gErr := s.dir.GetEDiscoveryExport(id)
	if gErr != nil || !found {
		s.fail(w, "could not reload export", gErr, http.StatusInternalServerError)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_export.create", created.ExportGUID, logging.Fields{"case_id": caseID, "export_id": id, "format": created.Format})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleGetEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "export id")
	if !idOK {
		return
	}
	exp, found, err := s.dir.GetEDiscoveryExport(id)
	if err != nil {
		s.fail(w, "could not load export", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "export not found", http.StatusNotFound)
		return
	}
	writeJSON(w, exp)
}

func (s *Server) handleDeleteEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "export id")
	if !idOK {
		return
	}
	deleted, err := s.dir.DeleteEDiscoveryExport(id)
	if err != nil {
		s.fail(w, "could not delete export", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "export not found", http.StatusNotFound)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_export.delete", fmt.Sprintf("export:%d", id), logging.Fields{"export_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDownloadEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "export id")
	if !idOK {
		return
	}
	exp, found, err := s.dir.GetEDiscoveryExport(id)
	if err != nil || !found {
		http.Error(w, "export not found", http.StatusNotFound)
		return
	}
	if exp.Status != directory.EDiscoveryJobDone {
		http.Error(w, "export package not ready", http.StatusConflict)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_export.download", exp.ExportGUID, logging.Fields{"export_id": id, "sha256": exp.PackageSHA256})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ediscovery-%s.zip"`, exp.ExportGUID))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if sErr := s.ediscoveryEngine().StreamExportPackage(r.Context(), exp, w); sErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "ediscovery_download.fail", logging.Fields{"export_id": id, "err": sErr.Error()})
	}
}

func (s *Server) handleGetEDiscoveryExportManifest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "export id")
	if !idOK {
		return
	}
	exp, found, err := s.dir.GetEDiscoveryExport(id)
	if err != nil || !found {
		http.Error(w, "export not found", http.StatusNotFound)
		return
	}
	if strings.TrimSpace(exp.ManifestJSON) == "" {
		http.Error(w, "export manifest not available", http.StatusConflict)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_export.manifest", exp.ExportGUID, logging.Fields{"export_id": id})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeRawBytes(w, []byte(exp.ManifestJSON))
}

func (s *Server) handleGetEDiscoverySettings(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.requireDiscovery(w, r); !ok || cl.Login == "" {
		return
	}
	st, err := s.dir.GetEDiscoverySettings()
	if err != nil {
		s.fail(w, "could not load eDiscovery settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetEDiscoverySettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.requireDiscovery(w, r)
	if !ok {
		return
	}
	var in directory.EDiscoverySettings
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.dir.SetEDiscoverySettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_settings.update", "ediscovery_settings", logging.Fields{"ttl_hours": in.ExportTTLHours})
	writeJSON(w, in)
}

func ensureSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
