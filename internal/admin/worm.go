package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/worm"
)

// WORMStore is the optional directory surface backing immutable WORM archiving.
type WORMStore interface {
	worm.Store
	CreateWORMTarget(in directory.WORMTarget) (directory.WORMTarget, error)
	UpdateWORMTarget(in directory.WORMTarget) (directory.WORMTarget, bool, error)
	DeleteWORMTarget(id int64) (bool, error)
	ListWORMTargets() ([]directory.WORMTarget, error)
	CreateWORMPolicy(in directory.WORMPolicy) (directory.WORMPolicy, error)
	UpdateWORMPolicy(in directory.WORMPolicy) (directory.WORMPolicy, bool, error)
	DeleteWORMPolicy(id int64) (bool, error)
	ListWORMPolicies() ([]directory.WORMPolicy, error)
	EnqueueWORMItem(in directory.WORMQueueItem) (int64, error)
	ListWORMQueue(status string, limit int) ([]directory.WORMQueueItem, error)
	RetryWORMDeadLetters(nowUnix int64) (int64, error)
	ListWORMRecords(f directory.WORMRecordFilter) ([]directory.WORMRecord, error)
	VerifyWORMHashChain(targetID int64) (directory.WORMChainCheck, error)
}

func (s *Server) wormStore() (WORMStore, bool) {
	st, ok := s.dir.(WORMStore)
	return st, ok
}

func (s *Server) registerWORMRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/worm/targets", s.protect(http.HandlerFunc(s.handleListWORMTargets)))
	mux.Handle("POST /admin/worm/targets", s.protect(http.HandlerFunc(s.handleCreateWORMTarget)))
	mux.Handle("GET /admin/worm/targets/{id}", s.protect(http.HandlerFunc(s.handleGetWORMTarget)))
	mux.Handle("PUT /admin/worm/targets/{id}", s.protect(http.HandlerFunc(s.handleUpdateWORMTarget)))
	mux.Handle("DELETE /admin/worm/targets/{id}", s.protect(http.HandlerFunc(s.handleDeleteWORMTarget)))
	mux.Handle("POST /admin/worm/targets/{id}/test", s.protect(http.HandlerFunc(s.handleTestWORMTarget)))
	mux.Handle("POST /admin/worm/targets/{id}/verify-chain", s.protect(http.HandlerFunc(s.handleVerifyWORMChain)))

	mux.Handle("GET /admin/worm/policies", s.protect(http.HandlerFunc(s.handleListWORMPolicies)))
	mux.Handle("POST /admin/worm/policies", s.protect(http.HandlerFunc(s.handleCreateWORMPolicy)))
	mux.Handle("GET /admin/worm/policies/{id}", s.protect(http.HandlerFunc(s.handleGetWORMPolicy)))
	mux.Handle("PUT /admin/worm/policies/{id}", s.protect(http.HandlerFunc(s.handleUpdateWORMPolicy)))
	mux.Handle("DELETE /admin/worm/policies/{id}", s.protect(http.HandlerFunc(s.handleDeleteWORMPolicy)))

	mux.Handle("GET /admin/worm/records", s.protect(http.HandlerFunc(s.handleListWORMRecords)))
	mux.Handle("GET /admin/worm/records/{id}", s.protect(http.HandlerFunc(s.handleGetWORMRecord)))
	mux.Handle("GET /admin/worm/records/{id}/eml", s.protect(http.HandlerFunc(s.handleDownloadWORMEML)))
	mux.Handle("GET /admin/worm/records/{id}/tsr", s.protect(http.HandlerFunc(s.handleDownloadWORMTSR)))
	mux.Handle("POST /admin/worm/records/{id}/verify", s.protect(http.HandlerFunc(s.handleVerifyWORMRecord)))
	mux.Handle("POST /admin/worm/records/{id}/extend-retention", s.protect(http.HandlerFunc(s.handleExtendWORMRetention)))
	mux.Handle("POST /admin/worm/records/{id}/legal-hold", s.protect(http.HandlerFunc(s.handleSetWORMLegalHold)))

	mux.Handle("POST /admin/worm/seal", s.protect(http.HandlerFunc(s.handleSealWORMEML)))
	mux.Handle("GET /admin/worm/queue", s.protect(http.HandlerFunc(s.handleListWORMQueue)))
	mux.Handle("POST /admin/worm/queue/flush", s.protect(http.HandlerFunc(s.handleFlushWORMQueue)))
	mux.Handle("POST /admin/worm/queue/retry-dead-letters", s.protect(http.HandlerFunc(s.handleRetryWORMDeadLetters)))

	mux.HandleFunc("GET /admin/ui/worm", s.handleUIWORMPage)
	mux.HandleFunc("POST /admin/ui/worm/targets", s.handleUICreateWORMTarget)
	mux.HandleFunc("POST /admin/ui/worm/targets/{id}/test", s.handleUITestWORMTarget)
	mux.HandleFunc("POST /admin/ui/worm/targets/{id}/delete", s.handleUIDeleteWORMTarget)
	mux.HandleFunc("POST /admin/ui/worm/policies", s.handleUICreateWORMPolicy)
	mux.HandleFunc("POST /admin/ui/worm/policies/{id}/delete", s.handleUIDeleteWORMPolicy)
	mux.HandleFunc("POST /admin/ui/worm/queue/flush", s.handleUIFlushWORMQueue)
	mux.HandleFunc("POST /admin/ui/worm/records/{id}/verify", s.handleUIVerifyWORMRecord)
	mux.HandleFunc("POST /admin/ui/worm/records/{id}/legal-hold", s.handleUISetWORMLegalHold)
}

type wormTargetRequest struct {
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	Enabled              bool   `json:"enabled"`
	S3Endpoint           string `json:"s3_endpoint"`
	S3Region             string `json:"s3_region"`
	S3Bucket             string `json:"s3_bucket"`
	S3Prefix             string `json:"s3_prefix"`
	S3AccessKey          string `json:"s3_access_key"`
	S3SecretKey          string `json:"s3_secret_key"`
	S3PathStyle          bool   `json:"s3_path_style"`
	S3SSE                string `json:"s3_sse"`
	S3KMSKeyID           string `json:"s3_kms_key_id"`
	LocalPath            string `json:"local_path"`
	AllowInternal        bool   `json:"allow_internal"`
	LockMode             string `json:"lock_mode"`
	DefaultRetentionDays int    `json:"default_retention_days"`
	TSAMode              string `json:"tsa_mode"`
	TSAURL               string `json:"tsa_url"`
	TSAPolicyOID         string `json:"tsa_policy_oid"`
	TSAAuthHeader        string `json:"tsa_auth_header"`
	TSACAPEM             string `json:"tsa_ca_pem"`
	ClearS3AccessKey     bool   `json:"clear_s3_access_key"`
	ClearS3SecretKey     bool   `json:"clear_s3_secret_key"`
	ClearTSAAuthHeader   bool   `json:"clear_tsa_auth_header"`
}

func (req wormTargetRequest) toTarget(id int64) directory.WORMTarget {
	return directory.WORMTarget{
		ID: id, Name: req.Name, Kind: req.Kind, Enabled: req.Enabled,
		S3Endpoint: req.S3Endpoint, S3Region: req.S3Region, S3Bucket: req.S3Bucket, S3Prefix: req.S3Prefix,
		S3AccessKey: req.S3AccessKey, S3SecretKey: req.S3SecretKey, S3PathStyle: req.S3PathStyle,
		S3SSE: req.S3SSE, S3KMSKeyID: req.S3KMSKeyID, LocalPath: req.LocalPath,
		AllowInternal: req.AllowInternal, LockMode: req.LockMode, DefaultRetentionDays: req.DefaultRetentionDays,
		TSAMode: req.TSAMode, TSAURL: req.TSAURL, TSAPolicyOID: req.TSAPolicyOID,
		TSAAuthHeader: req.TSAAuthHeader, TSACAPEM: req.TSACAPEM,
		ClearS3AccessKey: req.ClearS3AccessKey, ClearS3SecretKey: req.ClearS3SecretKey, ClearTSAAuthHeader: req.ClearTSAAuthHeader,
	}
}

func wormScopeAllowed(sc ruleAccessScopes, scopeType string, scopeID int64, write bool) bool {
	if write {
		if sc.allWrite {
			return true
		}
		return sc.canWriteScope(scopeType, scopeID)
	}
	if sc.allRead {
		return true
	}
	return sc.canReadScope(scopeType, scopeID)
}

func wormRecordAllowed(sc ruleAccessScopes, rec directory.WORMRecord, write bool) bool {
	if write {
		return wormRecordAllowedScope(sc.allWrite, sc.orgWriteIDs, sc.domWriteIDs, sc.canWriteScope(rec.ScopeType, rec.ScopeID), rec)
	}
	return wormRecordAllowedScope(sc.allRead, sc.orgReadIDs, sc.domReadIDs, sc.canReadScope(rec.ScopeType, rec.ScopeID), rec)
}

func wormRecordAllowedScope(all bool, orgIDs, domIDs []int64, scopeOK bool, rec directory.WORMRecord) bool {
	if all {
		return true
	}
	return (rec.OrgID > 0 && slices.Contains(orgIDs, rec.OrgID)) ||
		(rec.DomainID > 0 && slices.Contains(domIDs, rec.DomainID)) ||
		scopeOK
}

func (s *Server) loadWORMContext(w http.ResponseWriter, r *http.Request, requireSysWrite, requireAnyRead bool) (WORMStore, ruleAccessScopes, bool) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, ruleAccessScopes{}, false
	}
	if requireSysWrite && !sc.allWrite {
		http.Error(w, "forbidden: requires system or compliance administrator", http.StatusForbidden)
		return nil, ruleAccessScopes{}, false
	}
	if requireAnyRead && !sc.hasAnyRead() {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return nil, ruleAccessScopes{}, false
	}
	st, ok := s.wormStore()
	if !ok {
		http.Error(w, "worm archive unavailable", http.StatusNotImplemented)
		return nil, ruleAccessScopes{}, false
	}
	return st, sc, true
}

func (s *Server) handleListWORMTargets(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	list, err := st.ListWORMTargets()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

func (s *Server) handleGetWORMTarget(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	tgt, found, err := st.GetWORMTarget(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "target not found", http.StatusNotFound)
		return
	}
	writeJSON(w, tgt)
}

func (s *Server) handleCreateWORMTarget(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	var req wormTargetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 131072)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	tgt := req.toTarget(0)
	tgt.CreatedBy = claimsOf(r).Login
	saved, err := st.CreateWORMTarget(tgt)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateWORMTarget(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	var req wormTargetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 131072)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	updated, found, err := st.UpdateWORMTarget(req.toTarget(id))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "target not found", http.StatusNotFound)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleDeleteWORMTarget(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	deleted, err := st.DeleteWORMTarget(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !deleted {
		http.Error(w, "target not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestWORMTarget(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	err := worm.TestTarget(r.Context(), st, id, time.Now().UTC())
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleVerifyWORMChain(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	check, err := st.VerifyWORMHashChain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, check)
}

func (s *Server) handleListWORMPolicies(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	all, err := st.ListWORMPolicies()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterWORMPolicies(sc, all))
}

func filterWORMPolicies(sc ruleAccessScopes, all []directory.WORMPolicy) []directory.WORMPolicy {
	out := make([]directory.WORMPolicy, 0, len(all))
	for i := range all {
		if wormScopeAllowed(sc, all[i].ScopeType, all[i].ScopeID, false) {
			out = append(out, all[i])
		}
	}
	return out
}

func (s *Server) handleGetWORMPolicy(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	pol, found, err := st.GetWORMPolicy(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	if !wormScopeAllowed(sc, pol.ScopeType, pol.ScopeID, false) {
		http.Error(w, "forbidden: policy outside caller scope", http.StatusForbidden)
		return
	}
	writeJSON(w, pol)
}

func (s *Server) handleCreateWORMPolicy(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, false)
	if !ok {
		return
	}
	var req directory.WORMPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req = directory.NormalizeWORMPolicy(req)
	if err := directory.ValidateWORMPolicy(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !wormScopeAllowed(sc, req.ScopeType, req.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	req.CreatedBy = claimsOf(r).Login
	saved, err := st.CreateWORMPolicy(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateWORMPolicy(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	cur, found, err := st.GetWORMPolicy(id)
	if err != nil || !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	if !wormScopeAllowed(sc, cur.ScopeType, cur.ScopeID, true) {
		http.Error(w, "forbidden: policy outside caller permissions", http.StatusForbidden)
		return
	}
	s.applyWORMPolicyUpdate(w, r, st, sc, id)
}

func (s *Server) applyWORMPolicyUpdate(w http.ResponseWriter, r *http.Request, st WORMStore, sc ruleAccessScopes, id int64) {
	var req directory.WORMPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.ID = id
	req = directory.NormalizeWORMPolicy(req)
	if err := directory.ValidateWORMPolicy(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !wormScopeAllowed(sc, req.ScopeType, req.ScopeID, true) {
		http.Error(w, "forbidden: target scope outside caller permissions", http.StatusForbidden)
		return
	}
	updated, exists, uErr := st.UpdateWORMPolicy(req)
	if uErr != nil {
		http.Error(w, uErr.Error(), http.StatusBadRequest)
		return
	}
	if !exists {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleDeleteWORMPolicy(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	cur, found, err := st.GetWORMPolicy(id)
	if err != nil || !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	if !wormScopeAllowed(sc, cur.ScopeType, cur.ScopeID, true) {
		http.Error(w, "forbidden: policy outside caller permissions", http.StatusForbidden)
		return
	}
	if _, dErr := st.DeleteWORMPolicy(id); dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListWORMRecords(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	f, errMsg := parseWORMRecordFilter(r)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	all, err := st.ListWORMRecords(f)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterWORMRecords(sc, all))
}

func parseWORMRecordFilter(r *http.Request) (directory.WORMRecordFilter, string) {
	var f directory.WORMRecordFilter
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("target_id")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return f, "invalid target_id"
		}
		f.TargetID = n
	}
	f.SourceType = strings.TrimSpace(q.Get("source_type"))
	f.MessageID = strings.TrimSpace(q.Get("message_id"))
	f.SHA256 = strings.TrimSpace(q.Get("sha256"))
	if raw := strings.TrimSpace(q.Get("legal_hold")); raw != "" {
		b := raw == "1" || strings.EqualFold(raw, "true")
		f.LegalHold = &b
	}
	f.Limit = parseSimListLimit(r, 100, 500)
	return f, ""
}

func filterWORMRecords(sc ruleAccessScopes, all []directory.WORMRecord) []directory.WORMRecord {
	out := make([]directory.WORMRecord, 0, len(all))
	for i := range all {
		if wormRecordAllowed(sc, all[i], false) {
			out = append(out, all[i])
		}
	}
	return out
}

func (s *Server) loadAuthorizedWORMRecord(w http.ResponseWriter, r *http.Request, write bool) (WORMStore, directory.WORMRecord, bool) {
	st, sc, ok := s.loadWORMContext(w, r, false, !write)
	if !ok {
		return nil, directory.WORMRecord{}, false
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return nil, directory.WORMRecord{}, false
	}
	rec, found, err := st.GetWORMRecord(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, directory.WORMRecord{}, false
	}
	if !found {
		http.Error(w, "record not found", http.StatusNotFound)
		return nil, directory.WORMRecord{}, false
	}
	if !wormRecordAllowed(sc, rec, write) {
		http.Error(w, "forbidden: record outside caller scope", http.StatusForbidden)
		return nil, directory.WORMRecord{}, false
	}
	return st, rec, true
}

func (s *Server) handleGetWORMRecord(w http.ResponseWriter, r *http.Request) {
	if _, rec, ok := s.loadAuthorizedWORMRecord(w, r, false); ok {
		writeJSON(w, rec)
	}
}

func (s *Server) handleDownloadWORMEML(w http.ResponseWriter, r *http.Request) {
	st, rec, ok := s.loadAuthorizedWORMRecord(w, r, false)
	if !ok {
		return
	}
	tgt, found, err := st.GetWORMTarget(rec.TargetID)
	if err != nil || !found {
		http.Error(w, "target not found", http.StatusNotFound)
		return
	}
	backend, err := worm.OpenBackend(tgt)
	if err != nil {
		s.fail(w, "backend unavailable", err, http.StatusInternalServerError)
		return
	}
	raw, err := backend.GetObject(r.Context(), rec.ObjectKey, rec.VersionID)
	if err != nil {
		s.fail(w, "object fetch failed", err, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="worm-%d.eml"`, rec.ID))
	writeRawBytes(w, raw)
}

func (s *Server) handleDownloadWORMTSR(w http.ResponseWriter, r *http.Request) {
	_, rec, ok := s.loadAuthorizedWORMRecord(w, r, false)
	if !ok {
		return
	}
	if len(rec.TSRDER) == 0 {
		http.Error(w, "no timestamp token stored for this record", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="worm-%d.tsr"`, rec.ID))
	writeRawBytes(w, rec.TSRDER)
}

func (s *Server) handleVerifyWORMRecord(w http.ResponseWriter, r *http.Request) {
	st, rec, ok := s.loadAuthorizedWORMRecord(w, r, false)
	if !ok {
		return
	}
	res, err := worm.VerifyRecord(r.Context(), st, rec.ID, time.Now().UTC())
	if err != nil {
		s.fail(w, "verification failed", err, http.StatusBadGateway)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleExtendWORMRetention(w http.ResponseWriter, r *http.Request) {
	st, rec, ok := s.loadAuthorizedWORMRecord(w, r, true)
	if !ok {
		return
	}
	var req struct {
		RetainUntil int64 `json:"retain_until"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := worm.ExtendRetention(r.Context(), st, rec.ID, req.RetainUntil); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": rec.ID, "retain_until": req.RetainUntil})
}

func (s *Server) handleSetWORMLegalHold(w http.ResponseWriter, r *http.Request) {
	st, rec, ok := s.loadAuthorizedWORMRecord(w, r, true)
	if !ok {
		return
	}
	var req struct {
		LegalHold bool `json:"legal_hold"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := worm.UpdateLegalHold(r.Context(), st, rec.ID, req.LegalHold); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": rec.ID, "legal_hold": req.LegalHold})
}

func (s *Server) handleSealWORMEML(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadWORMContext(w, r, false, false)
	if !ok {
		return
	}
	var req struct {
		TargetID   int64    `json:"target_id"`
		PolicyID   int64    `json:"policy_id"`
		SourceType string   `json:"source_type"`
		ScopeType  string   `json:"scope_type"`
		ScopeID    int64    `json:"scope_id"`
		Sender     string   `json:"sender"`
		Recipients []string `json:"recipients"`
		Subject    string   `json:"subject"`
		MessageID  string   `json:"message_id"`
		RawEML     string   `json:"raw_eml"`
		LegalHold  bool     `json:"legal_hold"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 10*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(req.ScopeType))
	if scopeType == "" {
		scopeType = directory.RuleScopeGlobal
	}
	if !wormScopeAllowed(sc, scopeType, req.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	rec, err := worm.SealItem(r.Context(), st, directory.WORMQueueItem{
		PolicyID: req.PolicyID, TargetID: req.TargetID, SourceType: req.SourceType,
		ScopeType: scopeType, ScopeID: req.ScopeID, Sender: req.Sender, Recipients: req.Recipients,
		Subject: req.Subject, MessageID: req.MessageID, RawEML: []byte(req.RawEML), LegalHold: req.LegalHold,
	}, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, rec)
}

func (s *Server) handleListWORMQueue(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, false, true)
	if !ok {
		return
	}
	items, err := st.ListWORMQueue(r.URL.Query().Get("status"), parseSimListLimit(r, 100, 500))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) handleFlushWORMQueue(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	sealed, failed, err := worm.ProcessBatch(r.Context(), st, 50, time.Now().UTC())
	if err != nil {
		s.fail(w, "flush failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]int{"sealed": sealed, "failed": failed})
}

func (s *Server) handleRetryWORMDeadLetters(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.loadWORMContext(w, r, true, false)
	if !ok {
		return
	}
	n, err := st.RetryWORMDeadLetters(time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]int64{"requeued": n})
}

func (s *Server) handleUIWORMPage(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, ""))
}

func (s *Server) uiWORMFormAction(w http.ResponseWriter, r *http.Request, requireSysWrite bool) (claims, ruleAccessScopes, WORMStore, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	if !validFormCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	if requireSysWrite && !sc.allWrite {
		http.Error(w, "forbidden: requires system or compliance administrator", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	st, supported := s.wormStore()
	if !supported {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.unsupported"))
		return claims{}, ruleAccessScopes{}, nil, false
	}
	return cl, sc, st, true
}

func (s *Server) handleUICreateWORMTarget(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, true)
	if !ok {
		return
	}
	tgt, errKey := parseWORMTargetForm(r)
	if errKey != "" {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, errKey))
		return
	}
	tgt.CreatedBy = cl.Login
	if _, err := st.CreateWORMTarget(tgt); err != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.saveFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUITestWORMTarget(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, true)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	if err := worm.TestTarget(r.Context(), st, id, time.Now().UTC()); err != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.testFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUIDeleteWORMTarget(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, true)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	if _, err := st.DeleteWORMTarget(id); err != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.lockedDeleteRefused"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUICreateWORMPolicy(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, false)
	if !ok {
		return
	}
	pol, errKey := parseWORMPolicyForm(r)
	if errKey != "" {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, errKey))
		return
	}
	if !wormScopeAllowed(sc, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	pol.CreatedBy = cl.Login
	if _, err := st.CreateWORMPolicy(pol); err != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.saveFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUIDeleteWORMPolicy(w http.ResponseWriter, r *http.Request) {
	_, sc, st, ok := s.uiWORMFormAction(w, r, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	pol, found, err := st.GetWORMPolicy(id)
	if err != nil || !found {
		http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
		return
	}
	if !wormScopeAllowed(sc, pol.ScopeType, pol.ScopeID, true) {
		http.Error(w, "forbidden: policy outside caller permissions", http.StatusForbidden)
		return
	}
	if _, dErr := st.DeleteWORMPolicy(id); dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUIFlushWORMQueue(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, true)
	if !ok {
		return
	}
	if _, _, err := worm.ProcessBatch(r.Context(), st, 50, time.Now().UTC()); err != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.flushFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUIVerifyWORMRecord(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	rec, found, err := st.GetWORMRecord(id)
	if err != nil || !found || !wormRecordAllowed(sc, rec, false) {
		http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
		return
	}
	if _, vErr := worm.VerifyRecord(r.Context(), st, id, time.Now().UTC()); vErr != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.verifyFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) handleUISetWORMLegalHold(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiWORMFormAction(w, r, false)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	rec, found, err := st.GetWORMRecord(id)
	if err != nil || !found || !wormRecordAllowed(sc, rec, true) {
		http.Error(w, "forbidden: record outside caller permissions", http.StatusForbidden)
		return
	}
	hold := r.PostFormValue("legal_hold") == "1"
	if hErr := worm.UpdateLegalHold(r.Context(), st, id, hold); hErr != nil {
		s.render(w, r, "worm.html", s.wormUIData(r, cl, sc, "worm.holdFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/worm", http.StatusSeeOther)
}

func (s *Server) wormUIData(r *http.Request, cl claims, sc ruleAccessScopes, errKey string) map[string]any {
	data := map[string]any{
		"Nav": "wormArchive", "CSRF": csrfCookieValue(r),
		"ErrKey": errKey, "CanWrite": sc.hasAnyWrite(),
		"IsSysWrite": sc.allWrite, "IsSystem": sc.allRead, "User": cl.Login,
	}
	st, ok := s.wormStore()
	if !ok {
		return data
	}
	if targets, err := st.ListWORMTargets(); err == nil {
		data["Targets"] = targets
	}
	if policies, err := st.ListWORMPolicies(); err == nil {
		data["Policies"] = filterWORMPolicies(sc, policies)
	}
	if records, err := st.ListWORMRecords(directory.WORMRecordFilter{Limit: 100}); err == nil {
		data["Records"] = filterWORMRecords(sc, records)
	}
	if queue, err := st.ListWORMQueue("", 50); err == nil {
		data["Queue"] = queue
	}
	return data
}

func parseWORMTargetForm(r *http.Request) (directory.WORMTarget, string) {
	days, err := strconv.Atoi(defaultStr(r.PostFormValue("default_retention_days"), "2555"))
	if err != nil {
		return directory.WORMTarget{}, "worm.invalidInput"
	}
	tgt := directory.NormalizeWORMTarget(directory.WORMTarget{
		Name: r.PostFormValue("name"), Kind: r.PostFormValue("kind"), Enabled: r.PostFormValue("enabled") == "1",
		S3Endpoint: r.PostFormValue("s3_endpoint"), S3Region: r.PostFormValue("s3_region"),
		S3Bucket: r.PostFormValue("s3_bucket"), S3Prefix: r.PostFormValue("s3_prefix"),
		S3AccessKey: r.PostFormValue("s3_access_key"), S3SecretKey: r.PostFormValue("s3_secret_key"),
		S3PathStyle: r.PostFormValue("s3_path_style") == "1", LocalPath: r.PostFormValue("local_path"),
		AllowInternal: r.PostFormValue("allow_internal") == "1", LockMode: r.PostFormValue("lock_mode"),
		DefaultRetentionDays: days, TSAMode: r.PostFormValue("tsa_mode"),
		TSAURL: r.PostFormValue("tsa_url"), TSAPolicyOID: r.PostFormValue("tsa_policy_oid"),
		TSAAuthHeader: r.PostFormValue("tsa_auth_header"), TSACAPEM: r.PostFormValue("tsa_ca_pem"),
	})
	if vErr := directory.ValidateWORMTarget(tgt); vErr != nil {
		return directory.WORMTarget{}, "worm.invalidInput"
	}
	return tgt, ""
}

func parseWORMPolicyForm(r *http.Request) (directory.WORMPolicy, string) {
	scopeID, err1 := parseOptionalInt64(r.PostFormValue("scope_id"))
	targetID, err2 := parseOptionalInt64(r.PostFormValue("target_id"))
	days, err3 := strconv.Atoi(defaultStr(r.PostFormValue("retention_days"), "2555"))
	if err1 != nil || err2 != nil || err3 != nil {
		return directory.WORMPolicy{}, "worm.invalidInput"
	}
	pol := directory.NormalizeWORMPolicy(directory.WORMPolicy{
		Name: r.PostFormValue("name"), ScopeType: r.PostFormValue("scope_type"), ScopeID: scopeID,
		TargetID: targetID, Enabled: r.PostFormValue("enabled") == "1",
		SourceType: r.PostFormValue("source_type"), JournalScope: r.PostFormValue("journal_scope"),
		RecipientFilter: r.PostFormValue("recipient_filter"), LockMode: r.PostFormValue("lock_mode"),
		RetentionDays: days, AutoLegalHold: r.PostFormValue("auto_legal_hold") == "1",
	})
	if vErr := directory.ValidateWORMPolicy(pol); vErr != nil {
		return directory.WORMPolicy{}, "worm.invalidInput"
	}
	return pol, ""
}

func defaultStr(raw, fallback string) string {
	if s := strings.TrimSpace(raw); s != "" {
		return s
	}
	return fallback
}
