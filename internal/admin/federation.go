package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
)

// FederationStore is the optional directory surface for cross-organization
// Free/Busy federation settings, trust relationships, and audit logs.
type FederationStore interface {
	GetFederationSettings() (directory.FederationSettings, error)
	SetFederationSettings(directory.FederationSettings) error
	RotateFederationSigningKey() (directory.FederationSettings, error)
	CreateFederationRelationship(directory.FederationRelationshipInput) (int64, error)
	UpdateFederationRelationship(int64, directory.FederationRelationshipInput) (bool, error)
	RotateFederationRelationshipSecret(int64) (string, bool, error)
	DeleteFederationRelationship(int64) (bool, error)
	GetFederationRelationship(int64) (directory.FederationRelationship, bool, error)
	ListFederationRelationships(allScopes bool, domainIDs []int64) ([]directory.FederationRelationship, error)
	MatchOutboundFederation(sourceDomain, partnerDomain string) (directory.FederationRelationship, bool, error)
	MatchInboundFederation(targetDomain, partnerDomain string) (directory.FederationRelationship, bool, error)
	RecordFederationLog(directory.FederationLog) error
	ListFederationLogs(relID int64, limit int) ([]directory.FederationLog, error)
}

func (s *Server) federationStore() (FederationStore, bool) {
	fs, ok := s.dir.(FederationStore)
	return fs, ok
}

func (s *Server) registerFederationRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/federation/settings", s.protect(http.HandlerFunc(s.handleGetFederationSettings)))
	mux.Handle("PUT /admin/federation/settings", s.protect(http.HandlerFunc(s.handleSetFederationSettings)))
	mux.Handle("POST /admin/federation/rotate-key", s.protect(http.HandlerFunc(s.handleRotateFederationKey)))
	mux.Handle("GET /admin/federation/relationships", s.protect(http.HandlerFunc(s.handleListFederationRelationships)))
	mux.Handle("POST /admin/federation/relationships", s.protect(http.HandlerFunc(s.handleCreateFederationRelationship)))
	mux.Handle("GET /admin/federation/relationships/{id}", s.protect(http.HandlerFunc(s.handleGetFederationRelationship)))
	mux.Handle("PUT /admin/federation/relationships/{id}", s.protect(http.HandlerFunc(s.handleUpdateFederationRelationship)))
	mux.Handle("DELETE /admin/federation/relationships/{id}", s.protect(http.HandlerFunc(s.handleDeleteFederationRelationship)))
	mux.Handle("POST /admin/federation/relationships/{id}/rotate-secret", s.protect(http.HandlerFunc(s.handleRotateFederationSecret)))
	mux.Handle("POST /admin/federation/relationships/{id}/test", s.protect(http.HandlerFunc(s.handleTestFederationRelationship)))
	mux.Handle("GET /admin/federation/logs", s.protect(http.HandlerFunc(s.handleListFederationLogs)))

	mux.HandleFunc("GET /admin/ui/federation", s.handleUIFederationPage)
	mux.HandleFunc("PUT /admin/ui/federation/settings", s.handleUISaveFederationSettings)
	mux.HandleFunc("POST /admin/ui/federation/settings", s.handleUISaveFederationSettings)
	mux.HandleFunc("POST /admin/ui/federation/rotate-key", s.handleUIRotateFederationKey)
	mux.HandleFunc("POST /admin/ui/federation/relationships", s.handleUICreateFederationRelationship)
	mux.HandleFunc("POST /admin/ui/federation/relationships/{id}/toggle", s.handleUIToggleFederationRelationship)
	mux.HandleFunc("POST /admin/ui/federation/relationships/{id}/rotate-secret", s.handleUIRotateFederationSecret)
	mux.HandleFunc("POST /admin/ui/federation/relationships/{id}/test", s.handleUITestFederationRelationship)
	mux.HandleFunc("POST /admin/ui/federation/relationships/{id}/delete", s.handleUIDeleteFederationRelationship)
}

func (s *Server) fedDomainScope(userID int64) (all bool, ids []int64, readable bool) {
	all, idMap := s.scopedReadDomains(userID)
	if all {
		return true, nil, true
	}
	for id := range idMap {
		ids = append(ids, id)
	}
	return false, ids, len(ids) > 0
}

func (s *Server) fedDomainIDByName(domain string) (int64, bool) {
	list, err := s.dir.ListDomains()
	if err != nil {
		return 0, false
	}
	want := strings.ToLower(strings.TrimSpace(domain))
	for i := range list {
		if strings.EqualFold(list[i].Name, want) {
			return list[i].ID, true
		}
	}
	return 0, false
}

func (s *Server) canManageFedDomain(userID int64, sourceDomain string) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	domID, ok := s.fedDomainIDByName(sourceDomain)
	if !ok {
		return false
	}
	return domainWriteAllowed(s.adminPerms(userID), domID)
}

func (s *Server) canReadFedDomain(userID int64, sourceDomain string) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	domID, ok := s.fedDomainIDByName(sourceDomain)
	if !ok {
		return false
	}
	return domainReadAllowed(s.adminPerms(userID), domID)
}

func (s *Server) handleGetFederationSettings(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 || !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	st, err := fs.GetFederationSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetFederationSettings(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 || !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	var in directory.FederationSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateFederationSettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := fs.SetFederationSettings(in); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	st, err := fs.GetFederationSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.settings.update", TargetType: "settings", Target: "global",
	})
	writeJSON(w, st)
}

func (s *Server) handleRotateFederationKey(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 || !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	st, err := fs.RotateFederationSigningKey()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.key.rotate", TargetType: "key", Target: st.Ed25519KID,
	})
	writeJSON(w, st)
}

func (s *Server) handleListFederationRelationships(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	all, domIDs, readable := s.fedDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	list, err := fs.ListFederationRelationships(all, domIDs)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.FederationRelationship{}
	}
	writeJSON(w, list)
}

func (s *Server) handleGetFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, rel, fs, ok := s.loadFedRelationshipForReq(w, r, false)
	if !ok || fs == nil || cl.UserID == 0 {
		return
	}
	writeJSON(w, rel)
}

func (s *Server) handleCreateFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	var in directory.FederationRelationshipInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.canManageFedDomain(cl.UserID, in.SourceDomain) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.populateFedSourceOrg(&in)
	id, err := fs.CreateFederationRelationship(in)
	if err != nil {
		writeFedWriteError(w, err)
		return
	}
	saved, found, err := fs.GetFederationRelationship(id)
	if err != nil || !found {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.relationship.create", TargetType: "federation_relationship", Target: saved.SourceDomain + "->" + saved.PartnerDomain,
	})
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, cur, fs, ok := s.loadFedRelationshipForReq(w, r, true)
	if !ok {
		return
	}
	var in directory.FederationRelationshipInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.canManageFedDomain(cl.UserID, in.SourceDomain) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.populateFedSourceOrg(&in)
	found, err := fs.UpdateFederationRelationship(cur.ID, in)
	if err != nil {
		writeFedWriteError(w, err)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	updated, okFound, err := fs.GetFederationRelationship(cur.ID)
	if err != nil || !okFound {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.relationship.update", TargetType: "federation_relationship", Target: updated.SourceDomain + "->" + updated.PartnerDomain,
	})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, cur, fs, ok := s.loadFedRelationshipForReq(w, r, true)
	if !ok || cl.UserID == 0 {
		return
	}
	deleted, err := fs.DeleteFederationRelationship(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.relationship.delete", TargetType: "federation_relationship", Target: cur.SourceDomain + "->" + cur.PartnerDomain,
	})
	writeJSON(w, map[string]any{"deleted": true, "id": cur.ID})
}

func (s *Server) handleRotateFederationSecret(w http.ResponseWriter, r *http.Request) {
	cl, cur, fs, ok := s.loadFedRelationshipForReq(w, r, true)
	if !ok || cl.UserID == 0 {
		return
	}
	secret, found, err := fs.RotateFederationRelationshipSecret(cur.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.relationship.rotate_secret", TargetType: "federation_relationship", Target: cur.SourceDomain + "->" + cur.PartnerDomain,
	})
	writeJSON(w, map[string]any{"id": cur.ID, "shared_secret": secret})
}

func (s *Server) handleTestFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, cur, fs, ok := s.loadFedRelationshipForReq(w, r, false)
	if !ok || cl.UserID == 0 {
		return
	}
	svc := federation.NewService(fs, s.dir, ews.FederationCalendarReader)
	svc.Bridge = s.bridge
	svc.Logger = s.logger
	res := svc.TestRelationship(r.Context(), cur.ID)
	writeJSON(w, res)
}

func (s *Server) handleListFederationLogs(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.UserID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	all, _, readable := s.fedDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	relID, limit := parseFedLogQuery(r)
	logs, err := fs.ListFederationLogs(relID, limit)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !all {
		logs = s.filterFedLogsByScope(cl.UserID, logs)
	}
	if logs == nil {
		logs = []directory.FederationLog{}
	}
	writeJSON(w, logs)
}

func (s *Server) filterFedLogsByScope(userID int64, logs []directory.FederationLog) []directory.FederationLog {
	out := make([]directory.FederationLog, 0, len(logs))
	for i := range logs {
		if s.canReadFedDomain(userID, logs[i].SourceDomain) {
			out = append(out, logs[i])
		}
	}
	return out
}

func parseFedLogQuery(r *http.Request) (relID int64, limit int) {
	q := r.URL.Query()
	if raw := q.Get("relationship_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			relID = v
		}
	}
	limit = 100
	if raw := q.Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}
	return relID, limit
}

func (s *Server) loadFedRelationshipForReq(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.FederationRelationship, FederationStore, bool) {
	cl := claimsOf(r)
	if cl.UserID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	rel, found, err := fs.GetFederationRelationship(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	allowed := s.canReadFedDomain(cl.UserID, rel.SourceDomain)
	if write {
		allowed = s.canManageFedDomain(cl.UserID, rel.SourceDomain)
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return claims{}, directory.FederationRelationship{}, nil, false
	}
	return cl, rel, fs, true
}

func (s *Server) populateFedSourceOrg(in *directory.FederationRelationshipInput) {
	if in.SourceOrgID > 0 {
		return
	}
	domID, ok := s.fedDomainIDByName(in.SourceDomain)
	if !ok {
		return
	}
	dom, found, err := s.dir.GetDomain(domID)
	if err == nil && found {
		in.SourceOrgID = dom.OrgID
	}
}

func writeFedWriteError(w http.ResponseWriter, err error) {
	msg := err.Error()
	if errors.Is(err, errFedBadInput) || strings.Contains(msg, "must") || strings.Contains(msg, "required") || strings.Contains(msg, "invalid") || strings.Contains(msg, "Duplicate entry") {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	http.Error(w, "server error", http.StatusInternalServerError)
}

var errFedBadInput = errors.New("invalid federation input")
