package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) handleListBIMIRootCAs(w http.ResponseWriter, r *http.Request) {
	roots, err := s.dir.ListBIMIRootCAs()
	if err != nil {
		s.fail(w, "could not list BIMI root CAs", err, http.StatusInternalServerError)
		return
	}
	if roots == nil {
		roots = []directory.BIMIRootCA{}
	}
	writeJSON(w, roots)
}

func (s *Server) handleAddBIMIRootCA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label   string `json:"label"`
		CertPEM string `json:"cert_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	created, err := s.dir.AddBIMIRootCA(req.Label, req.CertPEM)
	if err != nil {
		s.fail(w, "invalid BIMI root CA", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "tls",
		Action:      "bimi_root.add",
		TargetType:  "bimi_root",
		Target:      created.Label,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": created.ID, "fingerprint": created.FingerprintSHA256}),
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteBIMIRootCA(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid BIMI root CA id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteBIMIRootCA(id)
	if err != nil {
		s.fail(w, "could not delete BIMI root CA", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "BIMI root CA not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "tls",
		Action:      "bimi_root.delete",
		TargetType:  "bimi_root",
		Target:      strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": id}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUIAddBIMIRootCA(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	certPEM := strings.TrimSpace(r.FormValue("cert_pem"))
	created, err := s.dir.AddBIMIRootCA(label, certPEM)
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(msg("tls.bimiRootInvalid", err.Error()))))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "tls",
		Action:      "bimi_root.add",
		TargetType:  "bimi_root",
		Target:      created.Label,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"actor": cl.Login, "id": created.ID, "fingerprint": created.FingerprintSHA256}),
	})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.bimiRootAdded")))
}

func (s *Server) handleUIDeleteBIMIRootCA(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.bimiRootDeleteFailed")))
		return
	}
	deleted, err := s.dir.DeleteBIMIRootCA(id)
	if err != nil || !deleted {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.bimiRootDeleteFailed")))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "tls",
		Action:      "bimi_root.delete",
		TargetType:  "bimi_root",
		Target:      strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"actor": cl.Login, "id": id}),
	})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.bimiRootDeleted")))
}
