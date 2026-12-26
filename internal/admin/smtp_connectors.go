package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// SMTPConnectorStore is the optional directory capability backing partner and Direct Send connectors.
type SMTPConnectorStore interface {
	ListSMTPConnectors(connectorType string) ([]directory.SMTPConnector, error)
	GetSMTPConnector(id int64) (directory.SMTPConnector, bool, error)
	CreateSMTPConnector(in directory.SMTPConnectorInput) (directory.SMTPConnector, error)
	UpdateSMTPConnector(id int64, in directory.SMTPConnectorInput) (directory.SMTPConnector, bool, error)
	DeleteSMTPConnector(id int64) (bool, error)
}

func (s *Server) smtpConnectorStore() (SMTPConnectorStore, bool) {
	st, ok := s.dir.(SMTPConnectorStore)
	return st, ok
}

func (s *Server) registerSMTPConnectorRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/smtp-connectors", s.protect(http.HandlerFunc(s.handleListSMTPConnectors)))
	mux.Handle("GET /admin/smtp-connectors/{id}", s.protect(http.HandlerFunc(s.handleGetSMTPConnector)))
	mux.Handle("POST /admin/smtp-connectors", s.protect(s.requireSystem(s.handleCreateSMTPConnector)))
	mux.Handle("PUT /admin/smtp-connectors/{id}", s.protect(s.requireSystem(s.handleUpdateSMTPConnector)))
	mux.Handle("DELETE /admin/smtp-connectors/{id}", s.protect(s.requireSystem(s.handleDeleteSMTPConnector)))

	mux.HandleFunc("GET /admin/ui/smtp-connectors", s.handleUISMTPConnectors)
	mux.HandleFunc("POST /admin/ui/smtp-connectors", s.handleUICreateSMTPConnector)
	mux.HandleFunc("POST /admin/ui/smtp-connectors/{id}/delete", s.handleUIDeleteSMTPConnector)
}

func (s *Server) handleListSMTPConnectors(w http.ResponseWriter, r *http.Request) {
	if !s.isSystemReadAdmin(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.smtpConnectorStore()
	if !ok {
		http.Error(w, "SMTP connectors unsupported", http.StatusNotImplemented)
		return
	}
	items, err := st.ListSMTPConnectors(r.URL.Query().Get("type"))
	if err != nil {
		s.fail(w, "could not list SMTP connectors", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"connectors": items})
}

func (s *Server) handleGetSMTPConnector(w http.ResponseWriter, r *http.Request) {
	if !s.isSystemReadAdmin(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.smtpConnectorStore()
	if !ok {
		http.Error(w, "SMTP connectors unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "connector id")
	if !idOK {
		return
	}
	item, found, err := st.GetSMTPConnector(id)
	if err != nil {
		s.fail(w, "could not load SMTP connector", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "SMTP connector not found", http.StatusNotFound)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handleCreateSMTPConnector(w http.ResponseWriter, r *http.Request) {
	st, ok := s.smtpConnectorStore()
	if !ok {
		http.Error(w, "SMTP connectors unsupported", http.StatusNotImplemented)
		return
	}
	var in directory.SMTPConnectorInput
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	created, err := st.CreateSMTPConnector(in)
	if err != nil {
		if errors.Is(err, directory.ErrInvalidSMTPConnector) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not create SMTP connector", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "smtp_connector.create", logging.Fields{
		"id": created.ID, "name": created.Name, "type": created.ConnectorType,
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateSMTPConnector(w http.ResponseWriter, r *http.Request) {
	st, ok := s.smtpConnectorStore()
	if !ok {
		http.Error(w, "SMTP connectors unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "connector id")
	if !idOK {
		return
	}
	var in directory.SMTPConnectorInput
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	updated, found, err := st.UpdateSMTPConnector(id, in)
	if err != nil {
		if errors.Is(err, directory.ErrInvalidSMTPConnector) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not update SMTP connector", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "SMTP connector not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "smtp_connector.update", logging.Fields{
		"id": updated.ID, "name": updated.Name, "type": updated.ConnectorType, "enabled": updated.Enabled,
	})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteSMTPConnector(w http.ResponseWriter, r *http.Request) {
	st, ok := s.smtpConnectorStore()
	if !ok {
		http.Error(w, "SMTP connectors unsupported", http.StatusNotImplemented)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "connector id")
	if !idOK {
		return
	}
	deleted, err := st.DeleteSMTPConnector(id)
	if err != nil {
		s.fail(w, "could not delete SMTP connector", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "SMTP connector not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "smtp_connector.delete", logging.Fields{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) smtpConnectorsPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":    "smtpConnectors",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
		"System": s.isSystemAdmin(cl.UserID),
	}
	st, ok := s.smtpConnectorStore()
	if !ok {
		data["Error"] = "smtpConnectors.unsupported"
		data["Connectors"] = []directory.SMTPConnector{}
		return data
	}
	items, err := st.ListSMTPConnectors("")
	if err != nil {
		data["Error"] = "smtpConnectors.loadFailed"
		data["Connectors"] = []directory.SMTPConnector{}
		return data
	}
	data["Connectors"] = items
	if domains, derr := s.dir.ListDomains(); derr == nil {
		data["Domains"] = domains
	}
	return data
}

func (s *Server) handleUISMTPConnectors(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.isSystemReadAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "smtp_connectors.html", s.smtpConnectorsPageData(r, cl, panelNotice{}))
}

func (s *Server) handleUICreateSMTPConnector(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.smtpConnectorStore()
	if !hasStore {
		s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, errorNotice("smtpConnectors.unsupported")))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, errorNotice("smtpConnectors.saveFailed")))
		return
	}
	in := parseUISMTPConnectorForm(r)
	if _, err := st.CreateSMTPConnector(in); err != nil {
		s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, s.failNotice("smtpConnectors.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "smtp_connector.create", logging.Fields{"name": in.Name, "type": in.ConnectorType})
	s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, okNotice("smtpConnectors.saved")))
}

func parseUISMTPConnectorForm(r *http.Request) directory.SMTPConnectorInput {
	return directory.SMTPConnectorInput{
		Name:               strings.TrimSpace(r.PostFormValue("name")),
		ConnectorType:      strings.TrimSpace(r.PostFormValue("connector_type")),
		Enabled:            formCheck(r, "enabled"),
		Priority:           formInt(r, "priority"),
		DomainID:           int64(max(0, formInt(r, "domain_id"))),
		MatchDomains:       splitCSVList(r.PostFormValue("match_domains")),
		SourceCIDRs:        splitCSVList(r.PostFormValue("source_cidrs")),
		AllowedSenders:     splitCSVList(r.PostFormValue("allowed_senders")),
		AllowedRecipients:  splitCSVList(r.PostFormValue("allowed_recipients")),
		SmarthostHost:      strings.TrimSpace(r.PostFormValue("smarthost_host")),
		SmarthostPort:      formInt(r, "smarthost_port"),
		SmarthostEncrypt:   strings.TrimSpace(r.PostFormValue("smarthost_encryption")),
		SmarthostUsername:  strings.TrimSpace(r.PostFormValue("smarthost_username")),
		SmarthostPassword:  r.PostFormValue("smarthost_password"),
		RequireTLS:         formCheck(r, "require_tls"),
		RequireAuth:        formCheck(r, "require_auth"),
		RequireCert:        formCheck(r, "require_cert"),
		CertFingerprints:   splitCSVList(r.PostFormValue("cert_fingerprints")),
		CertSANs:           splitCSVList(r.PostFormValue("cert_sans")),
		AllowExternalRelay: formCheck(r, "allow_external_relay"),
		HourlyQuota:        formInt(r, "hourly_quota"),
		Note:               strings.TrimSpace(r.PostFormValue("note")),
	}
}

func (s *Server) handleUIDeleteSMTPConnector(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.smtpConnectorStore()
	if !hasStore {
		s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, errorNotice("smtpConnectors.unsupported")))
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "connector id")
	if !idOK {
		return
	}
	if _, err := st.DeleteSMTPConnector(id); err != nil {
		s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, s.failNotice("smtpConnectors.deleteFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "smtp_connector.delete", logging.Fields{"id": id})
	s.render(w, r, "smtp-connectors-panel", s.smtpConnectorsPageData(r, cl, okNotice("smtpConnectors.deleted")))
}
