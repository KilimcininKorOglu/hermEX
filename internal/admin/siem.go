package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/siem"
)

func (s *Server) registerSIEMRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/siem/sinks", s.protect(s.requireMethodCap(s.canVerifyAudit, s.isSystemAdmin, s.handleListSIEMSinks)))
	mux.Handle("POST /admin/siem/sinks", s.protect(s.requireSystem(s.handleCreateSIEMSink)))
	mux.Handle("GET /admin/siem/sinks/{id}", s.protect(s.requireMethodCap(s.canVerifyAudit, s.isSystemAdmin, s.handleGetSIEMSink)))
	mux.Handle("PUT /admin/siem/sinks/{id}", s.protect(s.requireSystem(s.handleUpdateSIEMSink)))
	mux.Handle("DELETE /admin/siem/sinks/{id}", s.protect(s.requireSystem(s.handleDeleteSIEMSink)))
	mux.Handle("POST /admin/siem/sinks/{id}/pause", s.protect(s.requireSystem(s.handlePauseSIEMSink)))
	mux.Handle("POST /admin/siem/sinks/{id}/resume", s.protect(s.requireSystem(s.handleResumeSIEMSink)))
	mux.Handle("POST /admin/siem/sinks/{id}/test", s.protect(s.requireSystem(s.handleTestSIEMSink)))
	mux.Handle("POST /admin/siem/flush", s.protect(s.requireSystem(s.handleFlushSIEM)))

	mux.HandleFunc("GET /admin/ui/siem", s.handleUISIEM)
	mux.HandleFunc("GET /admin/ui/siem/panel", s.handleUISIEMPanel)
	mux.HandleFunc("POST /admin/ui/siem/sinks", s.handleUICreateSIEMSink)
	mux.HandleFunc("POST /admin/ui/siem/sinks/toggle-pause", s.handleUITogglePauseSIEMSink)
	mux.HandleFunc("POST /admin/ui/siem/sinks/test", s.handleUITestSIEMSink)
	mux.HandleFunc("POST /admin/ui/siem/sinks/delete", s.handleUIDeleteSIEMSink)
	mux.HandleFunc("POST /admin/ui/siem/flush", s.handleUIFlushSIEM)
}

func redactSIEMSink(sink directory.SIEMSink) directory.SIEMSink {
	sink.HECTokenSet = sink.HECTokenSet || sink.HECToken != ""
	sink.HECToken = ""
	sink.ClientCertSet = sink.ClientCertSet || (strings.TrimSpace(sink.ClientCertPEM) != "" && sink.ClientKeyPEM != "")
	sink.ClientKeyPEM = ""
	sink.CACertSet = sink.CACertSet || strings.TrimSpace(sink.CACertPEM) != ""
	return sink
}

type siemCreateInput struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`
	Format             string   `json:"format,omitempty"`
	Endpoint           string   `json:"endpoint"`
	Framing            string   `json:"framing,omitempty"`
	Facility           *int     `json:"facility,omitempty"`
	AppName            string   `json:"app_name,omitempty"`
	HECToken           string   `json:"hec_token,omitempty"`
	HECIndex           string   `json:"hec_index,omitempty"`
	HECSource          string   `json:"hec_source,omitempty"`
	HECSourcetype      string   `json:"hec_sourcetype,omitempty"`
	CACertPEM          string   `json:"ca_cert_pem,omitempty"`
	ClientCertPEM      string   `json:"client_cert_pem,omitempty"`
	ClientKeyPEM       string   `json:"client_key_pem,omitempty"`
	InsecureSkipVerify *bool    `json:"insecure_skip_verify,omitempty"`
	AllowInternal      *bool    `json:"allow_internal,omitempty"`
	Sources            []string `json:"sources,omitempty"`
	Categories         []string `json:"categories,omitempty"`
	Outcomes           []string `json:"outcomes,omitempty"`
	BatchSize          int      `json:"batch_size,omitempty"`
	Enabled            *bool    `json:"enabled,omitempty"`
	StartFrom          string   `json:"start_from,omitempty"`
}

type siemUpdateInput struct {
	Name               *string   `json:"name,omitempty"`
	Kind               *string   `json:"kind,omitempty"`
	Format             *string   `json:"format,omitempty"`
	Endpoint           *string   `json:"endpoint,omitempty"`
	Framing            *string   `json:"framing,omitempty"`
	Facility           *int      `json:"facility,omitempty"`
	AppName            *string   `json:"app_name,omitempty"`
	HECToken           *string   `json:"hec_token,omitempty"`
	HECIndex           *string   `json:"hec_index,omitempty"`
	HECSource          *string   `json:"hec_source,omitempty"`
	HECSourcetype      *string   `json:"hec_sourcetype,omitempty"`
	CACertPEM          *string   `json:"ca_cert_pem,omitempty"`
	ClearCACert        bool      `json:"clear_ca_cert,omitempty"`
	ClientCertPEM      *string   `json:"client_cert_pem,omitempty"`
	ClientKeyPEM       *string   `json:"client_key_pem,omitempty"`
	ClearClientCert    bool      `json:"clear_client_cert,omitempty"`
	InsecureSkipVerify *bool     `json:"insecure_skip_verify,omitempty"`
	AllowInternal      *bool     `json:"allow_internal,omitempty"`
	Sources            *[]string `json:"sources,omitempty"`
	Categories         *[]string `json:"categories,omitempty"`
	Outcomes           *[]string `json:"outcomes,omitempty"`
	BatchSize          *int      `json:"batch_size,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
}

func (s *Server) siemHostname() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "hermex"
	}
	return h
}

func (s *Server) handleListSIEMSinks(w http.ResponseWriter, r *http.Request) {
	sinks, err := s.dir.ListSIEMSinks()
	if err != nil {
		s.fail(w, "could not list siem sinks", err, http.StatusInternalServerError)
		return
	}
	for i := range sinks {
		sinks[i] = redactSIEMSink(sinks[i])
	}
	writeJSON(w, sinks)
}

func (s *Server) handleGetSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	sink, found, err := s.dir.GetSIEMSink(id)
	if err != nil {
		s.fail(w, "could not read siem sink", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "siem sink not found", http.StatusNotFound)
		return
	}
	writeJSON(w, redactSIEMSink(sink))
}

func (s *Server) buildSIEMSinkFromCreate(in siemCreateInput) (directory.SIEMSink, error) {
	fac := directory.DefaultSIEMFacility
	if in.Facility != nil {
		fac = *in.Facility
	}
	sink := directory.SIEMSink{
		Name:               strings.TrimSpace(in.Name),
		Kind:               strings.ToLower(strings.TrimSpace(in.Kind)),
		Format:             strings.ToLower(strings.TrimSpace(in.Format)),
		Endpoint:           strings.TrimSpace(in.Endpoint),
		Framing:            strings.ToLower(strings.TrimSpace(in.Framing)),
		Facility:           fac,
		AppName:            strings.TrimSpace(in.AppName),
		HECToken:           strings.TrimSpace(in.HECToken),
		HECIndex:           strings.TrimSpace(in.HECIndex),
		HECSource:          strings.TrimSpace(in.HECSource),
		HECSourcetype:      strings.TrimSpace(in.HECSourcetype),
		CACertPEM:          strings.TrimSpace(in.CACertPEM),
		ClientCertPEM:      strings.TrimSpace(in.ClientCertPEM),
		ClientKeyPEM:       strings.TrimSpace(in.ClientKeyPEM),
		InsecureSkipVerify: pickBool(in.InsecureSkipVerify, false),
		AllowInternal:      pickBool(in.AllowInternal, false),
		Sources:            in.Sources,
		Categories:         in.Categories,
		Outcomes:           in.Outcomes,
		BatchSize:          in.BatchSize,
		Enabled:            pickBool(in.Enabled, true),
	}
	if err := siem.ValidateSinkConfig(sink); err != nil {
		return directory.SIEMSink{}, err
	}
	if strings.ToLower(strings.TrimSpace(in.StartFrom)) != "beginning" {
		maxID, err := s.dir.MaxAuditEventID()
		if err != nil {
			return directory.SIEMSink{}, err
		}
		sink.LastSentAuditID = maxID
	}
	return sink, nil
}

func (s *Server) handleCreateSIEMSink(w http.ResponseWriter, r *http.Request) {
	var in siemCreateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	sink, err := s.buildSIEMSinkFromCreate(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateSIEMSink(sink)
	if err != nil {
		s.fail(w, "could not create siem sink", err, http.StatusBadRequest)
		return
	}
	created := s.reloadSIEMSinkFallback(id, sink)
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.create", logging.Fields{
		"siem_id": id, "kind": created.Kind, "format": created.Format, "target": created.Name,
	})
	writeJSONStatus(w, http.StatusCreated, redactSIEMSink(created))
}

func (s *Server) reloadSIEMSinkFallback(id int64, fallback directory.SIEMSink) directory.SIEMSink {
	created, found, err := s.dir.GetSIEMSink(id)
	if err != nil || !found {
		fallback.ID = id
		return fallback
	}
	return created
}

func (s *Server) handleUpdateSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadSIEMSinkByPath(w, r)
	if !ok {
		return
	}
	var in siemUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	next := mergeSIEMSinkUpdate(cur, in)
	if err := siem.ValidateSinkConfig(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateSIEMSink(next); err != nil {
		s.fail(w, "could not update siem sink", err, http.StatusBadRequest)
		return
	}
	updated := s.reloadSIEMSinkFallback(id, next)
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.update", logging.Fields{"siem_id": id, "target": updated.Name})
	writeJSON(w, redactSIEMSink(updated))
}

func mergeSIEMSinkUpdate(cur directory.SIEMSink, in siemUpdateInput) directory.SIEMSink {
	next := cur
	mergeSIEMBasicStrings(&next, in)
	mergeSIEMTLSMaterials(&next, in)
	mergeSIEMFiltersAndFlags(&next, in)
	return next
}

func mergeSIEMBasicStrings(next *directory.SIEMSink, in siemUpdateInput) {
	if in.Name != nil {
		next.Name = strings.TrimSpace(*in.Name)
	}
	if in.Kind != nil {
		next.Kind = strings.ToLower(strings.TrimSpace(*in.Kind))
	}
	if in.Format != nil {
		next.Format = strings.ToLower(strings.TrimSpace(*in.Format))
	}
	if in.Endpoint != nil {
		next.Endpoint = strings.TrimSpace(*in.Endpoint)
	}
	if in.Framing != nil {
		next.Framing = strings.ToLower(strings.TrimSpace(*in.Framing))
	}
	if in.Facility != nil {
		next.Facility = *in.Facility
	}
	if in.AppName != nil {
		next.AppName = strings.TrimSpace(*in.AppName)
	}
	mergeSIEMHECFields(next, in)
}

func mergeSIEMHECFields(next *directory.SIEMSink, in siemUpdateInput) {
	if in.HECToken != nil {
		next.HECToken = strings.TrimSpace(*in.HECToken)
		next.HECTokenSet = next.HECToken != ""
	}
	if in.HECIndex != nil {
		next.HECIndex = strings.TrimSpace(*in.HECIndex)
	}
	if in.HECSource != nil {
		next.HECSource = strings.TrimSpace(*in.HECSource)
	}
	if in.HECSourcetype != nil {
		next.HECSourcetype = strings.TrimSpace(*in.HECSourcetype)
	}
}

func mergeSIEMTLSMaterials(next *directory.SIEMSink, in siemUpdateInput) {
	if in.ClearCACert {
		next.CACertPEM = ""
		next.CACertSet = false
	} else if in.CACertPEM != nil {
		next.CACertPEM = strings.TrimSpace(*in.CACertPEM)
		next.CACertSet = next.CACertPEM != ""
	}
	if in.ClearClientCert {
		next.ClientCertPEM = ""
		next.ClientKeyPEM = ""
		next.ClientCertSet = false
		return
	}
	if in.ClientCertPEM != nil {
		next.ClientCertPEM = strings.TrimSpace(*in.ClientCertPEM)
	}
	if in.ClientKeyPEM != nil {
		next.ClientKeyPEM = strings.TrimSpace(*in.ClientKeyPEM)
	}
}

func mergeSIEMFiltersAndFlags(next *directory.SIEMSink, in siemUpdateInput) {
	if in.InsecureSkipVerify != nil {
		next.InsecureSkipVerify = *in.InsecureSkipVerify
	}
	if in.AllowInternal != nil {
		next.AllowInternal = *in.AllowInternal
	}
	if in.Sources != nil {
		next.Sources = *in.Sources
	}
	if in.Categories != nil {
		next.Categories = *in.Categories
	}
	if in.Outcomes != nil {
		next.Outcomes = *in.Outcomes
	}
	if in.BatchSize != nil {
		next.BatchSize = *in.BatchSize
	}
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
}

func (s *Server) handleDeleteSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadSIEMSinkByPath(w, r)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteSIEMSink(id)
	if err != nil {
		s.fail(w, "could not delete siem sink", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.delete", logging.Fields{"siem_id": id, "target": cur.Name})
	writeJSON(w, map[string]any{"deleted": deleted, "id": id})
}

func (s *Server) handlePauseSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadSIEMSinkByPath(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decodeOptionalJSON(r, &in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "paused by administrator"
	}
	if _, err := s.dir.SetSIEMSinkPaused(id, true, reason); err != nil {
		s.fail(w, "could not pause siem sink", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.pause", logging.Fields{"siem_id": id, "target": cur.Name, "reason": reason})
	writeJSON(w, redactSIEMSink(s.reloadSIEMSinkFallback(id, cur)))
}

func (s *Server) handleResumeSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadSIEMSinkByPath(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.SetSIEMSinkPaused(id, false, ""); err != nil {
		s.fail(w, "could not resume siem sink", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.resume", logging.Fields{"siem_id": id, "target": cur.Name})
	writeJSON(w, redactSIEMSink(s.reloadSIEMSinkFallback(id, cur)))
}

func (s *Server) handleTestSIEMSink(w http.ResponseWriter, r *http.Request) {
	id, sink, ok := s.loadSIEMSinkByPath(w, r)
	if !ok {
		return
	}
	err := siem.SendTest(r.Context(), sink, s.siemHostname())
	s.auditSettingChangeReq(r, claimsOf(r).Login, "siem_sink.test", logging.Fields{"siem_id": id, "target": sink.Name, "ok": err == nil})
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleFlushSIEM(w http.ResponseWriter, r *http.Request) {
	rep, err := siem.StreamDue(r.Context(), s.dir, s.siemHostname(), time.Now().Unix())
	if err != nil {
		s.fail(w, "could not flush siem streams", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) loadSIEMSinkByPath(w http.ResponseWriter, r *http.Request) (int64, directory.SIEMSink, bool) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return 0, directory.SIEMSink{}, false
	}
	sink, found, err := s.dir.GetSIEMSink(id)
	if err != nil {
		s.fail(w, "could not read siem sink", err, http.StatusInternalServerError)
		return 0, directory.SIEMSink{}, false
	}
	if !found {
		http.Error(w, "siem sink not found", http.StatusNotFound)
		return 0, directory.SIEMSink{}, false
	}
	return id, sink, true
}
