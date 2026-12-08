package admin

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/quarantine"
)

func (s *Server) handleListAVQuarantineREST(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	all, ids, allowed, err := s.callerQuarantineReadScope(cl.UserID)
	if err != nil {
		s.fail(w, "could not resolve quarantine scope", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	status, reqOnly := parseAVQuarantineFilterQuery(r)
	limit := parsePositiveLimit(r.URL.Query().Get("limit"), 200)
	recs, err := s.dir.ListQuarantineFiltered(directory.AVQuarantineFilter{
		DomainIDs:    ids,
		All:          all,
		Status:       status,
		RequestsOnly: reqOnly,
		Limit:        limit,
	})
	if err != nil {
		s.fail(w, "could not list av quarantine", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(recs))
}

func parsePositiveLimit(raw string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return def
	}
	if n > 1000 {
		return 1000
	}
	return n
}

func (s *Server) handleGetAVQuarantineSettings(w http.ResponseWriter, _ *http.Request) {
	cfg, err := s.dir.GetAVQuarantineSettings()
	if err != nil {
		s.fail(w, "could not read av quarantine settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetAVQuarantineSettings(w http.ResponseWriter, r *http.Request) {
	var in directory.AVQuarantineSettings
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.dir.SetAVQuarantineSettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cfg, err := s.dir.GetAVQuarantineSettings()
	if err != nil {
		s.fail(w, "could not reload av quarantine settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "av_quarantine_settings", logging.Fields{
		"retain_days": cfg.RetainDays, "user_av_policy": cfg.UserAVPolicy,
		"reporting_mailbox": cfg.PhishingReportingMailbox, "arf_enabled": cfg.PhishingARFEnabled,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleInspectAVQuarantineREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "quarantine id")
	if !ok {
		return
	}
	rec, found, err := s.dir.GetQuarantine(id)
	if err != nil {
		s.fail(w, "could not read quarantine record", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "quarantine item not found", http.StatusNotFound)
		return
	}
	if s.avExec == nil {
		http.Error(w, "quarantine executor unavailable", http.StatusServiceUnavailable)
		return
	}
	preview, err := s.avExec.Preview(id)
	if err != nil {
		s.fail(w, "could not inspect quarantine payload", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "av_quarantine_inspect", logging.Fields{
		"quarantine_id": id, "domain_id": rec.DomainID, "virus": rec.VirusName,
	})
	writeJSON(w, map[string]any{"record": rec, "preview": preview})
}

func (s *Server) handleDownloadAVQuarantineREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "quarantine id")
	if !ok {
		return
	}
	s.serveAVQuarantineDownload(w, r, claimsOf(r), id)
}

func (s *Server) serveAVQuarantineDownload(w http.ResponseWriter, r *http.Request, cl claims, id int64) {
	rec, found, err := s.dir.GetQuarantine(id)
	if err != nil {
		s.fail(w, "could not read quarantine record", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "quarantine item not found", http.StatusNotFound)
		return
	}
	if s.avExec == nil {
		http.Error(w, "quarantine executor unavailable", http.StatusServiceUnavailable)
		return
	}
	raw, err := s.avExec.LoadRaw(id)
	if err != nil {
		s.fail(w, "could not read quarantine payload", err, http.StatusNotFound)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "zip"
	}
	if format == "eml" {
		s.auditSettingChangeReq(r, cl.Login, "av_quarantine_download", logging.Fields{
			"quarantine_id": id, "domain_id": rec.DomainID, "format": "eml",
		})
		formatDownloadHeaders(w, "application/octet-stream", fmt.Sprintf("quarantine-%d.eml", id), raw)
		return
	}
	if format != "zip" {
		http.Error(w, "format must be zip or eml", http.StatusBadRequest)
		return
	}
	password := r.URL.Query().Get("password")
	zipBytes, err := quarantine.BuildEncryptedZip(fmt.Sprintf("quarantine-%d.eml", id), raw, password)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "av_quarantine_download", logging.Fields{
		"quarantine_id": id, "domain_id": rec.DomainID, "format": "zip",
	})
	formatDownloadHeaders(w, "application/zip", fmt.Sprintf("quarantine-%d.zip", id), zipBytes)
}

func (s *Server) handleReleaseAVQuarantineREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "quarantine id")
	if !ok {
		return
	}
	if s.avExec == nil {
		http.Error(w, "quarantine release executor unavailable", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Recipients []string `json:"recipients"`
		Reason     string   `json:"reason"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	cl := claimsOf(r)
	rec, targets, err := s.avExec.Release(id, req.Recipients, cl.Login, req.Reason)
	if err != nil {
		s.writeAVReleaseError(w, err)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "av_quarantine_release", logging.Fields{
		"quarantine_id": id, "domain_id": rec.DomainID, "recipients": strings.Join(targets, ","), "reason": req.Reason,
	})
	writeJSON(w, map[string]any{"record": rec, "delivered_to": targets})
}

func (s *Server) writeAVReleaseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mta.ErrAVNotFound):
		http.Error(w, "quarantine item not found", http.StatusNotFound)
	case errors.Is(err, mta.ErrAVAlreadyDecided):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		s.fail(w, "could not release quarantine item", err, http.StatusInternalServerError)
	}
}

func (s *Server) handleDenyAVQuarantineRequestREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "quarantine id")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	cl := claimsOf(r)
	won, err := s.dir.DenyAVQuarantineReleaseRequest(id, cl.Login, strings.TrimSpace(req.Reason), time.Now().Unix())
	if err != nil {
		s.fail(w, "could not deny release request", err, http.StatusInternalServerError)
		return
	}
	if !won {
		http.Error(w, "no pending release request for this item", http.StatusConflict)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "av_quarantine_request_deny", logging.Fields{
		"quarantine_id": id, "reason": strings.TrimSpace(req.Reason),
	})
	rec, found, err := s.dir.GetQuarantine(id)
	if err != nil || !found {
		s.fail(w, "could not reload record", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rec)
}

func (s *Server) handleDeleteAVQuarantineREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "quarantine id")
	if !ok {
		return
	}
	rec, found, err := s.dir.GetQuarantine(id)
	if err != nil {
		s.fail(w, "could not read quarantine record", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "quarantine item not found", http.StatusNotFound)
		return
	}
	if err := s.dir.DeleteQuarantine(id); err != nil {
		s.fail(w, "could not delete quarantine item", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "av_quarantine_delete", logging.Fields{
		"quarantine_id": id, "domain_id": rec.DomainID, "virus": rec.VirusName,
	})
	writeJSON(w, map[string]any{"deleted": id})
}

func (s *Server) handleSetDomainAVPolicyREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	var req struct {
		AVUserPolicy string `json:"av_user_policy"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	pol := strings.TrimSpace(req.AVUserPolicy)
	if err := s.dir.SetDomainAVUserPolicy(dd.Name, pol); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_av_policy", logging.Fields{
		"domain": dd.Name, "domain_id": dd.ID, "av_user_policy": pol,
	})
	writeJSON(w, map[string]any{"domain": dd.Name, "av_user_policy": pol})
}
