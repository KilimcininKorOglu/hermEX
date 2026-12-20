package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mobilepush"
)

func (s *Server) registerMobilePushRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/mobile-push/config", s.protect(http.HandlerFunc(s.handleGetMobilePushConfig)))
	mux.Handle("PUT /admin/mobile-push/config", s.protect(http.HandlerFunc(s.handleUpsertMobilePushConfig)))
	mux.Handle("DELETE /admin/mobile-push/config", s.protect(http.HandlerFunc(s.handleDeleteMobilePushConfig)))
	mux.Handle("GET /admin/mobile-push/devices", s.protect(http.HandlerFunc(s.handleAdminListMobilePushDevices)))
	mux.Handle("DELETE /admin/mobile-push/devices/{id}", s.protect(http.HandlerFunc(s.handleAdminDeleteMobilePushDevice)))
	mux.Handle("POST /admin/mobile-push/devices/{id}/test", s.protect(http.HandlerFunc(s.handleAdminTestMobilePushDevice)))
	mux.Handle("GET /admin/mobile-push/deliveries", s.protect(http.HandlerFunc(s.handleAdminListMobilePushDeliveries)))
	mux.Handle("POST /admin/mobile-push/dispatch", s.protect(s.requireSystem(s.handleAdminDispatchMobilePush)))
	mux.Handle("POST /admin/mobile-push/prune-dead", s.protect(http.HandlerFunc(s.handleAdminPruneDeadMobilePush)))
	mux.Handle("GET /admin/mobile-push/summary", s.protect(http.HandlerFunc(s.handleAdminMobilePushSummary)))

	mux.HandleFunc("GET /admin/ui/mobile-push", s.handleUIMobilePushPage)
	mux.HandleFunc("GET /admin/ui/mobile-push/panel", s.handleUIMobilePushPanel)
	mux.HandleFunc("POST /admin/ui/mobile-push/config", s.handleUISaveMobilePushConfig)
	mux.HandleFunc("POST /admin/ui/mobile-push/config/delete", s.handleUIDeleteMobilePushConfig)
	mux.HandleFunc("POST /admin/ui/mobile-push/dispatch", s.handleUIDispatchMobilePush)
	mux.HandleFunc("POST /admin/ui/mobile-push/prune-dead", s.handleUIPruneDeadMobilePush)
	mux.HandleFunc("POST /admin/ui/mobile-push/devices/{id}/test", s.handleUITestMobilePushDevice)
	mux.HandleFunc("POST /admin/ui/mobile-push/devices/{id}/delete", s.handleUIDeleteMobilePushDevice)
}

func (s *Server) mobilePushScopeFromQuery(r *http.Request) (scopeType string, domainID int64, ok bool) {
	domRaw := strings.TrimSpace(r.URL.Query().Get("domain_id"))
	if domRaw == "" || domRaw == "0" {
		return directory.MobilePushScopeGlobal, 0, true
	}
	domID, err := strconv.ParseInt(domRaw, 10, 64)
	if err != nil || domID < 0 {
		return "", 0, false
	}
	if domID == 0 {
		return directory.MobilePushScopeGlobal, 0, true
	}
	return directory.MobilePushScopeDomain, domID, true
}

func (s *Server) handleGetMobilePushConfig(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	scope, domID, ok := s.mobilePushScopeFromQuery(r)
	if !ok {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.mobilePushReadAllowed(cl, scope, domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cfg, found, err := s.dir.GetMobilePushConfig(scope, domID)
	if err != nil {
		s.fail(w, "could not read mobile push config", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"found": found, "config": cfg.Redacted()})
}

func (s *Server) handleUpsertMobilePushConfig(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	var in directory.MobilePushConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeMobilePushConfig(in)
	if !s.mobilePushWriteAllowed(cl, in.ScopeType, in.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := directory.ValidateMobilePushConfig(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if in.APNSAuthMode == directory.MobilePushAPNSAuthCert && strings.TrimSpace(in.APNSTopic) == "" && strings.TrimSpace(in.APNSCertPEM) != "" {
		if topic, terr := mobilepush.ExtractAPNSTopicFromCertPEM(in.APNSCertPEM); terr == nil && topic != "" {
			in.APNSTopic = topic
		}
	}
	saved, err := s.dir.UpsertMobilePushConfig(in)
	if err != nil {
		s.fail(w, "could not save mobile push config", err, http.StatusBadRequest)
		return
	}
	s.auditAction(r, "mobile_push.config.update", logging.Fields{"scope": in.ScopeType, "domain_id": in.DomainID})
	writeJSON(w, map[string]any{"config": saved.Redacted()})
}

func (s *Server) handleDeleteMobilePushConfig(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	scope, domID, ok := s.mobilePushScopeFromQuery(r)
	if !ok || scope != directory.MobilePushScopeDomain || domID <= 0 {
		http.Error(w, "domain_id required", http.StatusBadRequest)
		return
	}
	if !s.mobilePushWriteAllowed(cl, scope, domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteMobilePushConfig(domID)
	if err != nil {
		s.fail(w, "could not delete mobile push config", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "config not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "mobile_push.config.delete", logging.Fields{"domain_id": domID})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleAdminListMobilePushDevices(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	filter, status, msg := s.parseMobilePushDeviceFilter(cl, r)
	if msg != "" {
		http.Error(w, msg, status)
		return
	}
	devs, err := s.dir.ListMobilePushDevices(filter)
	if err != nil {
		s.fail(w, "could not list mobile push devices", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.MobilePushDevice, 0, len(devs))
	for i := range devs {
		out = append(out, devs[i].Redacted())
	}
	writeJSON(w, map[string]any{"devices": out})
}

func (s *Server) handleAdminDeleteMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid device id", http.StatusBadRequest)
		return
	}
	dev, found, gerr := s.dir.GetMobilePushDevice(id)
	if gerr != nil || !found {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	if !s.mobilePushWriteAllowed(cl, directory.MobilePushScopeDomain, dev.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, derr := s.dir.DeleteMobilePushDevice(id)
	if derr != nil {
		s.fail(w, "could not delete mobile push device", derr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "mobile_push.device.delete", logging.Fields{"device_id": id})
	writeJSON(w, map[string]bool{"ok": deleted})
}

func (s *Server) handleAdminTestMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid device id", http.StatusBadRequest)
		return
	}
	dev, found, gerr := s.dir.GetMobilePushDevice(id)
	if gerr != nil || !found {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	if !s.mobilePushWriteAllowed(cl, directory.MobilePushScopeDomain, dev.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	disp := mobilepush.NewDispatcher(s.dir, "", s.secret, s.logger)
	res, serr := disp.SendTest(r.Context(), dev, time.Now().Unix())
	if serr != nil {
		s.fail(w, "test push failed", serr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"ok":          res.Outcome == mobilepush.OutcomeDelivered,
		"outcome":     res.Outcome,
		"http_status": res.HTTPStatus,
		"error":       res.ErrMsg,
	})
}

func (s *Server) handleAdminListMobilePushDeliveries(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	q := r.URL.Query()
	domID, err := parseOptionalID(q.Get("domain_id"))
	if err != nil {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.mobilePushDomainReadAllowed(cl, domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	limit, lerr := parseOptionalInt(q.Get("limit"), 100)
	if lerr != nil {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	items, err := s.dir.ListMobilePushDeliveries(directory.MobilePushDeliveryFilter{
		DomainID: domID,
		Username: q.Get("username"),
		Provider: q.Get("provider"),
		Status:   q.Get("status"),
		Limit:    limit,
	})
	if err != nil {
		s.fail(w, "could not list mobile push deliveries", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"deliveries": items})
}

func (s *Server) handleAdminDispatchMobilePush(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Limit int `json:"limit"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil && err.Error() != "EOF" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	lim := in.Limit
	if lim <= 0 {
		lim = 50
	}
	disp := mobilepush.NewDispatcher(s.dir, "", s.secret, s.logger)
	rep, err := disp.DispatchDue(r.Context(), lim, 4, time.Now().Unix())
	if err != nil {
		s.fail(w, "mobile push dispatch failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleAdminPruneDeadMobilePush(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	_, domID, ok := s.mobilePushScopeFromQuery(r)
	if !ok {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	scope := directory.MobilePushScopeGlobal
	if domID > 0 {
		scope = directory.MobilePushScopeDomain
	}
	if !s.mobilePushWriteAllowed(cl, scope, domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pruned, err := s.dir.PruneInvalidMobilePushDevices(domID)
	if err != nil {
		s.fail(w, "could not prune invalid devices", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "mobile_push.devices.prune_dead", logging.Fields{"scope": scope, "domain_id": domID})
	writeJSON(w, map[string]int64{"pruned": pruned})
}

func (s *Server) handleAdminMobilePushSummary(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, err := parseOptionalID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.mobilePushDomainReadAllowed(cl, domID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sum, serr := s.dir.GetMobilePushSummary(domID, time.Now().Add(-24*time.Hour).Unix())
	if serr != nil {
		s.fail(w, "could not load mobile push summary", serr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, sum)
}

func (s *Server) parseMobilePushDeviceFilter(cl claims, r *http.Request) (directory.MobilePushDeviceFilter, int, string) {
	q := r.URL.Query()
	domID, err := parseOptionalID(q.Get("domain_id"))
	if err != nil {
		return directory.MobilePushDeviceFilter{}, http.StatusBadRequest, "invalid domain_id"
	}
	if !s.mobilePushDomainReadAllowed(cl, domID) {
		return directory.MobilePushDeviceFilter{}, http.StatusForbidden, "forbidden"
	}
	lim, lerr := parseOptionalInt(q.Get("limit"), 100)
	if lerr != nil {
		return directory.MobilePushDeviceFilter{}, http.StatusBadRequest, "invalid limit"
	}
	return directory.MobilePushDeviceFilter{
		DomainID: domID,
		Username: q.Get("username"),
		Provider: q.Get("provider"),
		Status:   q.Get("status"),
		Limit:    lim,
	}, 0, ""
}

func (s *Server) mobilePushReadAllowed(cl claims, scope string, domID int64) bool {
	if s.isSystemAdmin(cl.UserID) {
		return true
	}
	if scope != directory.MobilePushScopeDomain || domID <= 0 {
		return false
	}
	return s.domainReadAllowed(cl.UserID, domID)
}

func (s *Server) mobilePushDomainReadAllowed(cl claims, domID int64) bool {
	if s.isSystemAdmin(cl.UserID) {
		return true
	}
	return domID > 0 && s.domainReadAllowed(cl.UserID, domID)
}

func (s *Server) mobilePushWriteAllowed(cl claims, scope string, domID int64) bool {
	if s.isSystemAdmin(cl.UserID) {
		return true
	}
	if scope != directory.MobilePushScopeDomain || domID <= 0 {
		return false
	}
	return domainWriteAllowed(s.adminPerms(cl.UserID), domID)
}

func parseOptionalID(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "0" {
		return 0, nil
	}
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || id < 0 {
		return 0, strconv.ErrSyntax
	}
	return id, nil
}

func parseOptionalInt(raw string, def int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, strconv.ErrSyntax
	}
	return v, nil
}

func (s *Server) domainReadAllowed(userID, domainID int64) bool {
	all, allowed := s.scopedReadDomains(userID)
	if all {
		return true
	}
	return allowed[domainID]
}
