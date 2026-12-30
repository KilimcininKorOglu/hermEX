package admin

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/tlsech"
)

func (s *Server) registerTransportSecurityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/ui/tls/transport", s.handleUITransportSecuritySettings)
	mux.HandleFunc("POST /admin/ui/tls/ech/rotate", s.handleUIRotateECHKey)
	mux.HandleFunc("POST /admin/ui/tls/ech/{id}/delete", s.handleUIDeleteECHKey)
	mux.HandleFunc("POST /admin/ui/tls/browser-reports/prune", s.handleUIPruneBrowserReports)

	mux.Handle("GET /admin/tls/transport", s.protect(s.requireSystemRead(http.HandlerFunc(s.handleGetTransportSecurityAPI))))
	mux.Handle("PUT /admin/tls/transport", s.protect(s.requireSystem(http.HandlerFunc(s.handleSetTransportSecurityAPI))))
	mux.Handle("GET /admin/tls/ech-keys", s.protect(s.requireSystemRead(http.HandlerFunc(s.handleListECHKeysAPI))))
	mux.Handle("POST /admin/tls/ech-keys/rotate", s.protect(s.requireSystem(http.HandlerFunc(s.handleRotateECHKeyAPI))))
	mux.Handle("DELETE /admin/tls/ech-keys/{id}", s.protect(s.requireSystem(http.HandlerFunc(s.handleDeleteECHKeyAPI))))
	mux.Handle("GET /admin/security/browser-reports", s.protect(s.requireSystemRead(http.HandlerFunc(s.handleListBrowserReportsAPI))))
	mux.Handle("GET /admin/security/browser-reports/summary", s.protect(s.requireSystemRead(http.HandlerFunc(s.handleSummarizeBrowserReportsAPI))))
	mux.Handle("POST /admin/security/browser-reports/prune", s.protect(s.requireSystem(http.HandlerFunc(s.handlePruneBrowserReportsAPI))))
}

type transportSettingsReader interface {
	GetTransportSecuritySettings() (directory.TransportSecuritySettings, bool, error)
	ListECHKeys() ([]directory.ECHKeySummary, error)
}

func activeECHConfigListB64(tr transportSettingsReader) string {
	keys, kErr := tr.ListECHKeys()
	if kErr != nil {
		return ""
	}
	for i := range keys {
		if keys[i].Status == "active" {
			return keys[i].ConfigListB64
		}
	}
	return ""
}

// ComputeServerHTTPSRecord returns the RFC 9460 HTTPS (type 65) presentation
// record for hostname when HTTP/3 or ECH is enabled.
func ComputeServerHTTPSRecord(dir any, hostname string) (string, bool) {
	tr, ok := dir.(transportSettingsReader)
	if !ok || strings.TrimSpace(hostname) == "" {
		return "", false
	}
	st, _, err := tr.GetTransportSecuritySettings()
	if err != nil {
		return "", false
	}
	echB64 := ""
	if st.ECHEnabled {
		echB64 = activeECHConfigListB64(tr)
	}
	if !st.HTTP3Enabled && echB64 == "" {
		return "", false
	}
	alpn := []string{"h2"}
	if st.HTTP3Enabled {
		alpn = []string{"h3", "h2"}
	}
	return tlsech.FormatHTTPSRecord(alpn, echB64), true
}

func (s *Server) addTransportSecurityData(data map[string]any) {
	st, _, err := s.dir.GetTransportSecuritySettings()
	if err != nil {
		data["TransportError"] = s.notice("tls.transportUnread", err)
		st = directory.DefaultTransportSecuritySettings()
	}
	data["Transport"] = st
	keys, kErr := s.dir.ListECHKeys()
	if kErr != nil {
		data["ECHKeysError"] = s.notice("tls.echUnread", kErr)
		keys = []directory.ECHKeySummary{}
	}
	data["ECHKeys"] = keys
	if rec, ok := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname()); ok {
		data["HTTPSRecord"] = rec
	}
	since := time.Now().Add(-24 * time.Hour).UnixMilli()
	sum, sErr := s.dir.SummarizeBrowserSecurityReports(since)
	if sErr == nil {
		data["BrowserReportSummary"] = sum
	}
	rows, rErr := s.dir.ListBrowserSecurityReports(directory.BrowserSecurityReportFilter{Limit: 25})
	if rErr != nil {
		data["BrowserReportsError"] = s.notice("tls.reportsUnread", rErr)
		rows = []directory.BrowserSecurityReport{}
	}
	data["BrowserReports"] = rows
}

func (s *Server) generateAndRotateECHKey(publicName string) (directory.ECHKeySummary, error) {
	target := strings.TrimSpace(publicName)
	if target == "" {
		target = s.paths.ServerHostname()
	}
	cfgID, err := nextECHConfigID()
	if err != nil {
		return directory.ECHKeySummary{}, err
	}
	gen, err := tlsech.GenerateKey(cfgID, target)
	if err != nil {
		return directory.ECHKeySummary{}, err
	}
	id, err := s.dir.RotateECHKey(directory.ECHKey{
		ConfigID:      gen.ConfigID,
		PublicName:    gen.PublicName,
		KEMID:         gen.KEMID,
		ConfigListB64: gen.ConfigListB64,
		PrivateKeyB64: gen.PrivateKeyB64,
	})
	if err != nil {
		return directory.ECHKeySummary{}, err
	}
	return directory.ECHKeySummary{
		ID:            id,
		ConfigID:      gen.ConfigID,
		PublicName:    gen.PublicName,
		KEMID:         gen.KEMID,
		ConfigListB64: gen.ConfigListB64,
		Status:        "active",
		SendAsRetry:   true,
		CreatedAt:     time.Now().UnixMilli(),
	}, nil
}

func nextECHConfigID() (uint8, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(255))
	if err != nil {
		return 0, err
	}
	return uint8(n.Int64()) + 1, nil
}

func (s *Server) handleUITransportSecuritySettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	cur, _, err := s.dir.GetTransportSecuritySettings()
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.transportUnread", err)))
		return
	}
	next, parseErr := parseTransportSecurityForm(r, cur)
	if parseErr != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.transportInvalid")))
		return
	}
	if err := s.dir.SetTransportSecuritySettings(next); err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.transportInvalid")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_security", logging.Fields{
		"http3_enabled": next.HTTP3Enabled,
		"ech_enabled":   next.ECHEnabled,
		"csp_report":    next.CSPReportEnabled,
		"nel_enabled":   next.NELEnabled,
	})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.transportSaved")))
}

func parseTransportSecurityForm(r *http.Request, cur directory.TransportSecuritySettings) (directory.TransportSecuritySettings, error) {
	if err := r.ParseForm(); err != nil {
		return cur, err
	}
	cur.HTTP3Enabled = r.FormValue("http3_enabled") == "on"
	cur.ECHEnabled = r.FormValue("ech_enabled") == "on"
	cur.ECHPublicName = strings.TrimSpace(r.FormValue("ech_public_name"))
	cur.CSPReportEnabled = r.FormValue("csp_report_enabled") == "on"
	cur.NELEnabled = r.FormValue("nel_enabled") == "on"
	maxAge, err := parseFormIntDefault(r.FormValue("nel_max_age"), cur.NELMaxAge)
	if err != nil {
		return cur, err
	}
	cur.NELMaxAge = maxAge
	succ, err := parseFormFloatDefault(r.FormValue("nel_success_fraction"), cur.NELSuccessFraction)
	if err != nil {
		return cur, err
	}
	cur.NELSuccessFraction = succ
	failF, err := parseFormFloatDefault(r.FormValue("nel_failure_fraction"), cur.NELFailureFraction)
	if err != nil {
		return cur, err
	}
	cur.NELFailureFraction = failF
	days, err := parseFormIntDefault(r.FormValue("report_retention_days"), cur.ReportRetentionDays)
	if err != nil {
		return cur, err
	}
	cur.ReportRetentionDays = days
	return cur, nil
}

func parseFormIntDefault(raw string, def int) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def, nil
	}
	return strconv.Atoi(s)
}

func parseFormFloatDefault(raw string, def float64) (float64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def, nil
	}
	return strconv.ParseFloat(s, 64)
}

func (s *Server) handleUIRotateECHKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	key, err := s.generateAndRotateECHKey(r.FormValue("public_name"))
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.echRotateFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "ech_key_rotate", logging.Fields{"config_id": key.ConfigID, "public_name": key.PublicName})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.echRotated")))
}

func (s *Server) handleUIDeleteECHKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.echInvalidID")))
		return
	}
	deleted, err := s.dir.DeleteECHKey(id)
	if err != nil || !deleted {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.echDeleteFailed")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "ech_key_delete", logging.Fields{"id": id})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.echDeleted")))
}

func (s *Server) handleUIPruneBrowserReports(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, _, err := s.dir.GetTransportSecuritySettings()
	days := 30
	if err == nil && st.ReportRetentionDays > 0 {
		days = st.ReportRetentionDays
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
	deleted, pErr := s.dir.PruneBrowserSecurityReports(cutoff)
	if pErr != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.reportsPruneFailed", pErr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "browser_reports_prune", logging.Fields{"days": days, "deleted": deleted})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.reportsPruned")))
}

// --- JSON API ---

func (s *Server) handleGetTransportSecurityAPI(w http.ResponseWriter, _ *http.Request) {
	st, _, err := s.dir.GetTransportSecuritySettings()
	if err != nil {
		s.fail(w, "could not load transport security settings", err, http.StatusInternalServerError)
		return
	}
	httpsRec, hasRec := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	writeJSON(w, map[string]any{
		"settings":     st,
		"https_record": httpsRec,
		"has_record":   hasRec,
	})
}

func (s *Server) handleSetTransportSecurityAPI(w http.ResponseWriter, r *http.Request) {
	var in directory.TransportSecuritySettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&in); err != nil {
		http.Error(w, "invalid transport security payload", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetTransportSecuritySettings(in); err != nil {
		s.fail(w, "invalid transport security settings", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, in)
}

func (s *Server) handleListECHKeysAPI(w http.ResponseWriter, _ *http.Request) {
	keys, err := s.dir.ListECHKeys()
	if err != nil {
		s.fail(w, "could not list ECH keys", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, keys)
}

func (s *Server) handleRotateECHKeyAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PublicName string `json:"public_name"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil && err.Error() != "EOF" {
			http.Error(w, "invalid ECH payload", http.StatusBadRequest)
			return
		}
	}
	key, err := s.generateAndRotateECHKey(in.PublicName)
	if err != nil {
		s.fail(w, "could not rotate ECH key", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, key)
}

func (s *Server) handleDeleteECHKeyAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid ECH key id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteECHKey(id)
	if err != nil {
		s.fail(w, "could not delete ECH key", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "ECH key not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleListBrowserReportsAPI(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 500 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = v
	}
	rows, err := s.dir.ListBrowserSecurityReports(directory.BrowserSecurityReportFilter{
		Kind:  r.URL.Query().Get("kind"),
		Host:  r.URL.Query().Get("host"),
		Limit: limit,
	})
	if err != nil {
		s.fail(w, "could not list browser reports", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (s *Server) handleSummarizeBrowserReportsAPI(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 8760 {
			http.Error(w, "invalid hours", http.StatusBadRequest)
			return
		}
		hours = v
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
	sum, err := s.dir.SummarizeBrowserSecurityReports(since)
	if err != nil {
		s.fail(w, "could not summarize browser reports", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, sum)
}

func (s *Server) handlePruneBrowserReportsAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Days int `json:"days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || in.Days < 1 || in.Days > 365 {
		http.Error(w, "days must be between 1 and 365", http.StatusBadRequest)
		return
	}
	cutoff := time.Now().Add(-time.Duration(in.Days) * 24 * time.Hour).UnixMilli()
	deleted, err := s.dir.PruneBrowserSecurityReports(cutoff)
	if err != nil {
		s.fail(w, "could not prune browser reports", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"deleted": deleted, "days": in.Days})
}
