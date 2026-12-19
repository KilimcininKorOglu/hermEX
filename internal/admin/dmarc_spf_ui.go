package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dmarctools"
	"hermex/internal/logging"
)

type dmarcSPFUIExtras struct {
	ErrMsg string
	OKMsg  string
	Sim    *dmarctools.SimulationResult
	SPF    *dmarctools.SPFAnalysis
}

func (s *Server) handleUIDMARCSPF(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	all, ids, readable := s.expGrantDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	domID := parseSelectedDomainID(r.URL.Query().Get("domain_id"))
	s.render(w, r, "dmarc_spf.html", s.buildDMARCSPFUIData(r, cl, all, ids, domID, dmarcSPFUIExtras{}))
}

func parseSelectedDomainID(raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

func (s *Server) buildDMARCSPFUIData(r *http.Request, cl claims, all bool, ids []int64, selectedID int64, ex dmarcSPFUIExtras) map[string]any {
	data := map[string]any{
		"Nav": "dmarcSpf", "CSRF": csrfCookieValue(r),
		"Error": ex.ErrMsg, "OK": ex.OKMsg, "SimResult": ex.Sim, "SPFResult": ex.SPF,
		"SimDays": 30, "SimPct": 100, "SimADKIM": "r", "SimASPF": "r",
	}
	idMap := domainIDSet(ids)
	domains, err := s.reportDomains(all, idMap)
	if err != nil {
		data["Error"] = "dmarcspf.loadFailed"
		return data
	}
	data["Domains"] = domains
	selected, ok := pickSelectedDomain(domains, selectedID)
	if !ok {
		return data
	}
	data["SelectedDomain"] = selected
	data["CanWrite"] = s.canWriteExpiringGrantDomain(cl.UserID, selected.ID)
	s.fillDMARCSPFDomainState(data, selected)
	return data
}

func domainIDSet(ids []int64) map[int64]bool {
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func pickSelectedDomain(domains []directory.DomainInfo, wantID int64) (directory.DomainInfo, bool) {
	if len(domains) == 0 {
		return directory.DomainInfo{}, false
	}
	if wantID > 0 {
		for i := range domains {
			if domains[i].ID == wantID {
				return domains[i], true
			}
		}
	}
	return domains[0], true
}

func (s *Server) fillDMARCSPFDomainState(data map[string]any, dd directory.DomainInfo) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		data["Error"] = "dmarcspf.unsupported"
		return
	}
	pol, found, err := st.GetDomainDMARCPolicy(dd.ID, dd.Name)
	if err == nil {
		data["Policy"] = pol
		data["PolicyCustom"] = found
		data["DMARCRecord"] = dmarctools.BuildDMARCRecord(pol)
	}
	fl, flFound, flErr := st.GetDomainSPFFlattener(dd.ID, dd.Name)
	if flErr == nil {
		data["Flattener"] = fl
		data["FlattenerConfigured"] = flFound
	}
}

func (s *Server) uiDMARCSPFDomain(w http.ResponseWriter, r *http.Request, write bool) (DMARCSPFStore, claims, directory.DomainDetail, bool) {
	cl, ok := s.uiClaims(r)
	if !ok || !validCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	id := parseSelectedDomainID(r.PathValue("id"))
	if id <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	if !found || !s.canReadExpiringGrantDomain(cl.UserID, dd.ID) {
		http.Error(w, "not found", http.StatusNotFound)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	if write && !s.canWriteExpiringGrantDomain(cl.UserID, dd.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, claims{}, directory.DomainDetail{}, false
	}
	return st, cl, dd, true
}

func (s *Server) renderDMARCSPFUI(w http.ResponseWriter, r *http.Request, cl claims, domID int64, ex dmarcSPFUIExtras) {
	all, ids, readable := s.expGrantDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "dmarc_spf.html", s.buildDMARCSPFUIData(r, cl, all, ids, domID, ex))
}

func (s *Server) handleUISaveDomainDMARCPolicy(w http.ResponseWriter, r *http.Request) {
	st, cl, dd, ok := s.uiDMARCSPFDomain(w, r, true)
	if !ok {
		return
	}
	pol := directory.DomainDMARCPolicy{
		DomainID:     dd.ID,
		Domain:       dd.Name,
		P:            r.PostFormValue("p"),
		SP:           r.PostFormValue("sp"),
		Pct:          parseIntOrDefault(r.PostFormValue("pct"), 100),
		ADKIM:        r.PostFormValue("adkim"),
		ASPF:         r.PostFormValue("aspf"),
		RUAURI:       r.PostFormValue("rua_uri"),
		RUFEnabled:   isFormTruthy(r.PostFormValue("ruf_enabled")),
		RUFURI:       r.PostFormValue("ruf_uri"),
		FO:           r.PostFormValue("fo"),
		RedactRUFPII: isFormTruthy(r.PostFormValue("redact_ruf_pii")),
	}
	saved, err := st.SetDomainDMARCPolicy(pol, cl.Login)
	if err != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.invalidPolicy"})
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dmarc.policy_update", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "p": saved.P, "ruf_enabled": saved.RUFEnabled,
	})
	s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{OKMsg: "dmarcspf.policySaved"})
}

func (s *Server) handleUISimulateDomainDMARC(w http.ResponseWriter, r *http.Request) {
	st, cl, dd, ok := s.uiDMARCSPFDomain(w, r, false)
	if !ok {
		return
	}
	pct := parseIntOrDefault(r.PostFormValue("pct"), 100)
	days := parseIntOrDefault(r.PostFormValue("days"), 30)
	opts, vErr := validateSimulateDMARCIn(&simulateDMARCIn{
		ADKIM: r.PostFormValue("adkim"),
		ASPF:  r.PostFormValue("aspf"),
		Pct:   &pct,
		SP:    r.PostFormValue("sp"),
		Days:  days,
	})
	if vErr != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.invalidSimulation"})
		return
	}
	opts.Domain = dd.Name
	from := int64(0)
	if days > 0 {
		from = time.Now().UTC().AddDate(0, 0, -days).Unix()
	}
	recs, err := st.ListDMARCSimulatorRecords(dd.ID, from, 0, 2000)
	if err != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.loadFailed"})
		return
	}
	res := dmarctools.SimulatePolicy(opts, recs)
	s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{Sim: &res})
}

func (s *Server) handleUISaveDomainSPFFlattener(w http.ResponseWriter, r *http.Request) {
	st, cl, dd, ok := s.uiDMARCSPFDomain(w, r, true)
	if !ok {
		return
	}
	interval := parseIntOrDefault(r.PostFormValue("refresh_interval_s"), 3600)
	in := directory.DomainSPFFlattener{
		DomainID:         dd.ID,
		Domain:           dd.Name,
		Enabled:          isFormTruthy(r.PostFormValue("enabled")),
		SourceRecord:     r.PostFormValue("source_record"),
		RefreshIntervalS: interval,
	}
	if len(in.SourceRecord) > 4096 {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.invalidSPF"})
		return
	}
	saved, err := s.saveAndMaybeFlattenSPF(r.Context(), st, in, cl.Login)
	if err != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.saveFailed"})
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "spf.flattener_update", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "enabled": saved.Enabled, "lookup_count": saved.LookupCount,
	})
	analysis := dmarctools.AnalyzeSPF(r.Context(), s.spfResolver(), dd.Name, saved.SourceRecord)
	s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{OKMsg: "dmarcspf.flattenerSaved", SPF: &analysis})
}

func (s *Server) handleUIRefreshDomainSPFFlattener(w http.ResponseWriter, r *http.Request) {
	st, cl, dd, ok := s.uiDMARCSPFDomain(w, r, true)
	if !ok {
		return
	}
	cur, _, err := st.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.loadFailed"})
		return
	}
	updated, drift, err := s.RefreshSPFFlattener(r.Context(), cur, cl.Login)
	if err != nil {
		s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{ErrMsg: "dmarcspf.refreshFailed"})
		return
	}
	okKey := "dmarcspf.flattenerRefreshed"
	if drift {
		okKey = "dmarcspf.driftDetected"
	}
	analysis := dmarctools.AnalyzeSPF(r.Context(), s.spfResolver(), dd.Name, updated.SourceRecord)
	s.renderDMARCSPFUI(w, r, cl, dd.ID, dmarcSPFUIExtras{OKMsg: okKey, SPF: &analysis})
}
