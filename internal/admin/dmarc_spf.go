package admin

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dmarctools"
	"hermex/internal/logging"
	"hermex/internal/mailreport"
)

// DMARCSPFStore is the optional directory surface for domain DMARC/ruf policies,
// SPF flattener profiles, filtered forensic reports, and simulator inputs.
type DMARCSPFStore interface {
	GetDomainDMARCPolicy(domainID int64, domain string) (directory.DomainDMARCPolicy, bool, error)
	SetDomainDMARCPolicy(pol directory.DomainDMARCPolicy, actor string) (directory.DomainDMARCPolicy, error)
	GetDomainSPFFlattener(domainID int64, domain string) (directory.DomainSPFFlattener, bool, error)
	SetDomainSPFFlattener(f directory.DomainSPFFlattener, actor string) (directory.DomainSPFFlattener, error)
	ListDueSPFFlatteners(nowUnix int64, limit int) ([]directory.DomainSPFFlattener, error)
	ListDMARCFailuresFiltered(f directory.DMARCFailureFilter) ([]directory.DMARCFailure, error)
	DMARCFailureSummary(f directory.DMARCFailureFilter) ([]directory.DMARCFailureSummaryItem, error)
	DeleteDMARCFailure(id int64) (bool, error)
	ListDMARCSimulatorRecords(domainID, fromUnix, toUnix int64, limit int) ([]directory.DMARCSimulatorRecord, error)
	StoreDMARCFailure(src directory.ReportSource, f *mailreport.Failure) (int64, error)
}

func (s *Server) dmarcSPFStore() (DMARCSPFStore, bool) {
	st, ok := s.dir.(DMARCSPFStore)
	return st, ok
}

func (s *Server) spfResolver() dmarctools.Resolver {
	if s.resolver != nil {
		return s.resolver
	}
	return nil
}

func (s *Server) domainDMARCPolicyOptByName(domain string) *directory.DomainDMARCPolicy {
	st, ok := s.dmarcSPFStore()
	if !ok {
		return nil
	}
	id := s.resolveServedDomainID(domain)
	if id <= 0 {
		return nil
	}
	pol, found, err := st.GetDomainDMARCPolicy(id, domain)
	if err != nil || !found {
		return nil
	}
	return &pol
}

func (s *Server) domainSPFFlattenerOptByName(domain string) *directory.DomainSPFFlattener {
	st, ok := s.dmarcSPFStore()
	if !ok {
		return nil
	}
	id := s.resolveServedDomainID(domain)
	if id <= 0 {
		return nil
	}
	fl, found, err := st.GetDomainSPFFlattener(id, domain)
	if err != nil || !found {
		return nil
	}
	return &fl
}

func (s *Server) registerDMARCSPFRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/reports/failures", s.protect(http.HandlerFunc(s.handleListDMARCFailuresREST)))
	mux.Handle("GET /admin/reports/failures/summary", s.protect(http.HandlerFunc(s.handleDMARCFailureSummaryREST)))
	mux.Handle("GET /admin/reports/failures/export", s.protect(http.HandlerFunc(s.handleExportDMARCFailuresREST)))
	mux.Handle("POST /admin/reports/failures/ingest", s.protect(http.HandlerFunc(s.handleIngestDMARCFailureREST)))
	mux.Handle("GET /admin/reports/failures/{id}", s.protect(http.HandlerFunc(s.handleGetDMARCFailureREST)))
	mux.Handle("DELETE /admin/reports/failures/{id}", s.protect(http.HandlerFunc(s.handleDeleteDMARCFailureREST)))

	mux.Handle("GET /admin/domains/{id}/dmarc-policy", s.protect(http.HandlerFunc(s.handleGetDomainDMARCPolicyREST)))
	mux.Handle("PUT /admin/domains/{id}/dmarc-policy", s.protect(http.HandlerFunc(s.handleSetDomainDMARCPolicyREST)))
	mux.Handle("POST /admin/domains/{id}/dmarc-simulate", s.protect(http.HandlerFunc(s.handleSimulateDomainDMARCREST)))
	mux.Handle("GET /admin/domains/{id}/spf-flattener", s.protect(http.HandlerFunc(s.handleGetDomainSPFFlattenerREST)))
	mux.Handle("PUT /admin/domains/{id}/spf-flattener", s.protect(http.HandlerFunc(s.handleSetDomainSPFFlattenerREST)))
	mux.Handle("POST /admin/domains/{id}/spf-validate", s.protect(http.HandlerFunc(s.handleValidateDomainSPFREST)))
	mux.Handle("POST /admin/domains/{id}/spf-flattener/refresh", s.protect(http.HandlerFunc(s.handleRefreshDomainSPFFlattenerREST)))

	mux.HandleFunc("GET /admin/ui/dmarc-spf", s.handleUIDMARCSPF)
	mux.HandleFunc("PUT /admin/ui/dmarc-spf/{id}/dmarc-policy", s.handleUISaveDomainDMARCPolicy)
	mux.HandleFunc("POST /admin/ui/dmarc-spf/{id}/simulate", s.handleUISimulateDomainDMARC)
	mux.HandleFunc("PUT /admin/ui/dmarc-spf/{id}/spf-flattener", s.handleUISaveDomainSPFFlattener)
	mux.HandleFunc("POST /admin/ui/dmarc-spf/{id}/spf-refresh", s.handleUIRefreshDomainSPFFlattener)
}

func (s *Server) dmarcFailureDomainScope(userID int64) (all bool, ids []int64, readable bool) {
	if s.canReadComplianceSystem(userID) {
		return true, nil, true
	}
	return s.expGrantDomainScope(userID)
}

func (s *Server) canReadDMARCFailureDomain(userID, domainID int64) bool {
	return s.canReadComplianceSystem(userID) || s.canReadExpiringGrantDomain(userID, domainID)
}

func (s *Server) canWriteDMARCFailureDomain(userID, domainID int64) bool {
	return s.canWriteComplianceSystem(userID) || s.canWriteExpiringGrantDomain(userID, domainID)
}

func (s *Server) failureFilterFromReq(r *http.Request, userID int64) (directory.DMARCFailureFilter, bool) {
	all, ids, readable := s.dmarcFailureDomainScope(userID)
	if !readable {
		return directory.DMARCFailureFilter{}, false
	}
	q := r.URL.Query()
	rf := directory.ReportFilter{All: all, DomainIDs: ids, Limit: 200}
	if rawDom := strings.TrimSpace(q.Get("domain_id")); rawDom != "" {
		domID, err := strconv.ParseInt(rawDom, 10, 64)
		if err != nil || domID <= 0 || (!all && !slices.Contains(ids, domID)) {
			rf.All, rf.DomainIDs = false, nil
		} else {
			rf.All, rf.DomainIDs = false, []int64{domID}
		}
	}
	if from, ok := parseReportDate(q.Get("from"), time.UTC, 0); ok {
		rf.From = from
	}
	if to, ok := parseReportDate(q.Get("to"), time.UTC, 1); ok {
		rf.To = to
	}
	return directory.DMARCFailureFilter{
		ReportFilter: rf,
		SourceIP:     q.Get("source_ip"),
		AuthFailure:  q.Get("auth_failure"),
		DKIMDomain:   q.Get("dkim_domain"),
		Search:       q.Get("q"),
	}, true
}

func (s *Server) canViewRawRUFPII(userID int64) bool {
	perms := s.adminPerms(userID)
	return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermComplianceAdmin, "")
}

func (s *Server) maybeRedactFailure(st DMARCSPFStore, f *directory.DMARCFailure, rawRequested bool, userID int64) {
	if rawRequested && s.canViewRawRUFPII(userID) {
		return
	}
	pol, found, err := st.GetDomainDMARCPolicy(f.DomainID, f.Domain)
	if err == nil && found && !pol.RedactRUFPII {
		return
	}
	f.OriginalHeaders = dmarctools.RedactHeaders(f.OriginalHeaders)
}

func (s *Server) handleListDMARCFailuresREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		writeJSON(w, []directory.DMARCFailure{})
		return
	}
	cl := claimsOf(r)
	filt, readable := s.failureFilterFromReq(r, cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rows, err := st.ListDMARCFailuresFiltered(filt)
	if err != nil {
		s.fail(w, "could not list failures", err, http.StatusInternalServerError)
		return
	}
	raw := r.URL.Query().Get("raw") == "1"
	for i := range rows {
		s.maybeRedactFailure(st, &rows[i], raw, cl.UserID)
	}
	if rows == nil {
		rows = []directory.DMARCFailure{}
	}
	writeJSON(w, rows)
}

func (s *Server) handleDMARCFailureSummaryREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		writeJSON(w, []directory.DMARCFailureSummaryItem{})
		return
	}
	filt, readable := s.failureFilterFromReq(r, claimsOf(r).UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	items, err := st.DMARCFailureSummary(filt)
	if err != nil {
		s.fail(w, "could not summarize failures", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.DMARCFailureSummaryItem{}
	}
	writeJSON(w, items)
}

func (s *Server) handleExportDMARCFailuresREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	filt, readable := s.failureFilterFromReq(r, cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rows, err := st.ListDMARCFailuresFiltered(filt)
	if err != nil {
		s.fail(w, "could not export failures", err, http.StatusInternalServerError)
		return
	}
	raw := r.URL.Query().Get("raw") == "1"
	for i := range rows {
		s.maybeRedactFailure(st, &rows[i], raw, cl.UserID)
	}
	if rows == nil {
		rows = []directory.DMARCFailure{}
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "json") {
		w.Header().Set("Content-Disposition", `attachment; filename="dmarc-failures.json"`)
		writeJSON(w, rows)
		return
	}
	writeFailuresCSV(w, rows)
}

func writeFailuresCSV(w http.ResponseWriter, rows []directory.DMARCFailure) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="dmarc-failures.csv"`)
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"id", "domain", "received_at", "source_ip", "auth_failure", "original_mail_from", "dkim_domain", "delivery_result", "identity_alignment", "user_agent"}); err != nil {
		return
	}
	for i := range rows {
		f := rows[i]
		if err := cw.Write([]string{
			strconv.FormatInt(f.ID, 10), f.Domain, strconv.FormatInt(f.ReceivedAt, 10),
			f.SourceIP, f.AuthFailure, f.OriginalMailFrom, f.DKIMDomain, f.DeliveryResult, f.IdentityAlignment, f.UserAgent,
		}); err != nil {
			return
		}
	}
	cw.Flush()
}

func (s *Server) handleGetDMARCFailureREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	rep, found, err := s.dir.GetDMARCFailure(id)
	if err != nil {
		s.fail(w, "could not read failure", err, http.StatusInternalServerError)
		return
	}
	if !found || !s.canReadDMARCFailureDomain(claimsOf(r).UserID, rep.DomainID) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.maybeRedactFailure(st, &rep, r.URL.Query().Get("raw") == "1", claimsOf(r).UserID)
	writeJSON(w, rep)
}

func (s *Server) handleDeleteDMARCFailureREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	rep, found, err := s.dir.GetDMARCFailure(id)
	if err != nil {
		s.fail(w, "could not read failure", err, http.StatusInternalServerError)
		return
	}
	cl := claimsOf(r)
	if !found || !s.canReadDMARCFailureDomain(cl.UserID, rep.DomainID) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.canWriteDMARCFailureDomain(cl.UserID, rep.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := st.DeleteDMARCFailure(id); err != nil {
		s.fail(w, "could not delete failure", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleIngestDMARCFailureREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return
	}
	var in struct {
		DomainID int64  `json:"domain_id"`
		RawEML   string `json:"raw_eml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.DomainID <= 0 || strings.TrimSpace(in.RawEML) == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.canWriteDMARCFailureDomain(claimsOf(r).UserID, in.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	res, err := mailreport.Extract([]byte(in.RawEML))
	if err != nil || res.Kind != mailreport.KindDMARCFailure || res.Failure == nil {
		http.Error(w, "not a valid RFC 6591 failure report", http.StatusBadRequest)
		return
	}
	id, err := st.StoreDMARCFailure(directory.ReportSource{
		DomainID: in.DomainID, ReceivedAt: time.Now().UTC().Unix(), Via: directory.ViaHTTPS,
	}, res.Failure)
	if err != nil {
		s.fail(w, "could not store failure report", err, http.StatusInternalServerError)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) lookupDMARCDomain(w http.ResponseWriter, r *http.Request, write bool) (DMARCSPFStore, directory.DomainDetail, bool) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		http.Error(w, "unavailable", http.StatusNotImplemented)
		return nil, directory.DomainDetail{}, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return nil, directory.DomainDetail{}, false
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return nil, directory.DomainDetail{}, false
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return nil, directory.DomainDetail{}, false
	}
	cl := claimsOf(r)
	allowed := s.canReadExpiringGrantDomain(cl.UserID, dd.ID)
	if write {
		allowed = s.canWriteExpiringGrantDomain(cl.UserID, dd.ID)
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, directory.DomainDetail{}, false
	}
	return st, dd, true
}

func (s *Server) handleGetDomainDMARCPolicyREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, false)
	if !ok {
		return
	}
	pol, found, err := st.GetDomainDMARCPolicy(dd.ID, dd.Name)
	if err != nil {
		s.fail(w, "could not load DMARC policy", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"policy": pol, "custom": found, "record": dmarctools.BuildDMARCRecord(pol)})
}

func (s *Server) handleSetDomainDMARCPolicyREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, true)
	if !ok {
		return
	}
	var in directory.DomainDMARCPolicy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	in.DomainID = dd.ID
	in.Domain = dd.Name
	saved, err := st.SetDomainDMARCPolicy(in, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "invalid DMARC policy", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "dmarc.policy_update", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "p": saved.P, "ruf_enabled": saved.RUFEnabled,
	})
	writeJSON(w, map[string]any{"policy": saved, "record": dmarctools.BuildDMARCRecord(saved)})
}

type simulateDMARCIn struct {
	ADKIM string `json:"adkim"`
	ASPF  string `json:"aspf"`
	Pct   *int   `json:"pct"`
	SP    string `json:"sp"`
	Days  int    `json:"days"`
}

func validateSimulateDMARCIn(in *simulateDMARCIn) (dmarctools.SimOptions, error) {
	pct := 100
	if in.Pct != nil {
		pct = *in.Pct
	}
	if pct < 0 || pct > 100 {
		return dmarctools.SimOptions{}, errors.New("pct must be 0..100")
	}
	if in.Days < 0 || in.Days > 3650 {
		return dmarctools.SimOptions{}, errors.New("days must be 0..3650")
	}
	adkim, aspf, sp, err := validateSimAlignmentAndSP(in.ADKIM, in.ASPF, in.SP)
	if err != nil {
		return dmarctools.SimOptions{}, err
	}
	return dmarctools.SimOptions{ADKIM: adkim, ASPF: aspf, Pct: pct, SP: sp}, nil
}

func validateSimAlignmentAndSP(rawADKIM, rawASPF, rawSP string) (adkim, aspf, sp string, err error) {
	adkim = strings.ToLower(strings.TrimSpace(rawADKIM))
	aspf = strings.ToLower(strings.TrimSpace(rawASPF))
	sp = strings.ToLower(strings.TrimSpace(rawSP))
	if !validSimAlign(adkim) {
		return "", "", "", errors.New("adkim must be r or s")
	}
	if !validSimAlign(aspf) {
		return "", "", "", errors.New("aspf must be r or s")
	}
	if sp != "" && sp != "none" && sp != "quarantine" && sp != "reject" {
		return "", "", "", errors.New("sp must be none, quarantine, or reject")
	}
	return adkim, aspf, sp, nil
}

func validSimAlign(v string) bool {
	return v == "" || v == "r" || v == "s"
}

func (s *Server) handleSimulateDomainDMARCREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, false)
	if !ok {
		return
	}
	var in simulateDMARCIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	opts, vErr := validateSimulateDMARCIn(&in)
	if vErr != nil {
		http.Error(w, vErr.Error(), http.StatusBadRequest)
		return
	}
	opts.Domain = dd.Name
	from := int64(0)
	if in.Days > 0 {
		from = time.Now().UTC().AddDate(0, 0, -in.Days).Unix()
	}
	recs, err := st.ListDMARCSimulatorRecords(dd.ID, from, 0, 2000)
	if err != nil {
		s.fail(w, "could not load aggregate records", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, dmarctools.SimulatePolicy(opts, recs))
}

func (s *Server) handleGetDomainSPFFlattenerREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, false)
	if !ok {
		return
	}
	fl, found, err := st.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		s.fail(w, "could not load SPF flattener", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"flattener": fl, "configured": found})
}

func (s *Server) handleSetDomainSPFFlattenerREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, true)
	if !ok {
		return
	}
	var in directory.DomainSPFFlattener
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	in.DomainID = dd.ID
	in.Domain = dd.Name
	saved, err := s.saveAndMaybeFlattenSPF(r.Context(), st, in, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not save SPF flattener", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "spf.flattener_update", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "enabled": saved.Enabled, "lookup_count": saved.LookupCount,
	})
	writeJSON(w, saved)
}

func (s *Server) saveAndMaybeFlattenSPF(ctx context.Context, st DMARCSPFStore, in directory.DomainSPFFlattener, actor string) (directory.DomainSPFFlattener, error) {
	if in.Enabled || strings.TrimSpace(in.SourceRecord) != "" {
		res := dmarctools.AnalyzeSPF(ctx, s.spfResolver(), in.Domain, in.SourceRecord)
		in.FlattenedRecord = res.Flattened
		in.Chunks = res.Chunks
		in.LookupCount = res.LookupCount
		in.VoidLookupCount = res.VoidLookupCount
		in.IPHash = res.IPHash
		in.LastCheckedAt = time.Now().UTC().Unix()
		if len(res.Errors) > 0 {
			in.LastError = strings.Join(res.Errors, "; ")
		} else {
			in.LastError = ""
		}
	}
	return st.SetDomainSPFFlattener(in, actor)
}

func (s *Server) handleValidateDomainSPFREST(w http.ResponseWriter, r *http.Request) {
	_, dd, ok := s.lookupDMARCDomain(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Record string `json:"record"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if len(in.Record) > 4096 {
		http.Error(w, "SPF record exceeds 4096 bytes", http.StatusBadRequest)
		return
	}
	writeJSON(w, dmarctools.AnalyzeSPF(r.Context(), s.spfResolver(), dd.Name, in.Record))
}

func (s *Server) handleRefreshDomainSPFFlattenerREST(w http.ResponseWriter, r *http.Request) {
	st, dd, ok := s.lookupDMARCDomain(w, r, true)
	if !ok {
		return
	}
	cur, _, err := st.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		s.fail(w, "could not load SPF flattener", err, http.StatusInternalServerError)
		return
	}
	updated, drift, err := s.RefreshSPFFlattener(r.Context(), cur, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not refresh SPF flattener", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"flattener": updated, "drift_detected": drift})
}

// RefreshSPFFlattener re-evaluates upstream SPF records for cur, detects IP hash
// drift, persists the updated chunks, and emits webhook/audit alerts on drift.
func (s *Server) RefreshSPFFlattener(ctx context.Context, cur directory.DomainSPFFlattener, actor string) (directory.DomainSPFFlattener, bool, error) {
	st, ok := s.dmarcSPFStore()
	if !ok {
		return cur, false, nil
	}
	res := dmarctools.AnalyzeSPF(ctx, s.spfResolver(), cur.Domain, cur.SourceRecord)
	now := time.Now().UTC().Unix()
	drift := cur.IPHash != "" && res.IPHash != "" && cur.IPHash != res.IPHash
	cur.FlattenedRecord = res.Flattened
	cur.Chunks = res.Chunks
	cur.LookupCount = res.LookupCount
	cur.VoidLookupCount = res.VoidLookupCount
	cur.IPHash = res.IPHash
	cur.LastCheckedAt = now
	if len(res.Errors) > 0 {
		cur.LastError = strings.Join(res.Errors, "; ")
	} else {
		cur.LastError = ""
	}
	if drift {
		cur.DriftDetected = true
		cur.DriftDetectedAt = now
		s.emitSPFDriftAlert(cur, res.LookupCount, actor)
	}
	saved, err := st.SetDomainSPFFlattener(cur, actor)
	return saved, drift, err
}

func (s *Server) emitSPFDriftAlert(fl directory.DomainSPFFlattener, lookups int, actor string) {
	if em, ok := s.dir.(interface{ EmitWebhookEvent(directory.WebhookEvent) }); ok {
		em.EmitWebhookEvent(directory.WebhookEvent{
			EventType: directory.WebhookEventDirectorySPFDrift,
			DomainID:  fl.DomainID, Actor: "system",
			Data: map[string]any{"domain": fl.Domain, "ip_hash": fl.IPHash, "lookup_count": lookups},
		})
	}
	actorName := strings.TrimSpace(actor)
	if actorName == "" {
		actorName = directory.AuditActorSystem
	}
	if _, err := s.dir.RecordAuditEvent(directory.AuditEvent{
		OccurredAt: time.Now().UTC().Unix(),
		Source:     directory.AuditSourceAdminAPI,
		Actor:      actorName,
		ActorType:  directory.AuditActorSystem,
		Category:   "domain",
		Action:     "spf.flattener_drift",
		TargetType: "domain",
		Target:     fl.Domain,
		DomainID:   fl.DomainID,
		Outcome:    directory.AuditOutcomeSuccess,
	}); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin,
			Name: "spf.flattener_drift_audit_fail", Err: err.Error(),
		})
	}
}
