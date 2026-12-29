package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

// reportKinds are the report page's tabs: DMARC aggregate, TLS and DMARC failure
// reports. The first is the default.
var reportKinds = []string{"dmarc", "tlsrpt", "failure"}

const (
	reportDateLayout = "2006-01-02"
	reportListLimit  = 200
)

// reportListView is one aggregate or TLS report formatted for the list.
type reportListView struct {
	ID       int64
	Domain   string
	OrgName  string
	ReportID string
	Period   string
	Received stamp
	Total    int64
	Failed   int64
}

// failureListView is one DMARC failure report formatted for the list.
type failureListView struct {
	ID               int64
	Domain           string
	Received         stamp
	SourceIP         string
	AuthFailure      string
	OriginalMailFrom string
	DKIMDomain       string
}

// reportPeriod formats a report's period in the operator's zone.
func reportPeriod(c clock, begin, end int64) string {
	return msg("reports.period", c.unix(begin).Short, c.unix(end).Short)
}

// handleUIReports renders the report page: one tab per report kind, filtered by
// domain and period, with a summary above the list. A system administrator sees
// every domain's reports, a domain administrator only their domains'.
func (s *Server) handleUIReports(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	if !slices.Contains(reportKinds, kind) {
		kind = reportKinds[0]
	}
	c := requestClock(r)
	filter, problems := reportFilterFrom(q, all, ids, c.loc)
	data := map[string]any{
		"Nav": "reports", "Kind": kind, "CSRF": csrfCookieValue(r),
		"DomainID": q.Get("domain"), "From": q.Get("from"), "To": q.Get("to"),
		"SourceIP": q.Get("source_ip"), "AuthFailure": q.Get("auth_failure"),
		"DKIMDomain": q.Get("dkim_domain"), "Search": q.Get("q"),
		"ExportQuery": buildFailureExportQuery(q),
	}
	domains, err := s.reportDomains(all, ids)
	if err != nil {
		problems = append(problems, s.notice("reports.domainsUnread", err))
	}
	data["Domains"] = domains
	if err == nil {
		warnings, werr := s.postmasterWarnings(domains)
		if werr != nil {
			problems = append(problems, s.notice("reports.postmasterUnread", werr))
		}
		data["PostmasterWarnings"] = warnings
	}
	if err := s.fillReports(data, kind, filter, q, c); err != nil {
		problems = append(problems, s.notice("reports.unread", err))
	}
	if cl, ok := s.uiClaims(r); ok && s.isSystemAdmin(cl.UserID) {
		s.addReportSettings(data)
	}
	data["Errors"] = problems
	s.render(w, r, "reports.html", data)
}

// reportFilterFrom builds the directory filter from the page's query: the
// caller's scope, narrowed to one domain when the domain filter names one inside
// it, and the period, whose dates are days in the operator's zone. The "to" date
// is inclusive. A domain outside the scope selects nothing. It returns a notice
// for each value it could not read.
func reportFilterFrom(q url.Values, all bool, ids map[int64]bool, loc *time.Location) (directory.ReportFilter, []string) {
	f := directory.ReportFilter{All: all, DomainIDs: domainIDList(ids), Limit: reportListLimit}
	var problems []string
	if v := q.Get("domain"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		switch {
		case err != nil:
			problems = append(problems, "reports.badDomain")
		case all || ids[id]:
			f.All, f.DomainIDs = false, []int64{id}
		default:
			f.All, f.DomainIDs = false, nil
		}
	}
	from, ok := parseReportDate(q.Get("from"), loc, 0)
	if !ok {
		problems = append(problems, "reports.badStart")
	}
	to, ok := parseReportDate(q.Get("to"), loc, 1)
	if !ok {
		problems = append(problems, "reports.badEnd")
	}
	f.From, f.To = from, to
	return f, problems
}

// parseReportDate reads a YYYY-MM-DD date as the unix time of the start of that
// day in loc, moved on by days whole days (1 gives the end of an inclusive
// bound). An empty value is no bound (0); ok is false for a value that is not a
// date.
func parseReportDate(v string, loc *time.Location, days int) (int64, bool) {
	if v == "" {
		return 0, true
	}
	t, err := time.ParseInLocation(reportDateLayout, v, loc)
	if err != nil {
		return 0, false
	}
	return t.AddDate(0, 0, days).Unix(), true
}

// reportDomains lists the domains the caller may filter by.
func (s *Server) reportDomains(all bool, ids map[int64]bool) ([]directory.DomainInfo, error) {
	domains, err := s.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(domains, func(d directory.DomainInfo) bool { return !all && !ids[d.ID] }), nil
}

// postmasterWarning names a domain whose postmaster address cannot receive a
// report that gets stored.
type postmasterWarning struct {
	Domain string
	// List reports that the address is a distribution list. The list delivers to
	// its members, so the message never reaches a postmaster recipient and the
	// report in it is not stored.
	List bool
}

// postmasterWarnings checks postmaster@<domain> for each domain in the order
// RCPT resolves it: a distribution list first, then a mailbox, alias or
// alternate name, then the domain's catch-all. A report is stored only for mail
// delivered to a postmaster recipient, so an address that resolves to none of
// them is refused at RCPT and the report never arrives.
func (s *Server) postmasterWarnings(domains []directory.DomainInfo) ([]postmasterWarning, error) {
	lists, err := s.dir.ListMLists()
	if err != nil {
		return nil, err
	}
	isList := make(map[string]bool, len(lists))
	for _, l := range lists {
		isList[strings.ToLower(l.Listname)] = true
	}
	var out []postmasterWarning
	for _, d := range domains {
		addr := "postmaster@" + strings.ToLower(d.Name)
		if isList[addr] {
			out = append(out, postmasterWarning{Domain: d.Name, List: true})
			continue
		}
		if _, ok := s.dir.Resolve(addr); ok {
			continue
		}
		_, catchAll, err := s.dir.GetDomainCatchAll(d.Name)
		if err != nil {
			return nil, err
		}
		if !catchAll {
			out = append(out, postmasterWarning{Domain: d.Name})
		}
	}
	return out, nil
}

// buildFailureExportQuery encodes the failure tab's active filters for CSV/JSON exports.
func buildFailureExportQuery(q url.Values) string {
	out := url.Values{}
	for _, pair := range [][2]string{
		{"domain", "domain_id"}, {"from", "from"}, {"to", "to"},
		{"source_ip", "source_ip"}, {"auth_failure", "auth_failure"},
		{"dkim_domain", "dkim_domain"}, {"q", "q"},
	} {
		if v := strings.TrimSpace(q.Get(pair[0])); v != "" {
			out.Set(pair[1], v)
		}
	}
	return out.Encode()
}

// fillReports reads one tab's summary and list into the page data.
func (s *Server) fillReports(data map[string]any, kind string, f directory.ReportFilter, q url.Values, c clock) error {
	switch kind {
	case "tlsrpt":
		summary, err := s.dir.TLSSummary(f)
		if err != nil {
			return err
		}
		list, err := s.dir.ListTLSReports(f)
		data["TLSSummary"], data["Reports"] = summary, reportListViews(list, c)
		return err
	case "failure":
		return s.fillFailureReports(data, f, q, c)
	default:
		summary, err := s.dir.DMARCSummary(f)
		if err != nil {
			return err
		}
		list, err := s.dir.ListDMARCReports(f)
		data["DMARCSummary"], data["Reports"] = summary, reportListViews(list, c)
		return err
	}
}

func (s *Server) fillFailureReports(data map[string]any, f directory.ReportFilter, q url.Values, c clock) error {
	st, ok := s.dmarcSPFStore()
	if !ok {
		list, err := s.dir.ListDMARCFailures(f)
		data["Failures"] = failureListViews(list, c)
		return err
	}
	ff := directory.DMARCFailureFilter{
		ReportFilter: f,
		SourceIP:     q.Get("source_ip"),
		AuthFailure:  q.Get("auth_failure"),
		DKIMDomain:   q.Get("dkim_domain"),
		Search:       q.Get("q"),
	}
	summary, err := st.DMARCFailureSummary(ff)
	if err != nil {
		return err
	}
	list, err := st.ListDMARCFailuresFiltered(ff)
	data["FailureSummary"] = summary
	data["Failures"] = failureListViews(list, c)
	return err
}

func reportListViews(list []directory.ReportListing, c clock) []reportListView {
	out := make([]reportListView, 0, len(list))
	for _, l := range list {
		out = append(out, reportListView{
			ID: l.ID, Domain: l.Domain, OrgName: l.OrgName, ReportID: l.ReportID,
			Period: reportPeriod(c, l.Begin, l.End), Received: c.unix(l.ReceivedAt),
			Total: l.Total, Failed: l.Failed,
		})
	}
	return out
}

func failureListViews(list []directory.DMARCFailure, c clock) []failureListView {
	out := make([]failureListView, 0, len(list))
	for _, f := range list {
		out = append(out, failureListView{
			ID: f.ID, Domain: f.Domain, Received: c.unix(f.ReceivedAt), SourceIP: f.SourceIP,
			AuthFailure: f.AuthFailure, OriginalMailFrom: f.OriginalMailFrom, DKIMDomain: f.DKIMDomain,
		})
	}
	return out
}

// reportDetailID gates a report detail page and parses its {id}. It returns the
// caller's read scope for the visibility check; ok=false means a response was
// already written.
func (s *Server) reportDetailID(w http.ResponseWriter, r *http.Request) (id int64, all bool, ids map[int64]bool, ok bool) {
	all, ids, ok = s.uiScopedDomainsPage(w, r)
	if !ok {
		return 0, false, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "no such report", http.StatusNotFound)
		return 0, false, nil, false
	}
	return id, all, ids, true
}

// reportVisible answers a detail lookup that did not produce a visible report. A
// report of a domain outside the caller's scope answers the same 404 as a missing
// one, so a domain administrator cannot learn which ids exist elsewhere.
func (s *Server) reportVisible(w http.ResponseWriter, found bool, err error, inScope bool) bool {
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return false
	}
	if !found || !inScope {
		http.Error(w, "no such report", http.StatusNotFound)
		return false
	}
	return true
}

// handleUIDMARCReport renders one aggregate report with its records.
func (s *Server) handleUIDMARCReport(w http.ResponseWriter, r *http.Request) {
	id, all, ids, ok := s.reportDetailID(w, r)
	if !ok {
		return
	}
	rep, found, err := s.dir.GetDMARCReport(id)
	if !s.reportVisible(w, found, err, all || ids[rep.DomainID]) {
		return
	}
	c := requestClock(r)
	s.render(w, r, "report-dmarc.html", map[string]any{
		"Nav": "reports", "CSRF": csrfCookieValue(r), "R": rep,
		"Period": reportPeriod(c, rep.Begin, rep.End), "Received": c.unix(rep.ReceivedAt).Full,
	})

}

// handleUITLSReport renders one TLS report with its policies.
func (s *Server) handleUITLSReport(w http.ResponseWriter, r *http.Request) {
	id, all, ids, ok := s.reportDetailID(w, r)
	if !ok {
		return
	}
	rep, found, err := s.dir.GetTLSReport(id)
	if !s.reportVisible(w, found, err, all || ids[rep.DomainID]) {
		return
	}
	c := requestClock(r)
	s.render(w, r, "report-tlsrpt.html", map[string]any{
		"Nav": "reports", "CSRF": csrfCookieValue(r), "R": rep,
		"Period": reportPeriod(c, rep.Begin, rep.End), "Received": c.unix(rep.ReceivedAt).Full,
	})

}

// handleUIDMARCFailure renders one DMARC failure report.
func (s *Server) handleUIDMARCFailure(w http.ResponseWriter, r *http.Request) {
	id, all, ids, ok := s.reportDetailID(w, r)
	if !ok {
		return
	}
	rep, found, err := s.dir.GetDMARCFailure(id)
	if !s.reportVisible(w, found, err, all || ids[rep.DomainID]) {
		return
	}
	canViewRaw := false
	rawMode := r.URL.Query().Get("raw") == "1"
	if cl, ok := s.uiClaims(r); ok {
		canViewRaw = s.canViewRawRUFPII(cl.UserID)
		if st, ok := s.dmarcSPFStore(); ok {
			s.maybeRedactFailure(st, &rep, rawMode, cl.UserID)
		}
	}
	c := requestClock(r)
	s.render(w, r, "report-failure.html", map[string]any{
		"Nav": "reports", "CSRF": csrfCookieValue(r), "R": rep,
		"Arrival": c.unix(rep.ArrivalDate).Full, "Received": c.unix(rep.ReceivedAt).Full,
		"CanViewRaw": canViewRaw, "RawMode": rawMode && canViewRaw,
	})

}

// addReportSettings adds the report settings a system administrator may edit to the
// Reports page. A setting that could not be read is recorded in ReadFailed, and its
// card shows that in place of its form, which would otherwise offer the default for
// a save to store.
func (s *Server) addReportSettings(data map[string]any) {
	failed := readFailures{}
	data["CanEdit"], data["ReadFailed"] = true, failed
	s.fillMailReportRetention(data, failed)
	s.fillDMARCSending(data, failed)
	s.fillTLSRPTSending(data, failed)
}

// fillMailReportRetention sets the stored retention windows, or the defaults
// when none has been saved, on a page-data map. A failed read is recorded in
// failed.
func (s *Server) fillMailReportRetention(data map[string]any, failed readFailures) {
	rs, found, err := s.dir.GetMailReportSettings()
	if !s.noteRead(failed, "report-retention", "what.reportRetention", err) {
		return
	}
	if !found {
		rs = directory.MailReportSettings{
			AggregateDays: directory.DefaultMailReportAggregateDays,
			FailureDays:   directory.DefaultMailReportFailureDays,
		}
	}
	data["AggregateDays"], data["FailureDays"] = rs.AggregateDays, rs.FailureDays
}

// handleUISaveMailReportRetention persists the report retention windows, in whole
// days. The admin sweep deletes expired reports to match within about a minute,
// no restart. Zero keeps that kind of report forever. A blank entry is zero; one that
// is not a whole number of days is refused, so a typo never disables the sweep.
func (s *Server) handleUISaveMailReportRetention(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	rs := directory.MailReportSettings{
		AggregateDays: formInt(r, "aggregate_days"),
		FailureDays:   formInt(r, "failure_days"),
	}
	failed := readFailures{}
	data := map[string]any{"CSRF": csrfCookieValue(r), "ReadFailed": failed}
	if rs.AggregateDays < 0 || rs.FailureDays < 0 {
		s.fillMailReportRetention(data, failed)
		data["Notice"] = errorNotice("reports.retentionInvalid")
		s.render(w, r, "report-retention-panel", data)
		return
	}
	if err := s.dir.SetMailReportSettings(rs); err != nil {
		s.fillMailReportRetention(data, failed)
		data["Notice"] = s.failNotice("reports.retentionFailed", err)
		s.render(w, r, "report-retention-panel", data)
		return
	}
	s.fillMailReportRetention(data, failed)
	data["Notice"] = okNotice("reports.retentionSaved")
	s.render(w, r, "report-retention-panel", data)
}

// fillDMARCSending sets the DMARC aggregate report sending switch on a page-data
// map. A missing row reads as off, the setting's default. A failed read is
// recorded in failed.
func (s *Server) fillDMARCSending(data map[string]any, failed readFailures) {
	stored, found, err := s.dir.GetDMARCReportSettings()
	if s.noteRead(failed, "dmarc-sending", "what.dmarcSending", err) {
		data["DMARCSending"] = found && stored.Enabled
	}
}

// handleUISaveDMARCSending switches the DMARC aggregate report sending on or off.
// The form is read as the whole setting: an unchecked box sends no value, which
// means off. The MTA applies the change within about a minute, no restart.
func (s *Server) handleUISaveDMARCSending(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	on := r.FormValue("enabled") != ""
	failed := readFailures{}
	data := map[string]any{"CSRF": csrfCookieValue(r), "ReadFailed": failed}
	if err := s.dir.SetDMARCReportSettings(directory.DMARCReportSettings{Enabled: on}); err != nil {
		s.fillDMARCSending(data, failed)
		data["DMARCNotice"] = s.failNotice("reports.sendingFailed", err)
		s.render(w, r, "dmarc-sending-panel", data)
		return
	}
	s.fillDMARCSending(data, failed)
	data["DMARCNotice"] = okNotice("reports.sendingSaved")
	s.render(w, r, "dmarc-sending-panel", data)
}

// fillTLSRPTSending sets the outbound SMTP TLS-RPT reporting switch on a
// page-data map. A missing row reads as on (matching the default). A failed read
// is recorded in failed.
func (s *Server) fillTLSRPTSending(data map[string]any, failed readFailures) {
	stored, found, err := s.dir.GetTLSRPTReportSettings()
	if s.noteRead(failed, "tlsrpt-sending", "what.tlsrptSending", err) {
		data["TLSRPTSending"] = !found || stored.Enabled
	}
}

// handleUISaveTLSRPTSending switches outbound SMTP TLS-RPT reporting on or off.
// An unchecked box sends no value, meaning off. The MTA applies changes within
// about a minute without a restart.
func (s *Server) handleUISaveTLSRPTSending(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	on := r.FormValue("enabled") != ""
	failed := readFailures{}
	data := map[string]any{"CSRF": csrfCookieValue(r), "ReadFailed": failed}
	if err := s.dir.SetTLSRPTReportSettings(directory.TLSRPTReportSettings{Enabled: on}); err != nil {
		s.fillTLSRPTSending(data, failed)
		data["TLSRPTNotice"] = s.failNotice("reports.tlsSendingFailed", err)
		s.render(w, r, "tlsrpt-sending-panel", data)
		return
	}
	s.fillTLSRPTSending(data, failed)
	data["TLSRPTNotice"] = okNotice("reports.tlsSendingSaved")
	s.render(w, r, "tlsrpt-sending-panel", data)
}
