package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/tlsrpt"
)

// reportsDir is a directory holding one report of each kind in each of two
// domains, mine.test (id 1) and theirs.test (id 2), for an admin with the given
// roles.
func reportsDir(roles ...directory.AdminRole) *fakeDir {
	return &fakeDir{
		authOK: true, uid: 7, roles: roles,
		domains: []directory.DomainInfo{{ID: 1, Name: "mine.test"}, {ID: 2, Name: "theirs.test"}},
		reports: fakeReports{
			dmarc: []directory.DMARCReport{
				{ReportListing: directory.ReportListing{ID: 1, DomainID: 1, Domain: "mine.test", OrgName: "Reporter", ReportID: "mine-dmarc"},
					Records: []directory.DMARCRecordRow{{SourceIP: "192.0.2.7", Count: 3, DKIM: "pass", SPF: "fail"}}},
				{ReportListing: directory.ReportListing{ID: 2, DomainID: 2, Domain: "theirs.test", OrgName: "Reporter", ReportID: "their-dmarc"}},
			},
			tls: []directory.TLSReport{
				{ReportListing: directory.ReportListing{ID: 1, DomainID: 1, Domain: "mine.test", ReportID: "mine-tls"},
					Policies: []directory.TLSPolicyRow{{PolicyType: "sts", PolicyDomain: "mine.test", Failure: 2,
						FailureDetails: []tlsrpt.FailureDetail{{ResultType: "certificate-expired", FailedSessionCount: 2}}}}},
				{ReportListing: directory.ReportListing{ID: 2, DomainID: 2, Domain: "theirs.test", ReportID: "their-tls"}},
			},
			failures: []directory.DMARCFailure{
				{ID: 1, DomainID: 1, Domain: "mine.test", SourceIP: "198.51.100.4", OriginalHeaders: "Subject: mine-failure"},
				{ID: 2, DomainID: 2, Domain: "theirs.test", SourceIP: "203.0.113.9", OriginalHeaders: "Subject: their-failure"},
			},
		},
	}
}

func getPage(t *testing.T, ts *httptest.Server, path, session string) (int, string) {
	t.Helper()
	resp := authedGET(t, ts, path, session)
	defer closeBody(t, resp.Body)
	body := readBody(t, resp)
	return resp.StatusCode, string(body)
}

// TestUIReportsDomainAdminSeesOnlyTheirDomains is the scope rule: every tab asks
// the directory for the admin's own domains only, so another tenant's reports,
// and its name in the domain filter, never reach the page.
func TestUIReportsDomainAdminSeesOnlyTheirDomains(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	unauthReq := newRequest(t, "GET", ts.URL+"/admin/ui/reports", nil)
	unauthResp, err := noRedirectClient().Do(unauthReq)
	mustNoErr(t, err, "unauth reports GET")
	closeBody(t, unauthResp.Body)
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated reports GET = %d, want 303", unauthResp.StatusCode)
	}

	for kind, mine := range map[string]string{"dmarc": "mine-dmarc", "tlsrpt": "mine-tls", "failure": "198.51.100.4"} {
		status, page := getPage(t, ts, "/admin/ui/reports?kind="+kind, session)
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", kind, status)
		}
		if !strings.Contains(page, mine) {
			t.Errorf("%s: the page lacks the admin's own report %q", kind, mine)
		}
		for _, theirs := range []string{"their-dmarc", "their-tls", "203.0.113.9", "theirs.test"} {
			if strings.Contains(page, theirs) {
				t.Errorf("%s: the page shows another domain's %q", kind, theirs)
			}
		}
		if f := d.reports.lastFilter; f.All || !slices.Equal(f.DomainIDs, []int64{1}) {
			t.Errorf("%s: filter = %+v, want domain 1 only", kind, f)
		}
		if strings.Contains(page, "report-retention-panel") {
			t.Errorf("%s: the retention form is shown to a domain administrator", kind)
		}
	}
}

// TestUIReportsDomainFilterOutsideScopeShowsNothing: a domain id typed into the
// query must not widen the scope; naming another tenant's domain selects nothing.
func TestUIReportsDomainFilterOutsideScopeShowsNothing(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	status, page := getPage(t, ts, "/admin/ui/reports?kind=dmarc&domain=2", session)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if strings.Contains(page, "their-dmarc") || strings.Contains(page, "mine-dmarc") {
		t.Errorf("a domain filter outside the scope listed reports:\n%s", page)
	}
	if f := d.reports.lastFilter; f.All || len(f.DomainIDs) != 0 {
		t.Errorf("filter = %+v, want an empty scope", f)
	}
}

// TestUIReportsFilterNarrowsAndBoundsThePeriod: a system administrator's domain
// filter narrows to that domain, and the inclusive end date becomes the start of
// the next day.
func TestUIReportsFilterNarrowsAndBoundsThePeriod(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	status, _ := getPage(t, ts, "/admin/ui/reports?kind=dmarc&domain=2&from=2025-09-01&to=2025-09-30", session)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	f := d.reports.lastFilter
	if f.All || !slices.Equal(f.DomainIDs, []int64{2}) {
		t.Errorf("filter scope = %+v, want domain 2 only", f)
	}
	if f.From != 1756684800 || f.To != 1759276800 {
		t.Errorf("period = [%d, %d), want [1756684800, 1759276800)", f.From, f.To)
	}
}

// TestUIReportDetailOutsideScopeIs404 is the IDOR guard: a detail id is a
// sequence number anyone can guess, so each detail page checks the report's
// domain and answers another tenant's report exactly like a missing one.
func TestUIReportDetailOutsideScopeIs404(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	for kind, mine := range map[string]string{"dmarc": "192.0.2.7", "tlsrpt": "certificate-expired", "failure": "Subject: mine-failure"} {
		status, page := getPage(t, ts, "/admin/ui/reports/"+kind+"/1", session)
		if status != http.StatusOK || !strings.Contains(page, mine) {
			t.Errorf("%s/1: status %d, want 200 showing %q", kind, status, mine)
		}
		status, page = getPage(t, ts, "/admin/ui/reports/"+kind+"/2", session)
		if status != http.StatusNotFound {
			t.Errorf("%s/2: status %d, want 404", kind, status)
		}
		if strings.Contains(page, "theirs.test") {
			t.Errorf("%s/2: the answer names the other domain", kind)
		}
		if status, _ = getPage(t, ts, "/admin/ui/reports/"+kind+"/99", session); status != http.StatusNotFound {
			t.Errorf("%s/99: status %d, want 404", kind, status)
		}
	}
}

// TestUIReportDetailShowsHowTheReportArrived: the detail page states whether the
// carrying message's DKIM signature verified and for which domain, and a report
// that came over HTTPS says so instead of naming a mail sender.
func TestUIReportDetailShowsHowTheReportArrived(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	d.reports.tls[0].ReportSender = directory.ReportSender{Via: directory.ViaMail, MailFrom: "tls@reporter.example",
		RemoteAddr: "192.0.2.5:25", SenderDKIM: "pass", SenderDKIMDomains: "reporter.example"}
	d.reports.tls[1].ReportSender = directory.ReportSender{Via: directory.ViaHTTPS, RemoteAddr: "198.51.100.8"}
	d.reports.dmarc[0].ReportSender = directory.ReportSender{Via: directory.ViaMail, SenderDKIM: "fail"}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	for path, want := range map[string][]string{
		"/admin/ui/reports/tlsrpt/1":  {"by mail from tls@reporter.example", "verified</span>, signed by reporter.example"},
		"/admin/ui/reports/tlsrpt/2":  {"over HTTPS (198.51.100.8)", "HTTPS carries no signature"},
		"/admin/ui/reports/dmarc/1":   {"no valid signature"},
		"/admin/ui/reports/failure/1": {"not checked"},
	} {
		status, page := getPage(t, ts, path, session)
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", path, status)
		}
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s: the page lacks %q", path, w)
			}
		}
	}
}

// TestUIReportsSummaryRenders: a system administrator's page carries the summary
// totals above the list, and the retention form.
func TestUIReportsSummaryRenders(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	d.reports.dmarcSummary = []directory.DMARCSourceSummary{{Domain: "mine.test", HeaderFrom: "mine.test", SourceIP: "192.0.2.77", Messages: 41, DMARCPass: 40}}
	d.reports.tlsSummary = []directory.TLSPolicySummary{{Domain: "mine.test", PolicyDomain: "mx-policy.mine.test", Success: 12, Failure: 5}}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	for kind, want := range map[string][]string{
		"dmarc":  {"192.0.2.77", "<td>41</td>", "mine-dmarc", "their-dmarc"},
		"tlsrpt": {"mx-policy.mine.test", "<td>5</td>", "mine-tls", "their-tls"},
	} {
		status, page := getPage(t, ts, "/admin/ui/reports?kind="+kind, session)
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", kind, status)
		}
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s: the page lacks %q", kind, w)
			}
		}
		if !strings.Contains(page, `name="aggregate_days" value="180"`) {
			t.Errorf("%s: the retention form does not show the default window", kind)
		}
	}
}

// TestUIReportsWarnWhenPostmasterCannotReceive: a report is stored only for mail
// delivered to a postmaster recipient, so the page names each domain whose
// postmaster address is refused at RCPT or expands to a list's members. An
// address that resolves, directly or through the catch-all, raises no warning.
func TestUIReportsWarnWhenPostmasterCannotReceive(t *testing.T) {
	d := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	d.domains = []directory.DomainInfo{
		{ID: 1, Name: "alias.test"}, {ID: 2, Name: "catch.test"},
		{ID: 3, Name: "list.test"}, {ID: 4, Name: "none.test"},
	}
	d.resolvable = map[string]bool{"postmaster@alias.test": true}
	d.catchAll = map[string]string{"catch.test": "box@catch.test"}
	d.mlists = []directory.MListInfo{{ID: 1, Listname: "Postmaster@List.test"}}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	status, page := getPage(t, ts, "/admin/ui/reports", session)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if !strings.Contains(page, "postmaster@list.test is a distribution list") {
		t.Error("the page does not warn about the list postmaster")
	}
	if !strings.Contains(page, "postmaster@none.test does not resolve") {
		t.Error("the page does not warn about the unresolvable postmaster")
	}
	for _, fine := range []string{"postmaster@alias.test", "postmaster@catch.test"} {
		if strings.Contains(page, fine) {
			t.Errorf("the page warns about %s, which receives reports", fine)
		}
	}
}

// TestUIReportRetentionRefusesWhatIsNotADayCount sends a typo and a negative count
// in either field. Each was read as 0, keep forever, and disabled the sweep for
// that kind of report; now the save is refused and nothing is stored.
func TestUIReportRetentionRefusesWhatIsNotADayCount(t *testing.T) {
	for _, form := range []url.Values{
		{"aggregate_days": {"9O"}, "failure_days": {"7"}},
		{"aggregate_days": {"90"}, "failure_days": {"-7"}},
	} {
		d := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
		ts := adminServer(t, d)
		session, csrf := loginCookies(t, ts)
		body := wantBody(t, htmxPOST(t, ts, "/admin/ui/reports/retention", session, csrf, form), http.StatusOK, form.Encode())
		wantContains(t, body, "whole number of days", "the refusal for "+form.Encode())
		wantFalse(t, d.reports.settingsFound, form.Encode()+" was stored")
	}
}

// TestUIReportRetentionRequiresSystem: the retention window deletes every
// domain's reports, so only a full system administrator may change it.
func TestUIReportRetentionRequiresSystem(t *testing.T) {
	form := url.Values{"aggregate_days": {"90"}, "failure_days": {"7"}}

	scoped := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, scoped)
	session, csrf := loginCookies(t, ts)
	resp := htmxPOST(t, ts, "/admin/ui/reports/retention", session, csrf, form)
	wantStatus(t, resp, http.StatusForbidden, "domain admin retention")
	if scoped.reports.settingsFound {
		t.Errorf("domain admin: stored %v; want nothing stored", scoped.reports.settingsFound)
	}

	system := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	ts = adminServer(t, system)
	session, csrf = loginCookies(t, ts)
	resp = htmxPOST(t, ts, "/admin/ui/reports/retention", session, csrf, form)
	body := wantBody(t, resp, http.StatusOK, "system admin retention")
	if want := (directory.MailReportSettings{AggregateDays: 90, FailureDays: 7}); system.reports.settings != want {
		t.Errorf("stored %+v, want %+v", system.reports.settings, want)
	}
	if !strings.Contains(body, `name="failure_days" value="7"`) {
		t.Errorf("the panel does not show the saved window:\n%s", body)
	}
}

// TestUIDMARCSendingRequiresSystemAndReadsTheWholeForm: sending reports about
// every domain's senders is a system decision, so a domain administrator is
// refused. An unchecked box sends no value, so a form without it switches the
// setting off rather than leaving it on.
func TestUIDMARCSendingRequiresSystemAndReadsTheWholeForm(t *testing.T) {
	on := url.Values{"enabled": {"1"}}

	scoped := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, scoped)
	session, csrf := loginCookies(t, ts)
	resp := htmxPOST(t, ts, "/admin/ui/reports/dmarc-sending", session, csrf, on)
	wantStatus(t, resp, http.StatusForbidden, "domain admin dmarc sending")
	if scoped.reports.dmarcSending.Enabled {
		t.Errorf("domain admin: enabled %v; want off", scoped.reports.dmarcSending.Enabled)
	}

	system := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	ts = adminServer(t, system)
	session, csrf = loginCookies(t, ts)
	resp = htmxPOST(t, ts, "/admin/ui/reports/dmarc-sending", session, csrf, on)
	body := wantBody(t, resp, http.StatusOK, "system admin dmarc sending")
	if !system.reports.dmarcSending.Enabled {
		t.Fatalf("system admin: enabled %v; want on", system.reports.dmarcSending.Enabled)
	}
	if !strings.Contains(body, `value="1" checked`) {
		t.Errorf("the panel does not show the setting on:\n%s", body)
	}

	resp = htmxPOST(t, ts, "/admin/ui/reports/dmarc-sending", session, csrf, url.Values{})
	wantStatus(t, resp, http.StatusOK, "unchecked box")
	if system.reports.dmarcSending.Enabled {
		t.Errorf("unchecked box: enabled %v; want off", system.reports.dmarcSending.Enabled)
	}
}

// TestUITLSRPTSendingRequiresSystemAndReadsTheWholeForm mirrors the DMARC
// sending check with TLS-RPT defaulting to on.
func TestUITLSRPTSendingRequiresSystemAndReadsTheWholeForm(t *testing.T) {
	scoped := reportsDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, scoped)
	session, csrf := loginCookies(t, ts)
	resp := htmxPOST(t, ts, "/admin/ui/reports/tlsrpt-sending", session, csrf, url.Values{})
	wantStatus(t, resp, http.StatusForbidden, "domain admin tlsrpt sending")
	if scoped.reports.tlsrptSendingFound {
		t.Errorf("domain admin modified tlsrpt sending")
	}

	system := reportsDir(directory.AdminRole{Role: directory.AdminSystem})
	ts = adminServer(t, system)
	session, csrf = loginCookies(t, ts)
	resp = htmxPOST(t, ts, "/admin/ui/reports/tlsrpt-sending", session, csrf, url.Values{})
	wantStatus(t, resp, http.StatusOK, "unchecked box turns tlsrpt off")
	if !system.reports.tlsrptSendingFound || system.reports.tlsrptSending.Enabled {
		t.Fatalf("unchecked box: found=%v enabled=%v; want saved off", system.reports.tlsrptSendingFound, system.reports.tlsrptSending.Enabled)
	}

	resp = htmxPOST(t, ts, "/admin/ui/reports/tlsrpt-sending", session, csrf, url.Values{"enabled": {"1"}})
	body := wantBody(t, resp, http.StatusOK, "system admin tlsrpt sending on")
	if !system.reports.tlsrptSending.Enabled {
		t.Fatalf("system admin: enabled=%v; want on", system.reports.tlsrptSending.Enabled)
	}
	if !strings.Contains(body, `value="1" checked`) {
		t.Errorf("the panel does not show TLS-RPT sending on:\n%s", body)
	}
}
