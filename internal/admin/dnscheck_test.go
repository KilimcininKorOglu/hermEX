package admin

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// fakeResolver is a scripted dnsResolver: a lookup with no scripted record returns
// a not-found error, exactly as a missing record would. A name in servfail (an SRV
// name as "_service._proto.domain") answers a server failure instead, and failAll
// fails every lookup that way.
type fakeResolver struct {
	mx       map[string][]*net.MX
	txt      map[string][]string
	host     map[string][]string
	srv      map[string][]*net.SRV
	tlsa     map[string][]string
	tlsaAD   map[string]bool
	ptr      map[string][]string
	cname    map[string]string
	servfail map[string]bool
	failAll  bool
}

func notFound() error { return &net.DNSError{Err: "no such host", IsNotFound: true} }

// serverFailure is the error a resolver returns when it cannot answer.
func serverFailure() error { return &net.DNSError{Err: "server misbehaving", IsTemporary: true} }

// miss returns the error a lookup of an unscripted name answers.
func (f fakeResolver) miss(name string) error {
	if f.failAll || f.servfail[name] {
		return serverFailure()
	}
	return notFound()
}

func (f fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, f.miss(name)
}
func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, f.miss(name)
}
func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := f.host[host]; ok {
		return v, nil
	}
	return nil, f.miss(host)
}
func (f fakeResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	key := "_" + service + "._" + proto + "." + name
	if v, ok := f.srv[key]; ok {
		return "", v, nil
	}
	return "", nil, f.miss(key)
}
func (f fakeResolver) LookupTLSA(_ context.Context, name string) ([]string, bool, error) {
	if f.failAll || f.servfail[name] {
		return nil, false, serverFailure()
	}
	return f.tlsa[name], f.tlsaAD[name], nil
}
func (f fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := f.ptr[addr]; ok {
		return v, nil
	}
	return nil, f.miss(addr)
}
func (f fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if v, ok := f.cname[host]; ok {
		return v, nil
	}
	return "", f.miss(host)
}

// acmeResolver scripts every record for acme.test except autoconfig, so a report
// over it exercises both the found and the missing paths.
func acmeResolver() fakeResolver {
	return fakeResolver{
		mx: map[string][]*net.MX{"acme.test": {{Host: "mail.acme.test.", Pref: 10}}},
		txt: map[string][]string{
			"acme.test":                   {"v=spf1 mx -all"},
			"hermex._domainkey.acme.test": {"v=DKIM1; k=rsa; p=MIGfMA0test"},
			"_dmarc.acme.test":            {"v=DMARC1; p=reject"},
			"_caldavs._tcp.acme.test":     {"path=/dav"},
		},
		host: map[string][]string{"autodiscover.acme.test": {"1.2.3.4"}, "mail.acme.test": {"1.2.3.4"}},
		srv: map[string][]*net.SRV{
			"_autodiscover._tcp.acme.test": {{Target: "mail.acme.test.", Port: 443}},
			"_imaps._tcp.acme.test":        {{Target: "mail.acme.test.", Port: 993}},
			"_submission._tcp.acme.test":   {{Target: "mail.acme.test.", Port: 587}},
			"_caldavs._tcp.acme.test":      {{Target: "mail.acme.test.", Port: 443}},
			"_sieve._tcp.acme.test":        {{Target: "mail.acme.test.", Port: 4190}},
		},
	}
}

// reportItem finds a labelled item in a report.
func reportItem(rep dnsReport, label string) (dnsCheckItem, bool) {
	for _, it := range rep.Items {
		if it.Label == label {
			return it, true
		}
	}
	return dnsCheckItem{}, false
}

// TestCheckDomainDNS proves the check reports each resolved record (with the
// trailing dot stripped) and flags a missing one rather than erroring.
func TestCheckDomainDNS(t *testing.T) {
	rep := checkDomainDNS(context.Background(), acmeResolver(), "acme.test", "mail.acme.test", dkimSelector, false, false)

	want := map[string]struct {
		ok     bool
		detail string
	}{
		"Reachability":     {true, "mail.acme.test"},
		"MX":               {true, "mail.acme.test"},
		"SPF":              {true, "v=spf1"},
		"DKIM":             {true, "v=DKIM1"},
		"DMARC":            {true, "v=DMARC1"},
		"Autodiscover":     {true, "1.2.3.4"},
		"Autodiscover SRV": {true, "mail.acme.test:443"},
		"Autoconfig":       {false, "does not resolve"},
		"IMAP SRV":         {true, "mail.acme.test:993"},
		"Submission SRV":   {true, "mail.acme.test:587"},
		"CalDAV SRV":       {true, "mail.acme.test:443"},
		"DAV TXT":          {true, "path=/dav"},
		"ManageSieve SRV":  {true, "mail.acme.test:4190"},
		"JMAP SRV":         {false, "no _jmap._tcp"},
		"CardDAV SRV":      {false, "no _carddavs"},
		"POP3 SRV":         {false, "no _pop3s"},
	}
	for label, w := range want {
		it, ok := reportItem(rep, label)
		if !ok {
			t.Errorf("report missing item %q", label)
			continue
		}
		if it.OK != w.ok {
			t.Errorf("%s OK = %v, want %v (detail %q)", label, it.OK, w.ok, it.Detail)
		}
		if !strings.Contains(it.Detail, w.detail) {
			t.Errorf("%s detail = %q, want it to contain %q", label, it.Detail, w.detail)
		}
	}
}

// TestCheckDomainDNSUsesTheStoredSelector is the load-bearing test for a custom selector:
// the check must query the name the domain's own key publishes under, not the default one,
// or a domain that renamed its selector reads as having no DKIM record at all.
func TestCheckDomainDNSUsesTheStoredSelector(t *testing.T) {
	r := acmeResolver()
	r.txt["s2024._domainkey.acme.test"] = []string{"v=DKIM1; k=ed25519; p=AAAA"}
	delete(r.txt, "hermex._domainkey.acme.test")

	rep := checkDomainDNS(context.Background(), r, "acme.test", "mail.acme.test", "s2024", false, false)

	it, ok := reportItem(rep, "DKIM")
	if !ok {
		t.Fatal("report missing the DKIM item")
	}
	if !it.OK {
		t.Errorf("DKIM = not found (%q), want the record at the stored selector", it.Detail)
	}
}

// TestCheckDomainDNSAllMissing proves a domain with no records reports every item
// as missing rather than failing.
func TestCheckDomainDNSAllMissing(t *testing.T) {
	rep := checkDomainDNS(context.Background(), fakeResolver{}, "ghost.test", "mail.ghost.test", dkimSelector, false, false)
	if len(rep.Items) == 0 {
		t.Fatal("empty report")
	}
	for _, it := range rep.Items {
		if it.OK {
			t.Errorf("%s reported OK for a domain with no records", it.Label)
		}
	}
}

// TestCheckDomainDNSDoesNotReportAFailedLookupAsMissing proves a lookup the resolver
// could not answer is reported as not checked. It was reported as a missing record,
// so a resolver outage told the operator to publish records that already exist.
func TestCheckDomainDNSDoesNotReportAFailedLookupAsMissing(t *testing.T) {
	rep := checkDomainDNS(context.Background(), fakeResolver{failAll: true}, "acme.test", "mail.acme.test", dkimSelector, false, false)
	if len(rep.Items) == 0 {
		t.Fatal("empty report")
	}
	for _, it := range rep.Items {
		if it.OK || !it.Failed {
			t.Errorf("%s: OK=%v Failed=%v (%q), want a failed lookup", it.Label, it.OK, it.Failed, it.Detail)
		}
		if !strings.Contains(it.Detail, "could not look up") || !strings.Contains(it.Detail, "server misbehaving") {
			t.Errorf("%s detail = %q, want the failed lookup named", it.Label, it.Detail)
		}
	}
}

// TestCheckDomainDNSPairsAFoundRecordWithAFailedLookup proves a check over two names
// reports a record it found even when the other lookup failed, and reports the
// failure only when nothing was found.
func TestCheckDomainDNSPairsAFoundRecordWithAFailedLookup(t *testing.T) {
	r := acmeResolver()
	r.servfail = map[string]bool{
		"_imap._tcp.acme.test": true, "_carddav._tcp.acme.test": true, "_carddavs._tcp.acme.test": true,
	}
	rep := checkDomainDNS(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, false, false)
	for label, want := range map[string]struct{ ok, failed bool }{
		"IMAP SRV":    {true, false},
		"CardDAV SRV": {false, true},
		"DAV TXT":     {true, false},
		"POP3 SRV":    {false, false},
	} {
		it, ok := reportItem(rep, label)
		if !ok {
			t.Errorf("report missing item %q", label)
			continue
		}
		if it.OK != want.ok || it.Failed != want.failed {
			t.Errorf("%s: OK=%v Failed=%v (%q), want OK=%v Failed=%v", label, it.OK, it.Failed, it.Detail, want.ok, want.failed)
		}
	}
}

// TestUIDomainDNSCheckShowsAFailedLookup proves the report partial labels a failed
// lookup as not checked rather than missing.
func TestUIDomainDNSCheckShowsAFailedLookup(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServerDNS(t, d, fakeResolver{failAll: true})
	session, _ := loginCookies(t, ts)

	unauthReq := newRequest(t, "GET", ts.URL+"/admin/ui/domains/1/dnscheck", nil)
	unauthResp, err := noRedirectClient().Do(unauthReq)
	mustNoErr(t, err, "unauth dnscheck")
	closeBody(t, unauthResp.Body)
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauth dnscheck = %d, want 303", unauthResp.StatusCode)
	}

	page := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1/dnscheck", session), http.StatusOK, "ui dns check")
	wantContains(t, page, `<span class="warn">not checked</span>`, "the failed lookup is labelled")
	if strings.Contains(page, ">missing<") {
		t.Errorf("a failed lookup is shown as missing:\n%s", page)
	}
}

// TestAdminDomainDNSCheck proves the JSON endpoint resolves the route's domain id
// to its name and returns the report.
func TestAdminDomainDNSCheck(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServerDNS(t, d, acmeResolver())
	session, _ := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/domains/1/dnscheck", "invalid-session")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated json dnscheck")

	resp := authedGET(t, ts, "/admin/domains/1/dnscheck", session)
	body := wantBody(t, resp, http.StatusOK, "dns check")
	if !strings.Contains(body, "mail.acme.test") || !strings.Contains(body, "DMARC") {
		t.Errorf("dns check body = %s, want the resolved records", body)
	}
}

// TestDomainDNSCheckReportsAFailedKeyRead proves the check does not run when the
// DKIM key cannot be read. It fell back to the default selector, so a record the
// domain publishes under its own selector was reported as missing.
func TestDomainDNSCheckReportsAFailedKeyRead(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		readErrs:     map[string]error{"GetDKIMKeyInfo": errReadFailed},
	}
	ts := adminServerDNS(t, d, acmeResolver())
	session, _ := loginCookies(t, ts)

	api := authedGET(t, ts, "/admin/domains/1/dnscheck", session)
	wantStatus(t, api, http.StatusInternalServerError, "json dns check status")
	ui := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1/dnscheck", session), http.StatusOK, "ui dns check")
	wantContains(t, ui, "Could not read the DKIM key", "the failed read is reported")
	if strings.Contains(ui, "mail.acme.test") {
		t.Errorf("the check ran with a guessed selector:\n%s", ui)
	}
}

// TestUIDomainDNSCheckEscapesTheRecords proves a TXT record renders as text. A
// hosted domain's zone belongs to its tenant, and the report is read in a
// system administrator's session.
func TestUIDomainDNSCheckEscapesTheRecords(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	r := acmeResolver()
	r.txt["_dmarc.acme.test"] = []string{`v=DMARC1; p=none<script>alert(1)</script>`}
	ts := adminServerDNS(t, d, r)
	session, _ := loginCookies(t, ts)
	page := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1/dnscheck", session), http.StatusOK, "ui dns check")
	if strings.Contains(page, "<script>alert(1)") {
		t.Errorf("a TXT record renders as markup:\n%s", page)
	}
	wantContains(t, page, "&lt;script&gt;alert(1)", "the record is shown, escaped")
}

// TestDomainDNSCheckNeedsASystemAdmin proves a domain administrator, even over
// every domain, is refused both DNS check endpoints and never receives a report:
// the check is a system page, and the report names the domain's DKIM selector.
func TestDomainDNSCheckNeedsASystemAdmin(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServerDNS(t, d, acmeResolver())
	session, _ := loginCookies(t, ts)
	for _, path := range []string{"/admin/domains/1/dnscheck", "/admin/ui/domains/1/dnscheck"} {
		resp := authedGET(t, ts, path, session)
		body := wantBody(t, resp, http.StatusForbidden, "domain admin "+path)
		if strings.Contains(body, "mail.acme.test") {
			t.Errorf("%s served the report to a domain admin:\n%s", path, body)
		}
	}
}

// TestUIDomainDNSCheck proves the UI endpoint renders the report partial.
func TestUIDomainDNSCheck(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServerDNS(t, d, acmeResolver())
	session, _ := loginCookies(t, ts)
	resp := authedGET(t, ts, "/admin/ui/domains/1/dnscheck", session)
	s := wantBody(t, resp, http.StatusOK, "ui dns check")
	if !strings.Contains(s, "MX") || !strings.Contains(s, "mail.acme.test") {
		t.Errorf("ui dns report missing content: %s", s)
	}
}

// TestCheckDomainDNSWithMTASTS proves the check includes MTA-STS host, TXT,
// and TLS-RPT records when MTA-STS is enabled for the domain.
func TestCheckDomainDNSWithMTASTS(t *testing.T) {
	r := acmeResolver()
	r.host["mta-sts.acme.test"] = []string{"1.2.3.4"}
	r.host["openpgpkey.acme.test"] = []string{"1.2.3.4"}
	r.txt["_mta-sts.acme.test"] = []string{"v=STSv1; id=20260101"}
	r.txt["_smtp._tls.acme.test"] = []string{"v=TLSRPTv1; rua=mailto:postmaster@acme.test"}

	rep := checkDomainDNS(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, true, true)

	for label, want := range map[string]string{
		"MTA-STS host":     "1.2.3.4",
		"MTA-STS":          "v=STSv1",
		"TLS reporting":    "v=TLSRPTv1",
		"OpenPGP WKD host": "1.2.3.4",
	} {
		it, ok := reportItem(rep, label)
		if !ok {
			t.Errorf("report missing item %q", label)
			continue
		}
		if !it.OK {
			t.Errorf("%s OK = false, want true (detail %q)", label, it.Detail)
		}
		if !strings.Contains(it.Detail, want) {
			t.Errorf("%s detail = %q, want it to contain %q", label, it.Detail, want)
		}
	}
}

func TestCheckDomainDNSWithDANE(t *testing.T) {
	const expected = "3 1 1 aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000"
	const qname = "_25._tcp.mail.acme.test"

	missingRep := checkDomainDNSWithOptions(context.Background(), acmeResolver(), "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		DANEEnabled:  true,
		ExpectedTLSA: expected,
	})
	assertDANECheckState(t, missingRep, false, false, "no TLSA record")

	r := acmeResolver()
	r.tlsa = map[string][]string{qname: {expected}}
	noADRep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		DANEEnabled:  true,
		ExpectedTLSA: expected,
	})
	assertDANECheckState(t, noADRep, false, true, "DNSSEC AD bit missing")

	r.tlsaAD = map[string]bool{qname: true}
	okRep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		DANEEnabled:  true,
		ExpectedTLSA: expected,
	})
	assertDANECheckState(t, okRep, true, false, "DNSSEC AD verified")

	mismatchRep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		DANEEnabled:  true,
		ExpectedTLSA: "3 1 1 bbbb0000bbbb0000bbbb0000bbbb0000bbbb0000bbbb0000bbbb0000bbbb0000",
	})
	assertDANECheckState(t, mismatchRep, false, false, "TLSA mismatch")
}

func assertDANECheckState(t *testing.T, rep dnsReport, wantOK, wantFailed bool, wantSub string) {
	t.Helper()
	it, ok := reportItem(rep, "DANE TLSA")
	if !ok {
		t.Fatalf("report missing DANE TLSA item")
	}
	if it.OK != wantOK || it.Failed != wantFailed || !strings.Contains(it.Detail, wantSub) {
		t.Fatalf("DANE TLSA item = %+v, want ok=%v failed=%v detail~%q", it, wantOK, wantFailed, wantSub)
	}
}

func TestCheckDomainDNSWithEgressFCrDNSAndSPF(t *testing.T) {
	r := acmeResolver()
	r.txt["acme.test"] = []string{"v=spf1 mx ip4:198.51.100.10 -all"}
	r.ptr = map[string][]string{
		"198.51.100.10": {"mta1.acme.test."},
		"198.51.100.11": {"wrong.other.test."},
	}
	r.host["mta1.acme.test"] = []string{"198.51.100.10"}
	r.host["wrong.other.test"] = []string{"198.51.100.99"}

	assertEgressCheckPass(t, r)
	assertEgressCheckFail(t, r)
}

func assertEgressCheckPass(t *testing.T, r fakeResolver) {
	t.Helper()
	repOK := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		EgressIPs: []directory.EgressIP{{IP: "198.51.100.10", HeloName: "mta1.acme.test", Enabled: true}},
	})
	spfItem, hasSPF := reportItem(repOK, "Egress SPF")
	fcrItem, hasFCR := reportItem(repOK, "Egress FCrDNS (198.51.100.10)")
	if !hasSPF || !spfItem.OK || !hasFCR || !fcrItem.OK {
		t.Fatalf("egress OK check = (spf=%+v fcr=%+v), want both OK", spfItem, fcrItem)
	}
}

func assertEgressCheckFail(t *testing.T, r fakeResolver) {
	t.Helper()
	repFail := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		EgressIPs: []directory.EgressIP{
			{IP: "198.51.100.10", HeloName: "mta1.acme.test", Enabled: true},
			{IP: "198.51.100.11", HeloName: "mta2.acme.test", Enabled: true},
		},
	})
	spfFail, hasSPFFail := reportItem(repFail, "Egress SPF")
	fcrFail, hasFCRFail := reportItem(repFail, "Egress FCrDNS (198.51.100.11)")
	if !hasSPFFail || spfFail.OK || !strings.Contains(spfFail.Detail, "198.51.100.11") {
		t.Fatalf("egress SPF missing check = %+v, want failure naming 198.51.100.11", spfFail)
	}
	if !hasFCRFail || fcrFail.OK || !strings.Contains(fcrFail.Detail, "PTR") {
		t.Fatalf("egress FCrDNS mismatch check = %+v, want PTR failure", fcrFail)
	}
}

func TestCheckDomainDNSWithACMEChallengeCNAME(t *testing.T) {
	r := acmeResolver()
	r.cname = map[string]string{"_acme-challenge.acme.test": "sub.auth.acmedns.example."}
	okRep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		ACMEChallengeTarget: "sub.auth.acmedns.example",
	})
	item, found := reportItem(okRep, "ACME DNS-01 CNAME")
	if !found || !item.OK {
		t.Fatalf("ACME DNS-01 CNAME check = %+v (found=%v), want OK", item, found)
	}

	missRep := checkDomainDNSWithOptions(context.Background(), acmeResolver(), "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		ACMEChallengeTarget: "sub.auth.acmedns.example",
	})
	missItem, missFound := reportItem(missRep, "ACME DNS-01 CNAME")
	if !missFound || missItem.OK {
		t.Fatalf("missing ACME DNS-01 CNAME check = %+v, want failure", missItem)
	}
}

func TestCheckDomainDNSWithPendingAndRetiringDKIM(t *testing.T) {
	r := acmeResolver()
	r.txt["hermex-202612._domainkey.acme.test"] = []string{"v=DKIM1; k=ed25519; p=NEXTKEY"}
	rep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		ExtraDKIMKeys: []directory.DKIMKeyInfo{
			{Selector: "hermex-202612", Status: directory.DKIMStatusPendingDNS, PublicTXT: "v=DKIM1; k=ed25519; p=NEXTKEY"},
			{Selector: "hermex-202609", Status: directory.DKIMStatusRetiring, PublicTXT: "v=DKIM1; k=rsa; p=OLDKEY"},
		},
	})
	pendItem, pendOK := reportItem(rep, "DKIM (Pending: hermex-202612)")
	if !pendOK || !pendItem.OK {
		t.Fatalf("pending DKIM check = %+v (found=%v), want OK", pendItem, pendOK)
	}
	retItem, retFound := reportItem(rep, "DKIM (Retiring: hermex-202609)")
	if !retFound || retItem.OK {
		t.Fatalf("retiring missing DKIM check = %+v (found=%v), want missing", retItem, retFound)
	}
}

func TestCheckDomainDNSIncludesSecondActiveDKIM(t *testing.T) {
	r := acmeResolver()
	r.txt["rsa1._domainkey.acme.test"] = []string{"v=DKIM1; k=rsa; p=R1"}
	r.txt["ed1._domainkey.acme.test"] = []string{"v=DKIM1; k=ed25519; p=E1"}
	rep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", "rsa1", DomainCheckOptions{
		ExtraDKIMKeys: []directory.DKIMKeyInfo{
			{Selector: "rsa1", Status: directory.DKIMStatusActive, KeyType: "rsa", PublicTXT: "v=DKIM1; k=rsa; p=R1"},
			{Selector: "ed1", Status: directory.DKIMStatusActive, KeyType: "ed25519", PublicTXT: "v=DKIM1; k=ed25519; p=E1"},
		},
	})
	primary, pOK := reportItem(rep, "DKIM")
	secondary, sOK := reportItem(rep, "DKIM (ed1)")
	if !pOK || !primary.OK || !sOK || !secondary.OK {
		t.Fatalf("expected both active DKIM checks OK, primary=%+v(%v) secondary=%+v(%v)", primary, pOK, secondary, sOK)
	}
}

func TestCheckDomainDNSWithWildcardMX(t *testing.T) {
	r := acmeResolver()
	r.mx["_hermex-wildcard-probe.acme.test"] = []*net.MX{{Host: "mail.acme.test.", Pref: 10}}
	okRep := checkDomainDNSWithOptions(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		WildcardSubdomainMX: true,
	})
	item, found := reportItem(okRep, "Wildcard MX")
	if !found || !item.OK {
		t.Fatalf("wildcard MX check = %+v (found=%v), want OK", item, found)
	}
	missRep := checkDomainDNSWithOptions(context.Background(), acmeResolver(), "acme.test", "mail.acme.test", dkimSelector, DomainCheckOptions{
		WildcardSubdomainMX: true,
	})
	missItem, missFound := reportItem(missRep, "Wildcard MX")
	if !missFound || missItem.OK {
		t.Fatalf("missing wildcard MX check = %+v, want failure", missItem)
	}
}

func TestCheckDomainDNSSPFLookupLimitPermError(t *testing.T) {
	r := acmeResolver()
	parts := make([]string, 0, 13)
	parts = append(parts, "v=spf1")
	for i := range 11 {
		name := "s" + string(rune('a'+i)) + ".inc.test"
		parts = append(parts, "include:"+name)
		r.txt[name] = []string{"v=spf1 ip4:198.51.100.1 -all"}
	}
	parts = append(parts, "-all")
	r.txt["acme.test"] = []string{strings.Join(parts, " ")}
	rep := checkDomainDNS(context.Background(), r, "acme.test", "mail.acme.test", dkimSelector, false, false)
	item, found := reportItem(rep, "SPF")
	if !found || item.OK {
		t.Fatalf("SPF >10 lookup check = %+v (found=%v), want PermError failure", item, found)
	}
	if !strings.Contains(item.Detail, "11/10 lookups") {
		t.Fatalf("SPF detail %q missing lookup count", item.Detail)
	}
}
