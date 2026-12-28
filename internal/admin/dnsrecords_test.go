package admin

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/tlsrpt"
)

// byLabel indexes a prescription by record class for assertion.
func byLabel(recs []PrescribedRecord) map[string]PrescribedRecord {
	m := make(map[string]PrescribedRecord, len(recs))
	for _, r := range recs {
		m[r.Label] = r
	}
	return m
}

// TestPrescribeDomainDNS proves the prescription a domain owner is shown: each
// record targets the right host with a value that actually makes mail route and
// authenticate against this server. The values are load-bearing, a wrong MX
// target or a CNAME pointing elsewhere silently breaks delivery or autodiscovery,
// so the test pins the host the records point at, not merely that a row exists.
func TestPrescribeDomainDNS(t *testing.T) {
	const host = "mail.hermex.test"
	recs := PrescribeDomainDNS("tenant.com", host, "hermex._domainkey.tenant.com", "v=DKIM1; k=rsa; p=ABC",
		directory.MTASTSSettings{Enabled: false}, false, false)
	by := byLabel(recs)
	// With MTA-STS publishing off, its records must be absent, their host serves no
	// policy yet, so prescribing them would point senders at a 404.
	for _, lbl := range []string{"MTA-STS host", "MTA-STS", "TLS reporting"} {
		wantNoRecord(t, by, lbl)
	}

	// MX must carry a priority and point inbound mail at the server host.
	wantRecord(t, by, "MX", "MX", "tenant.com", "10 "+host)
	// SPF authorizes the MX host; the "mx" mechanism covers the server so no
	// separate include is needed.
	wantRecordPrefix(t, by, "SPF", "TXT", "v=spf1")
	wantRecordName(t, by, "SPF", "tenant.com")
	wantSPFAuthorizesOnlyTheMX(t, by["SPF"].Value)
	// The DKIM row publishes exactly what the signer generated, name and value
	// verbatim, so the operator copies the real key, not a guess.
	wantRecordName(t, by, "DKIM", "hermex._domainkey.tenant.com")
	wantRecordValue(t, by, "DKIM", "v=DKIM1; k=rsa; p=ABC")
	// DMARC must target _dmarc.<domain> and declare an enforcing policy.
	wantRecordName(t, by, "DMARC", "_dmarc.tenant.com")
	wantRecordContains(t, by, "DMARC", "TXT", "v=DMARC1")
	wantDMARCEnforces(t, by["DMARC"].Value, "tenant.com")
	// The mail-host CNAME points IMAP/POP3/SMTP clients at the server and, in ACME
	// mode, lets it obtain a certificate for mail.<domain>.
	wantRecord(t, by, "Mail host", "CNAME", "mail.tenant.com", host)
	// Autodiscover/Autoconfig CNAMEs must point at the server host or clients can't
	// find their settings.
	wantRecordValue(t, by, "Autodiscover", host)
	wantRecordType(t, by, "Autodiscover", "CNAME")
	wantRecordValue(t, by, "Autoconfig", host)
	wantRecordType(t, by, "Autoconfig", "CNAME")
	// The SRV fallback must advertise autodiscovery on 443 at the server host, and
	// the client-autoconfiguration SRV records must advertise the secure ports there
	// too, so clients connect over TLS, not in the clear.
	for _, c := range []struct{ label, suffix string }{
		{"Autodiscover SRV", "443 " + host},
		{"IMAP SRV", "993 " + host},
		{"POP3 SRV", "995 " + host},
		{"Submission SRV", "587 " + host},
		{"CalDAV SRV", "443 " + host},
		{"CardDAV SRV", "443 " + host},
		{"ManageSieve SRV", "4190 " + host},
		{"JMAP SRV", "443 " + host},
	} {
		wantRecordSuffix(t, by, c.label, "SRV", c.suffix)
	}
	// RFC 6764 section 6: each service's SRV name carries its own path TXT, so
	// CalDAV and CardDAV are two records, both of which an owner must publish.
	wantRecord(t, by, "DAV TXT", "TXT", "_caldavs._tcp.tenant.com", "path=/dav")
	wantRecord(t, by, "CardDAV TXT", "TXT", "_carddavs._tcp.tenant.com", "path=/dav")
}

// TestNoMailHostCNAMEWhenTheServerIsMailOfTheDomain covers a server named
// mail.<domain> serving that same domain: mail.<domain> already holds the
// server's address records, and RFC 1034 section 3.6.2 forbids a CNAME beside
// them, so the prescription must not tell the owner to publish one (in any case).
func TestNoMailHostCNAMEWhenTheServerIsMailOfTheDomain(t *testing.T) {
	for _, host := range []string{"mail.tenant.com", "MAIL.Tenant.com", "mail.tenant.com."} {
		recs := PrescribeDomainDNS("tenant.com", host, "", "", directory.MTASTSSettings{}, false, false)
		wantNoRecord(t, byLabel(recs), "Mail host")
	}
}

// wantSPFAuthorizesOnlyTheMX checks an SPF record (RFC 7208) passes the domain's
// MX hosts and ends in a fail or softfail "all": "+all" or "?all" would let any
// host on the internet send as the domain.
func wantSPFAuthorizesOnlyTheMX(t *testing.T, spf string) {
	t.Helper()
	terms := strings.Fields(spf)
	if !slices.Contains(terms, "mx") {
		t.Errorf("SPF %q does not authorize the MX hosts", spf)
	}
	if last := terms[len(terms)-1]; last != "~all" && last != "-all" {
		t.Errorf("SPF %q ends in %q, want ~all or -all", spf, last)
	}
}

// wantDMARCEnforces checks a DMARC record (RFC 7489) asks receivers to act on a
// failure and sends aggregate reports to the domain's postmaster, the one address
// whose reports this server stores for that domain.
func wantDMARCEnforces(t *testing.T, dmarc, domain string) {
	t.Helper()
	tags := map[string]string{}
	for tag := range strings.SplitSeq(dmarc, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(tag), "="); ok {
			tags[k] = v
		}
	}
	if p := tags["p"]; p != "quarantine" && p != "reject" {
		t.Errorf("DMARC policy p=%q, want quarantine or reject", p)
	}
	wantEq(t, tags["rua"], "mailto:postmaster@"+domain, "DMARC aggregate report address")
}

// wantNoRecord fails the test when the prescription carries a record it must not.
func wantNoRecord(t *testing.T, by map[string]PrescribedRecord, label string) {
	t.Helper()
	if _, ok := by[label]; ok {
		t.Errorf("%q present, want absent", label)
	}
}

// wantRecordType asserts a prescribed record's DNS type.
func wantRecordType(t *testing.T, by map[string]PrescribedRecord, label, typ string) {
	t.Helper()
	wantEq(t, by[label].Type, typ, label+" type")
}

// wantRecordName asserts the owner name a prescribed record is published at.
func wantRecordName(t *testing.T, by map[string]PrescribedRecord, label, name string) {
	t.Helper()
	wantEq(t, by[label].Name, name, label+" name")
}

// wantRecordValue asserts a prescribed record's exact value.
func wantRecordValue(t *testing.T, by map[string]PrescribedRecord, label, value string) {
	t.Helper()
	wantEq(t, by[label].Value, value, label+" value")
}

// wantRecord asserts a prescribed record's type, owner name and exact value.
func wantRecord(t *testing.T, by map[string]PrescribedRecord, label, typ, name, value string) {
	t.Helper()
	wantRecordType(t, by, label, typ)
	wantRecordName(t, by, label, name)
	wantRecordValue(t, by, label, value)
}

// wantRecordPrefix asserts a record's type and that its value begins with prefix.
func wantRecordPrefix(t *testing.T, by map[string]PrescribedRecord, label, typ, prefix string) {
	t.Helper()
	wantRecordType(t, by, label, typ)
	if !strings.HasPrefix(by[label].Value, prefix) {
		t.Errorf("%s value = %q, want it to begin with %q", label, by[label].Value, prefix)
	}
}

// wantRecordSuffix asserts a record's type and that its value ends with suffix.
func wantRecordSuffix(t *testing.T, by map[string]PrescribedRecord, label, typ, suffix string) {
	t.Helper()
	wantRecordType(t, by, label, typ)
	if !strings.HasSuffix(by[label].Value, suffix) {
		t.Errorf("%s value = %q, want it to end with %q", label, by[label].Value, suffix)
	}
}

// wantRecordContains asserts a record's type and that its value carries sub.
func wantRecordContains(t *testing.T, by map[string]PrescribedRecord, label, typ, sub string) {
	t.Helper()
	wantRecordType(t, by, label, typ)
	wantContains(t, by[label].Value, sub, label+" value")
}

// TestPrescribeDomainDNSWithoutDKIMKey proves the prescription stays complete
// before a DKIM key exists: the DKIM requirement is still listed (so the owner
// knows it is needed) but, with no key, the row points at the DKIM panel instead
// of a value, a placeholder must never read as a publishable record.
func TestPrescribeDomainDNSWithoutDKIMKey(t *testing.T) {
	recs := PrescribeDomainDNS("tenant.com", "mail.hermex.test", "", "", directory.MTASTSSettings{Enabled: false}, false, false)
	by := byLabel(recs)
	dkim, ok := by["DKIM"]
	if !ok {
		t.Fatal("DKIM row missing; the requirement must show even without a generated key")
	}
	if strings.HasPrefix(dkim.Value, "v=DKIM1") {
		t.Errorf("DKIM value = %q, want a generate-first note, not a record that looks real", dkim.Value)
	}
	if dkim.Name != "hermex._domainkey.tenant.com" {
		t.Errorf("DKIM name = %q, want the selector record name", dkim.Name)
	}
}

// TestPrescribeDomainDNSWithMTASTS proves that enabling publishing adds exactly the
// records an MTA-STS deployment needs: the policy host CNAME (so mta-sts.<domain>
// resolves to the server and gets a certificate), the _mta-sts presence record whose
// id is a 32-char policy fingerprint, and the TLSRPT reporting record. The id must be
// a real fingerprint, not a placeholder, or senders cannot detect a policy change.
func TestPrescribeDomainDNSWithMTASTS(t *testing.T) {
	recs := PrescribeDomainDNS("tenant.com", "mail.hermex.test", "hermex._domainkey.tenant.com", "v=DKIM1; p=ABC",
		directory.MTASTSSettings{Enabled: true, Mode: "testing", MaxAge: 86400}, true, false)
	by := byLabel(recs)

	wantRecord(t, by, "MTA-STS host", "CNAME", "mta-sts.tenant.com", "mail.hermex.test")

	wantRecordName(t, by, "MTA-STS", "_mta-sts.tenant.com")
	wantRecordPrefix(t, by, "MTA-STS", "TXT", "v=STSv1; id=")
	id := strings.TrimPrefix(by["MTA-STS"].Value, "v=STSv1; id=")
	wantEq(t, len(id), 32, "policy id length")

	wantRecord(t, by, "TLS reporting", "TXT", "_smtp._tls.tenant.com",
		"v=TLSRPTv1; rua=mailto:postmaster@tenant.com,https://mail.hermex.test/tlsrpt")
	// The record must read back as both reporting addresses under the same parser
	// this server's own reporter uses, or a sender reading it would drop one.
	pol, err := tlsrpt.Parse(by["TLS reporting"].Value)
	if err != nil {
		t.Fatalf("the prescribed record does not parse: %v", err)
	}
	wantEq(t, strings.Join(pol.RUAs, " "), "mailto:postmaster@tenant.com https://mail.hermex.test/tlsrpt", "reporting addresses")
}

// TestPrescribeDomainDNSWithMTASTSDomainToggle proves that when MTA-STS is
// enabled on the server, the domain toggle controls whether MTA-STS and TLS-RPT
// records are prescribed.
func TestPrescribeDomainDNSWithMTASTSDomainToggle(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: true, Mode: "testing", MaxAge: 86400}
	disabled := PrescribeDomainDNS("tenant.com", "mail.hermex.test", "", "", sts, false, false)
	byDisabled := byLabel(disabled)
	wantNoRecord(t, byDisabled, "MTA-STS host")
	wantNoRecord(t, byDisabled, "MTA-STS")
	wantNoRecord(t, byDisabled, "TLS reporting")
	wantNoRecord(t, byDisabled, "OpenPGP WKD host")

	enabled := PrescribeDomainDNS("tenant.com", "mail.hermex.test", "", "", sts, true, true)
	byEnabled := byLabel(enabled)
	wantRecord(t, byEnabled, "MTA-STS host", "CNAME", "mta-sts.tenant.com", "mail.hermex.test")
	wantRecordName(t, byEnabled, "MTA-STS", "_mta-sts.tenant.com")
	wantRecordName(t, byEnabled, "TLS reporting", "_smtp._tls.tenant.com")
	wantRecord(t, byEnabled, "OpenPGP WKD host", "CNAME", "openpgpkey.tenant.com", "mail.hermex.test")
}

// TestDomainDetailShowsDNSRecords proves the prescription actually reaches the
// page a system admin sees, the section and records pointing at the server host
// render in the domain detail HTML. It guards the handler wiring and the template
// block, which the pure PrescribeDomainDNS test cannot: a dropped template range
// or a renamed field would still pass the unit test but fail here.
func TestDomainDetailShowsDNSRecords(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "one.test"},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	unauthReq := newRequest(t, "GET", ts.URL+"/admin/ui/domains/1", nil)
	unauthResp, err := noRedirectClient().Do(unauthReq)
	mustNoErr(t, err, "unauth GET")
	closeBody(t, unauthResp.Body)
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated ui domain detail = %d, want 303", unauthResp.StatusCode)
	}

	page := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1", session), http.StatusOK, "domain detail")
	// fakePaths.ServerHostname() is mail.hermex.test; every prescribed target must
	// point a domain owner at that host.
	for _, want := range []string{
		"Required DNS records",     // section heading
		"10 mail.hermex.test",      // MX target with priority
		"autodiscover.one.test",    // autodiscover CNAME at this domain
		"_dmarc.one.test",          // DMARC record name
		"0 0 443 mail.hermex.test", // SRV target on 443
	} {
		if !strings.Contains(page, want) {
			t.Errorf("domain detail page missing prescribed DNS content %q", want)
		}
	}
}

func TestPrescribeDomainDNSWithDANE(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	off := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{DANEEnabled: false})
	wantNoRecord(t, byLabel(off), "DANE TLSA")

	const sampleTLSA = "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	withVal := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test.", "", "", sts, DomainDNSOptions{
		DANEEnabled: true,
		TLSAValue:   sampleTLSA,
	})
	wantRecord(t, byLabel(withVal), "DANE TLSA", "TLSA", "_25._tcp.mail.hermex.test", sampleTLSA)

	placeholder := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{
		DANEEnabled: true,
	})
	wantRecordPrefix(t, byLabel(placeholder), "DANE TLSA", "TLSA", "3 1 1 ")
}

func TestPrescribeDomainDNSWithEgressIPs(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	recs := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{
		EgressIPs: []directory.EgressIP{
			{IP: "198.51.100.10", HeloName: "mta1.tenant.com", Enabled: true},
			{IP: "2001:db8::10", HeloName: "mta1.tenant.com", PTRHost: "ptr1.tenant.com", Enabled: true},
			{IP: "198.51.100.99", HeloName: "disabled.tenant.com", Enabled: false},
		},
	})
	m := byLabel(recs)
	wantRecord(t, m, "SPF", "TXT", "tenant.com", "v=spf1 mx ip4:198.51.100.10 ip6:2001:db8::10 ~all")

	foundA := countDNSRec(recs, "Egress FCrDNS", "A", "mta1.tenant.com", "198.51.100.10")
	foundAAAA := countDNSRec(recs, "Egress FCrDNS", "AAAA", "ptr1.tenant.com", "2001:db8::10")
	foundPTR := countDNSRec(recs, "Egress PTR", "PTR", "10.100.51.198.in-addr.arpa", "mta1.tenant.com")
	if foundA != 1 || foundAAAA != 1 || foundPTR != 1 {
		t.Fatalf("egress DNS records counts (A=%d AAAA=%d PTR=%d), want (1,1,1); recs=%+v", foundA, foundAAAA, foundPTR, recs)
	}
}

func TestPrescribeDomainDNSWithACMEChallengeCNAME(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	recs := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{
		ACMEChallengeTarget: "_acme-auth.delegate.example.",
	})
	wantRecord(t, byLabel(recs), "ACME DNS-01 CNAME", "CNAME", "_acme-challenge.tenant.com", "_acme-auth.delegate.example")
}

func TestPrescribeDomainDNSWithExtraDKIMKeys(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	recs := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "hermex._domainkey.tenant.com", "v=DKIM1; k=rsa; p=ACTIVE", sts, DomainDNSOptions{
		ExtraDKIMKeys: []directory.DKIMKeyInfo{
			{Selector: "hermex", Status: directory.DKIMStatusActive, PublicTXT: "v=DKIM1; k=rsa; p=ACTIVE"},
			{Selector: "hermex-202612", Status: directory.DKIMStatusPendingDNS, PublicTXT: "v=DKIM1; k=ed25519; p=NEXT"},
			{Selector: "hermex-202609", Status: directory.DKIMStatusRetiring, PublicTXT: "v=DKIM1; k=rsa; p=OLD"},
			{Selector: "hermex-202606", Status: directory.DKIMStatusRetired, PublicTXT: "v=DKIM1; k=rsa; p=GONE"},
		},
	})
	m := byLabel(recs)
	wantRecord(t, m, "DKIM (Pending)", "TXT", "hermex-202612._domainkey.tenant.com", "v=DKIM1; k=ed25519; p=NEXT")
	wantRecord(t, m, "DKIM (Retiring)", "TXT", "hermex-202609._domainkey.tenant.com", "v=DKIM1; k=rsa; p=OLD")
	if countDNSRec(recs, "DKIM", "TXT", "hermex._domainkey.tenant.com", "v=DKIM1; k=rsa; p=ACTIVE") != 1 {
		t.Fatal("primary DKIM record should appear once")
	}
	if _, hasRetired := m["DKIM (Retired)"]; hasRetired {
		t.Fatal("retired selector must not be prescribed")
	}
}

func TestPrescribeDomainDNSWithDMARCPolicyAndSPFFlattener(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	pol := directory.DomainDMARCPolicy{
		Domain: "tenant.com", P: "reject", SP: "quarantine", Pct: 50,
		ADKIM: "s", ASPF: "r", RUAURI: "mailto:postmaster@tenant.com",
		RUFEnabled: true, RUFURI: "mailto:ruf@tenant.com", FO: "1:d",
	}
	fl := directory.DomainSPFFlattener{
		Enabled: true,
		Chunks: []directory.SPFFlattenerChunk{
			{Name: "tenant.com", Value: "v=spf1 include:_spf1.tenant.com include:_spf2.tenant.com -all"},
			{Name: "_spf1.tenant.com", Value: "v=spf1 ip4:198.51.100.1 -all"},
			{Name: "_spf2.tenant.com", Value: "v=spf1 ip4:203.0.113.1 -all"},
		},
	}
	recs := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{
		DMARCPolicy:  &pol,
		SPFFlattener: &fl,
	})
	m := byLabel(recs)
	wantRecordValue(t, m, "SPF", "v=spf1 include:_spf1.tenant.com include:_spf2.tenant.com -all")
	wantRecordContains(t, m, "DMARC", "TXT", "p=reject")
	wantRecordContains(t, m, "DMARC", "TXT", "ruf=mailto:ruf@tenant.com")
	if countDNSRec(recs, "SPF Chunk", "TXT", "_spf1.tenant.com", "v=spf1 ip4:198.51.100.1 -all") != 1 {
		t.Fatal("expected _spf1 chunk TXT record")
	}
	if countDNSRec(recs, "SPF Chunk", "TXT", "_spf2.tenant.com", "v=spf1 ip4:203.0.113.1 -all") != 1 {
		t.Fatal("expected _spf2 chunk TXT record")
	}
}

func TestPrescribeDomainDNSWithWildcardMX(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	off := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{WildcardSubdomainMX: false})
	if countDNSRec(off, "Wildcard MX", "MX", "*.tenant.com", "10 mail.hermex.test") != 0 {
		t.Fatal("wildcard MX must not be prescribed when disabled")
	}
	on := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "", "", sts, DomainDNSOptions{WildcardSubdomainMX: true})
	if countDNSRec(on, "Wildcard MX", "MX", "*.tenant.com", "10 mail.hermex.test") != 1 {
		t.Fatal("expected wildcard MX record when enabled")
	}
}

func TestPrescribeDomainDNSIncludesSecondActiveDKIM(t *testing.T) {
	sts := directory.MTASTSSettings{Enabled: false}
	recs := PrescribeDomainDNSWithOptions("tenant.com", "mail.hermex.test", "rsa1._domainkey.tenant.com", "v=DKIM1; k=rsa; p=R1", sts, DomainDNSOptions{
		ExtraDKIMKeys: []directory.DKIMKeyInfo{
			{Selector: "rsa1", Status: directory.DKIMStatusActive, KeyType: "rsa", PublicTXT: "v=DKIM1; k=rsa; p=R1"},
			{Selector: "ed1", Status: directory.DKIMStatusActive, KeyType: "ed25519", PublicTXT: "v=DKIM1; k=ed25519; p=E1"},
		},
	})
	if countDNSRec(recs, "DKIM", "TXT", "rsa1._domainkey.tenant.com", "v=DKIM1; k=rsa; p=R1") != 1 {
		t.Fatal("expected primary active RSA DKIM prescription")
	}
	if countDNSRec(recs, "DKIM", "TXT", "ed1._domainkey.tenant.com", "v=DKIM1; k=ed25519; p=E1") != 1 {
		t.Fatal("expected secondary active Ed25519 DKIM prescription")
	}
}

func countDNSRec(recs []PrescribedRecord, label, recType, name, val string) int {
	n := 0
	for i := range recs {
		r := recs[i]
		if r.Label == label && r.Type == recType && r.Name == name && r.Value == val {
			n++
		}
	}
	return n
}
