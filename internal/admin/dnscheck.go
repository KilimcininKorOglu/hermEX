package admin

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hermex/internal/dane"
	"hermex/internal/directory"
	"hermex/internal/dkimrotate"
	"hermex/internal/dmarctools"
	"hermex/internal/tlsech"
)

// HTTPSLookup optionally resolves RFC 9460 HTTPS (type 65) DNS records.
type HTTPSLookup interface {
	LookupHTTPS(ctx context.Context, name string) ([]string, error)
}

// TLSALookup optionally resolves TLSA records with DNSSEC Authenticated Data state.
type TLSALookup interface {
	LookupTLSA(ctx context.Context, name string) (records []string, dnssecAD bool, err error)
}

// CNAMELookup optionally resolves CNAME targets for delegated checks (e.g. ACME DNS-01).
type CNAMELookup interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// DomainCheckOptions selects optional DNS health checks for a domain.
type DomainCheckOptions struct {
	MTASTSEnabled       bool
	WKDEnabled          bool
	HKPEnabled          bool
	DANEEnabled         bool
	LDAPSRVEnabled      bool
	ExpectedTLSA        string
	EgressIPs           []directory.EgressIP
	DNSBLStatuses       map[string]directory.DNSBLIPStatus
	ACMEChallengeTarget string
	ExtraDKIMKeys       []directory.DKIMKeyInfo
	WildcardSubdomainMX bool
	HTTPSRecordEnabled  bool
	ExpectedHTTPS       string
}

// DNSResolver is the lookup surface the DNS health check needs; *net.Resolver
// satisfies it, and tests inject a scripted resolver. Each method takes a context
// so the check can be bounded by a timeout.
type DNSResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

type dnsResolver = DNSResolver

// DNSCheckItem is one resolved record class: whether it was found and a short
// human detail (the resolved value, or why it is missing). Failed marks a lookup
// the resolver could not answer (a timeout or a server failure), which says
// nothing about whether the record exists and so is never reported as missing.
type DNSCheckItem struct {
	Label  string `json:"label"`
	OK     bool   `json:"ok"`
	Failed bool   `json:"failed,omitempty"`
	Detail string `json:"detail"`
}

type dnsCheckItem = DNSCheckItem

// DNSReport is the result of a domain's DNS health check.
type DNSReport struct {
	Domain string         `json:"domain"`
	Items  []DNSCheckItem `json:"items"`
}

type dnsReport = DNSReport

// CheckDomainDNS resolves the mail-relevant DNS records for a domain and reports
// what was found. It is a read-only diagnostic over the supplied resolver, it
// reports the live records rather than comparing against an expected target, so
// every result reflects real DNS state. selector is the domain's stored DKIM selector,
// so the check queries the name the domain's own key publishes under. stsEnabled
// instructs the check to query MTA-STS and TLS-RPT records when MTA-STS is active.
func CheckDomainDNS(ctx context.Context, r DNSResolver, domain, hostname, selector string, stsEnabled, wkdEnabled bool) DNSReport {
	return checkDomainDNS(ctx, r, domain, hostname, selector, stsEnabled, wkdEnabled)
}

// CheckDomainDNSWithOptions resolves mail-relevant DNS records including optional
// MTA-STS, WKD, and DANE TLSA + DNSSEC AD bit checks.
func CheckDomainDNSWithOptions(ctx context.Context, r DNSResolver, domain, hostname, selector string, opts DomainCheckOptions) DNSReport {
	return checkDomainDNSWithOptions(ctx, r, domain, hostname, selector, opts)
}

func checkDomainDNS(ctx context.Context, r dnsResolver, domain, hostname, selector string, stsEnabled, wkdEnabled bool) dnsReport {
	return checkDomainDNSWithOptions(ctx, r, domain, hostname, selector, DomainCheckOptions{
		MTASTSEnabled: stsEnabled,
		WKDEnabled:    wkdEnabled,
	})
}

func checkDomainDNSWithOptions(ctx context.Context, r dnsResolver, domain, hostname, selector string, opts DomainCheckOptions) dnsReport {
	c := &dnsChecker{ctx: ctx, r: r, domain: domain, selector: selector, rep: dnsReport{Domain: domain}}
	c.checkReachability(hostname)
	c.checkMX()
	c.checkAuth()
	c.checkExtraDKIM(opts.ExtraDKIMKeys)
	c.checkMTASTS(opts.MTASTSEnabled)
	c.checkWKD(opts.WKDEnabled)
	c.checkHKP(opts.HKPEnabled)
	c.checkLDAPSRV(opts.LDAPSRVEnabled)
	c.checkDANE(hostname, opts.ExpectedTLSA, opts.DANEEnabled)
	c.checkHTTPSRecord(hostname, opts.ExpectedHTTPS, opts.HTTPSRecordEnabled)
	c.checkEgress(opts.EgressIPs, opts.DNSBLStatuses)
	c.checkACMEDNS01(opts.ACMEChallengeTarget)
	c.checkWildcardMX(opts.WildcardSubdomainMX)
	c.checkAutodiscovery()
	c.checkServices()
	return c.rep
}

// dnsChecker accumulates a domain's health report one record class at a time.
type dnsChecker struct {
	ctx      context.Context
	r        dnsResolver
	domain   string
	selector string
	rep      dnsReport
}

// add records one result.
func (c *dnsChecker) add(label string, ok bool, detail string) {
	c.rep.Items = append(c.rep.Items, dnsCheckItem{Label: label, OK: ok, Detail: detail})
}

// failed records a lookup of name the resolver could not answer.
func (c *dnsChecker) failed(label, name string, err error) {
	detail := "could not look up " + name
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.Err != "" {
		detail += ": " + dnsErr.Err
	}
	c.rep.Items = append(c.rep.Items, dnsCheckItem{Label: label, Failed: true, Detail: detail})
}

// lookupFailed reports whether err is a failure to answer rather than an answer
// that the name or record does not exist. Only the latter proves a record missing.
func lookupFailed(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return !errors.As(err, &dnsErr) || !dnsErr.IsNotFound
}

// host reports the addresses a name resolves to, or that it does not resolve.
func (c *dnsChecker) host(label, name string) {
	hosts, err := c.r.LookupHost(c.ctx, name)
	if lookupFailed(err) {
		c.failed(label, name, err)
		return
	}
	if len(hosts) == 0 {
		c.add(label, false, name+" does not resolve")
		return
	}
	c.add(label, true, name+" → "+strings.Join(hosts, ", "))
}

// txt reports the first TXT record at name carrying the given prefix.
func (c *dnsChecker) txt(label, name, prefix, missing string) {
	recs, err := c.r.LookupTXT(c.ctx, name)
	if v := findTXT(recs, prefix); v != "" {
		c.add(label, true, v)
		return
	}
	if lookupFailed(err) {
		c.failed(label, name, err)
		return
	}
	c.add(label, false, missing)
}

// srv reports the first SRV target for a service under the domain.
func (c *dnsChecker) srv(label, service, detailPrefix, missing string) {
	_, srv, err := c.r.LookupSRV(c.ctx, service, "tcp", c.domain)
	if lookupFailed(err) {
		c.failed(label, "_"+service+"._tcp."+c.domain, err)
		return
	}
	if len(srv) == 0 {
		c.add(label, false, missing)
		return
	}
	c.add(label, true, detailPrefix+srvTarget(srv[0]))
}

// checkReachability verifies the server's mail host resolves publicly, or none of
// the per-domain records lead anywhere: every prescribed MX/CNAME/SRV target points
// at this host. hostname is the server's mail FQDN.
func (c *dnsChecker) checkReachability(hostname string) {
	if hostname == "" {
		return
	}
	c.host("Reachability", hostname)
}

// checkMX reports the domain's mail exchangers.
func (c *dnsChecker) checkMX() {
	mx, err := c.r.LookupMX(c.ctx, c.domain)
	if lookupFailed(err) {
		c.failed("MX", c.domain, err)
		return
	}
	if len(mx) == 0 {
		c.add("MX", false, "no MX record")
		return
	}
	hosts := make([]string, len(mx))
	for i, m := range mx {
		hosts[i] = strings.TrimSuffix(m.Host, ".")
	}
	c.add("MX", true, strings.Join(hosts, ", "))
}

// checkAuth reports the SPF/DKIM/DMARC triad. The DKIM signing key is published as
// a TXT record at the domain's own selector, which PrescribeDomainDNS instructs the
// owner to create, so the health check verifies the same record it prescribes.
func (c *dnsChecker) checkAuth() {
	c.checkSPFWithLookups()
	selector := c.selector
	if selector == "" {
		selector = dkimSelector
	}
	dkimName := selector + "._domainkey." + c.domain
	c.txt("DKIM", dkimName, "v=DKIM1", "no v=DKIM1 TXT record at "+dkimName)
	c.txt("DMARC", "_dmarc."+c.domain, "v=DMARC1", "no _dmarc TXT record")
	c.txt("BIMI", "default._bimi."+c.domain, "v=BIMI1", "no default._bimi TXT record")
}

func (c *dnsChecker) checkSPFWithLookups() {
	recs, err := c.r.LookupTXT(c.ctx, c.domain)
	spfRec := findTXT(recs, "v=spf1")
	if spfRec == "" {
		if lookupFailed(err) {
			c.failed("SPF", c.domain, err)
			return
		}
		c.add("SPF", false, "no v=spf1 TXT record")
		return
	}
	analysis := dmarctools.AnalyzeSPF(c.ctx, c.r, c.domain, "")
	detail := spfRec
	if analysis.LookupCount > 0 || analysis.PermError {
		detail = spfRec + " (" + strconv.Itoa(analysis.LookupCount) + "/10 lookups)"
	}
	if analysis.PermError {
		c.add("SPF", false, detail+": "+strings.Join(analysis.Errors, "; "))
		return
	}
	c.add("SPF", true, detail)
}

// checkMTASTS reports the domain's MTA-STS host, policy presence TXT and TLS-RPT records
// when MTA-STS publishing is enabled on the server.
func (c *dnsChecker) checkMTASTS(enabled bool) {
	if !enabled {
		return
	}
	c.host("MTA-STS host", "mta-sts."+c.domain)
	c.txt("MTA-STS", "_mta-sts."+c.domain, "v=STSv1", "no _mta-sts TXT record")
	c.txt("TLS reporting", "_smtp._tls."+c.domain, "v=TLSRPTv1", "no _smtp._tls TXT record")
}

func (c *dnsChecker) checkWKD(enabled bool) {
	if !enabled {
		return
	}
	c.host("OpenPGP WKD host", "openpgpkey."+c.domain)
}

func (c *dnsChecker) checkHKP(enabled bool) {
	if !enabled {
		return
	}
	c.srv("OpenPGP HKP SRV", "hkp", "_hkp._tcp → ", "no _hkp._tcp SRV record")
}

func (c *dnsChecker) checkLDAPSRV(enabled bool) {
	if !enabled {
		return
	}
	c.srv("LDAP SRV", "ldap", "_ldap._tcp → ", "no _ldap._tcp SRV record")
	c.srv("LDAPS SRV", "ldaps", "_ldaps._tcp → ", "no _ldaps._tcp SRV record")
}

func (c *dnsChecker) checkDANE(hostname, expectedTLSA string, enabled bool) {
	if !enabled {
		return
	}
	targetHost := strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if targetHost == "" {
		targetHost = c.domain
	}
	qname := "_25._tcp." + targetHost
	records, ad, err := c.lookupTLSA(qname)
	c.evalDANE(qname, expectedTLSA, records, ad, err)
}

func (c *dnsChecker) lookupTLSA(qname string) ([]string, bool, error) {
	if tl, ok := c.r.(TLSALookup); ok {
		return tl.LookupTLSA(c.ctx, qname)
	}
	if c.r == net.DefaultResolver {
		return dane.LookupTLSAStatus(c.ctx, "", qname)
	}
	return nil, false, nil
}

func (c *dnsChecker) evalDANE(qname, expectedTLSA string, records []string, ad bool, err error) {
	if err != nil {
		c.failed("DANE TLSA", qname, err)
		return
	}
	if len(records) == 0 {
		c.add("DANE TLSA", false, "no TLSA record at "+qname)
		return
	}
	if !ad {
		c.rep.Items = append(c.rep.Items, dnsCheckItem{
			Label:  "DANE TLSA",
			Failed: true,
			Detail: "DNSSEC AD bit missing (DANE requires DNSSEC): " + strings.Join(records, ", "),
		})
		return
	}
	expected := strings.ToLower(strings.TrimSpace(expectedTLSA))
	if expected == "" {
		c.add("DANE TLSA", true, "DNSSEC AD verified: "+strings.Join(records, ", "))
		return
	}
	if containsMatchingTLSA(records, expected) {
		c.add("DANE TLSA", true, "DNSSEC AD verified; matches active cert: "+expected)
		return
	}
	c.add("DANE TLSA", false, "TLSA mismatch (expected "+expected+", found "+strings.Join(records, ", ")+")")
}

func containsMatchingTLSA(records []string, expected string) bool {
	for idx := range records {
		if strings.EqualFold(strings.TrimSpace(records[idx]), expected) {
			return true
		}
	}
	return false
}

func (c *dnsChecker) checkEgress(ips []directory.EgressIP, dnsblMap map[string]directory.DNSBLIPStatus) {
	if len(ips) == 0 {
		return
	}
	c.checkEgressSPF(ips)
	for i := range ips {
		ip := ips[i]
		if !ip.Enabled {
			continue
		}
		res := CheckEgressIPFCrDNS(c.ctx, c.r, ip.IP, ip.HeloName, ip.PTRHost)
		c.rep.Items = append(c.rep.Items, dnsCheckItem{
			Label:  "Egress FCrDNS (" + res.IP + ")",
			OK:     res.OK,
			Failed: res.Failed,
			Detail: res.Detail,
		})
		c.checkEgressDNSBL(res.IP, dnsblMap)
	}
}

func (c *dnsChecker) checkEgressDNSBL(ip string, dnsblMap map[string]directory.DNSBLIPStatus) {
	if len(dnsblMap) == 0 {
		return
	}
	st, ok := dnsblMap[ip]
	if !ok {
		return
	}
	if st.Status == directory.DNSBLIPStatusListed {
		c.add("Egress DNSBL ("+ip+")", false, "listed on "+joinDNSBLZoneNames(st.ListedZones))
		return
	}
	if st.Status == directory.DNSBLIPStatusClean {
		c.add("Egress DNSBL ("+ip+")", true, "clean across monitored DNSBL zones")
	}
}

func (c *dnsChecker) checkEgressSPF(ips []directory.EgressIP) {
	recs, err := c.r.LookupTXT(c.ctx, c.domain)
	spf := findTXT(recs, "v=spf1")
	if spf == "" {
		if lookupFailed(err) {
			c.failed("Egress SPF", c.domain, err)
			return
		}
		c.add("Egress SPF", false, "no v=spf1 TXT record authorizing egress IPs")
		return
	}
	missing := missingEgressSPFMechanisms(spf, ips)
	if len(missing) == 0 {
		c.add("Egress SPF", true, "all active egress IPs authorized in SPF")
		return
	}
	c.add("Egress SPF", false, "SPF missing egress IP(s): "+strings.Join(missing, ", "))
}

func missingEgressSPFMechanisms(spf string, ips []directory.EgressIP) []string {
	tokens := strings.Fields(strings.ToLower(spf))
	var missing []string
	for i := range ips {
		if !ips[i].Enabled {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ips[i].IP))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !spfTokensAuthorizeAddr(tokens, addr) {
			missing = append(missing, spfIPMechanism(addr.String()))
		}
	}
	return missing
}

func spfTokensAuthorizeAddr(tokens []string, addr netip.Addr) bool {
	for i := range tokens {
		tok := strings.TrimPrefix(tokens[i], "+")
		if raw, ok := strings.CutPrefix(tok, "ip4:"); ok && matchSPFIPToken(raw, addr) {
			return true
		}
		if raw, ok := strings.CutPrefix(tok, "ip6:"); ok && matchSPFIPToken(raw, addr) {
			return true
		}
	}
	return false
}

func matchSPFIPToken(raw string, target netip.Addr) bool {
	if strings.Contains(raw, "/") {
		pfx, err := netip.ParsePrefix(raw)
		return err == nil && pfx.Contains(target)
	}
	a, err := netip.ParseAddr(raw)
	return err == nil && a.Unmap() == target
}

// checkAutodiscovery reports the Outlook/Thunderbird client-discovery records.
func (c *dnsChecker) checkAutodiscovery() {
	c.host("Autodiscover", "autodiscover."+c.domain)
	c.srv("Autodiscover SRV", "autodiscover", "", "no _autodiscover._tcp SRV record")
	c.host("Autoconfig", "autoconfig."+c.domain)
}

// checkServices reports the client-autoconfiguration service records: RFC 6186
// (IMAP/POP3/submission) and RFC 6764 (CalDAV/CardDAV) let clients discover the
// server by SRV lookup, and the DAV TXT advertises its well-known path.
// PrescribeDomainDNS publishes these, so the check verifies the same records it
// prescribes; they are optional conveniences, so a missing one is reported, not
// treated as a failure.
func (c *dnsChecker) checkServices() {
	c.srvPair("CalDAV SRV", "caldavs", "caldav")
	c.srvPair("CardDAV SRV", "carddavs", "carddav")
	c.srvPair("IMAP SRV", "imaps", "imap")
	c.srvPair("POP3 SRV", "pop3s", "pop3")
	c.srv("Submission SRV", "submission", "_submission._tcp → ", "no _submission._tcp SRV record")
	c.srv("ManageSieve SRV", "sieve", "_sieve._tcp → ", "no _sieve._tcp SRV record")
	c.srv("JMAP SRV", "jmap", "_jmap._tcp → ", "no _jmap._tcp SRV record")
	c.checkDAVText()
}

// srvPair reports a protocol's implicit-TLS and plaintext SRV records together.
// A found record answers the check even when the other lookup failed; with none
// found, a failed lookup leaves the check unanswered rather than missing.
func (c *dnsChecker) srvPair(label, secure, plain string) {
	var found []string
	var lost lostLookup
	for _, service := range [...]string{secure, plain} {
		_, srv, err := c.r.LookupSRV(c.ctx, service, "tcp", c.domain)
		if len(srv) > 0 && err == nil {
			found = append(found, "_"+service+"._tcp → "+srvTarget(srv[0]))
		}
		lost.note("_"+service+"._tcp."+c.domain, err)
	}
	c.addFound(label, found, lost, "no _"+secure+"/_"+plain+"._tcp SRV record")
}

// checkDAVText reports the TXT records advertising the DAV well-known path.
func (c *dnsChecker) checkDAVText() {
	var found []string
	var lost lostLookup
	for _, host := range []string{"_caldavs._tcp." + c.domain, "_carddavs._tcp." + c.domain} {
		recs, err := c.r.LookupTXT(c.ctx, host)
		if p := findTXT(recs, "path="); p != "" {
			found = append(found, host+" → "+p)
		}
		lost.note(host, err)
	}
	c.addFound("DAV TXT", found, lost, `no _caldavs/_carddavs._tcp TXT "path=/dav" record`)
}

// lostLookup keeps the first lookup of a multi-name check the resolver could not
// answer.
type lostLookup struct {
	name string
	err  error
}

// note keeps name and err when err is the first failure to answer.
func (l *lostLookup) note(name string, err error) {
	if l.err == nil && lookupFailed(err) {
		l.name, l.err = name, err
	}
}

// addFound records a multi-name check: the records found, else the failed lookup,
// else missing.
func (c *dnsChecker) addFound(label string, found []string, lost lostLookup, missing string) {
	switch {
	case len(found) > 0:
		c.add(label, true, strings.Join(found, ", "))
	case lost.err != nil:
		c.failed(label, lost.name, lost.err)
	default:
		c.add(label, false, missing)
	}
}

// srvTarget renders an SRV record as "host:port".
func srvTarget(s *net.SRV) string {
	return strings.TrimSuffix(s.Target, ".") + ":" + strconv.Itoa(int(s.Port))
}

// findTXT returns the first TXT record beginning with prefix (case-insensitively),
// or "" when none matches.
func findTXT(records []string, prefix string) string {
	for _, t := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), strings.ToLower(prefix)) {
			return t
		}
	}
	return ""
}

// resolveDomainName maps the route's domain id to its name, writing the matching
// error response and returning ok=false when the id is bad or unknown.
func (s *Server) resolveDomainDetail(w http.ResponseWriter, r *http.Request) (directory.DomainDetail, bool) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return directory.DomainDetail{}, false
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.DomainDetail{}, false
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return directory.DomainDetail{}, false
	}
	return dd, true
}

// handleGetDomainDNS runs the DNS health check for a domain and returns the report
// as JSON (system administrators only).
func (s *Server) handleGetDomainDNS(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.resolveDomainDetail(w, r)
	if !ok {
		return
	}
	selector, err := s.dkimSelectorOf(dd.Name)
	if err != nil {
		s.fail(w, "could not read the DKIM key", err, http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	opts := s.buildDomainCheckOpts(dd)
	writeJSON(w, checkDomainDNSWithOptions(ctx, s.resolver, dd.Name, s.paths.ServerHostname(), selector, opts))
}

// handleUIDomainDNS runs the DNS health check and returns the report partial for
// htmx to swap into the domain detail page.
func (s *Server) handleUIDomainDNS(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	dd, ok := s.resolveDomainDetail(w, r)
	if !ok {
		return
	}
	selector, err := s.dkimSelectorOf(dd.Name)
	if err != nil {
		s.render(w, r, "notice", s.failNotice("dnsReport.dkimUnread", err))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	opts := s.buildDomainCheckOpts(dd)
	s.render(w, r, "dns-report", checkDomainDNSWithOptions(ctx, s.resolver, dd.Name, s.paths.ServerHostname(), selector, opts))
}

func (c *dnsChecker) checkHTTPSRecord(hostname, expected string, enabled bool) {
	if !enabled {
		return
	}
	targetHost := strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if targetHost == "" {
		targetHost = c.domain
	}
	records, err := c.lookupHTTPS(targetHost)
	if err != nil {
		c.failed("HTTPS / ECH", targetHost, err)
		return
	}
	if len(records) == 0 {
		c.add("HTTPS / ECH", false, "no HTTPS (type 65) record at "+targetHost)
		return
	}
	wantALPN, wantECH, _ := tlsech.ParseHTTPSRecord(expected)
	for i := range records {
		gotALPN, gotECH, ok := tlsech.ParseHTTPSRecord(records[i])
		if !ok {
			continue
		}
		if matchesHTTPSExpectation(gotALPN, gotECH, wantALPN, wantECH) {
			c.add("HTTPS / ECH", true, "verified: "+records[i])
			return
		}
	}
	c.add("HTTPS / ECH", false, "HTTPS record mismatch (found "+strings.Join(records, "; ")+")")
}

func (c *dnsChecker) lookupHTTPS(qname string) ([]string, error) {
	if hl, ok := c.r.(HTTPSLookup); ok {
		return hl.LookupHTTPS(c.ctx, qname)
	}
	if c.r == net.DefaultResolver {
		return tlsech.LookupHTTPSStatus(c.ctx, "", qname)
	}
	return nil, nil
}

func matchesHTTPSExpectation(gotALPN []string, gotECH string, wantALPN []string, wantECH string) bool {
	if wantECH != "" && gotECH != wantECH {
		return false
	}
	for i := range wantALPN {
		if !slicesContainsFold(gotALPN, wantALPN[i]) {
			return false
		}
	}
	return true
}

func slicesContainsFold(vals []string, want string) bool {
	for i := range vals {
		if strings.EqualFold(strings.TrimSpace(vals[i]), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func (s *Server) buildDomainCheckOpts(dd directory.DomainDetail) DomainCheckOptions {
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	return DomainCheckOptions{
		MTASTSEnabled:       s.mtaSTSEnabled(),
		WKDEnabled:          dd.WKDEnabled,
		HKPEnabled:          dd.HKPEnabled,
		DANEEnabled:         dd.DANEEnabled,
		LDAPSRVEnabled:      dd.LDAPSRVEnabled,
		ExpectedTLSA:        ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(dd.Name),
		DNSBLStatuses:       s.dnsblStatusMap(),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(dd.Name),
		ExtraDKIMKeys:       s.extraDKIMKeys(dd.Name),
		WildcardSubdomainMX: s.wildcardSubdomainMXEnabled(dd.Name),
		HTTPSRecordEnabled:  hasHTTPS,
		ExpectedHTTPS:       httpsRec,
	}
}

func (s *Server) extraDKIMKeys(domain string) []directory.DKIMKeyInfo {
	if s.dir == nil {
		return nil
	}
	keys, err := s.dir.ListDKIMKeys(domain)
	if err != nil {
		return nil
	}
	return keys
}

func (c *dnsChecker) checkExtraDKIM(keys []directory.DKIMKeyInfo) {
	for i := range keys {
		k := keys[i]
		if strings.EqualFold(k.Selector, c.selector) {
			continue
		}
		switch k.Status {
		case directory.DKIMStatusActive:
			qname := k.Selector + "._domainkey." + c.domain
			c.txt("DKIM ("+k.Selector+")", qname, "v=DKIM1", "no v=DKIM1 TXT record at "+qname)
		case directory.DKIMStatusPendingDNS:
			c.checkPendingDKIM(k)
		case directory.DKIMStatusRetiring:
			qname := k.Selector + "._domainkey." + c.domain
			c.txt("DKIM (Retiring: "+k.Selector+")", qname, "v=DKIM1", "retiring selector TXT removed from "+qname)
		}
	}
}

func (c *dnsChecker) checkPendingDKIM(k directory.DKIMKeyInfo) {
	label := "DKIM (Pending: " + k.Selector + ")"
	qname := k.Selector + "._domainkey." + c.domain
	recs, err := c.r.LookupTXT(c.ctx, qname)
	if lookupFailed(err) {
		c.failed(label, qname, err)
		return
	}
	if err == nil && dkimrotate.VerifyPublishedDKIMTXT(recs, k.PublicTXT) {
		c.add(label, true, qname+" matches staged public key")
		return
	}
	c.add(label, false, "staged public key not yet visible at "+qname)
}

func (s *Server) mtaSTSEnabled() bool {
	if s.dir == nil {
		return false
	}
	st, found, err := s.dir.GetMTASTSSettings()
	if err != nil || !found {
		return false
	}
	return st.Enabled
}

func (s *Server) acmeChallengeTargetForDomain(domain string) string {
	if s.dir == nil {
		return ""
	}
	p, ok, err := s.dir.ResolveACMEDNSProviderForName(domain)
	if err != nil || !ok {
		return ""
	}
	return ACMEChallengeTargetFromProvider(p)
}

// ACMEChallengeTargetFromProvider returns the CNAME delegation target for an ACME DNS-01 provider, if configured.
func ACMEChallengeTargetFromProvider(p directory.ACMEDNSProvider) string {
	if target := strings.TrimSuffix(strings.TrimSpace(p.OverrideDomain), "."); target != "" {
		return target
	}
	if p.Provider == directory.ACMEDNSProviderAcmeDNS {
		return strings.TrimSuffix(strings.TrimSpace(p.Config["fulldomain"]), ".")
	}
	return ""
}

func (c *dnsChecker) checkACMEDNS01(target string) {
	want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if want == "" {
		return
	}
	qName := "_acme-challenge." + c.domain
	cnameLookup, ok := c.r.(CNAMELookup)
	if !ok {
		c.add("ACME DNS-01 CNAME", false, "resolver does not expose CNAME lookup for "+qName)
		return
	}
	got, err := cnameLookup.LookupCNAME(c.ctx, qName)
	if lookupFailed(err) {
		c.failed("ACME DNS-01 CNAME", qName, err)
		return
	}
	cleanGot := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(got), "."))
	if err != nil || cleanGot == "" || cleanGot == strings.ToLower(qName) {
		c.add("ACME DNS-01 CNAME", false, "missing CNAME at "+qName+" (expected "+want+")")
		return
	}
	c.add("ACME DNS-01 CNAME", cleanGot == want, cleanGot+" (expected "+want+")")
}

func (c *dnsChecker) checkWildcardMX(enabled bool) {
	if !enabled {
		return
	}
	probe := "_hermex-wildcard-probe." + c.domain
	mx, err := c.r.LookupMX(c.ctx, probe)
	if lookupFailed(err) {
		c.failed("Wildcard MX", "*."+c.domain, err)
		return
	}
	if len(mx) == 0 {
		c.add("Wildcard MX", false, "no wildcard MX record for *."+c.domain)
		return
	}
	hosts := make([]string, len(mx))
	for i, m := range mx {
		hosts[i] = strings.TrimSuffix(m.Host, ".")
	}
	c.add("Wildcard MX", true, strings.Join(hosts, ", "))
}

func (s *Server) wildcardSubdomainMXEnabled(domain string) bool {
	if s.dir == nil {
		return false
	}
	ok, err := s.dir.HasWildcardRoutingForDomain(domain)
	return err == nil && ok
}
