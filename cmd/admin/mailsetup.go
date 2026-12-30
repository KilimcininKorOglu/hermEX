package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/dkimsign"
)

// mailSetupDir is the part of the directory the provisioning commands below use,
// so each one is tested against a fake.
type mailSetupDir interface {
	DomainID(domain string) (int64, bool, error)
	GetDKIMKeyInfo(domain string) (directory.DKIMKeyInfo, bool, error)
	SetDKIMKey(domain, selector string, privPEM []byte, publicTXT string) error
	SetDKIMEnabled(domain string, enabled bool) error
	SetActiveDKIMKey(domain, selector string) error
	SetDomainAVScan(domain string, inbound, outbound bool) error
	GetMTASTSSettings() (directory.MTASTSSettings, bool, error)
	SetMTASTSSettings(s directory.MTASTSSettings) error
	SetTLSSettings(s directory.TLSSettings) error
	ListDomains() ([]directory.DomainInfo, error)
	ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error)
}

// setMTASTS publishes the server's MTA-STS policy in the given mode (RFC 8461
// section 5: testing, enforce or none), or stops publishing it with "off", which
// keeps the stored mode. The rules are the panel's: a max age is whole seconds
// within RFC 8461's range, empty for the default, and enforce, which makes
// senders refuse delivery when TLS fails, needs its explicit confirmation.
func setMTASTS(d mailSetupDir, mode, maxAge string, confirmEnforce bool) error {
	st, hasSettings, err := d.GetMTASTSSettings()
	if err != nil {
		return err
	}
	if !hasSettings && st == (directory.MTASTSSettings{}) {
		st = directory.MTASTSSettings{Mode: "testing", MaxAge: directory.MTASTSDefaultMaxAge}
	}
	switch mode {
	case "off":
		st.Enabled = false
	case "testing", "none", "enforce":
		st.Enabled, st.Mode = true, mode
	default:
		return fmt.Errorf("set-mtasts: mode must be off, testing, none or enforce, got %q", mode)
	}
	if st.MaxAge, err = mtastsMaxAge(maxAge, st.MaxAge); err != nil {
		return err
	}
	if st.Enabled && st.Mode == "enforce" && !confirmEnforce {
		return errors.New("set-mtasts: enforce makes senders refuse mail when TLS fails; pass --confirm-enforce")
	}
	return d.SetMTASTSSettings(st)
}

// mtastsMaxAge reads a max age in whole seconds within RFC 8461's range, keeping
// current when none is given.
func mtastsMaxAge(text string, current int) (int, error) {
	if text == "" {
		return current, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > directory.MTASTSMaxMaxAge {
		return 0, fmt.Errorf("set-mtasts: max age %q is not 1..%d seconds", text, directory.MTASTSMaxMaxAge)
	}
	return n, nil
}

func parseSetMTASTSArgs(args []string) (string, bool, error) {
	maxAge, confirm := "", false
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--confirm-enforce":
			confirm = true
		case strings.HasPrefix(a, "--"):
			return "", false, fmt.Errorf("set-mtasts: unknown option %q", a)
		case maxAge != "":
			return "", false, fmt.Errorf("set-mtasts: unexpected argument %q", a)
		default:
			maxAge = a
		}
	}
	return maxAge, confirm, nil
}

func runSetMTASTS(c *cmdContext) {
	maxAge, confirm, err := parseSetMTASTSArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if err := setMTASTS(c.dir, c.args[1], maxAge, confirm); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outf("MTA-STS publishing set to %s; publish the records dns-records prints\n", c.args[1])
}

var errUnknownDomain = errors.New("no such domain")

func requireDomain(d mailSetupDir, domain string) error {
	domID, ok, err := d.DomainID(domain)
	if domID == 0 && !ok && err == nil {
		return fmt.Errorf("%s: %w", domain, errUnknownDomain)
	}
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s: %w", domain, errUnknownDomain)
	}
	return nil
}

func requireDomainOrAlias(d mailSetupDir, domain string) (*directory.DomainAlias, error) {
	if err := requireDomain(d, domain); err == nil {
		return nil, nil
	}
	type aliasGetter interface {
		GetDomainAliasByName(aliasDomain string) (directory.DomainAlias, bool, error)
	}
	ag, ok := d.(aliasGetter)
	if !ok {
		return nil, fmt.Errorf("%s: %w", domain, errUnknownDomain)
	}
	alias, found, err := ag.GetDomainAliasByName(domain)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%s: %w", domain, errUnknownDomain)
	}
	return &alias, nil
}

// generateDKIM gives the domain a signing key, stored disabled as the panel does:
// it signs nothing until its record is published and enable-dkim runs. A domain
// that already has a key keeps it unless a specific selector is provided for rotation.
func generateDKIM(d mailSetupDir, domain, selector string, generate func(string) ([]byte, string, error)) (string, error) {
	return generateDKIMWithType(d, domain, selector, dkimsign.KeyRSA, generate)
}

func requireDomainOrAliasExists(d mailSetupDir, domain string) error {
	alias, err := requireDomainOrAlias(d, domain)
	if err != nil {
		return err
	}
	if alias == nil {
		return nil
	}
	return nil
}

func generateDKIMWithType(d mailSetupDir, domain, selector, keyType string, generate func(string) ([]byte, string, error)) (string, error) {
	if err := requireDomainOrAliasExists(d, domain); err != nil {
		return "", err
	}
	sel := selector
	if sel == "" {
		sel = admin.DefaultDKIMSelector
	}
	info, found, err := d.GetDKIMKeyInfo(domain)
	if err != nil {
		return "", err
	}
	if found && selector == "" {
		return fmt.Sprintf("domain %s already has a DKIM key (selector %s), left unchanged", domain, info.Selector), nil
	}
	privPEM, txt, err := generate(keyType)
	if err != nil {
		return "", err
	}
	if err := d.SetDKIMKey(domain, sel, privPEM, txt); err != nil {
		return "", err
	}
	return fmt.Sprintf("DKIM key generated for %s (selector %s, type %s), not yet signing: publish its record, then run enable-dkim", domain, sel, keyType), nil
}

func enableDKIM(d mailSetupDir, domain, selector string) error {
	infoKey, found, err := d.GetDKIMKeyInfo(domain)
	if err != nil {
		return err
	}
	if !found && infoKey == (directory.DKIMKeyInfo{}) {
		return fmt.Errorf("%s has no DKIM key; run generate-dkim first", domain)
	}
	if selector != "" {
		return d.SetActiveDKIMKey(domain, selector)
	}
	return d.SetDKIMEnabled(domain, true)
}

func setAVScan(d mailSetupDir, domain, state string) error {
	if err := requireDomain(d, domain); err != nil {
		return err
	}
	var on bool
	switch state {
	case "on":
		on = true
	case "off":
	default:
		return fmt.Errorf("set-av-scan: state must be on or off, got %q", state)
	}
	return d.SetDomainAVScan(domain, on, on)
}

// setTLSACME switches the front door to ACME certificates. The CA's terms must be
// accepted explicitly, as the panel requires, and the gateway reads the mode at
// startup, so it takes effect on the next gateway start.
func setTLSACME(d mailSetupDir, email string, agreed bool) error {
	return setTLSACMEWithURL(d, email, "", agreed)
}

func setTLSACMEWithURL(d mailSetupDir, email, caURL string, agreed bool) error {
	if !agreed {
		return errors.New("set-tls-acme: pass --agree-tos to accept the certificate authority's terms of service")
	}
	if strings.Count(email, "@") != 1 || strings.HasPrefix(email, "@") || strings.HasSuffix(email, "@") {
		return fmt.Errorf("set-tls-acme: %q is not an email address", email)
	}
	return d.SetTLSSettings(directory.TLSSettings{Mode: "acme", ACMEEmail: email, ACMECAURL: caURL, ACMEAgreed: true})
}

// writeDNSRecords prints the records the domain must publish, one per line as
// type, name and value separated by tabs, the same set the panel prescribes.
func domainRecordFlags(d mailSetupDir, domain string) (stsEnabled, wkdEnabled bool) {
	domains, listErr := d.ListDomains()
	if listErr != nil {
		return false, false
	}
	for idx := range domains {
		if strings.EqualFold(domains[idx].Name, domain) {
			return domains[idx].MTASTSEnabled, domains[idx].WKDEnabled
		}
	}
	return false, false
}

func domainHKPEnabled(d mailSetupDir, domain string) bool {
	domains, listErr := d.ListDomains()
	if listErr != nil {
		return false
	}
	for idx := range domains {
		if strings.EqualFold(domains[idx].Name, domain) {
			return domains[idx].HKPEnabled
		}
	}
	return false
}

func domainDANEEnabled(d mailSetupDir, domain string) bool {
	domains, listErr := d.ListDomains()
	if listErr != nil {
		return false
	}
	for idx := range domains {
		if strings.EqualFold(domains[idx].Name, domain) {
			return domains[idx].DANEEnabled
		}
	}
	return false
}

func domainLDAPSRVEnabled(d mailSetupDir, domain string) bool {
	domains, listErr := d.ListDomains()
	if listErr != nil {
		return false
	}
	for idx := range domains {
		if strings.EqualFold(domains[idx].Name, domain) {
			return domains[idx].LDAPSRVEnabled
		}
	}
	return false
}

func dkimRecordPair(d mailSetupDir, domain string) (string, string, error) {
	info, found, err := d.GetDKIMKeyInfo(domain)
	if err != nil {
		return "", "", err
	}
	if found {
		return info.Selector + "._domainkey." + domain, info.PublicTXT, nil
	}
	return "", "", nil
}

func writeDNSRecords(w io.Writer, d mailSetupDir, domain, hostname string) error {
	return writeDNSRecordsWithCert(w, d, domain, hostname, "")
}

func writeDNSRecordsWithCert(w io.Writer, d mailSetupDir, domain, hostname, tlsCertFile string) error {
	alias, err := requireDomainOrAlias(d, domain)
	if err != nil {
		return err
	}
	name, value, err := dkimRecordPair(d, domain)
	if err != nil {
		return err
	}
	sts, stsFound, err := d.GetMTASTSSettings()
	if err != nil {
		return err
	}
	if !stsFound {
		sts = directory.MTASTSSettings{}
	}
	var recs []admin.PrescribedRecord
	httpsRec, hasHTTPS := admin.ComputeServerHTTPSRecord(d, hostname)
	if alias != nil {
		opts := admin.DomainDNSOptions{
			TLSAValue:           admin.ComputeServerTLSA(d, hostname, tlsCertFile),
			EgressIPs:           resolveCLIDomainEgressIPs(d, alias.TargetDomain),
			ACMEChallengeTarget: resolveCLIACMEChallengeTarget(d, alias.AliasDomain),
			ExtraDKIMKeys:       resolveCLIDKIMKeys(d, alias.AliasDomain),
			HTTPSRecordEnabled:  hasHTTPS,
			HTTPSRecordValue:    httpsRec,
		}
		recs = admin.PrescribeDomainAliasDNS(*alias, hostname, name, value, sts, opts)
	} else {
		domainSTSEnabled, domainWKDEnabled := domainRecordFlags(d, domain)
		opts := admin.DomainDNSOptions{
			MTASTSEnabled:       domainSTSEnabled,
			WKDEnabled:          domainWKDEnabled,
			HKPEnabled:          domainHKPEnabled(d, domain),
			DANEEnabled:         domainDANEEnabled(d, domain),
			LDAPSRVEnabled:      domainLDAPSRVEnabled(d, domain),
			TLSAValue:           admin.ComputeServerTLSA(d, hostname, tlsCertFile),
			EgressIPs:           resolveCLIDomainEgressIPs(d, domain),
			ACMEChallengeTarget: resolveCLIACMEChallengeTarget(d, domain),
			ExtraDKIMKeys:       resolveCLIDKIMKeys(d, domain),
			DMARCPolicy:         resolveCLIDMARCPolicy(d, domain),
			SPFFlattener:        resolveCLISPFFlattener(d, domain),
			WildcardSubdomainMX: resolveCLIWildcardSubdomainMX(d, domain),
			HTTPSRecordEnabled:  hasHTTPS,
			HTTPSRecordValue:    httpsRec,
		}
		recs = admin.PrescribeDomainDNSWithOptions(domain, hostname, name, value, sts, opts)
	}
	for idx := range recs {
		r := recs[idx]
		if bytesWritten, writeErr := fmt.Fprintf(w, "%s\t%s\t%s\n", r.Type, r.Name, r.Value); writeErr != nil || bytesWritten < 0 {
			return writeErr
		}
	}
	return nil
}

func resolveCLIDomainEgressIPs(d mailSetupDir, domain string) []directory.EgressIP {
	poolName, ips, err := d.ResolveDomainEgressIPs(domain)
	if err != nil || poolName == "" {
		return nil
	}
	return ips
}

func resolveCLIACMEChallengeTarget(d mailSetupDir, domain string) string {
	type acmeTargetResolver interface {
		ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error)
	}
	r, ok := d.(acmeTargetResolver)
	if !ok {
		return ""
	}
	p, found, err := r.ResolveACMEDNSProviderForName(domain)
	if err != nil || !found {
		return ""
	}
	return admin.ACMEChallengeTargetFromProvider(p)
}

func resolveCLIWildcardSubdomainMX(d any, domain string) bool {
	type wildcardChecker interface {
		HasWildcardRoutingForDomain(domainName string) (bool, error)
	}
	wc, ok := d.(wildcardChecker)
	if !ok {
		return false
	}
	has, err := wc.HasWildcardRoutingForDomain(domain)
	return err == nil && has
}

func resolveCLIDomainIDForDNS(d mailSetupDir, domain string) int64 {
	type domainIDLookup interface {
		DomainID(domain string) (int64, bool, error)
	}
	l, ok := d.(domainIDLookup)
	if !ok {
		return 0
	}
	id, found, err := l.DomainID(domain)
	if err != nil || !found {
		return 0
	}
	return id
}

func resolveCLIDMARCPolicy(d mailSetupDir, domain string) *directory.DomainDMARCPolicy {
	type dmarcPolicyReader interface {
		GetDomainDMARCPolicy(domainID int64, domain string) (directory.DomainDMARCPolicy, bool, error)
	}
	r, ok := d.(dmarcPolicyReader)
	if !ok {
		return nil
	}
	id := resolveCLIDomainIDForDNS(d, domain)
	if id <= 0 {
		return nil
	}
	pol, found, err := r.GetDomainDMARCPolicy(id, domain)
	if err != nil || !found {
		return nil
	}
	return &pol
}

func resolveCLISPFFlattener(d mailSetupDir, domain string) *directory.DomainSPFFlattener {
	type spfFlattenerReader interface {
		GetDomainSPFFlattener(domainID int64, domain string) (directory.DomainSPFFlattener, bool, error)
	}
	r, ok := d.(spfFlattenerReader)
	if !ok {
		return nil
	}
	id := resolveCLIDomainIDForDNS(d, domain)
	if id <= 0 {
		return nil
	}
	fl, found, err := r.GetDomainSPFFlattener(id, domain)
	if err != nil || !found {
		return nil
	}
	return &fl
}

func parseGenerateDKIMArgs(args []string) (string, string, error) {
	selector, keyType := "", dkimsign.KeyRSA
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--key-type="):
			keyType = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--key-type=")))
		case strings.HasPrefix(a, "--"):
			return "", "", fmt.Errorf("unknown option %q", a)
		case selector != "":
			return "", "", fmt.Errorf("unexpected argument %q", a)
		default:
			selector = a
		}
	}
	return selector, keyType, nil
}

func runGenerateDKIM(c *cmdContext) {
	selector, keyType, err := parseGenerateDKIMArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: generate-dkim: %v", err)
	}
	msg, err := generateDKIMWithType(c.dir, c.args[1], selector, keyType, dkimsign.GenerateKey)
	if err != nil {
		log.Fatalf("hermex-admin: generate-dkim: %v", err)
	}
	outln(msg)
}

func runEnableDKIM(c *cmdContext) {
	var selector string
	if len(c.args) > 2 {
		selector = c.args[2]
	}
	if err := enableDKIM(c.dir, c.args[1], selector); err != nil {
		log.Fatalf("hermex-admin: enable-dkim: %v", err)
	}
	if selector != "" {
		outf("DKIM signing enabled for %s (selector %s)\n", c.args[1], selector)
	} else {
		outf("DKIM signing enabled for %s\n", c.args[1])
	}
}

func runSetAVScan(c *cmdContext) {
	domain := c.args[1]
	if !strings.HasPrefix(c.args[2], "--") {
		if err := setAVScan(c.dir, domain, c.args[2]); err != nil {
			log.Fatalf("hermex-admin: %v", err)
		}
		outf("antivirus scanning %s for %s\n", c.args[2], domain)
		return
	}
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-av-scan: %v", err)
	}
	inbound, outbound, err := c.dir.GetDomainAVScan(domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-av-scan: %v", err)
	}
	for idx := range c.args[2:] {
		if err := parseAVScanFlag(c.args[2+idx], &inbound, &outbound); err != nil {
			log.Fatalf("hermex-admin: set-av-scan: %v", err)
		}
	}
	if err := c.dir.SetDomainAVScan(domain, inbound, outbound); err != nil {
		log.Fatalf("hermex-admin: set-av-scan: %v", err)
	}
	outf("antivirus scanning for %s updated: inbound=%t outbound=%t\n", domain, inbound, outbound)
}

func parseAVScanFlag(arg string, inbound, outbound *bool) error {
	switch {
	case strings.HasPrefix(arg, "--inbound="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--inbound="))
		if err != nil {
			return err
		}
		*inbound = *b
	case strings.HasPrefix(arg, "--outbound="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--outbound="))
		if err != nil {
			return err
		}
		*outbound = *b
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseSetTLSACMEArgs(args []string) (string, bool, error) {
	agreed := false
	caURL := ""
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--agree-tos":
			agreed = true
		case strings.HasPrefix(a, "--ca-url="):
			caURL = strings.TrimSpace(strings.TrimPrefix(a, "--ca-url="))
		default:
			return "", false, fmt.Errorf("set-tls-acme: unknown option %q", a)
		}
	}
	return caURL, agreed, nil
}

func runSetTLSACME(c *cmdContext) {
	caURL, agreed, err := parseSetTLSACMEArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if err := setTLSACMEWithURL(c.dir, c.args[1], caURL, agreed); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outln("TLS mode set to acme; restart the gateway to obtain certificates")
}

func runDNSRecords(c *cmdContext) {
	if err := writeDNSRecordsWithCert(os.Stdout, c.dir, c.args[1], c.cfg.Hostname, c.cfg.TLSCert); err != nil {
		log.Fatalf("hermex-admin: dns-records: %v", err)
	}
}

func resolveCLIDKIMKeys(d mailSetupDir, domain string) []directory.DKIMKeyInfo {
	type dkimLister interface {
		ListDKIMKeys(string) ([]directory.DKIMKeyInfo, error)
	}
	r, ok := d.(dkimLister)
	if !ok {
		return nil
	}
	keys, err := r.ListDKIMKeys(domain)
	if err != nil {
		return nil
	}
	return keys
}
