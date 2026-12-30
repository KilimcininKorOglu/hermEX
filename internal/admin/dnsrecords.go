package admin

import (
	"net/netip"
	"os"
	"strings"

	"hermex/internal/dane"
	"hermex/internal/directory"
	"hermex/internal/dmarctools"
	"hermex/internal/mtasts"
)

// DomainDNSOptions selects optional DNS prescriptions enabled for a domain.
type DomainDNSOptions struct {
	MTASTSEnabled       bool
	WKDEnabled          bool
	HKPEnabled          bool
	DANEEnabled         bool
	LDAPSRVEnabled      bool
	TLSAValue           string
	EgressIPs           []directory.EgressIP
	ACMEChallengeTarget string
	ExtraDKIMKeys       []directory.DKIMKeyInfo
	DMARCPolicy         *directory.DomainDMARCPolicy
	SPFFlattener        *directory.DomainSPFFlattener
	WildcardSubdomainMX bool
	HTTPSRecordEnabled  bool
	HTTPSRecordValue    string
}

type publicTLSCertReader interface {
	FindServingTLSCertPEM(hostname string) (string, bool, error)
}

// ComputeServerTLSA computes the RFC 7672 "3 1 1 <sha256>" TLSA record value
// for the active serving certificate in directory or tlsCertFile fallback.
func ComputeServerTLSA(dir any, hostname, tlsCertFile string) string {
	if r, ok := dir.(publicTLSCertReader); ok {
		pemStr, found, err := r.FindServingTLSCertPEM(hostname)
		if err == nil && found {
			if tlsa, compErr := dane.ComputeTLSA311FromPEM([]byte(pemStr)); compErr == nil {
				return tlsa
			}
		}
	}
	if strings.TrimSpace(tlsCertFile) != "" {
		// #nosec G304 -- tlsCertFile is an operator-configured TLS cert path from config.json
		raw, err := os.ReadFile(tlsCertFile)
		if err == nil {
			if tlsa, compErr := dane.ComputeTLSA311FromPEM(raw); compErr == nil {
				return tlsa
			}
		}
	}
	return ""
}

// PrescribedRecord is one DNS record a domain owner must publish for mail to
// route and authenticate through this server. Unlike dnsCheckItem (dnscheck.go),
// which reports what a domain *currently* resolves to, this prescribes the target
// state the owner should configure: the host to create the record at, its type,
// the value to publish, and a short note on what it enables.
type PrescribedRecord struct {
	Label string // record class, e.g. "MX", "SPF", "DKIM"
	Name  string // fully-qualified host to create the record at
	Type  string // DNS record type: MX, TXT, CNAME, SRV
	Value string // value to publish
	Note  string // what this record enables
}

// PrescribeDomainDNS returns the full set of DNS records a domain owner must
// publish so mail for domain routes to this server and passes SPF/DKIM/DMARC.
// When MTA-STS publishing is enabled (sts.Enabled && domainSTSEnabled) it adds
// mta-sts/TLSRPT records, and when domainWKDEnabled is true it prescribes the
// openpgpkey.<domain> WKD host CNAME.
func PrescribeDomainDNS(domain, hostname, dkimName, dkimValue string, sts directory.MTASTSSettings, domainSTSEnabled, domainWKDEnabled bool) []PrescribedRecord {
	return PrescribeDomainDNSWithOptions(domain, hostname, dkimName, dkimValue, sts, DomainDNSOptions{
		MTASTSEnabled: domainSTSEnabled,
		WKDEnabled:    domainWKDEnabled,
	})
}

// PrescribeDomainAliasDNS returns the DNS records required for a domain alias
// mirroring a primary target domain. DKIM records are included when AllowSendAs
// is enabled or a DKIM key already exists for the alias domain.
func PrescribeDomainAliasDNS(alias directory.DomainAlias, hostname, dkimName, dkimValue string, sts directory.MTASTSSettings, opts DomainDNSOptions) []PrescribedRecord {
	opts.MTASTSEnabled = alias.MTASTSEnabled
	opts.WKDEnabled = alias.WKDEnabled
	opts.DANEEnabled = alias.DANEEnabled
	recs := PrescribeDomainDNSWithOptions(alias.AliasDomain, hostname, dkimName, dkimValue, sts, opts)
	if alias.AllowSendAs || dkimValue != "" {
		return recs
	}
	filtered := make([]PrescribedRecord, 0, len(recs))
	for i := range recs {
		if recs[i].Label == "DKIM" || recs[i].Label == "DKIM (Pending)" || recs[i].Label == "DKIM (Retiring)" {
			continue
		}
		filtered = append(filtered, recs[i])
	}
	return filtered
}

// PrescribeDomainDNSWithOptions returns DNS records tailored to the domain's
// enabled features including MTA-STS, OpenPGP WKD, and inbound DANE TLSA.
func PrescribeDomainDNSWithOptions(domain, hostname, dkimName, dkimValue string, sts directory.MTASTSSettings, opts DomainDNSOptions) []PrescribedRecord {
	recs := prescribeBaseAuthRecords(domain, hostname, dkimName, dkimValue, opts)
	if !strings.EqualFold(strings.TrimSuffix(hostname, "."), "mail."+domain) {
		recs = append(recs, PrescribedRecord{Label: "Mail host", Name: "mail." + domain, Type: "CNAME", Value: hostname,
			Note: "Points mail." + domain + " at the server for IMAP/POP3/SMTP clients, and lets the server obtain a TLS certificate for this host automatically in ACME mode."})
	}
	if opts.SPFFlattener != nil && opts.SPFFlattener.Enabled && len(opts.SPFFlattener.Chunks) > 0 {
		recs = applyFlattenedSPFRecords(recs, domain, opts.SPFFlattener.Chunks)
	}
	recs = append(recs, prescribeClientDiscoveryRecords(domain, hostname)...)
	recs = appendOptionalFeatureDNS(recs, domain, hostname, sts, opts)
	return append(recs, prescribeExtraDKIMRecords(domain, dkimName, opts.ExtraDKIMKeys)...)
}

func prescribeBaseAuthRecords(domain, hostname, dkimName, dkimValue string, opts DomainDNSOptions) []PrescribedRecord {
	recs := []PrescribedRecord{
		{Label: "MX", Name: domain, Type: "MX", Value: "10 " + hostname,
			Note: "Routes inbound mail for this domain to the server."},
		{Label: "SPF", Name: domain, Type: "TXT", Value: buildSPFValue(opts.EgressIPs),
			Note: "Authorizes the server (this domain's MX host and any dedicated egress IPs) to send mail for it."},
	}
	if dkimValue != "" {
		recs = append(recs, PrescribedRecord{Label: "DKIM", Name: dkimName, Type: "TXT", Value: dkimValue,
			Note: "Lets receivers verify the signature on this domain's outbound mail."})
	} else {
		recs = append(recs, PrescribedRecord{Label: "DKIM", Name: dkimSelector + "._domainkey." + domain, Type: "TXT",
			Value: "generate a DKIM key in the DKIM panel above, then publish the record it shows",
			Note:  "Lets receivers verify the signature on this domain's outbound mail."})
	}
	return append(recs,
		PrescribedRecord{Label: "DMARC", Name: "_dmarc." + domain, Type: "TXT",
			Value: prescribedDMARCValue(domain, opts.DMARCPolicy),
			Note:  "Tells receivers how to handle mail that fails SPF and DKIM; tune the policy as you gain confidence."},
		PrescribedRecord{Label: "BIMI", Name: "default._bimi." + domain, Type: "TXT",
			Value: "v=BIMI1; l=https://" + domain + "/bimi/logo.svg",
			Note:  "Optional brand logo (SVG Tiny PS) shown by supporting mail clients when DMARC passes."},
	)
}

func prescribedDMARCValue(domain string, pol *directory.DomainDMARCPolicy) string {
	if pol == nil {
		return "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + domain
	}
	cp := *pol
	if cp.Domain == "" {
		cp.Domain = domain
	}
	return dmarctools.BuildDMARCRecord(cp)
}

func prescribeClientDiscoveryRecords(domain, hostname string) []PrescribedRecord {
	return []PrescribedRecord{
		{Label: "Autodiscover", Name: "autodiscover." + domain, Type: "CNAME", Value: hostname,
			Note: "Points Outlook autodiscovery at the server, and lets the server obtain a TLS certificate for this host automatically in ACME mode."},
		{Label: "Autoconfig", Name: "autoconfig." + domain, Type: "CNAME", Value: hostname,
			Note: "Points Thunderbird automatic configuration at the server, and lets the server obtain a TLS certificate for this host automatically in ACME mode."},
		{Label: "Autodiscover SRV", Name: "_autodiscover._tcp." + domain, Type: "SRV", Value: "0 0 443 " + hostname,
			Note: "SRV fallback for clients that look up autodiscovery by service record."},
		{Label: "IMAP SRV", Name: "_imaps._tcp." + domain, Type: "SRV", Value: "0 0 993 " + hostname,
			Note: "Lets mail clients discover the IMAP server for this domain."},
		{Label: "POP3 SRV", Name: "_pop3s._tcp." + domain, Type: "SRV", Value: "0 0 995 " + hostname,
			Note: "Lets mail clients discover the POP3 server for this domain."},
		{Label: "Submission SRV", Name: "_submission._tcp." + domain, Type: "SRV", Value: "0 0 587 " + hostname,
			Note: "Lets mail clients discover the SMTP submission server for this domain."},
		{Label: "CalDAV SRV", Name: "_caldavs._tcp." + domain, Type: "SRV", Value: "0 0 443 " + hostname,
			Note: "Lets CalDAV clients discover the calendar server for this domain."},
		{Label: "CardDAV SRV", Name: "_carddavs._tcp." + domain, Type: "SRV", Value: "0 0 443 " + hostname,
			Note: "Lets CardDAV clients discover the contacts server for this domain."},
		{Label: "DAV TXT", Name: "_caldavs._tcp." + domain, Type: "TXT", Value: "path=/dav",
			Note: "Advertises the CalDAV well-known path for autodiscovery."},
		{Label: "CardDAV TXT", Name: "_carddavs._tcp." + domain, Type: "TXT", Value: "path=/dav",
			Note: "Advertises the CardDAV well-known path for autodiscovery."},
		{Label: "ManageSieve SRV", Name: "_sieve._tcp." + domain, Type: "SRV", Value: "0 0 4190 " + hostname,
			Note: "Lets ManageSieve clients discover the Sieve script management server for this domain."},
		{Label: "JMAP SRV", Name: "_jmap._tcp." + domain, Type: "SRV", Value: "0 0 443 " + hostname,
			Note: "Lets JMAP clients discover the JMAP service endpoint for this domain."},
	}
}

func appendOptionalFeatureDNS(recs []PrescribedRecord, domain, hostname string, sts directory.MTASTSSettings, opts DomainDNSOptions) []PrescribedRecord {
	if sts.Enabled && opts.MTASTSEnabled {
		id := mtasts.PolicyID(mtasts.Build(mtasts.Policy{Mode: mtasts.Mode(sts.Mode), MX: []string{hostname}, MaxAge: sts.MaxAge}))
		recs = append(recs,
			PrescribedRecord{Label: "MTA-STS host", Name: "mta-sts." + domain, Type: "CNAME", Value: hostname,
				Note: "Points mta-sts." + domain + " at the server, which publishes the MTA-STS policy over HTTPS; lets the server obtain a TLS certificate for this host automatically in ACME mode."},
			PrescribedRecord{Label: "MTA-STS", Name: "_mta-sts." + domain, Type: "TXT", Value: "v=STSv1; id=" + id,
				Note: "Signals that this domain publishes an MTA-STS policy; senders re-fetch when the id changes, so republish this record after changing the policy mode or max age."},
			PrescribedRecord{Label: "TLS reporting", Name: "_smtp._tls." + domain, Type: "TXT",
				Value: "v=TLSRPTv1; rua=mailto:postmaster@" + domain + ",https://" + hostname + "/tlsrpt",
				Note:  "Asks senders to report TLS problems delivering to this domain (RFC 8460), by mail to the postmaster address or posted over HTTPS; this server stores both. A sender reports to each address, and the second copy of a report is recognised and dropped."},
		)
	}
	if opts.WKDEnabled {
		recs = append(recs, PrescribedRecord{
			Label: "OpenPGP WKD host", Name: "openpgpkey." + domain, Type: "CNAME", Value: hostname,
			Note: "Points openpgpkey." + domain + " at the server to serve OpenPGP Web Key Directory (WKD) lookups over HTTPS; lets the server obtain a TLS certificate for this host automatically in ACME mode.",
		})
	}
	if opts.HKPEnabled {
		recs = append(recs, PrescribedRecord{
			Label: "OpenPGP HKP SRV", Name: "_hkp._tcp." + domain, Type: "SRV", Value: "0 1 443 " + hostname,
			Note: "Advertises the read-only OpenPGP HTTP Keyserver Protocol (HKP) endpoint at /pks/lookup and /.well-known/pks/lookup (draft-shaw-openpgp-hkp-00 §7).",
		})
	}
	if opts.LDAPSRVEnabled {
		recs = append(recs,
			PrescribedRecord{
				Label: "LDAP SRV", Name: "_ldap._tcp." + domain, Type: "SRV", Value: "0 0 389 " + hostname,
				Note: "Lets PBX, IP phones, and printers discover the read-only LDAPv3 (StartTLS) directory server for this domain (RFC 2782).",
			},
			PrescribedRecord{
				Label: "LDAPS SRV", Name: "_ldaps._tcp." + domain, Type: "SRV", Value: "0 0 636 " + hostname,
				Note: "Lets clients discover the read-only LDAPS (implicit TLS) directory server for this domain (RFC 2782).",
			},
		)
	}
	if opts.DANEEnabled {
		recs = append(recs, prescribeDANERecords(hostname, opts.TLSAValue)...)
	}
	return appendOptionalTailDNS(recs, domain, hostname, opts)
}

func appendOptionalTailDNS(recs []PrescribedRecord, domain, hostname string, opts DomainDNSOptions) []PrescribedRecord {
	if opts.HTTPSRecordEnabled && strings.TrimSpace(opts.HTTPSRecordValue) != "" {
		recs = append(recs, PrescribedRecord{
			Label: "HTTPS / ECH",
			Name:  strings.TrimSuffix(strings.TrimSpace(hostname), "."),
			Type:  "HTTPS",
			Value: strings.TrimSpace(opts.HTTPSRecordValue),
			Note:  "Advertises HTTP/3 (ALPN h3,h2) and/or RFC 9849 TLS ECH config list for direct encrypted handshakes (RFC 9460 type 65).",
		})
	}
	if len(opts.EgressIPs) > 0 {
		recs = append(recs, prescribeEgressRecords(opts.EgressIPs)...)
	}
	if opts.WildcardSubdomainMX {
		recs = append(recs, PrescribedRecord{
			Label: "Wildcard MX", Name: "*." + domain, Type: "MX", Value: "10 " + hostname,
			Note: "Routes inbound mail for wildcard subdomains (*." + domain + ") to this server.",
		})
	}
	if target := strings.TrimSuffix(strings.TrimSpace(opts.ACMEChallengeTarget), "."); target != "" {
		recs = append(recs, PrescribedRecord{
			Label: "ACME DNS-01 CNAME", Name: "_acme-challenge." + domain, Type: "CNAME", Value: target,
			Note: "Delegates RFC 8555 DNS-01 wildcard/certificate validation for this domain to the configured ACME validation target.",
		})
	}
	return recs
}

func prescribeExtraDKIMRecords(domain, primaryName string, keys []directory.DKIMKeyInfo) []PrescribedRecord {
	var out []PrescribedRecord
	for i := range keys {
		k := keys[i]
		qname := k.Selector + "._domainkey." + domain
		if strings.EqualFold(qname, primaryName) {
			continue
		}
		if rec, ok := buildExtraDKIMRecord(qname, k); ok {
			out = append(out, rec)
		}
	}
	return out
}

func buildExtraDKIMRecord(qname string, k directory.DKIMKeyInfo) (PrescribedRecord, bool) {
	switch k.Status {
	case directory.DKIMStatusActive:
		kt := strings.ToLower(strings.TrimSpace(k.KeyType))
		if kt == "" {
			kt = "rsa"
		}
		return PrescribedRecord{
			Label: "DKIM",
			Name:  qname,
			Type:  "TXT",
			Value: k.PublicTXT,
			Note:  "Lets receivers verify the " + kt + " signature on this domain's outbound mail.",
		}, true
	case directory.DKIMStatusPendingDNS:
		return PrescribedRecord{
			Label: "DKIM (Pending)",
			Name:  qname,
			Type:  "TXT",
			Value: k.PublicTXT,
			Note:  "Publish this staged selector TXT record before scheduled DKIM key rotation promotes it.",
		}, true
	case directory.DKIMStatusRetiring:
		return PrescribedRecord{
			Label: "DKIM (Retiring)",
			Name:  qname,
			Type:  "TXT",
			Value: k.PublicTXT,
			Note:  "Previous selector kept during grace period so in-flight signed messages continue verifying.",
		}, true
	default:
		return PrescribedRecord{}, false
	}
}

func buildSPFValue(ips []directory.EgressIP) string {
	tokens := []string{"v=spf1", "mx"}
	seen := map[string]bool{}
	for i := range ips {
		if !ips[i].Enabled {
			continue
		}
		mech := spfIPMechanism(ips[i].IP)
		if mech != "" && !seen[mech] {
			seen[mech] = true
			tokens = append(tokens, mech)
		}
	}
	tokens = append(tokens, "~all")
	return strings.Join(tokens, " ")
}

func spfIPMechanism(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return "ip6:" + addr.String()
	}
	return "ip4:" + addr.String()
}

func prescribeEgressRecords(ips []directory.EgressIP) []PrescribedRecord {
	var out []PrescribedRecord
	for i := range ips {
		ip := ips[i]
		if !ip.Enabled {
			continue
		}
		host := canonicalDNSHost(ip.PTRHost)
		if host == "" {
			host = canonicalDNSHost(ip.HeloName)
		}
		if host == "" {
			continue
		}
		recType := "A"
		if addr, err := netip.ParseAddr(ip.IP); err == nil && addr.Unmap().Is6() {
			recType = "AAAA"
		}
		out = append(out,
			PrescribedRecord{
				Label: "Egress FCrDNS", Name: host, Type: recType, Value: normalizeIPString(ip.IP),
				Note: "Forward DNS mapping matching the dedicated outbound IP's HELO/PTR identity.",
			},
			PrescribedRecord{
				Label: "Egress PTR", Name: ReverseArpaName(ip.IP), Type: "PTR", Value: host,
				Note: "Reverse DNS PTR record required by RFC 1912 §2.1 and RFC 5321 deliverability checks.",
			},
		)
	}
	return out
}

func prescribeDANERecords(hostname, tlsaValue string) []PrescribedRecord {
	targetHost := strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if targetHost == "" {
		return nil
	}
	val := strings.TrimSpace(tlsaValue)
	note := "Publishes the active SMTP server SPKI SHA-256 hash (DANE-EE SPKI SHA-256, RFC 7672) on port 25; requires a DNSSEC-signed zone."
	if val == "" {
		val = "3 1 1 <sha256-spki-of-mail-cert>"
		note = "Replace the placeholder with the server certificate's SPKI SHA-256 hash once a TLS certificate is stored; requires DNSSEC."
	}
	return []PrescribedRecord{{
		Label: "DANE TLSA",
		Name:  "_25._tcp." + targetHost,
		Type:  "TLSA",
		Value: val,
		Note:  note,
	}}
}

func applyFlattenedSPFRecords(recs []PrescribedRecord, domain string, chunks []directory.SPFFlattenerChunk) []PrescribedRecord {
	var extra []PrescribedRecord
	for i := range chunks {
		ch := chunks[i]
		if strings.EqualFold(strings.TrimSuffix(ch.Name, "."), domain) {
			replaceSPFPrescription(recs, ch.Value)
			continue
		}
		extra = append(extra, PrescribedRecord{
			Label: "SPF Chunk",
			Name:  ch.Name,
			Type:  "TXT",
			Value: ch.Value,
			Note:  "Flattened SPF chunk keeping the root record within RFC 7208 lookup and size limits.",
		})
	}
	return append(recs, extra...)
}

func replaceSPFPrescription(recs []PrescribedRecord, value string) {
	for i := range recs {
		if recs[i].Label == "SPF" {
			recs[i].Value = value
			recs[i].Note = "Flattened SPF record generated from configured upstream includes (RFC 7208 10-lookup limit)."
			return
		}
	}
}
