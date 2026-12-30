package dns01

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"

	"hermex/internal/directory"
)

type rfc2136Provider struct {
	server        string
	protocol      string
	tsigKeyName   string
	tsigAlgorithm string
	tsigSecret    string
}

func newRFC2136(cfg directory.ACMEDNSProvider) (Provider, error) {
	srv := strings.TrimSpace(cfg.Config["server"])
	if srv == "" {
		return nil, fmt.Errorf("dns01: rfc2136 requires server")
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Config["protocol"]))
	if proto == "" {
		proto = "tcp"
	}
	alg, err := normalizeTSIGAlgorithm(cfg.Config["tsig_algorithm"])
	if err != nil {
		return nil, err
	}
	keyName := strings.TrimSpace(cfg.Config["tsig_key_name"])
	if keyName != "" {
		keyName = dns.Fqdn(keyName)
	}
	return &rfc2136Provider{
		server:        srv,
		protocol:      proto,
		tsigKeyName:   keyName,
		tsigAlgorithm: alg,
		tsigSecret:    strings.TrimSpace(cfg.Credentials["tsig_secret"]),
	}, nil
}

func normalizeTSIGAlgorithm(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "hmac-sha256":
		return dns.HmacSHA256, nil
	case "hmac-sha512":
		return dns.HmacSHA512, nil
	case "hmac-sha1":
		return dns.HmacSHA1, nil
	case "hmac-md5":
		return dns.HmacMD5, nil
	default:
		return "", fmt.Errorf("dns01: unsupported TSIG algorithm %q", raw)
	}
}

func (p *rfc2136Provider) dnsClient() *dns.Client {
	c := &dns.Client{Net: p.protocol, Timeout: 10 * time.Second}
	if p.tsigKeyName != "" && p.tsigSecret != "" {
		c.TsigSecret = map[string]string{p.tsigKeyName: p.tsigSecret}
	}
	return c
}

func (p *rfc2136Provider) maybeAttachTSIG(m *dns.Msg) {
	if p.tsigKeyName != "" && p.tsigSecret != "" {
		m.SetTsig(p.tsigKeyName, p.tsigAlgorithm, 300, time.Now().Unix())
	}
}

func (p *rfc2136Provider) Verify(ctx context.Context) error {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeSOA)
	p.maybeAttachTSIG(m)
	resp, _, err := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if err != nil {
		return err
	}
	if resp == nil {
		return fmt.Errorf("dns01: empty DNS response from %s", p.server)
	}
	if resp.Rcode == dns.RcodeBadSig {
		return fmt.Errorf("dns01: TSIG signature rejected by %s", p.server)
	}
	return nil
}

func (p *rfc2136Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	t := &dns.Transfer{DialTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second}
	if p.tsigKeyName != "" && p.tsigSecret != "" {
		t.TsigSecret = map[string]string{p.tsigKeyName: p.tsigSecret}
	}
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(normalizeZone(zone)))
	p.maybeAttachTSIG(m)
	ch, err := t.In(m, p.server)
	if err != nil {
		return nil, fmt.Errorf("dns01: rfc2136 AXFR failed: %w", err)
	}
	return collectAXFRRecords(ctx, zone, ch)
}

func collectAXFRRecords(ctx context.Context, zone string, ch chan *dns.Envelope) ([]libdns.Record, error) {
	var out []libdns.Record
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case env, ok := <-ch:
			if !ok {
				return out, nil
			}
			if env.Error != nil {
				return nil, fmt.Errorf("dns01: rfc2136 AXFR envelope error: %w", env.Error)
			}
			out = append(out, convertDNSRRs(zone, env.RR)...)
		}
	}
}

func (p *rfc2136Provider) GetRecordsForNames(ctx context.Context, zone string, queries []RecordQuery) ([]libdns.Record, error) {
	seen := make(map[rrsetKey]bool, len(queries))
	var out []libdns.Record
	for i := range queries {
		fqdn := absFQDN(queries[i].Name, zone)
		qType := strings.ToUpper(strings.TrimSpace(queries[i].Type))
		k := rrsetKey{FQDN: fqdn, Type: qType}
		if seen[k] {
			continue
		}
		seen[k] = true
		recs, err := p.queryOneRRSet(ctx, zone, fqdn, qType)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

func (p *rfc2136Provider) queryOneRRSet(ctx context.Context, zone, fqdn, qType string) ([]libdns.Record, error) {
	rrType, ok := dns.StringToType[qType]
	if !ok {
		return nil, fmt.Errorf("dns01: unsupported DNS query type %q", qType)
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), rrType)
	p.maybeAttachTSIG(m)
	resp, _, err := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("dns01: rfc2136 empty query response from %s", p.server)
	}
	if resp.Rcode == dns.RcodeNameError {
		return nil, nil
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("dns01: rfc2136 query %s %s failed with rcode %s", fqdn, qType, dns.RcodeToString[resp.Rcode])
	}
	return convertDNSRRs(zone, resp.Answer), nil
}

func convertDNSRRs(zone string, rrs []dns.RR) []libdns.Record {
	var out []libdns.Record
	for _, rr := range rrs {
		if lr, ok := miekgRRToLibdns(zone, rr); ok {
			out = append(out, lr)
		}
	}
	return out
}

func miekgRRToLibdns(zone string, rr dns.RR) (libdns.Record, bool) {
	hdr := rr.Header()
	rel := relName(hdr.Name, zone)
	ttl := time.Duration(hdr.Ttl) * time.Second
	switch v := rr.(type) {
	case *dns.TXT:
		return libdns.TXT{Name: rel, TTL: ttl, Text: strings.Join(v.Txt, "")}, true
	case *dns.MX:
		return libdns.MX{Name: rel, TTL: ttl, Preference: v.Preference, Target: normalizeTargetHost(v.Mx)}, true
	case *dns.CNAME:
		return libdns.CNAME{Name: rel, TTL: ttl, Target: normalizeTargetHost(v.Target)}, true
	case *dns.SRV:
		svc, proto, owner := splitSRVRelName(rel)
		return libdns.SRV{Service: svc, Transport: proto, Name: owner, TTL: ttl, Priority: v.Priority, Weight: v.Weight, Port: v.Port, Target: normalizeTargetHost(v.Target)}, true
	case *dns.TLSA:
		return libdns.RR{Name: rel, TTL: ttl, Type: "TLSA", Data: fmt.Sprintf("%d %d %d %s", v.Usage, v.Selector, v.MatchingType, strings.ToLower(v.Certificate))}, true
	case *dns.HTTPS:
		return libdns.RR{Name: rel, TTL: ttl, Type: "HTTPS", Data: formatHTTPSData(v.Priority, v.Target, formatHTTPSSvcParams(v.Value), false)}, true
	case *dns.A:
		return libdnsIPRecord(rel, ttl, v.A), true
	case *dns.AAAA:
		return libdnsIPRecord(rel, ttl, v.AAAA), true
	default:
		return nil, false
	}
}

func libdnsIPRecord(rel string, ttl time.Duration, ip net.IP) libdns.Record {
	lr, err := toConcreteLibdnsRecord("", rel, "A", int(ttl.Seconds()), ip.String(), nil)
	if err != nil {
		return libdns.RR{Name: rel, TTL: ttl, Type: "A", Data: ip.String()}
	}
	return lr
}

func (p *rfc2136Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil || len(norm) == 0 {
		return nil, err
	}
	rrs, out, err := buildRFC2136RRs(zone, norm)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(normalizeZone(zone)))
	m.Insert(rrs)
	if err := p.sendUpdate(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *rfc2136Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil || len(norm) == 0 {
		return nil, err
	}
	rrs, out, err := buildRFC2136RRs(zone, norm)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(normalizeZone(zone)))
	m.RemoveRRset(buildRRSetHeaders(norm))
	m.Insert(rrs)
	if err := p.sendUpdate(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *rfc2136Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil || len(norm) == 0 {
		return nil, err
	}
	rrs, out, err := buildRFC2136RRs(zone, norm)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(normalizeZone(zone)))
	m.Remove(rrs)
	if err := p.sendUpdate(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

func buildRRSetHeaders(norm []normalizedRR) []dns.RR {
	seen := make(map[rrsetKey]bool, len(norm))
	var out []dns.RR
	for i := range norm {
		k := rrsetKey{FQDN: norm[i].FQDN, Type: norm[i].Type}
		if seen[k] {
			continue
		}
		seen[k] = true
		rrType := dns.StringToType[norm[i].Type]
		out = append(out, &dns.ANY{Hdr: dns.RR_Header{Name: dns.Fqdn(norm[i].FQDN), Rrtype: rrType, Class: dns.ClassANY}})
	}
	return out
}

func (p *rfc2136Provider) sendUpdate(ctx context.Context, m *dns.Msg) error {
	p.maybeAttachTSIG(m)
	resp, _, err := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if err != nil {
		return err
	}
	if resp == nil {
		return fmt.Errorf("dns01: rfc2136 empty response from %s", p.server)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("dns01: rfc2136 update failed with rcode %s", dns.RcodeToString[resp.Rcode])
	}
	return nil
}

func buildRFC2136RRs(zone string, norm []normalizedRR) ([]dns.RR, []libdns.Record, error) {
	rrs := make([]dns.RR, 0, len(norm))
	out := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		rr, err := normalizedToMiekgRR(norm[i])
		if err != nil {
			return nil, nil, err
		}
		rrs = append(rrs, rr)
		lr, cErr := toConcreteLibdnsRecord(zone, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, nil)
		if cErr != nil {
			return nil, nil, cErr
		}
		out = append(out, lr)
	}
	return rrs, out, nil
}

func normalizedToMiekgRR(n normalizedRR) (dns.RR, error) {
	// #nosec G115 -- DNS TTL is positive and bounded well within uint32
	hdr := dns.RR_Header{Name: dns.Fqdn(n.FQDN), Class: dns.ClassINET, Ttl: uint32(n.TTL)}
	switch n.Type {
	case "TXT":
		hdr.Rrtype = dns.TypeTXT
		return &dns.TXT{Hdr: hdr, Txt: splitTXT255(n.Text)}, nil
	case "MX":
		hdr.Rrtype = dns.TypeMX
		return &dns.MX{Hdr: hdr, Preference: n.Priority, Mx: dns.Fqdn(n.Target)}, nil
	case "CNAME":
		hdr.Rrtype = dns.TypeCNAME
		return &dns.CNAME{Hdr: hdr, Target: dns.Fqdn(n.Target)}, nil
	case "SRV":
		hdr.Rrtype = dns.TypeSRV
		return &dns.SRV{Hdr: hdr, Priority: n.Priority, Weight: n.Weight, Port: n.Port, Target: dns.Fqdn(n.Target)}, nil
	case "TLSA":
		return buildTLSARecord(hdr, n)
	case "HTTPS":
		return buildHTTPSRecord(hdr, n)
	case "A":
		hdr.Rrtype = dns.TypeA
		return &dns.A{Hdr: hdr, A: net.ParseIP(n.IP.String())}, nil
	case "AAAA":
		hdr.Rrtype = dns.TypeAAAA
		return &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(n.IP.String())}, nil
	default:
		return nil, fmt.Errorf("dns01: rfc2136 unsupported record type %q", n.Type)
	}
}

func buildTLSARecord(hdr dns.RR_Header, n normalizedRR) (dns.RR, error) {
	if _, err := hex.DecodeString(n.CertHex); err != nil {
		return nil, fmt.Errorf("dns01: invalid TLSA hex certificate data: %w", err)
	}
	hdr.Rrtype = dns.TypeTLSA
	return &dns.TLSA{
		Hdr:          hdr,
		Usage:        n.Usage,
		Selector:     n.Selector,
		MatchingType: n.Matching,
		Certificate:  n.CertHex,
	}, nil
}

func buildHTTPSRecord(hdr dns.RR_Header, n normalizedRR) (dns.RR, error) {
	raw := formatHTTPSData(n.Priority, n.Target, n.HTTPSValue, true)
	parsed, err := dns.NewRR(fmt.Sprintf("%s %d IN HTTPS %s", hdr.Name, hdr.Ttl, raw))
	if err != nil {
		return nil, fmt.Errorf("dns01: invalid HTTPS record %q: %w", raw, err)
	}
	return parsed, nil
}
