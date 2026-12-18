package dns01

import (
	"context"
	"fmt"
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

func (p *rfc2136Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	if len(txts) == 0 {
		return nil, nil
	}
	rrs, out := buildRFC2136RRs(zone, txts)
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(normalizeZone(zone)))
	m.Insert(rrs)
	if err := p.sendUpdate(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *rfc2136Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	if len(txts) == 0 {
		return nil, nil
	}
	rrs, out := buildRFC2136RRs(zone, txts)
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(normalizeZone(zone)))
	m.Remove(rrs)
	if err := p.sendUpdate(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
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

func buildRFC2136RRs(zone string, txts []libdns.TXT) ([]dns.RR, []libdns.Record) {
	rrs := make([]dns.RR, 0, len(txts))
	out := make([]libdns.Record, 0, len(txts))
	for _, t := range txts {
		fqdn := dns.Fqdn(absFQDN(t.Name, zone))
		ttl := uint32(recordTTLSeconds(t.RR(), defaultHTTPTTL))
		rrs = append(rrs, &dns.TXT{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: []string{t.Text},
		})
		out = append(out, libdns.TXT{Name: relName(fqdn, zone), TTL: time.Duration(ttl) * time.Second, Text: t.Text})
	}
	return rrs, out
}
