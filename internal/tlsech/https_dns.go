package tlsech

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// FormatHTTPSRecord builds an RFC 9460 HTTPS (type 65) presentation record
// value in ServiceMode (priority 1, target ".") advertising ALPN protocols and
// optional base64-encoded RFC 9849 ECHConfigList.
func FormatHTTPSRecord(alpn []string, echConfigListB64 string) string {
	parts := []string{"1", "."}
	cleanALPN := make([]string, 0, len(alpn))
	for i := range alpn {
		tok := strings.TrimSpace(alpn[i])
		if tok != "" {
			cleanALPN = append(cleanALPN, tok)
		}
	}
	if len(cleanALPN) > 0 {
		parts = append(parts, `alpn="`+strings.Join(cleanALPN, ",")+`"`)
	}
	ech := strings.TrimSpace(echConfigListB64)
	if ech != "" {
		parts = append(parts, `ech="`+ech+`"`)
	}
	return strings.Join(parts, " ")
}

// ParseHTTPSRecord extracts alpn and ech values from an RFC 9460 HTTPS
// presentation string produced by miekg/dns or FormatHTTPSRecord.
func ParseHTTPSRecord(raw string) (alpn []string, ech string, ok bool) {
	fields := strings.Fields(raw)
	if len(fields) < 2 {
		return nil, "", false
	}
	for i := 2; i < len(fields); i++ {
		tok := fields[i]
		if v, cut := strings.CutPrefix(tok, "alpn="); cut {
			alpn = splitALPNList(strings.Trim(v, `"`))
		}
		if v, cut := strings.CutPrefix(tok, "ech="); cut {
			ech = strings.Trim(v, `"`)
		}
	}
	return alpn, ech, len(alpn) > 0 || ech != ""
}

func splitALPNList(raw string) []string {
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// LookupHTTPSStatus queries DNS HTTPS (type 65, RFC 9460) records for qname
// through resolverAddr (or the system resolv.conf nameserver when empty).
func LookupHTTPSStatus(ctx context.Context, resolverAddr, qname string) ([]string, error) {
	addr, err := pickResolverAddr(resolverAddr)
	if err != nil {
		return nil, err
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(strings.TrimSpace(qname)), dns.TypeHTTPS)
	msg.RecursionDesired = true
	client := &dns.Client{Timeout: 5 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, msg, addr)
	if err != nil {
		return nil, err
	}
	if resp.Rcode == dns.RcodeServerFailure {
		return nil, errors.New("tlsech: DNS SERVFAIL querying HTTPS record")
	}
	if resp.Rcode != dns.RcodeSuccess {
		return []string{}, nil
	}
	out := make([]string, 0, len(resp.Answer))
	for i := range resp.Answer {
		rec, ok := resp.Answer[i].(*dns.HTTPS)
		if !ok {
			continue
		}
		out = append(out, formatDNSHttpsRR(rec))
	}
	return out, nil
}

func formatDNSHttpsRR(rec *dns.HTTPS) string {
	var alpn []string
	ech := ""
	for i := range rec.Value {
		switch kv := rec.Value[i].(type) {
		case *dns.SVCBAlpn:
			alpn = append(alpn, kv.Alpn...)
		case *dns.SVCBECHConfig:
			ech = base64.StdEncoding.EncodeToString(kv.ECH)
		}
	}
	return FormatHTTPSRecord(alpn, ech)
}

func pickResolverAddr(override string) (string, error) {
	addr := strings.TrimSpace(override)
	if addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return net.JoinHostPort(addr, "53"), nil
		}
		return addr, nil
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return "", errors.New("tlsech: no system DNS resolver found")
	}
	port := cfg.Port
	if port == "" {
		port = "53"
	}
	return net.JoinHostPort(cfg.Servers[0], port), nil
}
