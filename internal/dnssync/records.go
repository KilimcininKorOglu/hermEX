package dnssync

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

var exactLabelGroups = map[string]string{
	"mx":               directory.DNSSyncGroupMX,
	"wildcard mx":      directory.DNSSyncGroupMX,
	"spf":              directory.DNSSyncGroupSPF,
	"spf chunk":        directory.DNSSyncGroupSPF,
	"dmarc":            directory.DNSSyncGroupDMARC,
	"bimi":             directory.DNSSyncGroupBIMI,
	"tls reporting":    directory.DNSSyncGroupMTASTS,
	"openpgpkey":       directory.DNSSyncGroupWKD,
	"openpgp wkd host": directory.DNSSyncGroupWKD,
	"openpgp hkp srv":  directory.DNSSyncGroupHKP,
}

var prefixLabelGroups = []struct {
	prefix string
	group  string
}{
	{"dkim", directory.DNSSyncGroupDKIM},
	{"mta-sts", directory.DNSSyncGroupMTASTS},
	{"dane", directory.DNSSyncGroupDANE},
	{"acme", directory.DNSSyncGroupACME},
	{"egress", directory.DNSSyncGroupEgress},
}

// ClassifyLabelGroup maps a DNS prescription label onto a managed DNS sync group.
func ClassifyLabelGroup(label string) string {
	l := strings.ToLower(strings.TrimSpace(label))
	if g, ok := exactLabelGroups[l]; ok {
		return g
	}
	for _, entry := range prefixLabelGroups {
		if strings.HasPrefix(l, entry.prefix) {
			return entry.group
		}
	}
	return directory.DNSSyncGroupAutodiscover
}

// IsPlaceholder reports whether a prescribed value is operator guidance rather than a publishable record.
func IsPlaceholder(rec DesiredRecord) bool {
	v := strings.ToLower(strings.TrimSpace(rec.Value))
	if v == "" {
		return true
	}
	return strings.Contains(v, "generate a dkim key") || strings.Contains(v, "<sha256-spki")
}

// InManagedZone reports whether fqdn sits at or beneath zone.
func InManagedZone(fqdn, zone string) bool {
	f := normalizeDNSName(fqdn)
	z := normalizeDNSName(zone)
	if f == "" || z == "" {
		return false
	}
	return f == z || strings.HasSuffix(f, "."+z)
}

func normalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func relativeDNSName(fqdn, zone string) string {
	f := normalizeDNSName(fqdn)
	z := normalizeDNSName(zone)
	if f == z {
		return "@"
	}
	return strings.TrimSuffix(f, "."+z)
}

func supportedSyncType(rrType string) bool {
	switch strings.ToUpper(strings.TrimSpace(rrType)) {
	case "MX", "TXT", "CNAME", "SRV", "TLSA", "HTTPS", "A", "AAAA":
		return true
	default:
		return false
	}
}

func canonicalRecordValue(rrType, value string) string {
	typ := strings.ToUpper(strings.TrimSpace(rrType))
	v := strings.TrimSpace(value)
	switch typ {
	case "CNAME":
		return normalizeDNSName(v)
	case "MX":
		return canonicalMXValue(v)
	case "SRV":
		return canonicalSRVValue(v)
	case "TLSA":
		return canonicalTLSAValue(v)
	case "HTTPS":
		return canonicalHTTPSValue(v)
	case "A", "AAAA":
		return canonicalIPValue(v)
	case "TXT":
		return strings.TrimSpace(v)
	default:
		return v
	}
}

func canonicalMXValue(v string) string {
	parts := strings.Fields(v)
	if len(parts) != 2 {
		return strings.ToLower(v)
	}
	return parts[0] + " " + normalizeDNSName(parts[1])
}

func canonicalSRVValue(v string) string {
	parts := strings.Fields(v)
	if len(parts) != 4 {
		return strings.ToLower(v)
	}
	return parts[0] + " " + parts[1] + " " + parts[2] + " " + normalizeDNSName(parts[3])
}

func canonicalTLSAValue(v string) string {
	parts := strings.Fields(v)
	if len(parts) < 4 {
		return strings.ToLower(v)
	}
	return parts[0] + " " + parts[1] + " " + parts[2] + " " + strings.ToLower(strings.Join(parts[3:], ""))
}

func canonicalHTTPSValue(v string) string {
	if canon, err := dns01.CanonicalHTTPSData(v); err == nil {
		return canon
	}
	return strings.TrimSpace(v)
}

func canonicalIPValue(v string) string {
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return strings.ToLower(v)
	}
	return addr.Unmap().String()
}

var exactTXTPrefixes = map[string]string{
	"spf":           "v=spf1",
	"spf chunk":     "v=spf1",
	"dmarc":         "v=dmarc1",
	"bimi":          "v=bimi1",
	"mta-sts":       "v=stsv1",
	"tls reporting": "v=tlsrptv1",
}

// managedTXTPrefix identifies the prefix scope for non-destructive TXT replacement.
func managedTXTPrefix(label, fqdn string) string {
	l := strings.ToLower(strings.TrimSpace(label))
	if p, ok := exactTXTPrefixes[l]; ok {
		return p
	}
	if strings.HasPrefix(l, "dkim") || strings.Contains(l, "dav txt") {
		return txtPrefixFromLabel(l)
	}
	return txtPrefixFromFQDN(normalizeDNSName(fqdn))
}

func txtPrefixFromLabel(l string) string {
	if strings.HasPrefix(l, "dkim") {
		return "v=dkim1"
	}
	return "path="
}

func txtPrefixFromFQDN(n string) string {
	rules := []struct {
		match  string
		prefix string
		substr bool
	}{
		{"_dmarc.", "v=dmarc1", false},
		{"._domainkey.", "v=dkim1", true},
		{"default._bimi.", "v=bimi1", false},
		{"_mta-sts.", "v=stsv1", false},
		{"_smtp._tls.", "v=tlsrptv1", false},
		{"_caldavs._tcp.", "path=", false},
		{"_carddavs._tcp.", "path=", false},
	}
	for _, r := range rules {
		if r.substr && strings.Contains(n, r.match) {
			return r.prefix
		}
		if !r.substr && strings.HasPrefix(n, r.match) {
			return r.prefix
		}
	}
	return ""
}

func desiredToLibdnsRecord(zone string, rec DesiredRecord, ttlSec int) (libdns.Record, error) {
	rel := relativeDNSName(rec.Name, zone)
	ttl := time.Duration(ttlSec) * time.Second
	typ := strings.ToUpper(strings.TrimSpace(rec.Type))
	switch typ {
	case "TXT":
		return libdns.TXT{Name: rel, TTL: ttl, Text: rec.Value}, nil
	case "CNAME":
		return libdns.CNAME{Name: rel, TTL: ttl, Target: normalizeDNSName(rec.Value)}, nil
	case "MX":
		return desiredMXToLibdns(rel, ttl, rec.Value)
	case "SRV":
		return desiredSRVToLibdns(rel, ttl, rec.Value)
	case "A", "AAAA":
		addr, err := netip.ParseAddr(strings.TrimSpace(rec.Value))
		if err != nil {
			return nil, err
		}
		return libdns.Address{Name: rel, TTL: ttl, IP: addr.Unmap()}, nil
	case "TLSA":
		return libdns.RR{Name: rel, TTL: ttl, Type: "TLSA", Data: canonicalTLSAValue(rec.Value)}, nil
	case "HTTPS":
		canon, err := dns01.CanonicalHTTPSData(rec.Value)
		if err != nil {
			return nil, err
		}
		return libdns.RR{Name: rel, TTL: ttl, Type: "HTTPS", Data: canon}, nil
	default:
		return nil, fmt.Errorf("dnssync: unsupported record type %q", rec.Type)
	}
}

func desiredMXToLibdns(rel string, ttl time.Duration, raw string) (libdns.Record, error) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) != 2 {
		return nil, fmt.Errorf("dnssync: invalid MX value %q", raw)
	}
	pref, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return nil, err
	}
	return libdns.MX{Name: rel, TTL: ttl, Preference: uint16(pref), Target: normalizeDNSName(parts[1])}, nil
}

func desiredSRVToLibdns(rel string, ttl time.Duration, raw string) (libdns.Record, error) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) != 4 {
		return nil, fmt.Errorf("dnssync: invalid SRV value %q", raw)
	}
	prio, err := parseU16(parts[0])
	if err != nil {
		return nil, err
	}
	weight, err := parseU16(parts[1])
	if err != nil {
		return nil, err
	}
	port, err := parseU16(parts[2])
	if err != nil {
		return nil, err
	}
	svc, proto, owner := splitSRVRelName(rel)
	return libdns.SRV{
		Service: svc, Transport: proto, Name: owner,
		TTL: ttl, Priority: prio, Weight: weight, Port: port, Target: normalizeDNSName(parts[3]),
	}, nil
}

func parseU16(s string) (uint16, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}
	return uint16(v), nil
}

func splitSRVRelName(rel string) (service, transport, owner string) {
	parts := strings.Split(strings.TrimSpace(rel), ".")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "_") || !strings.HasPrefix(parts[1], "_") {
		return "", "", rel
	}
	rest := "@"
	if len(parts) > 2 {
		rest = strings.Join(parts[2:], ".")
	}
	return strings.TrimPrefix(parts[0], "_"), strings.TrimPrefix(parts[1], "_"), rest
}

func libdnsRecordFQDN(zone string, rec libdns.Record) string {
	rr := rec.RR()
	n := normalizeDNSName(rr.Name)
	z := normalizeDNSName(zone)
	if n == "" || n == "@" {
		return z
	}
	if n == z || strings.HasSuffix(n, "."+z) {
		return n
	}
	return n + "." + z
}
