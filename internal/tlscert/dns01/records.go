package dns01

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"

	"hermex/internal/directory"
)

// FullRecordProvider supports reading, replacing, appending, and deleting
// multiple DNS record types (MX, TXT, CNAME, SRV, TLSA, HTTPS, A, AAAA).
type FullRecordProvider interface {
	Provider
	libdns.RecordGetter
	libdns.RecordSetter
}

// RecordQuery identifies a specific (FQDN or relative name, RR type) lookup
// for providers such as RFC 2136 where AXFR may be disabled.
type RecordQuery struct {
	Name string
	Type string
}

// TargetedRecordGetter optionally queries only the requested (name, type) pairs.
type TargetedRecordGetter interface {
	GetRecordsForNames(ctx context.Context, zone string, queries []RecordQuery) ([]libdns.Record, error)
}

// BuildFull constructs a FullRecordProvider for managed DNS synchronization.
// Providers limited to _acme-challenge TXT (such as acme-dns) return an explicit error.
func BuildFull(cfg directory.ACMEDNSProvider) (FullRecordProvider, error) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provider), directory.ACMEDNSProviderAcmeDNS) {
		return nil, errors.New("dns01: acmedns provider only supports _acme-challenge TXT records")
	}
	prov, err := Build(cfg)
	if err != nil {
		return nil, err
	}
	full, ok := prov.(FullRecordProvider)
	if !ok {
		return nil, fmt.Errorf("dns01: provider %q does not support full record management", cfg.Provider)
	}
	return full, nil
}

type normalizedRR struct {
	Type       string
	RelName    string
	FQDN       string
	TTL        int
	Data       string
	Priority   uint16
	Weight     uint16
	Port       uint16
	Target     string
	IP         netip.Addr
	Usage      uint8
	Selector   uint8
	Matching   uint8
	CertHex    string
	HTTPSValue string
	Text       string
	Raw        libdns.Record
}

func normalizeRR(rec libdns.Record, zone string, fallbackTTL time.Duration) (normalizedRR, error) {
	rr := rec.RR()
	typ := strings.ToUpper(strings.TrimSpace(rr.Type))
	if typ == "" {
		typ = "TXT"
	}
	out := normalizedRR{
		Type:    typ,
		RelName: relName(rr.Name, zone),
		FQDN:    absFQDN(rr.Name, zone),
		TTL:     recordTTLSeconds(rr, fallbackTTL),
		Data:    strings.TrimSpace(rr.Data),
		Raw:     rec,
	}
	if err := fillNormalizedRRFields(&out); err != nil {
		return normalizedRR{}, err
	}
	return out, nil
}

func fillNormalizedRRFields(out *normalizedRR) error {
	switch out.Type {
	case "TXT":
		out.Text = unquoteJoinedTXT(out.Raw.RR().Data)
		out.Data = out.Text
		return nil
	case "CNAME":
		out.Target = normalizeTargetHost(out.Data)
		out.Data = out.Target
		return nil
	case "MX":
		return fillMXFields(out)
	case "SRV":
		return fillSRVFields(out)
	case "TLSA":
		return fillTLSAFields(out)
	case "HTTPS":
		return fillHTTPSFields(out)
	case "A", "AAAA":
		return fillAddressFields(out)
	default:
		return fmt.Errorf("dns01: unsupported record type %q", out.Type)
	}
}

func fillMXFields(out *normalizedRR) error {
	pref, target, err := parseMXData(out.Data)
	if err != nil {
		return err
	}
	out.Priority = pref
	out.Target = target
	out.Data = fmt.Sprintf("%d %s", pref, target)
	return nil
}

func fillSRVFields(out *normalizedRR) error {
	prio, weight, port, target, err := parseSRVData(out.Data)
	if err != nil {
		return err
	}
	out.Priority = prio
	out.Weight = weight
	out.Port = port
	out.Target = target
	out.Data = fmt.Sprintf("%d %d %d %s", prio, weight, port, target)
	return nil
}

func fillTLSAFields(out *normalizedRR) error {
	usage, sel, matching, certHex, err := parseTLSAData(out.Data)
	if err != nil {
		return err
	}
	out.Usage = usage
	out.Selector = sel
	out.Matching = matching
	out.CertHex = certHex
	out.Data = fmt.Sprintf("%d %d %d %s", usage, sel, matching, certHex)
	return nil
}

func fillHTTPSFields(out *normalizedRR) error {
	prio, target, params, err := parseHTTPSData(out.Data)
	if err != nil {
		return err
	}
	out.Priority = prio
	out.Target = target
	out.HTTPSValue = params
	out.Data = formatHTTPSData(prio, target, params, false)
	return nil
}

// CanonicalHTTPSData validates and normalizes an RFC 9460 HTTPS (type 65)
// presentation value so parameter order and optional quoting compare equal.
func CanonicalHTTPSData(raw string) (string, error) {
	prio, target, params, err := parseHTTPSData(raw)
	if err != nil {
		return "", err
	}
	return formatHTTPSData(prio, target, params, false), nil
}

func parseHTTPSData(raw string) (uint16, string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, "", "", errors.New("dns01: empty HTTPS data")
	}
	parsed, err := dns.NewRR("_ 300 IN HTTPS " + trimmed)
	if err != nil {
		return 0, "", "", fmt.Errorf("dns01: invalid HTTPS data %q: %w", raw, err)
	}
	rec, ok := parsed.(*dns.HTTPS)
	if !ok {
		return 0, "", "", fmt.Errorf("dns01: invalid HTTPS record %q", raw)
	}
	return rec.Priority, normalizeHTTPSTarget(rec.Target), formatHTTPSSvcParams(rec.Value), nil
}

func normalizeHTTPSTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" || t == "." {
		return "."
	}
	return normalizeTargetHost(t)
}

func formatHTTPSSvcParams(vals []dns.SVCBKeyValue) string {
	if len(vals) == 0 {
		return ""
	}
	sorted := slices.Clone(vals)
	slices.SortFunc(sorted, func(a, b dns.SVCBKeyValue) int {
		if a.Key() < b.Key() {
			return -1
		}
		if a.Key() > b.Key() {
			return 1
		}
		return 0
	})
	parts := make([]string, 0, len(sorted))
	for i := range sorted {
		kv := sorted[i]
		if kv.Key() == dns.SVCB_NO_DEFAULT_ALPN {
			parts = append(parts, kv.Key().String())
			continue
		}
		parts = append(parts, kv.Key().String()+`="`+kv.String()+`"`)
	}
	return strings.Join(parts, " ")
}

func formatHTTPSData(prio uint16, target, params string, dotTarget bool) string {
	t := normalizeHTTPSTarget(target)
	if t != "." && dotTarget {
		t += "."
	}
	if params == "" {
		return fmt.Sprintf("%d %s", prio, t)
	}
	return fmt.Sprintf("%d %s %s", prio, t, params)
}

func fillAddressFields(out *normalizedRR) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(out.Data))
	if err != nil {
		return fmt.Errorf("dns01: invalid %s address %q: %w", out.Type, out.Data, err)
	}
	addr = addr.Unmap()
	out.IP = addr
	out.Data = addr.String()
	if addr.Is6() {
		out.Type = "AAAA"
	} else {
		out.Type = "A"
	}
	return nil
}

func normalizeTargetHost(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func parseMXData(raw string) (uint16, string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 2 {
		return 0, "", fmt.Errorf("dns01: invalid MX data %q", raw)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("dns01: invalid MX priority %q: %w", fields[0], err)
	}
	return uint16(pref), normalizeTargetHost(fields[1]), nil
}

func parseSRVData(raw string) (uint16, uint16, uint16, string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 4 {
		return 0, 0, 0, "", fmt.Errorf("dns01: invalid SRV data %q", raw)
	}
	prio, err := parseUint16Field(fields[0], "SRV priority")
	if err != nil {
		return 0, 0, 0, "", err
	}
	weight, err := parseUint16Field(fields[1], "SRV weight")
	if err != nil {
		return 0, 0, 0, "", err
	}
	port, err := parseUint16Field(fields[2], "SRV port")
	if err != nil {
		return 0, 0, 0, "", err
	}
	return prio, weight, port, normalizeTargetHost(fields[3]), nil
}

func parseTLSAData(raw string) (uint8, uint8, uint8, string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) < 4 {
		return 0, 0, 0, "", fmt.Errorf("dns01: invalid TLSA data %q", raw)
	}
	usage, err := parseUint8Field(fields[0], "TLSA usage")
	if err != nil {
		return 0, 0, 0, "", err
	}
	sel, err := parseUint8Field(fields[1], "TLSA selector")
	if err != nil {
		return 0, 0, 0, "", err
	}
	matching, err := parseUint8Field(fields[2], "TLSA matching type")
	if err != nil {
		return 0, 0, 0, "", err
	}
	certHex := strings.ToLower(strings.Join(fields[3:], ""))
	return usage, sel, matching, certHex, nil
}

func parseUint16Field(s, label string) (uint16, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("dns01: invalid %s %q: %w", label, s, err)
	}
	return uint16(v), nil
}

func parseUint8Field(s, label string) (uint8, error) {
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("dns01: invalid %s %q: %w", label, s, err)
	}
	return uint8(v), nil
}

// splitTXT255 splits a TXT value into chunks of at most 255 bytes per RFC 1035 section 3.3.14.
func splitTXT255(s string) []string {
	if s == "" {
		return []string{""}
	}
	const chunkSize = 255
	out := make([]string, 0, (len(s)/chunkSize)+1)
	for len(s) > chunkSize {
		out = append(out, s[:chunkSize])
		s = s[chunkSize:]
	}
	out = append(out, s)
	return out
}

// formatQuotedTXT renders a TXT value as quoted RFC 1035 255-byte character strings.
func formatQuotedTXT(s string) string {
	chunks := splitTXT255(s)
	quoted := make([]string, len(chunks))
	for i := range chunks {
		quoted[i] = strconv.Quote(chunks[i])
	}
	return strings.Join(quoted, " ")
}

// unquoteJoinedTXT parses one or more quoted TXT strings back into a single unquoted value.
func unquoteJoinedTXT(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	parts, ok := parseQuotedChunks(s)
	if !ok {
		return unquoteTXTValue(s)
	}
	return strings.Join(parts, "")
}

func parseQuotedChunks(s string) ([]string, bool) {
	var parts []string
	rest := strings.TrimSpace(s)
	for len(rest) > 0 {
		end := findClosingQuote(rest)
		if end <= 0 {
			return nil, false
		}
		uq, err := strconv.Unquote(rest[:end+1])
		if err != nil {
			return nil, false
		}
		parts = append(parts, uq)
		rest = strings.TrimSpace(rest[end+1:])
	}
	return parts, true
}

func findClosingQuote(s string) int {
	if len(s) < 2 || s[0] != '"' {
		return -1
	}
	escaped := false
	for i := 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func toConcreteLibdnsRecord(zone, name, rrType string, ttl int, data string, provData any) (libdns.Record, error) {
	rel := relName(name, zone)
	dur := time.Duration(ttl) * time.Second
	typ := strings.ToUpper(strings.TrimSpace(rrType))
	switch typ {
	case "TXT":
		return libdns.TXT{Name: rel, TTL: dur, Text: unquoteJoinedTXT(data), ProviderData: provData}, nil
	case "CNAME":
		return libdns.CNAME{Name: rel, TTL: dur, Target: normalizeTargetHost(data), ProviderData: provData}, nil
	case "MX":
		pref, target, err := parseMXData(data)
		if err != nil {
			return nil, err
		}
		return libdns.MX{Name: rel, TTL: dur, Preference: pref, Target: target, ProviderData: provData}, nil
	case "SRV":
		return buildConcreteSRV(rel, dur, data, provData)
	case "A", "AAAA":
		addr, err := netip.ParseAddr(strings.TrimSpace(data))
		if err != nil {
			return nil, err
		}
		return libdns.Address{Name: rel, TTL: dur, IP: addr.Unmap(), ProviderData: provData}, nil
	case "HTTPS":
		canon, err := CanonicalHTTPSData(data)
		if err != nil {
			return nil, err
		}
		return libdns.RR{Name: rel, TTL: dur, Type: "HTTPS", Data: canon}, nil
	default:
		return libdns.RR{Name: rel, TTL: dur, Type: typ, Data: normalizeOpaqueData(typ, data)}, nil
	}
}

func buildConcreteSRV(rel string, dur time.Duration, data string, provData any) (libdns.Record, error) {
	prio, weight, port, target, err := parseSRVData(data)
	if err != nil {
		return nil, err
	}
	svc, proto, owner := splitSRVRelName(rel)
	return libdns.SRV{
		Service: svc, Transport: proto, Name: owner,
		TTL: dur, Priority: prio, Weight: weight, Port: port, Target: target,
		ProviderData: provData,
	}, nil
}

func splitSRVRelName(rel string) (service, transport, owner string) {
	parts := strings.Split(strings.TrimSpace(rel), ".")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "_") || !strings.HasPrefix(parts[1], "_") {
		return "", "", rel
	}
	svc := strings.TrimPrefix(parts[0], "_")
	proto := strings.TrimPrefix(parts[1], "_")
	rest := "@"
	if len(parts) > 2 {
		rest = strings.Join(parts[2:], ".")
	}
	return svc, proto, rest
}

func normalizeOpaqueData(typ, data string) string {
	if typ == "TLSA" {
		usage, sel, matching, certHex, err := parseTLSAData(data)
		if err == nil {
			return fmt.Sprintf("%d %d %d %s", usage, sel, matching, certHex)
		}
	}
	return strings.TrimSpace(data)
}

func groupNormalizedByKey(recs []normalizedRR) map[rrsetKey][]normalizedRR {
	out := make(map[rrsetKey][]normalizedRR)
	for i := range recs {
		k := rrsetKey{FQDN: recs[i].FQDN, Type: recs[i].Type}
		out[k] = append(out[k], recs[i])
	}
	return out
}

type rrsetKey struct {
	FQDN string
	Type string
}

func normalizeRecordSlice(recs []libdns.Record, zone string) ([]normalizedRR, error) {
	out := make([]normalizedRR, 0, len(recs))
	for _, r := range recs {
		n, err := normalizeRR(r, zone, defaultHTTPTTL)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func extractNormalizedValues(recs []normalizedRR, quoteTXT, dotTarget bool) []string {
	seen := make(map[string]bool, len(recs))
	out := make([]string, 0, len(recs))
	for i := range recs {
		v := formatProviderRecordValue(recs[i], quoteTXT, dotTarget)
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func formatProviderRecordValue(n normalizedRR, quoteTXT, dotTarget bool) string {
	switch n.Type {
	case "TXT":
		if quoteTXT {
			return formatQuotedTXT(n.Text)
		}
		return n.Text
	case "CNAME":
		return maybeDot(n.Target, dotTarget)
	case "MX":
		return fmt.Sprintf("%d %s", n.Priority, maybeDot(n.Target, dotTarget))
	case "SRV":
		return fmt.Sprintf("%d %d %d %s", n.Priority, n.Weight, n.Port, maybeDot(n.Target, dotTarget))
	case "TLSA":
		return fmt.Sprintf("%d %d %d %s", n.Usage, n.Selector, n.Matching, n.CertHex)
	case "HTTPS":
		return formatHTTPSData(n.Priority, n.Target, n.HTTPSValue, dotTarget)
	default:
		return n.Data
	}
}

func maybeDot(host string, dot bool) string {
	h := normalizeTargetHost(host)
	if dot && h != "" {
		return h + "."
	}
	return h
}

func mergeStringSet(existing, add []string) []string {
	seen := make(map[string]bool, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, v := range existing {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func subtractNormalizedValues(existing, remove []string) (kept, deleted []string) {
	rmSet := make(map[string]bool, len(remove))
	clearAll := len(remove) == 0
	for _, r := range remove {
		norm := strings.ToLower(strings.TrimSpace(r))
		if norm == "" {
			clearAll = true
		} else {
			rmSet[norm] = true
		}
	}
	for _, v := range existing {
		norm := strings.ToLower(strings.TrimSpace(v))
		if clearAll || rmSet[norm] {
			deleted = append(deleted, v)
		} else {
			kept = append(kept, v)
		}
	}
	return kept, deleted
}
