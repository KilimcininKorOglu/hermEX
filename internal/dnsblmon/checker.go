// Package dnsblmon implements RFC 5782 DNSBL queries, health validation,
// query-blocked filtering, and outbound IP discovery for reputation monitoring.
package dnsblmon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
)

const (
	rfc5782TestListedIP   = "127.0.0.2"
	rfc5782TestUnlistedIP = "127.0.0.1"
	maxLookupConcurrency  = 6
)

// Resolver defines the DNS operations needed for DNSBL monitoring.
// *net.Resolver and admin.DNSResolver both satisfy this interface.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type ipLookupResolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// Target represents one deduplicated IP address to scan across DNSBL providers.
type Target struct {
	IP          string   `json:"ip"`
	Sources     []string `json:"sources"`
	EgressIPIDs []int64  `json:"egress_ip_ids"`
	PoolIDs     []int64  `json:"pool_ids"`
}

// ProviderHealth records the RFC 5782 test-entry result for one DNSBL zone.
type ProviderHealth struct {
	Zone      string `json:"zone"`
	Health    string `json:"health"`
	Detail    string `json:"detail"`
	CheckedAt int64  `json:"checked_at"`
}

// IPCheckResult holds the aggregated DNSBL check outcome for one target IP.
type IPCheckResult struct {
	IP          string                   `json:"ip"`
	Sources     []string                 `json:"sources"`
	EgressIPIDs []int64                  `json:"egress_ip_ids"`
	PoolIDs     []int64                  `json:"pool_ids"`
	Status      string                   `json:"status"`
	Hits        []directory.DNSBLZoneHit `json:"hits"`
	Errors      []string                 `json:"errors,omitempty"`
	Skipped     []string                 `json:"skipped,omitempty"`
}

// ReverseIPQuery builds an RFC 5782 §2.1 IPv4 or §2.4 IPv6 reverse lookup hostname.
func ReverseIPQuery(ipStr, zone string) (query string, isIPv6 bool, err error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if cleanZone == "" {
		return "", false, errors.New("dnsblmon: empty DNSBL zone")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", false, fmt.Errorf("dnsblmon: invalid IP %q: %w", ipStr, err)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.%s", b[3], b[2], b[1], b[0], cleanZone), false, nil
	}
	return buildIPv6Query(addr.As16(), cleanZone), true, nil
}

func buildIPv6Query(b [16]byte, zone string) string {
	const hexChars = "0123456789abcdef"
	parts := make([]string, 0, 33)
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, string(hexChars[b[i]&0x0f]), string(hexChars[b[i]>>4]))
	}
	parts = append(parts, zone)
	return strings.Join(parts, ".")
}

// IsQueryBlockedCode reports whether ip4 is a known DNSBL resolver-policy or
// error return code (for example Spamhaus 127.255.255.252/254/255 or 127.0.1.255).
func IsQueryBlockedCode(ip4 net.IP) bool {
	if ip4 == nil {
		return false
	}
	v4 := ip4.To4()
	if v4 == nil {
		return false
	}
	switch v4.String() {
	case "127.255.255.252", "127.255.255.254", "127.255.255.255", "127.0.1.255":
		return true
	default:
		return false
	}
}

func lookupIPv4(ctx context.Context, res Resolver, qname string, timeout time.Duration) ([]net.IP, error) {
	if res == nil {
		return nil, errors.New("dnsblmon: nil resolver")
	}
	qctx, cancel := context.WithTimeout(ctx, normalizeTimeout(timeout))
	defer cancel()
	if ipRes, ok := res.(ipLookupResolver); ok {
		return ipRes.LookupIP(qctx, "ip4", qname)
	}
	raw, err := res.LookupHost(qctx, qname)
	if err != nil {
		return nil, err
	}
	return parseIPv4Strings(raw), nil
}

func parseIPv4Strings(raw []string) []net.IP {
	out := make([]net.IP, 0, len(raw))
	for i := range raw {
		ip := net.ParseIP(strings.TrimSpace(raw[i]))
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4)
		}
	}
	return out
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func normalizeTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 5 * time.Second
	}
	return timeout
}

func providerQueryZone(p directory.DNSBLProvider) (queryZone, displayZone string) {
	return antispam.ApplyDQSKey(p.Zone, p.QueryKey)
}

func redactProviderErr(err error, key string) string {
	if err == nil {
		return ""
	}
	return antispam.RedactKey(err.Error(), key)
}

// CheckProviderHealth validates a DNSBL zone against RFC 5782 §5 test entries:
// 127.0.0.2 MUST return a valid 127/8 listing and 127.0.0.1 MUST NOT be listed.
func CheckProviderHealth(ctx context.Context, res Resolver, provider directory.DNSBLProvider, timeout time.Duration) ProviderHealth {
	now := time.Now().UTC().Unix()
	queryZone, displayZone := providerQueryZone(provider)
	h := ProviderHealth{Zone: displayZone, Health: directory.DNSBLHealthUnknown, CheckedAt: now}
	if queryZone == "" {
		h.Health = directory.DNSBLHealthUnhealthy
		h.Detail = "missing query key or empty zone"
		return h
	}
	listed, err := probeZone(ctx, res, rfc5782TestListedIP, queryZone, timeout)
	if err != nil {
		h.Health = directory.DNSBLHealthUnhealthy
		h.Detail = "test record 127.0.0.2 lookup failed: " + redactProviderErr(err, provider.QueryKey)
		return h
	}
	if listed.blocked {
		h.Health = directory.DNSBLHealthQueryBlocked
		h.Detail = "query blocked by provider policy: " + strings.Join(listed.blockedCodes, ", ")
		return h
	}
	if len(listed.codes) == 0 {
		h.Health = directory.DNSBLHealthUnhealthy
		h.Detail = "RFC 5782 test record 127.0.0.2 is not listed"
		return h
	}
	return verifyUnlistedTestEntry(ctx, res, h, queryZone, provider.QueryKey, timeout)
}

func verifyUnlistedTestEntry(ctx context.Context, res Resolver, h ProviderHealth, queryZone, secret string, timeout time.Duration) ProviderHealth {
	unlisted, err := probeZone(ctx, res, rfc5782TestUnlistedIP, queryZone, timeout)
	if err != nil {
		h.Health = directory.DNSBLHealthUnhealthy
		h.Detail = "test record 127.0.0.1 lookup failed: " + redactProviderErr(err, secret)
		return h
	}
	if unlisted.blocked {
		h.Health = directory.DNSBLHealthQueryBlocked
		h.Detail = "query blocked by provider policy: " + strings.Join(unlisted.blockedCodes, ", ")
		return h
	}
	if len(unlisted.codes) > 0 {
		h.Health = directory.DNSBLHealthUnhealthy
		h.Detail = "wildcard detected: 127.0.0.1 returned " + strings.Join(unlisted.codes, ", ")
		return h
	}
	h.Health = directory.DNSBLHealthHealthy
	h.Detail = "RFC 5782 §5 test entries verified"
	return h
}

type probeResult struct {
	codes        []string
	blockedCodes []string
	blocked      bool
}

func probeZone(ctx context.Context, res Resolver, ipStr, zone string, timeout time.Duration) (probeResult, error) {
	qname, isV6, err := ReverseIPQuery(ipStr, zone)
	if err != nil || isV6 {
		return probeResult{}, err
	}
	ips, err := lookupIPv4(ctx, res, qname, timeout)
	if err != nil {
		if isNotFoundErr(err) {
			return probeResult{}, nil
		}
		return probeResult{}, err
	}
	return classifyLoopbackAnswers(ips, nil), nil
}

func classifyLoopbackAnswers(ips []net.IP, expected []string) probeResult {
	var out probeResult
	for i := range ips {
		v4 := ips[i].To4()
		if v4 == nil || v4[0] != 127 {
			continue
		}
		code := v4.String()
		if IsQueryBlockedCode(v4) {
			out.blocked = true
			if !slices.Contains(out.blockedCodes, code) {
				out.blockedCodes = append(out.blockedCodes, code)
			}
			continue
		}
		if len(expected) > 0 && !slices.Contains(expected, code) {
			continue
		}
		if !slices.Contains(out.codes, code) {
			out.codes = append(out.codes, code)
		}
	}
	sort.Strings(out.codes)
	sort.Strings(out.blockedCodes)
	return out
}

// CheckIPAgainstProviders queries target.IP against all enabled, healthy DNSBL providers concurrently.
func CheckIPAgainstProviders(
	ctx context.Context,
	res Resolver,
	target Target,
	providers []directory.DNSBLProvider,
	health map[string]ProviderHealth,
	timeout time.Duration,
) IPCheckResult {
	out := IPCheckResult{
		IP:          target.IP,
		Sources:     target.Sources,
		EgressIPIDs: target.EgressIPIDs,
		PoolIDs:     target.PoolIDs,
		Status:      directory.DNSBLIPStatusClean,
		Hits:        []directory.DNSBLZoneHit{},
	}
	eligible, skipped := filterEligibleProviders(target.IP, providers, health)
	out.Skipped = skipped
	if len(eligible) == 0 {
		return out
	}
	results := runConcurrentZoneQueries(ctx, res, target.IP, eligible, timeout)
	return aggregateZoneResults(out, results)
}

func filterEligibleProviders(ipStr string, providers []directory.DNSBLProvider, health map[string]ProviderHealth) (eligible []directory.DNSBLProvider, skipped []string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return nil, []string{"invalid IP"}
	}
	isV6 := addr.Unmap().Is6()
	for i := range providers {
		p := providers[i]
		if !p.Enabled {
			continue
		}
		if isV6 && !p.IPv6Supported {
			skipped = append(skipped, p.Zone+": ipv6 unsupported")
			continue
		}
		if h, ok := health[p.Zone]; ok && (h.Health == directory.DNSBLHealthUnhealthy || h.Health == directory.DNSBLHealthQueryBlocked) {
			skipped = append(skipped, p.Zone+": "+h.Health)
			continue
		}
		eligible = append(eligible, p)
	}
	return eligible, skipped
}

type zoneQueryOutcome struct {
	hit     *directory.DNSBLZoneHit
	errMsg  string
	skipped string
}

func runConcurrentZoneQueries(ctx context.Context, res Resolver, ipStr string, providers []directory.DNSBLProvider, timeout time.Duration) []zoneQueryOutcome {
	out := make([]zoneQueryOutcome, len(providers))
	sem := make(chan struct{}, maxLookupConcurrency)
	var wg sync.WaitGroup
	for i := range providers {
		wg.Add(1)
		go func(idx int, p directory.DNSBLProvider) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[idx] = querySingleProvider(ctx, res, ipStr, p, timeout)
		}(i, providers[i])
	}
	wg.Wait()
	return out
}

func querySingleProvider(ctx context.Context, res Resolver, ipStr string, p directory.DNSBLProvider, timeout time.Duration) zoneQueryOutcome {
	queryZone, displayZone := providerQueryZone(p)
	if queryZone == "" {
		return zoneQueryOutcome{skipped: displayZone + ": missing query key"}
	}
	qname, isV6, err := ReverseIPQuery(ipStr, queryZone)
	if err != nil {
		return zoneQueryOutcome{errMsg: displayZone + ": " + redactProviderErr(err, p.QueryKey)}
	}
	if isV6 && !p.IPv6Supported {
		return zoneQueryOutcome{skipped: displayZone + ": ipv6 unsupported"}
	}
	ips, err := lookupIPv4(ctx, res, qname, timeout)
	if err != nil {
		if isNotFoundErr(err) {
			return zoneQueryOutcome{}
		}
		return zoneQueryOutcome{errMsg: displayZone + ": " + redactProviderErr(err, p.QueryKey)}
	}
	classified := classifyLoopbackAnswers(ips, p.ExpectedCodes)
	if classified.blocked && len(classified.codes) == 0 {
		return zoneQueryOutcome{skipped: displayZone + ": query_blocked (" + strings.Join(classified.blockedCodes, ",") + ")"}
	}
	if len(classified.codes) == 0 {
		return zoneQueryOutcome{}
	}
	return zoneQueryOutcome{hit: &directory.DNSBLZoneHit{
		Zone:       displayZone,
		Name:       p.Name,
		InfoURL:    p.InfoURL,
		Codes:      classified.codes,
		TXTReasons: redactTXTReasons(lookupTXTReasons(ctx, res, qname, timeout), p.QueryKey),
		Weight:     p.Weight,
	}}
}

func redactTXTReasons(reasons []string, secret string) []string {
	if secret == "" || len(reasons) == 0 {
		return reasons
	}
	out := make([]string, len(reasons))
	for i := range reasons {
		out[i] = antispam.RedactKey(reasons[i], secret)
	}
	return out
}

func lookupTXTReasons(ctx context.Context, res Resolver, qname string, timeout time.Duration) []string {
	qctx, cancel := context.WithTimeout(ctx, normalizeTimeout(timeout))
	defer cancel()
	txts, err := res.LookupTXT(qctx, qname)
	if err != nil || len(txts) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(txts), 3))
	for i := range txts {
		clean := strings.TrimSpace(txts[i])
		if clean == "" {
			continue
		}
		out = append(out, clean)
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func aggregateZoneResults(out IPCheckResult, outcomes []zoneQueryOutcome) IPCheckResult {
	for i := range outcomes {
		if outcomes[i].hit != nil {
			out.Hits = append(out.Hits, *outcomes[i].hit)
		}
		if outcomes[i].errMsg != "" {
			out.Errors = append(out.Errors, outcomes[i].errMsg)
		}
		if outcomes[i].skipped != "" {
			out.Skipped = append(out.Skipped, outcomes[i].skipped)
		}
	}
	if len(out.Hits) > 0 {
		out.Status = directory.DNSBLIPStatusListed
	} else if len(out.Errors) > 0 && len(out.Errors) == len(outcomes) {
		out.Status = directory.DNSBLIPStatusError
	}
	return out
}

// DiscoverTargets collects and deduplicates egress IPs, resolved public server IPs, and extra manual IPs.
func DiscoverTargets(
	ctx context.Context,
	res Resolver,
	egressIPs []directory.EgressIP,
	servers []directory.Server,
	systemHostname string,
	includeServerIPs bool,
	extraIPs []string,
) []Target {
	acc := map[string]*Target{}
	addEgressTargets(acc, egressIPs)
	if includeServerIPs {
		addServerTargets(ctx, res, acc, servers, systemHostname)
	}
	addExtraTargets(acc, extraIPs)
	keys := make([]string, 0, len(acc))
	for k := range acc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Target, 0, len(keys))
	for i := range keys {
		t := *acc[keys[i]]
		sort.Strings(t.Sources)
		out = append(out, t)
	}
	return out
}

func ensureTarget(acc map[string]*Target, rawIP string) (*Target, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return nil, false
	}
	norm := addr.Unmap().String()
	t, ok := acc[norm]
	if !ok {
		t = &Target{IP: norm, Sources: []string{}, EgressIPIDs: []int64{}, PoolIDs: []int64{}}
		acc[norm] = t
	}
	return t, true
}

func addEgressTargets(acc map[string]*Target, egressIPs []directory.EgressIP) {
	for i := range egressIPs {
		ip := egressIPs[i]
		if !ip.Enabled {
			continue
		}
		t, ok := ensureTarget(acc, ip.IP)
		if !ok {
			continue
		}
		appendUniqueStr(&t.Sources, fmt.Sprintf("egress:pool-%d", ip.PoolID))
		appendUniqueID(&t.EgressIPIDs, ip.ID)
		appendUniqueID(&t.PoolIDs, ip.PoolID)
	}
}

func addServerTargets(ctx context.Context, res Resolver, acc map[string]*Target, servers []directory.Server, systemHostname string) {
	if res == nil {
		return
	}
	seenHosts := map[string]bool{}
	for i := range servers {
		srv := servers[i]
		if !srv.Enabled || strings.TrimSpace(srv.Hostname) == "" {
			continue
		}
		resolvePublicServerHost(ctx, res, acc, seenHosts, srv.Hostname, fmt.Sprintf("server:%s", srv.Name))
	}
	if strings.TrimSpace(systemHostname) != "" {
		resolvePublicServerHost(ctx, res, acc, seenHosts, systemHostname, "server:primary")
	}
}

func resolvePublicServerHost(ctx context.Context, res Resolver, acc map[string]*Target, seen map[string]bool, host, source string) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if clean == "" || seen[clean] {
		return
	}
	seen[clean] = true
	qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := res.LookupHost(qctx, clean)
	if err != nil {
		return
	}
	for i := range addrs {
		addr, pErr := netip.ParseAddr(strings.TrimSpace(addrs[i]))
		if pErr != nil || !isPublicUnicast(addr.Unmap()) {
			continue
		}
		if t, ok := ensureTarget(acc, addr.Unmap().String()); ok {
			appendUniqueStr(&t.Sources, source)
		}
	}
}

func addExtraTargets(acc map[string]*Target, extraIPs []string) {
	for i := range extraIPs {
		if t, ok := ensureTarget(acc, extraIPs[i]); ok {
			appendUniqueStr(&t.Sources, "manual")
		}
	}
}

func isPublicUnicast(addr netip.Addr) bool {
	return addr.IsValid() &&
		addr.IsGlobalUnicast() &&
		!addr.IsPrivate() &&
		!addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsMulticast() &&
		!addr.IsUnspecified()
}

func appendUniqueStr(dst *[]string, val string) {
	if !slices.Contains(*dst, val) {
		*dst = append(*dst, val)
	}
}

func appendUniqueID(dst *[]int64, val int64) {
	if val > 0 && !slices.Contains(*dst, val) {
		*dst = append(*dst, val)
	}
}
