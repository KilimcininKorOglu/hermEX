package admin

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"hermex/internal/directory"
)

// PTRLookup resolves reverse DNS PTR hostnames for an IP address.
type PTRLookup interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// EgressFCrDNSResult describes forward-confirmed reverse DNS verification (RFC 1912 §2.1)
// and SMTP HELO alignment for one outbound egress IP.
type EgressFCrDNSResult struct {
	IP           string   `json:"ip"`
	PTRArpa      string   `json:"ptr_arpa"`
	ExpectedHost string   `json:"expected_host"`
	PTRRecords   []string `json:"ptr_records,omitempty"`
	ForwardAddrs []string `json:"forward_addrs,omitempty"`
	PTROK        bool     `json:"ptr_ok"`
	ForwardOK    bool     `json:"forward_ok"`
	HELOMatch    bool     `json:"helo_match"`
	OK           bool     `json:"ok"`
	Failed       bool     `json:"failed,omitempty"`
	Detail       string   `json:"detail"`
}

// ReverseArpaName returns the in-addr.arpa or ip6.arpa reverse DNS name for ip.
func ReverseArpaName(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	var parts [32]string
	const hexDigits = "0123456789abcdef"
	idx := 0
	for i := len(b) - 1; i >= 0; i-- {
		parts[idx] = string(hexDigits[b[i]&0x0f])
		parts[idx+1] = string(hexDigits[b[i]>>4])
		idx += 2
	}
	return strings.Join(parts[:], ".") + ".ip6.arpa"
}

// CheckEgressIPFCrDNS verifies PTR resolution, forward A/AAAA confirmation, and HELO host match.
func CheckEgressIPFCrDNS(ctx context.Context, r DNSResolver, ip, heloName, ptrHost string) EgressFCrDNSResult {
	normIP := normalizeIPString(ip)
	expected := canonicalDNSHost(ptrHost)
	if expected == "" {
		expected = canonicalDNSHost(heloName)
	}
	res := EgressFCrDNSResult{
		IP:           normIP,
		PTRArpa:      ReverseArpaName(normIP),
		ExpectedHost: expected,
	}
	ptrLookup, ok := r.(PTRLookup)
	if !ok {
		res.Failed = true
		res.Detail = "resolver does not support PTR LookupAddr"
		return res
	}
	ptrs, err := ptrLookup.LookupAddr(ctx, normIP)
	if lookupFailed(err) {
		res.Failed = true
		res.Detail = "PTR lookup failed for " + normIP + ": " + err.Error()
		return res
	}
	return evalEgressPTRAndForward(ctx, r, res, ptrs, heloName)
}

func evalEgressPTRAndForward(ctx context.Context, r DNSResolver, res EgressFCrDNSResult, rawPTRs []string, heloName string) EgressFCrDNSResult {
	ptrs := cleanHostList(rawPTRs)
	res.PTRRecords = ptrs
	if len(ptrs) == 0 {
		res.Detail = "no PTR record for " + res.IP
		return res
	}
	res.PTROK = res.ExpectedHost == "" || containsFold(ptrs, res.ExpectedHost)
	helo := canonicalDNSHost(heloName)
	res.HELOMatch = helo == "" || containsFold(ptrs, helo)
	targetHost := pickForwardTarget(res.ExpectedHost, ptrs)
	addrs, fErr := r.LookupHost(ctx, targetHost)
	if lookupFailed(fErr) {
		res.Failed = true
		res.Detail = "forward A/AAAA lookup failed for " + targetHost + ": " + fErr.Error()
		return res
	}
	res.ForwardAddrs = cleanIPList(addrs)
	res.ForwardOK = containsFold(res.ForwardAddrs, res.IP)
	res.OK = res.PTROK && res.ForwardOK && res.HELOMatch
	res.Detail = formatFCrDNSDetail(res, targetHost)
	return res
}

func formatFCrDNSDetail(res EgressFCrDNSResult, targetHost string) string {
	ptrSummary := strings.Join(res.PTRRecords, ", ")
	if res.OK {
		return fmt.Sprintf("PTR %s -> %s -> %s", res.IP, ptrSummary, strings.Join(res.ForwardAddrs, ", "))
	}
	var problems []string
	if !res.PTROK {
		problems = append(problems, fmt.Sprintf("PTR=%s expected %s", ptrSummary, res.ExpectedHost))
	}
	if !res.HELOMatch {
		problems = append(problems, "PTR does not match HELO")
	}
	if !res.ForwardOK {
		problems = append(problems, fmt.Sprintf("%s A/AAAA=%v does not contain %s", targetHost, res.ForwardAddrs, res.IP))
	}
	return strings.Join(problems, "; ")
}

func pickForwardTarget(expected string, ptrs []string) string {
	if expected != "" && containsFold(ptrs, expected) {
		return expected
	}
	return ptrs[0]
}

func canonicalDNSHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func normalizeIPString(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return addr.Unmap().String()
}

func cleanHostList(raw []string) []string {
	out := make([]string, 0, len(raw))
	for i := range raw {
		h := canonicalDNSHost(raw[i])
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

func cleanIPList(raw []string) []string {
	out := make([]string, 0, len(raw))
	for i := range raw {
		ip := normalizeIPString(raw[i])
		if ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

func containsFold(list []string, target string) bool {
	for i := range list {
		if strings.EqualFold(list[i], target) {
			return true
		}
	}
	return false
}

type domainEgressIPResolver interface {
	ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error)
}

func (s *Server) domainEgressIPs(domain string) []directory.EgressIP {
	if s.dir == nil {
		return nil
	}
	resolver, ok := s.dir.(domainEgressIPResolver)
	if !ok {
		return nil
	}
	poolName, ips, err := resolver.ResolveDomainEgressIPs(domain)
	if err != nil || poolName == "" {
		return nil
	}
	return ips
}
