// Package dmarctools provides RFC 7208 SPF lookup validation and flattening,
// RFC 7489 DMARC record generation and policy simulation, and RFC 6591 ruf PII redaction.
package dmarctools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"hermex/internal/directory"
)

const (
	// MaxSPFLookups is the RFC 7208 section 4.6.4 DNS lookup limit.
	MaxSPFLookups = 10
	// MaxSPFVoidLookups is the RFC 7208 section 4.6.4 void lookup limit.
	MaxSPFVoidLookups = 2
	// maxFlattenedTXTLen stays safely below the 512-byte UDP DNS message budget.
	maxFlattenedTXTLen = 450
)

// Resolver is the DNS lookup surface needed by AnalyzeSPF and FlattenSPF.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// SPFAnalysis summarizes an RFC 7208 recursive SPF inspection.
type SPFAnalysis struct {
	Domain          string                        `json:"domain"`
	Record          string                        `json:"record"`
	Valid           bool                          `json:"valid"`
	PermError       bool                          `json:"permerror"`
	LookupCount     int                           `json:"lookup_count"`
	VoidLookupCount int                           `json:"void_lookup_count"`
	HasPlusAll      bool                          `json:"has_plus_all"`
	HasPTR          bool                          `json:"has_ptr"`
	HasMacros       bool                          `json:"has_macros"`
	MultipleRecords bool                          `json:"multiple_records"`
	LoopDetected    bool                          `json:"loop_detected"`
	Qualifier       string                        `json:"qualifier"`
	Prefixes        []string                      `json:"prefixes"`
	Errors          []string                      `json:"errors,omitempty"`
	Warnings        []string                      `json:"warnings,omitempty"`
	Flattened       string                        `json:"flattened,omitempty"`
	Chunks          []directory.SPFFlattenerChunk `json:"chunks,omitempty"`
	IPHash          string                        `json:"ip_hash,omitempty"`
}

type spfWalker struct {
	ctx     context.Context
	r       Resolver
	visited map[string]bool
	res     *SPFAnalysis
	pfxs    map[netip.Prefix]bool
}

// AnalyzeSPF parses and recursively validates the SPF record for domain (or an
// explicit overrideRecord when non-empty), resolving all includes/redirects/a/mx/ptr/exists
// mechanisms and producing flattened CIDR chunks.
func AnalyzeSPF(ctx context.Context, r Resolver, domain, overrideRecord string) SPFAnalysis {
	if r == nil {
		r = net.DefaultResolver
	}
	res := SPFAnalysis{Domain: strings.ToLower(strings.TrimSpace(domain)), Qualifier: "~all"}
	w := &spfWalker{ctx: ctx, r: r, visited: map[string]bool{}, res: &res, pfxs: map[netip.Prefix]bool{}}
	record := strings.TrimSpace(overrideRecord)
	if record == "" {
		found, err := w.lookupSPFRecord(res.Domain)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			res.PermError = true
			return res
		}
		record = found
	}
	res.Record = record
	w.visited[res.Domain] = true
	w.walkRecord(res.Domain, record)
	w.finalize()
	return res
}

func (w *spfWalker) lookupSPFRecord(dom string) (string, error) {
	txts, err := w.r.LookupTXT(w.ctx, dom)
	if err != nil {
		if isDNSNotFound(err) {
			w.res.VoidLookupCount++
			return "", fmt.Errorf("no v=spf1 TXT record found at %s", dom)
		}
		return "", fmt.Errorf("DNS TXT lookup failed for %s: %w", dom, err)
	}
	var matches []string
	for _, txt := range txts {
		t := strings.TrimSpace(txt)
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") && (len(t) == 6 || t[6] == ' ') {
			matches = append(matches, t)
		}
	}
	if len(matches) == 0 {
		w.res.VoidLookupCount++
		return "", fmt.Errorf("no v=spf1 TXT record found at %s", dom)
	}
	if len(matches) > 1 {
		w.res.MultipleRecords = true
		w.res.Errors = append(w.res.Errors, fmt.Sprintf("multiple v=spf1 records at %s (RFC 7208 PermError)", dom))
		return matches[0], nil
	}
	return matches[0], nil
}

func (w *spfWalker) walkRecord(dom, rec string) {
	tokens := strings.Fields(rec)
	if len(tokens) == 0 || !strings.EqualFold(tokens[0], "v=spf1") {
		w.res.Errors = append(w.res.Errors, fmt.Sprintf("invalid SPF prefix at %s", dom))
		return
	}
	redirect := ""
	for _, raw := range tokens[1:] {
		if strings.HasPrefix(strings.ToLower(raw), "redirect=") {
			redirect = strings.TrimPrefix(raw, raw[:9])
			continue
		}
		w.evalTerm(dom, raw)
	}
	if redirect != "" {
		w.walkInclude(redirect, "redirect")
	}
}

func (w *spfWalker) evalTerm(dom, raw string) {
	if strings.Contains(raw, "%{") {
		w.res.HasMacros = true
		w.res.Warnings = append(w.res.Warnings, "macro expansion detected (cannot be statically flattened): "+raw)
	}
	qual, term := splitQualifier(raw)
	low := strings.ToLower(term)
	if low == "all" {
		w.handleAll(qual)
		return
	}
	w.evalMechanismTerm(dom, raw, term, low)
}

func (w *spfWalker) evalMechanismTerm(dom, raw, term, low string) {
	switch {
	case strings.HasPrefix(low, "ip4:"):
		w.addPrefix(term[4:])
	case strings.HasPrefix(low, "ip6:"):
		w.addPrefix(term[4:])
	case strings.HasPrefix(low, "include:"):
		w.walkInclude(term[8:], "include")
	case matchesMech(low, "a"):
		w.evalAMechanism(dom, term)
	case matchesMech(low, "mx"):
		w.evalMXMechanism(dom, term)
	case low == "ptr" || strings.HasPrefix(low, "ptr:"):
		w.res.LookupCount++
		w.res.HasPTR = true
		w.res.Warnings = append(w.res.Warnings, "ptr mechanism is deprecated by RFC 7208 section 5.5")
	case strings.HasPrefix(low, "exists:"):
		w.res.LookupCount++
		w.res.Warnings = append(w.res.Warnings, "exists mechanism cannot be flattened: "+raw)
	}
}

func matchesMech(low, name string) bool {
	return low == name || strings.HasPrefix(low, name+":") || strings.HasPrefix(low, name+"/")
}

func (w *spfWalker) handleAll(qual string) {
	if qual == "+" {
		w.res.HasPlusAll = true
		w.res.Warnings = append(w.res.Warnings, "+all permits every IP on the Internet")
	}
	w.res.Qualifier = qual + "all"
}

func (w *spfWalker) walkInclude(target, kind string) {
	w.res.LookupCount++
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if host == "" || strings.Contains(host, "%{") {
		return
	}
	if w.visited[host] {
		w.res.LoopDetected = true
		w.res.Errors = append(w.res.Errors, fmt.Sprintf("SPF %s loop detected at %s", kind, host))
		return
	}
	w.visited[host] = true
	sub, err := w.lookupSPFRecord(host)
	if err != nil {
		w.res.Warnings = append(w.res.Warnings, fmt.Sprintf("%s %s: %v", kind, host, err))
		return
	}
	w.walkRecord(host, sub)
}

func (w *spfWalker) evalAMechanism(dom, term string) {
	w.res.LookupCount++
	host := mechanismHost(dom, term, "a")
	w.resolveHostIPs(host)
}

func (w *spfWalker) evalMXMechanism(dom, term string) {
	w.res.LookupCount++
	host := mechanismHost(dom, term, "mx")
	mxs, err := w.r.LookupMX(w.ctx, host)
	if err != nil {
		if isDNSNotFound(err) {
			w.res.VoidLookupCount++
		}
		return
	}
	if len(mxs) == 0 {
		w.res.VoidLookupCount++
		return
	}
	for _, mx := range mxs {
		w.resolveHostIPs(strings.TrimSuffix(mx.Host, "."))
	}
}

func (w *spfWalker) resolveHostIPs(host string) {
	if host == "" || strings.Contains(host, "%{") {
		return
	}
	ips, err := w.r.LookupHost(w.ctx, host)
	if err != nil {
		if isDNSNotFound(err) {
			w.res.VoidLookupCount++
		}
		return
	}
	if len(ips) == 0 {
		w.res.VoidLookupCount++
		return
	}
	for _, raw := range ips {
		w.addPrefix(raw)
	}
}

func (w *spfWalker) addPrefix(raw string) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		w.pfxs[pfx.Masked()] = true
		return
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 128
	}
	w.pfxs[netip.PrefixFrom(addr, bits)] = true
}

func (w *spfWalker) finalize() {
	if w.res.LookupCount > MaxSPFLookups {
		w.res.Errors = append(w.res.Errors, fmt.Sprintf("SPF requires %d DNS lookups (exceeds RFC 7208 limit of %d)", w.res.LookupCount, MaxSPFLookups))
	}
	if w.res.VoidLookupCount > MaxSPFVoidLookups {
		w.res.Errors = append(w.res.Errors, fmt.Sprintf("SPF produced %d void DNS lookups (exceeds RFC 7208 limit of %d)", w.res.VoidLookupCount, MaxSPFVoidLookups))
	}
	w.res.PermError = w.res.MultipleRecords || w.res.LoopDetected || w.res.LookupCount > MaxSPFLookups || w.res.VoidLookupCount > MaxSPFVoidLookups
	w.res.Valid = len(w.res.Errors) == 0 && !w.res.PermError

	pfxs := sortedPrefixes(w.pfxs)
	w.res.Prefixes = make([]string, 0, len(pfxs))
	for _, p := range pfxs {
		w.res.Prefixes = append(w.res.Prefixes, p.String())
	}
	w.res.Chunks, w.res.Flattened = buildFlattenedChunks(w.res.Domain, w.res.Prefixes, w.res.Qualifier)
	sum := sha256.Sum256([]byte(strings.Join(w.res.Prefixes, ",")))
	w.res.IPHash = hex.EncodeToString(sum[:])
}

func buildFlattenedChunks(domain string, prefixes []string, qual string) ([]directory.SPFFlattenerChunk, string) {
	if qual == "" {
		qual = "~all"
	}
	mechs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if strings.Contains(p, ":") {
			mechs = append(mechs, "ip6:"+strings.TrimSuffix(p, "/128"))
		} else {
			mechs = append(mechs, "ip4:"+strings.TrimSuffix(p, "/32"))
		}
	}
	single := strings.TrimSpace("v=spf1 " + strings.Join(mechs, " ") + " " + qual)
	if len(single) <= maxFlattenedTXTLen {
		return []directory.SPFFlattenerChunk{{Name: domain, Value: single}}, single
	}
	return splitFlattenedChunks(domain, mechs, qual)
}

func splitFlattenedChunks(domain string, mechs []string, qual string) ([]directory.SPFFlattenerChunk, string) {
	var groups [][]string
	var cur []string
	curLen := len("v=spf1 ")
	for _, m := range mechs {
		if len(cur) > 0 && curLen+len(m)+1 > maxFlattenedTXTLen-16 {
			groups = append(groups, cur)
			cur = nil
			curLen = len("v=spf1 ")
		}
		cur = append(cur, m)
		curLen += len(m) + 1
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}
	var chunks []directory.SPFFlattenerChunk
	var includes []string
	for i, grp := range groups {
		name := fmt.Sprintf("_spf%d.%s", i+1, domain)
		includes = append(includes, "include:"+name)
		chunks = append(chunks, directory.SPFFlattenerChunk{
			Name:  name,
			Value: "v=spf1 " + strings.Join(grp, " ") + " -all",
		})
	}
	root := "v=spf1 " + strings.Join(includes, " ") + " " + qual
	out := append([]directory.SPFFlattenerChunk{{Name: domain, Value: root}}, chunks...)
	return out, root
}

func sortedPrefixes(m map[netip.Prefix]bool) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr().Is4() != out[j].Addr().Is4() {
			return out[i].Addr().Is4()
		}
		return out[i].String() < out[j].String()
	})
	return out
}

func splitQualifier(raw string) (string, string) {
	if raw == "" {
		return "+", ""
	}
	switch raw[0] {
	case '+', '-', '~', '?':
		return string(raw[0]), raw[1:]
	default:
		return "+", raw
	}
}

func mechanismHost(dom, term, prefix string) string {
	rest := strings.TrimPrefix(term, prefix)
	rest = strings.TrimPrefix(rest, ":")
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	rest = strings.TrimSuffix(strings.TrimSpace(rest), ".")
	if rest == "" {
		return dom
	}
	return strings.ToLower(rest)
}

func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
