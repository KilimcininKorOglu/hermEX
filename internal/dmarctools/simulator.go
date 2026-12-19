package dmarctools

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"

	"hermex/internal/directory"
)

// SimOptions selects the candidate RFC 7489 DMARC policy to simulate.
type SimOptions struct {
	Domain string `json:"domain"`
	ADKIM  string `json:"adkim"`
	ASPF   string `json:"aspf"`
	Pct    int    `json:"pct"`
	SP     string `json:"sp"`
}

// PolicyImpact totals pass, monitor, quarantine, and reject message counts for one p value.
type PolicyImpact struct {
	Policy     string `json:"policy"`
	Pass       int64  `json:"pass"`
	Fail       int64  `json:"fail"`
	None       int64  `json:"none"`
	Quarantine int64  `json:"quarantine"`
	Reject     int64  `json:"reject"`
}

// RiskySender highlights a source IP/domain that would be quarantined or rejected.
type RiskySender struct {
	SourceIP       string `json:"source_ip"`
	HeaderFrom     string `json:"header_from"`
	EnvelopeFrom   string `json:"envelope_from"`
	Messages       int64  `json:"messages"`
	DKIMAligned    bool   `json:"dkim_aligned"`
	SPFAligned     bool   `json:"spf_aligned"`
	Recommendation string `json:"recommendation"`
}

// SimulationResult reports RFC 7489 transition impact across none, quarantine, and reject.
type SimulationResult struct {
	Domain            string         `json:"domain"`
	TotalMessages     int64          `json:"total_messages"`
	PassRatePct       float64        `json:"pass_rate_pct"`
	ADKIM             string         `json:"adkim"`
	ASPF              string         `json:"aspf"`
	Pct               int            `json:"pct"`
	SP                string         `json:"sp"`
	Impacts           []PolicyImpact `json:"impacts"`
	RiskySenders      []RiskySender  `json:"risky_senders"`
	RecommendedPolicy string         `json:"recommended_policy"`
	RecommendedRecord string         `json:"recommended_record"`
}

// SimulatePolicy re-evaluates aggregate rua records under strict or relaxed
// alignment, subdomain override sp, and rollout percentage pct across p=none,
// p=quarantine, and p=reject.
func SimulatePolicy(opts SimOptions, records []directory.DMARCSimulatorRecord) SimulationResult {
	adkim := normalizeAlign(opts.ADKIM)
	aspf := normalizeAlign(opts.ASPF)
	pct := opts.Pct
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	sp := strings.ToLower(strings.TrimSpace(opts.SP))
	res := SimulationResult{
		Domain: strings.ToLower(strings.TrimSpace(opts.Domain)),
		ADKIM:  adkim, ASPF: aspf, Pct: pct, SP: sp,
		Impacts: make([]PolicyImpact, 0, 3),
	}
	risky := map[string]*RiskySender{}
	for _, pol := range []string{"none", "quarantine", "reject"} {
		imp := PolicyImpact{Policy: pol}
		for i := range records {
			applySimRecord(records[i], res.Domain, pol, sp, adkim, aspf, pct, &imp, risky)
		}
		if pol == "none" {
			res.TotalMessages = imp.Pass + imp.Fail
			if res.TotalMessages > 0 {
				res.PassRatePct = float64(imp.Pass) * 100 / float64(res.TotalMessages)
			}
		}
		res.Impacts = append(res.Impacts, imp)
	}
	res.RiskySenders = sortRiskySenders(risky)
	res.RecommendedPolicy, res.RecommendedRecord = recommendDMARC(res)
	return res
}

func applySimRecord(rec directory.DMARCSimulatorRecord, baseDom, p, sp, adkim, aspf string, pct int, imp *PolicyImpact, risky map[string]*RiskySender) {
	if rec.Count <= 0 {
		return
	}
	dkimOK := evalDKIMAligned(rec, adkim)
	spfOK := evalSPFAligned(rec, aspf)
	if dkimOK || spfOK {
		imp.Pass += rec.Count
		return
	}
	imp.Fail += rec.Count
	eff := p
	if sp != "" && isSubdomainOf(rec.HeaderFrom, baseDom) {
		eff = sp
	}
	enforced := (rec.Count * int64(pct)) / 100
	rest := rec.Count - enforced
	switch eff {
	case "reject":
		imp.Reject += enforced
		imp.None += rest
	case "quarantine":
		imp.Quarantine += enforced
		imp.None += rest
	default:
		imp.None += rec.Count
	}
	if p == "reject" {
		recordRiskySender(risky, rec, dkimOK, spfOK)
	}
}

func evalDKIMAligned(rec directory.DMARCSimulatorRecord, mode string) bool {
	if strings.TrimSpace(rec.DKIMResults) == "" {
		return strings.EqualFold(strings.TrimSpace(rec.DKIMEval), "pass")
	}
	headerFrom := strings.ToLower(strings.TrimSpace(rec.HeaderFrom))
	for _, entry := range strings.Split(rec.DKIMResults, ";") {
		dom, status := parseAuthPair(entry)
		if status != "pass" {
			continue
		}
		if slash := strings.IndexByte(dom, '/'); slash >= 0 {
			dom = dom[:slash]
		}
		if domainsAligned(headerFrom, dom, mode) {
			return true
		}
	}
	return false
}

func evalSPFAligned(rec directory.DMARCSimulatorRecord, mode string) bool {
	headerFrom := strings.ToLower(strings.TrimSpace(rec.HeaderFrom))
	envFrom := strings.ToLower(strings.TrimSpace(rec.EnvelopeFrom))
	if strings.TrimSpace(rec.SPFResults) == "" {
		if !strings.EqualFold(strings.TrimSpace(rec.SPFEval), "pass") {
			return false
		}
		return domainsAligned(headerFrom, envFrom, mode)
	}
	for _, entry := range strings.Split(rec.SPFResults, ";") {
		dom, status := parseAuthPair(entry)
		if status != "pass" {
			continue
		}
		if domainsAligned(headerFrom, dom, mode) {
			return true
		}
	}
	return false
}

func parseAuthPair(entry string) (string, string) {
	k, v, ok := strings.Cut(strings.TrimSpace(entry), "=")
	if !ok {
		return "", ""
	}
	return strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
}

func domainsAligned(headerFrom, candidate, mode string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(headerFrom)), ".")
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	if h == "" || c == "" {
		return false
	}
	if mode == "s" {
		return h == c
	}
	return orgDomain(h) == orgDomain(c)
}

func orgDomain(d string) string {
	if org, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return org
	}
	return d
}

func isSubdomainOf(headerFrom, base string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(headerFrom)), ".")
	b := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(base)), ".")
	return h != "" && b != "" && h != b && strings.HasSuffix(h, "."+b)
}

func recordRiskySender(risky map[string]*RiskySender, rec directory.DMARCSimulatorRecord, dkimOK, spfOK bool) {
	key := rec.SourceIP + "|" + rec.HeaderFrom + "|" + rec.EnvelopeFrom
	if cur, ok := risky[key]; ok {
		cur.Messages += rec.Count
		return
	}
	hint := "Enable aligned DKIM signing or authorize this IP in SPF"
	if !spfOK && !dkimOK && strings.Contains(rec.SPFResults, "pass") {
		hint = "SPF passed on another domain; configure aligned DKIM or custom Return-Path"
	}
	risky[key] = &RiskySender{
		SourceIP: rec.SourceIP, HeaderFrom: rec.HeaderFrom, EnvelopeFrom: rec.EnvelopeFrom,
		Messages: rec.Count, DKIMAligned: dkimOK, SPFAligned: spfOK, Recommendation: hint,
	}
}

func sortRiskySenders(m map[string]*RiskySender) []RiskySender {
	out := make([]RiskySender, 0, len(m))
	for _, s := range m {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Messages != out[j].Messages {
			return out[i].Messages > out[j].Messages
		}
		return out[i].SourceIP < out[j].SourceIP
	})
	if len(out) > 25 {
		return out[:25]
	}
	return out
}

func recommendDMARC(res SimulationResult) (string, string) {
	pol := "none"
	switch {
	case res.TotalMessages == 0:
		pol = "none"
	case res.PassRatePct >= 98:
		pol = "reject"
	case res.PassRatePct >= 90:
		pol = "quarantine"
	}
	rec := fmt.Sprintf("v=DMARC1; p=%s; adkim=%s; aspf=%s; pct=%d; rua=mailto:postmaster@%s", pol, res.ADKIM, res.ASPF, res.Pct, res.Domain)
	if res.SP != "" {
		rec = fmt.Sprintf("v=DMARC1; p=%s; sp=%s; adkim=%s; aspf=%s; pct=%d; rua=mailto:postmaster@%s", pol, res.SP, res.ADKIM, res.ASPF, res.Pct, res.Domain)
	}
	return pol, rec
}

func normalizeAlign(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "s") {
		return "s"
	}
	return "r"
}
