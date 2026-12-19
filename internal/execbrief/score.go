package execbrief

import (
	"context"
	"strings"
	"time"

	"hermex/internal/directory"
)

// DNSSnapshot stores observed live TXT probe outcomes for one hosted domain.
type DNSSnapshot struct {
	Checked      bool
	SPFOK        bool
	DKIMOK       bool
	DMARCPolicy  string
	BIMIOK       bool
	LookupFailed bool
}

// ProbeDomainDNS performs bounded read-only SPF/DKIM/DMARC/BIMI TXT lookups.
func ProbeDomainDNS(ctx context.Context, r DNSLookup, domain, selector string) DNSSnapshot {
	var snap DNSSnapshot
	if r == nil || strings.TrimSpace(domain) == "" {
		return snap
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snap.Checked = true
	spf, err := lookupTXTPrefix(probeCtx, r, domain, "v=spf1")
	snap.SPFOK = spf != ""
	snap.LookupFailed = snap.LookupFailed || err != nil

	sel := strings.TrimSpace(selector)
	if sel == "" {
		sel = "hermex"
	}
	dkim, dErr := lookupTXTPrefix(probeCtx, r, sel+"._domainkey."+domain, "v=DKIM1")
	snap.DKIMOK = dkim != ""
	snap.LookupFailed = snap.LookupFailed || dErr != nil

	dmarc, mErr := lookupTXTPrefix(probeCtx, r, "_dmarc."+domain, "v=DMARC1")
	snap.DMARCPolicy = parseDMARCPolicy(dmarc)
	snap.LookupFailed = snap.LookupFailed || mErr != nil

	bimi, bErr := lookupTXTPrefix(probeCtx, r, "default._bimi."+domain, "v=BIMI1")
	snap.BIMIOK = bimi != ""
	snap.LookupFailed = snap.LookupFailed || bErr != nil
	return snap
}

func lookupTXTPrefix(ctx context.Context, r DNSLookup, name, prefix string) (string, error) {
	recs, err := r.LookupTXT(ctx, name)
	if err != nil {
		return "", err
	}
	lowPref := strings.ToLower(prefix)
	for i := range recs {
		trimmed := strings.TrimSpace(recs[i])
		if strings.HasPrefix(strings.ToLower(trimmed), lowPref) {
			return trimmed, nil
		}
	}
	return "", nil
}

func parseDMARCPolicy(rec string) string {
	if rec == "" {
		return "missing"
	}
	for part := range strings.SplitSeq(rec, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kv[0]), "p") {
			pol := strings.ToLower(strings.TrimSpace(kv[1]))
			if pol == "reject" || pol == "quarantine" || pol == "none" {
				return pol
			}
		}
	}
	return "none"
}

// ComputeDomainCompliance calculates the hybrid 0-100 SPF/DKIM/DMARC/BIMI score.
// Posture contributes up to 60 points (SPF 15, DKIM 15, DMARC 20, BIMI 10).
// Observed traffic contributes up to 40 points (DMARC pass 25, TLS-RPT success 15).
// When no traffic reports exist, the posture score scales proportionally to 0-100.
func ComputeDomainCompliance(tr directory.BriefDomainAuthTraffic, dns DNSSnapshot) DomainCompliance {
	dc := DomainCompliance{
		Domain:        tr.DomainName,
		DNSChecked:    dns.Checked,
		SPFRecordOK:   dns.SPFOK,
		DKIMActive:    tr.HasActiveDKIM,
		DKIMSelector:  tr.DKIMSelector,
		DKIMRecordOK:  dns.DKIMOK,
		DMARCPolicy:   dns.DMARCPolicy,
		BIMIRecordOK:  dns.BIMIOK,
		DMARCMessages: tr.DMARCMessages,
		TLSSessions:   tr.TLSSuccess + tr.TLSFailure,
	}
	if dc.DMARCPolicy == "" {
		dc.DMARCPolicy = "unchecked"
	}
	dc.PostureScore = computePosturePoints(tr, dns, &dc.Notes)
	dc.TrafficScore, dc.TrafficUsed = computeTrafficPoints(tr, &dc)
	if dc.TrafficUsed {
		dc.Score = dc.PostureScore + dc.TrafficScore
	} else {
		dc.Score = (dc.PostureScore * 100) / 60
		dc.Notes = append(dc.Notes, "no DMARC/TLS-RPT traffic observed in period; score normalized from DNS posture")
	}
	dc.Score = clampInt(dc.Score, 0, 100)
	dc.Grade = GradeForScore(dc.Score)
	return dc
}

func computePosturePoints(tr directory.BriefDomainAuthTraffic, dns DNSSnapshot, notes *[]string) int {
	pts := 0
	if dns.Checked {
		if dns.SPFOK {
			pts += 15
		} else {
			*notes = append(*notes, "missing SPF v=spf1 record")
		}
		if dns.DKIMOK && tr.HasActiveDKIM {
			pts += 15
		} else if tr.HasActiveDKIM {
			pts += 7
			*notes = append(*notes, "DKIM active locally but TXT record not resolved")
		} else {
			*notes = append(*notes, "no active DKIM signing key")
		}
		pts += dmarcPolicyPoints(dns.DMARCPolicy, notes)
		if dns.BIMIOK {
			pts += 10
		}
		return pts
	}
	if tr.HasActiveDKIM {
		pts += 15
	}
	if tr.HasBIMIRoot {
		pts += 5
	}
	*notes = append(*notes, "live DNS checks disabled; posture uses local DKIM/BIMI state only")
	return pts
}

func dmarcPolicyPoints(pol string, notes *[]string) int {
	switch pol {
	case "reject":
		return 20
	case "quarantine":
		return 15
	case "none":
		*notes = append(*notes, "DMARC policy is p=none (monitoring only)")
		return 8
	default:
		*notes = append(*notes, "missing DMARC record")
		return 0
	}
}

func computeTrafficPoints(tr directory.BriefDomainAuthTraffic, dc *DomainCompliance) (int, bool) {
	hasDMARC := tr.DMARCMessages > 0
	tlsTotal := tr.TLSSuccess + tr.TLSFailure
	hasTLS := tlsTotal > 0
	if !hasDMARC && !hasTLS {
		return 0, false
	}
	if hasDMARC {
		dc.SPFPassPct = percentFloat(tr.SPFPass, tr.DMARCMessages)
		dc.DKIMPassPct = percentFloat(tr.DKIMPass, tr.DMARCMessages)
		dc.DMARCPassPct = percentFloat(tr.DMARCPass, tr.DMARCMessages)
	}
	if hasTLS {
		dc.TLSPassPct = percentFloat(tr.TLSSuccess, tlsTotal)
	}
	switch {
	case hasDMARC && hasTLS:
		return int(dc.DMARCPassPct*0.25 + dc.TLSPassPct*0.15 + 0.5), true
	case hasDMARC:
		return int(dc.DMARCPassPct*0.40 + 0.5), true
	default:
		return int(dc.TLSPassPct*0.40 + 0.5), true
	}
}

// GradeForScore maps a 0-100 compliance score to a letter grade.
func GradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 55:
		return "D"
	default:
		return "F"
	}
}

func percentFloat(part, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(int((float64(part)/float64(total))*1000+0.5)) / 10
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}
