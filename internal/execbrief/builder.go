package execbrief

import (
	"context"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

// Build gathers metrics, computes WoW deltas, evaluates hybrid compliance scores,
// and optionally snapshots current storage usage per domain.
func Build(ctx context.Context, deps Deps, opts BuildOptions) (Report, error) {
	if deps.Dir == nil {
		return Report{}, fmt.Errorf("execbrief: nil directory")
	}
	scopeType := strings.ToLower(strings.TrimSpace(opts.ScopeType))
	if !directory.ValidExecutiveBriefScope(scopeType, opts.ScopeID) {
		return Report{}, fmt.Errorf("execbrief: invalid scope %q/%d", opts.ScopeType, opts.ScopeID)
	}
	days := opts.LookbackDays
	if days < 1 || days > 90 {
		days = 7
	}
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	endUnix := now.Unix()
	startUnix := now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
	prevStart := startUnix - int64(days)*86400

	domainIDs, scopeLabel, err := resolveScopeDomains(deps.Dir, scopeType, opts.ScopeID)
	if err != nil {
		return Report{}, err
	}
	cur, err := deps.Dir.QueryExecutiveBriefMetrics(domainIDs, startUnix, endUnix)
	if err != nil {
		return Report{}, err
	}
	prev, err := deps.Dir.QueryExecutiveBriefMetrics(domainIDs, prevStart, startUnix)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		Title:       defaultTitle(opts.PolicyName, scopeLabel),
		ScopeType:   scopeType,
		ScopeID:     opts.ScopeID,
		ScopeLabel:  scopeLabel,
		DomainCount: len(domainIDs),
		PeriodStart: startUnix,
		PeriodEnd:   endUnix,
		GeneratedAt: endUnix,
		Threats:     buildThreatSummary(cur, prev),
		TopTargets:  nonNilTargets(cur.TopTargets),
		TopViruses:  nonNilNamed(cur.TopViruses),
		DLP:         buildDLPSummary(cur, prev),
		Compliance:  buildComplianceSummary(ctx, defaultResolver(deps.Resolver), cur.AuthTraffic, opts.LiveDNSChecks),
	}
	quota, qNotes := buildQuotaSummary(deps, domainIDs, now, opts.SaveSnapshot)
	rep.Quota = quota
	rep.Notes = qNotes
	return rep, nil
}

func resolveScopeDomains(dir Directory, scopeType string, scopeID int64) ([]int64, string, error) {
	allDomains, err := dir.ListDomains()
	if err != nil {
		return nil, "", err
	}
	switch scopeType {
	case directory.ExecutiveBriefScopeGlobal:
		ids := make([]int64, 0, len(allDomains))
		for i := range allDomains {
			if allDomains[i].Status == 0 {
				ids = append(ids, allDomains[i].ID)
			}
		}
		return ids, "Global", nil
	case directory.ExecutiveBriefScopeOrg:
		ids, oErr := dir.OrgDomainIDs(scopeID)
		if oErr != nil {
			return nil, "", oErr
		}
		return ids, fmt.Sprintf("Organization #%d", scopeID), nil
	default:
		for i := range allDomains {
			if allDomains[i].ID == scopeID {
				return []int64{scopeID}, allDomains[i].Name, nil
			}
		}
		return []int64{}, fmt.Sprintf("Domain #%d", scopeID), nil
	}
}

func buildThreatSummary(cur, prev directory.BriefMetrics) ThreatSummary {
	blocked := cur.SpamBlocked + cur.AVQuarantined + cur.AntiBECEvents + cur.ZAPRemediated
	prevBlocked := prev.SpamBlocked + prev.AVQuarantined + prev.AntiBECEvents + prev.ZAPRemediated
	delivPct := 0
	if cur.TotalTraces > 0 {
		delivPct = (cur.DeliveredTraces * 100) / cur.TotalTraces
	}
	return ThreatSummary{
		TotalMessages:     cur.TotalTraces,
		DeliveredMessages: cur.DeliveredTraces,
		BounceCount:       cur.BounceCount,
		SpamBlocked:       cur.SpamBlocked,
		AVQuarantined:     cur.AVQuarantined,
		AntiBECEvents:     cur.AntiBECEvents,
		ZAPRemediated:     cur.ZAPRemediated,
		PhishingReports:   cur.PhishingReports,
		TotalBlocked:      blocked,
		PrevTotalBlocked:  prevBlocked,
		BlockedDeltaPct:   deltaPercent(blocked, prevBlocked),
		DeliveryRatePct:   delivPct,
	}
}

func buildDLPSummary(cur, prev directory.BriefMetrics) DLPSummary {
	total := cur.DLPBlock + cur.DLPQuarantine + cur.DLPWarn + cur.DLPAllow
	prevTotal := prev.DLPBlock + prev.DLPQuarantine + prev.DLPWarn + prev.DLPAllow
	return DLPSummary{
		Total:      total,
		PrevTotal:  prevTotal,
		DeltaPct:   deltaPercent(total, prevTotal),
		Block:      cur.DLPBlock,
		Quarantine: cur.DLPQuarantine,
		Warn:       cur.DLPWarn,
		Allow:      cur.DLPAllow,
		TopRules:   nonNilNamed(cur.TopDLPRules),
	}
}

func buildComplianceSummary(ctx context.Context, r DNSLookup, traffic []directory.BriefDomainAuthTraffic, liveDNS bool) ComplianceSummary {
	out := ComplianceSummary{Domains: make([]DomainCompliance, 0, len(traffic))}
	sum := 0
	for i := range traffic {
		var dns DNSSnapshot
		if liveDNS {
			dns = ProbeDomainDNS(ctx, r, traffic[i].DomainName, traffic[i].DKIMSelector)
		}
		dc := ComputeDomainCompliance(traffic[i], dns)
		out.Domains = append(out.Domains, dc)
		sum += dc.Score
	}
	if len(out.Domains) > 0 {
		out.AverageScore = sum / len(out.Domains)
	}
	out.Grade = GradeForScore(out.AverageScore)
	return out
}

func buildQuotaSummary(deps Deps, domainIDs []int64, now time.Time, saveSnapshot bool) (QuotaSummary, []string) {
	summary := QuotaSummary{
		Trend:        []QuotaTrendPoint{},
		TopMailboxes: []MailboxQuotaAlert{},
	}
	var notes []string
	if len(domainIDs) == 0 {
		return summary, notes
	}
	if deps.Quota != nil {
		notes = collectLiveQuotas(deps, domainIDs, now, saveSnapshot, &summary)
	} else {
		notes = append(notes, "live mailbox quota reader unavailable; showing stored snapshots only")
	}
	since := now.AddDate(0, 0, -56).Format("2006-01-02")
	snaps, err := deps.Dir.ListExecutiveQuotaSnapshots(domainIDs, since)
	if err != nil {
		notes = append(notes, "could not read quota snapshot trend")
		return summary, notes
	}
	applyQuotaTrend(snaps, &summary)
	return summary, notes
}

func collectLiveQuotas(deps Deps, domainIDs []int64, now time.Time, saveSnapshot bool, summary *QuotaSummary) []string {
	var notes []string
	domSet := make(map[int64]bool, len(domainIDs))
	for i := range domainIDs {
		domSet[domainIDs[i]] = true
	}
	users, err := deps.Dir.ListUsers()
	if err != nil {
		return []string{"could not list users for quota scan"}
	}
	byDomain := map[int64]*directory.ExecutiveQuotaSnapshot{}
	today := now.UTC().Format("2006-01-02")
	var alerts []MailboxQuotaAlert
	for i := range users {
		detail, ok, gErr := deps.Dir.GetUser(users[i].Username)
		if gErr != nil || !ok || !domSet[detail.DomainID] {
			continue
		}
		used, limit, qErr := deps.Quota(detail.Maildir)
		if qErr != nil {
			continue
		}
		addMailboxQuota(detail, used, limit, today, now.Unix(), byDomain, summary, &alerts)
	}
	summary.TopMailboxes = sortQuotaAlerts(alerts, 10)
	summary.UsagePct = quotaPct(summary.TotalUsedBytes, summary.TotalQuotaBytes)
	if saveSnapshot {
		notes = append(notes, persistDomainSnapshots(deps.Dir, byDomain)...)
	}
	return notes
}

func addMailboxQuota(detail directory.UserDetail, used, limit int64, today string, ts int64, byDomain map[int64]*directory.ExecutiveQuotaSnapshot, summary *QuotaSummary, alerts *[]MailboxQuotaAlert) {
	snap, ok := byDomain[detail.DomainID]
	if !ok {
		snap = &directory.ExecutiveQuotaSnapshot{SnapshotDate: today, DomainID: detail.DomainID, CreatedAt: ts}
		byDomain[detail.DomainID] = snap
	}
	snap.UsedBytes += used
	snap.QuotaBytes += limit
	snap.MailboxCount++
	summary.TotalUsedBytes += used
	summary.TotalQuotaBytes += limit
	summary.MailboxCount++
	pct := quotaPct(used, limit)
	if limit > 0 && pct >= 80 {
		snap.Over80PctCount++
		summary.Over80PctCount++
	}
	*alerts = append(*alerts, MailboxQuotaAlert{Username: detail.Username, UsedBytes: used, QuotaBytes: limit, UsagePct: pct})
}

func persistDomainSnapshots(dir Directory, byDomain map[int64]*directory.ExecutiveQuotaSnapshot) []string {
	var notes []string
	for _, snap := range byDomain {
		if err := dir.UpsertExecutiveQuotaSnapshot(*snap); err != nil {
			notes = append(notes, fmt.Sprintf("quota snapshot write failed for domain #%d", snap.DomainID))
		}
	}
	return notes
}

func applyQuotaTrend(snaps []directory.ExecutiveQuotaSnapshot, summary *QuotaSummary) {
	trend := make([]QuotaTrendPoint, 0, len(snaps))
	for i := range snaps {
		s := snaps[i]
		trend = append(trend, QuotaTrendPoint{
			Date: s.SnapshotDate, UsedBytes: s.UsedBytes, QuotaBytes: s.QuotaBytes,
			UsagePct: quotaPct(s.UsedBytes, s.QuotaBytes), MailboxCount: s.MailboxCount,
			Over80PctCount: s.Over80PctCount,
		})
	}
	summary.Trend = trend
	if len(trend) >= 2 && trend[0].UsedBytes > 0 {
		delta := trend[len(trend)-1].UsedBytes - trend[0].UsedBytes
		summary.GrowthPct = int((delta * 100) / trend[0].UsedBytes)
	}
}

func sortQuotaAlerts(in []MailboxQuotaAlert, limit int) []MailboxQuotaAlert {
	for i := range in {
		for j := i + 1; j < len(in); j++ {
			if in[j].UsagePct > in[i].UsagePct || (in[j].UsagePct == in[i].UsagePct && in[j].UsedBytes > in[i].UsedBytes) {
				in[i], in[j] = in[j], in[i]
			}
		}
	}
	if len(in) > limit {
		return in[:limit]
	}
	return in
}

func deltaPercent(cur, prev int) int {
	if prev == 0 {
		if cur > 0 {
			return 100
		}
		return 0
	}
	return ((cur - prev) * 100) / prev
}

func quotaPct(used, limit int64) int {
	if limit <= 0 {
		return 0
	}
	return clampInt(int((used*100)/limit), 0, 999)
}

func defaultTitle(name, scopeLabel string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed != "" {
		return trimmed
	}
	return "Executive Security Brief: " + scopeLabel
}

func nonNilTargets(in []directory.BriefTargetStat) []directory.BriefTargetStat {
	if in == nil {
		return []directory.BriefTargetStat{}
	}
	return in
}

func nonNilNamed(in []directory.BriefNamedCount) []directory.BriefNamedCount {
	if in == nil {
		return []directory.BriefNamedCount{}
	}
	return in
}
