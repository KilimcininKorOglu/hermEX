package storageanalytics

import (
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
)

// OverviewOptions filters an analytics overview report.
type OverviewOptions struct {
	OrgID        int64
	DomainID     int64
	Days         int
	InactiveDays int
	AccountKind  string
	TopLimit     int
	Live         bool
}

// BuildOverview builds storage growth trends, top attachments, inactive mailboxes, and mail volume.
func BuildOverview(dir Directory, read StoreReader, opts OverviewOptions, now time.Time) (OverviewReport, error) {
	opts = normalizeOverviewOpts(dir, opts)
	until := now.UTC().Format("2006-01-02")
	since := now.UTC().AddDate(0, 0, -(opts.Days - 1)).Format("2006-01-02")
	if opts.Live && read != nil {
		if _, err := CollectSnapshot(dir, read, now); err != nil {
			return OverviewReport{}, err
		}
	}
	snaps, err := dir.ListStorageUsageSnapshots(since, until, opts.OrgID, opts.DomainID)
	if err != nil {
		return OverviewReport{}, err
	}
	latestDate, latestRows := pickLatestDateRows(snaps)
	domNames, orgNames, err := loadNames(dir)
	if err != nil {
		return OverviewReport{}, err
	}
	rep := OverviewReport{
		SnapshotDate:      latestDate,
		Live:              opts.Live,
		OrgID:             opts.OrgID,
		DomainID:          opts.DomainID,
		Days:              opts.Days,
		InactiveDaysLimit: opts.InactiveDays,
		Growth:            computeGrowthTrend(snaps),
		InactiveMailboxes: findInactiveMailboxes(latestRows, domNames, opts.InactiveDays, opts.AccountKind, now),
	}
	for i := range latestRows {
		rep.TotalUsedBytes += latestRows[i].UsedBytes
		rep.TotalQuotaBytes += latestRows[i].QuotaBytes
		rep.TotalMailboxes++
	}
	if latestDate != "" {
		atts, aErr := dir.ListStorageAttachmentStats(latestDate, opts.OrgID, opts.DomainID)
		if aErr != nil {
			return OverviewReport{}, aErr
		}
		rep.TopAttachments = aggregateAttachments(atts, opts.TopLimit)
	}
	vol, vErr := buildVolumeSummary(dir, orgNames, opts, now)
	if vErr != nil {
		return OverviewReport{}, vErr
	}
	rep.Volume = vol
	return rep, nil
}

func normalizeOverviewOpts(dir Directory, opts OverviewOptions) OverviewOptions {
	if opts.Days <= 0 || opts.Days > 365 {
		opts.Days = 30
	}
	if opts.InactiveDays <= 0 {
		set, _, err := dir.GetStorageAnalyticsSettings()
		if err == nil && set.InactiveDaysDefault > 0 {
			opts.InactiveDays = set.InactiveDaysDefault
		} else {
			opts.InactiveDays = 90
		}
	}
	if opts.TopLimit <= 0 || opts.TopLimit > 100 {
		opts.TopLimit = 10
	}
	opts.AccountKind = strings.ToLower(strings.TrimSpace(opts.AccountKind))
	return opts
}

func pickLatestDateRows(snaps []directory.StorageUsageSnapshot) (string, []directory.StorageUsageSnapshot) {
	latest := ""
	for i := range snaps {
		if snaps[i].SnapshotDate > latest {
			latest = snaps[i].SnapshotDate
		}
	}
	if latest == "" {
		return "", nil
	}
	var out []directory.StorageUsageSnapshot
	for i := range snaps {
		if snaps[i].SnapshotDate == latest {
			out = append(out, snaps[i])
		}
	}
	return latest, out
}

func computeGrowthTrend(snaps []directory.StorageUsageSnapshot) GrowthTrend {
	byDate := map[string]*GrowthPoint{}
	for i := range snaps {
		s := snaps[i]
		pt := byDate[s.SnapshotDate]
		if pt == nil {
			pt = &GrowthPoint{Date: s.SnapshotDate}
			byDate[s.SnapshotDate] = pt
		}
		pt.UsedBytes += s.UsedBytes
		pt.QuotaBytes += s.QuotaBytes
		pt.Mailboxes++
	}
	pts := make([]GrowthPoint, 0, len(byDate))
	for _, p := range byDate {
		pts = append(pts, *p)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Date < pts[j].Date })
	trend := GrowthTrend{Points: pts}
	if len(pts) == 0 {
		return trend
	}
	first, last := pts[0], pts[len(pts)-1]
	trend.StartBytes = first.UsedBytes
	trend.EndBytes = last.UsedBytes
	trend.DeltaBytes = last.UsedBytes - first.UsedBytes
	if first.UsedBytes > 0 {
		trend.GrowthPct = float64(trend.DeltaBytes) * 100.0 / float64(first.UsedBytes)
	}
	daysSpan := len(pts) - 1
	if daysSpan > 0 {
		trend.BytesPerDay = trend.DeltaBytes / int64(daysSpan)
	}
	if trend.BytesPerDay > 0 && last.QuotaBytes > last.UsedBytes {
		trend.ProjectedDaysToFul = int((last.QuotaBytes - last.UsedBytes) / trend.BytesPerDay)
	}
	return trend
}

func aggregateAttachments(rows []directory.StorageAttachmentStat, limit int) []AttachmentSummary {
	agg := map[string]*AttachmentSummary{}
	for i := range rows {
		r := rows[i]
		entry := agg[r.FileType]
		if entry == nil {
			entry = &AttachmentSummary{FileType: r.FileType, MimeType: r.MimeType}
			agg[r.FileType] = entry
		}
		if entry.MimeType == "" && r.MimeType != "" {
			entry.MimeType = r.MimeType
		}
		entry.TotalBytes += r.TotalBytes
		entry.ItemCount += r.ItemCount
	}
	out := make([]AttachmentSummary, 0, len(agg))
	for _, v := range agg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalBytes != out[j].TotalBytes {
			return out[i].TotalBytes > out[j].TotalBytes
		}
		return out[i].FileType < out[j].FileType
	})
	if len(out) > limit {
		return out[:limit]
	}
	return out
}

func findInactiveMailboxes(rows []directory.StorageUsageSnapshot, domNames map[int64]string, limitDays int, kindFilter string, now time.Time) []InactiveMailbox {
	cutoff := now.Add(-time.Duration(limitDays) * 24 * time.Hour).Unix()
	out := []InactiveMailbox{}
	for i := range rows {
		r := rows[i]
		if kindFilter != "" && r.AccountKind != kindFilter {
			continue
		}
		lastAct := maxInt64(r.LastLoginAt, r.LastMessageAt)
		if lastAct > cutoff {
			continue
		}
		inactiveDays := limitDays
		if lastAct > 0 {
			inactiveDays = int(now.Sub(time.Unix(lastAct, 0)).Hours() / 24)
		}
		out = append(out, InactiveMailbox{
			UserEmail:     r.UserEmail,
			DomainName:    domNames[r.DomainID],
			OrgID:         r.OrgID,
			AccountKind:   r.AccountKind,
			UsedBytes:     r.UsedBytes,
			QuotaBytes:    r.QuotaBytes,
			LastLoginAt:   r.LastLoginAt,
			LastMessageAt: r.LastMessageAt,
			InactiveDays:  inactiveDays,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].InactiveDays != out[j].InactiveDays {
			return out[i].InactiveDays > out[j].InactiveDays
		}
		return out[i].UsedBytes > out[j].UsedBytes
	})
	return out
}

func buildVolumeSummary(dir Directory, orgNames map[int64]string, opts OverviewOptions, now time.Time) ([]VolumeSummary, error) {
	end := now.Unix()
	start := now.AddDate(0, 0, -opts.Days).Unix()
	vols, err := dir.ListDomainMailVolume(start, end)
	if err != nil {
		return nil, err
	}
	byOrg := map[int64]*VolumeSummary{}
	for i := range vols {
		v := vols[i]
		if opts.OrgID > 0 && v.OrgID != opts.OrgID {
			continue
		}
		if opts.DomainID > 0 && v.DomainID != opts.DomainID {
			continue
		}
		entry := byOrg[v.OrgID]
		if entry == nil {
			entry = &VolumeSummary{OrgID: v.OrgID, OrgName: orgLabel(orgNames, v.OrgID)}
			byOrg[v.OrgID] = entry
		}
		entry.SentCount += v.SentCount
		entry.SentBytes += v.SentBytes
		entry.ReceivedCount += v.ReceivedCount
		entry.ReceivedBytes += v.ReceivedBytes
	}
	out := make([]VolumeSummary, 0, len(byOrg))
	for _, v := range byOrg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OrgID < out[j].OrgID })
	return out, nil
}

func loadNames(dir Directory) (domNames map[int64]string, orgNames map[int64]string, err error) {
	domNames, orgNames = map[int64]string{}, map[int64]string{}
	doms, err := dir.ListDomains()
	if err != nil {
		return nil, nil, err
	}
	for i := range doms {
		domNames[doms[i].ID] = doms[i].Name
	}
	orgs, err := dir.ListOrgs()
	if err != nil {
		return nil, nil, err
	}
	for i := range orgs {
		orgNames[orgs[i].ID] = orgs[i].Name
	}
	return domNames, orgNames, nil
}

func orgLabel(orgNames map[int64]string, orgID int64) string {
	if name, ok := orgNames[orgID]; ok && name != "" {
		return name
	}
	if orgID == 0 {
		return "Unassigned"
	}
	return "Org"
}

func maxInt64(a, b int64) int64 {
	if a >= b {
		return a
	}
	return b
}
