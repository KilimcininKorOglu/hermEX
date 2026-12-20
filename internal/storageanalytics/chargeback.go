package storageanalytics

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

const bytesPerGiB = 1024.0 * 1024.0 * 1024.0

// BuildChargebackReport computes per-organization usage charges over the requested window.
func BuildChargebackReport(dir Directory, orgFilter int64, days int, now time.Time) (ChargebackReport, error) {
	if days <= 0 || days > 366 {
		days = 30
	}
	until := now.UTC().Format("2006-01-02")
	since := now.UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	snaps, err := dir.ListStorageUsageSnapshots(since, until, orgFilter, 0)
	if err != nil {
		return ChargebackReport{}, err
	}
	latestDate, latestRows := pickLatestDateRows(snaps)
	_, orgNames, err := loadNames(dir)
	if err != nil {
		return ChargebackReport{}, err
	}
	plans, err := dir.ListChargebackRatePlans()
	if err != nil {
		return ChargebackReport{}, err
	}
	globalPlan, orgPlans := indexRatePlans(plans)
	vols, err := dir.ListDomainMailVolume(now.AddDate(0, 0, -days).Unix(), now.Unix())
	if err != nil {
		return ChargebackReport{}, err
	}
	rows := computeChargebackRows(orgFilter, latestRows, vols, orgNames, globalPlan, orgPlans)
	return ChargebackReport{
		SnapshotDate: latestDate,
		Days:         days,
		SinceDate:    since,
		UntilDate:    until,
		Rows:         rows,
	}, nil
}

func indexRatePlans(plans []directory.ChargebackRatePlan) (global directory.ChargebackRatePlan, byOrg map[int64]directory.ChargebackRatePlan) {
	global = directory.ChargebackRatePlan{OrgID: 0, Currency: "USD"}
	byOrg = map[int64]directory.ChargebackRatePlan{}
	for i := range plans {
		if plans[i].OrgID == 0 {
			global = plans[i]
		} else {
			byOrg[plans[i].OrgID] = plans[i]
		}
	}
	return global, byOrg
}

func computeChargebackRows(orgFilter int64, snaps []directory.StorageUsageSnapshot, vols []directory.DomainMailVolume, orgNames map[int64]string, globalPlan directory.ChargebackRatePlan, orgPlans map[int64]directory.ChargebackRatePlan) []ChargebackRow {
	acc := map[int64]*ChargebackRow{}
	ensureRow := func(orgID int64) *ChargebackRow {
		r := acc[orgID]
		if r == nil {
			r = &ChargebackRow{OrgID: orgID, OrgName: orgLabel(orgNames, orgID)}
			acc[orgID] = r
		}
		return r
	}
	for i := range snaps {
		s := snaps[i]
		row := ensureRow(s.OrgID)
		row.UsedBytes += s.UsedBytes
		addMailboxCount(row, s.AccountKind)
	}
	for i := range vols {
		v := vols[i]
		if orgFilter > 0 && v.OrgID != orgFilter {
			continue
		}
		row := ensureRow(v.OrgID)
		row.OutboundCount += v.SentCount
		row.InboundCount += v.ReceivedCount
	}
	out := make([]ChargebackRow, 0, len(acc))
	for orgID, row := range acc {
		plan, src := resolvePlan(orgID, globalPlan, orgPlans)
		applyRatePlan(row, plan, src)
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OrgID < out[j].OrgID })
	return out
}

func addMailboxCount(row *ChargebackRow, kind string) {
	switch kind {
	case "shared":
		row.SharedMailboxes++
	case "room", "equipment":
		row.ResourceMailboxes++
	default:
		row.UserMailboxes++
	}
}

func resolvePlan(orgID int64, globalPlan directory.ChargebackRatePlan, orgPlans map[int64]directory.ChargebackRatePlan) (directory.ChargebackRatePlan, string) {
	if custom, ok := orgPlans[orgID]; ok {
		return custom, "org"
	}
	return globalPlan, "global"
}

func applyRatePlan(row *ChargebackRow, plan directory.ChargebackRatePlan, source string) {
	row.Currency = plan.Currency
	if row.Currency == "" {
		row.Currency = "USD"
	}
	row.RateSource = source
	row.PricePerMailboxCents = plan.PricePerMailboxCents
	row.PricePerSharedCents = plan.PricePerSharedCents
	row.PricePerGiBCents = plan.PricePerGiBCents
	row.PricePer1KOutboundCnt = plan.PricePer1KOutboundCent
	row.UsedGiB = round2(float64(row.UsedBytes) / bytesPerGiB)
	billableUnits := float64(row.UserMailboxes + row.SharedMailboxes)
	row.IncludedGiB = round2(billableUnits * plan.IncludedGiBPerMailbox)
	if row.UsedGiB > row.IncludedGiB {
		row.OverageGiB = round2(row.UsedGiB - row.IncludedGiB)
	}
	row.MailboxChargeCents = int64(row.UserMailboxes) * plan.PricePerMailboxCents
	row.SharedChargeCents = int64(row.SharedMailboxes) * plan.PricePerSharedCents
	row.StorageChargeCents = int64(math.Round(row.OverageGiB * float64(plan.PricePerGiBCents)))
	row.OutboundChargeCents = int64(math.Round((float64(row.OutboundCount) / 1000.0) * float64(plan.PricePer1KOutboundCent)))
	row.TotalChargeCents = row.MailboxChargeCents + row.SharedChargeCents + row.StorageChargeCents + row.OutboundChargeCents
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// RenderChargebackCSV renders chargeback rows with spreadsheet formula-injection neutralization.
func RenderChargebackCSV(report ChargebackReport) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"snapshot_date", "org_id", "org_name", "currency", "rate_source",
		"user_mailboxes", "shared_mailboxes", "resource_mailboxes",
		"used_gib", "included_gib", "overage_gib", "outbound_count", "inbound_count",
		"mailbox_charge", "shared_charge", "storage_charge", "outbound_charge", "total_charge",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for i := range report.Rows {
		r := report.Rows[i]
		rec := []string{
			sanitizeCSVCell(report.SnapshotDate),
			strconv.FormatInt(r.OrgID, 10),
			sanitizeCSVCell(r.OrgName),
			sanitizeCSVCell(r.Currency),
			sanitizeCSVCell(r.RateSource),
			strconv.Itoa(r.UserMailboxes),
			strconv.Itoa(r.SharedMailboxes),
			strconv.Itoa(r.ResourceMailboxes),
			fmt.Sprintf("%.2f", r.UsedGiB),
			fmt.Sprintf("%.2f", r.IncludedGiB),
			fmt.Sprintf("%.2f", r.OverageGiB),
			strconv.FormatInt(r.OutboundCount, 10),
			strconv.FormatInt(r.InboundCount, 10),
			centsString(r.MailboxChargeCents),
			centsString(r.SharedChargeCents),
			centsString(r.StorageChargeCents),
			centsString(r.OutboundChargeCents),
			centsString(r.TotalChargeCents),
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sanitizeCSVCell(s string) string {
	trimmed := strings.TrimLeft(s, " \t")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

func centsString(cents int64) string {
	return fmt.Sprintf("%.2f", float64(cents)/100.0)
}
