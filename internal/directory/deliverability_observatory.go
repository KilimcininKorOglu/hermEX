package directory

import (
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Bounce category constants aligned with RFC 3463 enhanced status codes.
const (
	BounceCatInvalidRecipient = "invalid_recipient"
	BounceCatMailboxFull      = "mailbox_full"
	BounceCatPolicyReputation = "policy_reputation"
	BounceCatTLSSecurity      = "tls_security"
	BounceCatContentSize      = "content_size"
	BounceCatNetworkTransient = "network_transient"
	BounceCatOtherPermanent   = "other_permanent"
	BounceCatOtherTransient   = "other_transient"
)

var enhancedCodeRe = regexp.MustCompile(`\b([245])\.([0-7])\.([0-9]{1,3})\b`)

// TLSObservatoryDelta records aggregated TLS handshake counts for one UTC day.
type TLSObservatoryDelta struct {
	Day        string `json:"day"`
	Direction  string `json:"direction"`
	Protocol   string `json:"protocol"`
	DomainID   int64  `json:"domain_id"`
	TLSVersion string `json:"tls_version"`
	TLSCurve   string `json:"tls_curve"`
	TLSPolicy  string `json:"tls_policy"`
	Outcome    string `json:"outcome"`
	Sessions   int64  `json:"sessions"`
}

// DeliverabilityFilter scopes observatory queries by time window and RBAC domain list.
type DeliverabilityFilter struct {
	Days          int
	AllScopes     bool
	DomainIDs     []int64
	DomainID      int64
	Direction     string
	Protocol      string
	IncludeWarmup bool
}

// TLSSummaryStats aggregates TLS version and post-quantum curve ratios.
type TLSSummaryStats struct {
	TotalSessions   int64            `json:"total_sessions"`
	SuccessSessions int64            `json:"success_sessions"`
	FailureSessions int64            `json:"failure_sessions"`
	PQCSessions     int64            `json:"pqc_sessions"`
	PQCSharePct     float64          `json:"pqc_share_pct"`
	TLS13Sessions   int64            `json:"tls13_sessions"`
	TLS13SharePct   float64          `json:"tls13_share_pct"`
	ByVersion       map[string]int64 `json:"by_version"`
	ByCurve         map[string]int64 `json:"by_curve"`
	ByProtocol      map[string]int64 `json:"by_protocol"`
}

// PolicySummaryStats aggregates DANE TLSA and MTA-STS policy outcomes.
type PolicySummaryStats struct {
	PolicyType     string  `json:"policy_type"`
	SuccessCount   int64   `json:"success_count"`
	FailureCount   int64   `json:"failure_count"`
	FailureRatePct float64 `json:"failure_rate_pct"`
}

// BounceSummaryStats aggregates message bounce counts by RFC 3463 category.
type BounceSummaryStats struct {
	TotalMessages int64            `json:"total_messages"`
	HardBounces   int64            `json:"hard_bounces"`
	SoftBounces   int64            `json:"soft_bounces"`
	HardBouncePct float64          `json:"hard_bounce_pct"`
	ByCategory    map[string]int64 `json:"by_category"`
}

// WarmupIPHealth summarizes one egress IP's warmup progress, error rate, and DNSBL status.
type WarmupIPHealth struct {
	PoolName      string  `json:"pool_name"`
	IP            string  `json:"ip"`
	Enabled       bool    `json:"enabled"`
	Paused        bool    `json:"paused"`
	PauseReason   string  `json:"pause_reason,omitempty"`
	WarmupActive  bool    `json:"warmup_active"`
	WarmupDay     int     `json:"warmup_day"`
	DailyCap      int     `json:"daily_cap"`
	SentToday     int     `json:"sent_today"`
	TempFailToday int     `json:"temp_fail_today"`
	PermFailToday int     `json:"perm_fail_today"`
	ErrorRatePct  float64 `json:"error_rate_pct"`
	DNSBLStatus   string  `json:"dnsbl_status"`
}

// DeliverabilityDailyPoint summarizes daily TLS sessions and PQC share.
type DeliverabilityDailyPoint struct {
	Day      string `json:"day"`
	Sessions int64  `json:"sessions"`
	PQC      int64  `json:"pqc"`
	Failures int64  `json:"failures"`
}

// DeliverabilityObservatoryReport bundles all dashboard metrics for a time window.
type DeliverabilityObservatoryReport struct {
	Days          int                        `json:"days"`
	PQCEnabled    bool                       `json:"pqc_enabled"`
	TLS           TLSSummaryStats            `json:"tls"`
	Policies      []PolicySummaryStats       `json:"policies"`
	PolicyFailPct float64                    `json:"policy_failure_rate_pct"`
	Bounces       BounceSummaryStats         `json:"bounces"`
	Daily         []DeliverabilityDailyPoint `json:"daily"`
	WarmupIPs     []WarmupIPHealth           `json:"warmup_ips,omitempty"`
}

// ClassifyBounce maps an SMTP status code and detail text to an RFC 3463 category.
func ClassifyBounce(smtpCode int, detail string) string {
	lower := strings.ToLower(strings.TrimSpace(detail))
	if cat := classifyEnhancedCode(lower); cat != "" {
		return cat
	}
	if cat := classifyBounceKeywords(lower); cat != "" {
		return cat
	}
	if smtpCode >= 400 && smtpCode < 500 {
		return BounceCatOtherTransient
	}
	return BounceCatOtherPermanent
}

func classifyEnhancedCode(lower string) string {
	m := enhancedCodeRe.FindStringSubmatch(lower)
	if len(m) != 4 {
		return ""
	}
	subj := m[2]
	det := m[3]
	switch subj {
	case "1":
		return BounceCatInvalidRecipient
	case "2":
		if det == "2" {
			return BounceCatMailboxFull
		}
		return BounceCatInvalidRecipient
	case "3":
		return BounceCatContentSize
	case "4":
		return BounceCatNetworkTransient
	case "7":
		return classifySecurityOrPolicy(det, lower)
	default:
		return ""
	}
}

func classifySecurityOrPolicy(detailCode, lower string) string {
	if detailCode == "5" || containsAnyToken(lower, "tls", "dane", "mta-sts", "requiretls", "certificate", "starttls") {
		return BounceCatTLSSecurity
	}
	return BounceCatPolicyReputation
}

func classifyBounceKeywords(lower string) string {
	switch {
	case containsAnyToken(lower, "tls", "dane", "mta-sts", "requiretls", "certificate", "starttls", "handshake"):
		return BounceCatTLSSecurity
	case containsAnyToken(lower, "quota", "mailbox full", "over quota", "insufficient storage"):
		return BounceCatMailboxFull
	case containsAnyToken(lower, "user unknown", "no such user", "does not exist", "recipient rejected", "unknown user"):
		return BounceCatInvalidRecipient
	case containsAnyToken(lower, "size exceeds", "message too large", "too big"):
		return BounceCatContentSize
	case containsAnyToken(lower, "timeout", "timed out", "connection refused", "network", "unreachable"):
		return BounceCatNetworkTransient
	case containsAnyToken(lower, "policy", "spam", "blacklist", "dnsbl", "blocked", "relay access denied"):
		return BounceCatPolicyReputation
	default:
		return ""
	}
}

func containsAnyToken(haystack string, tokens ...string) bool {
	for i := range tokens {
		if strings.Contains(haystack, tokens[i]) {
			return true
		}
	}
	return false
}

// RecordTLSObservatoryBatch upserts daily TLS handshake counters in one transaction.
func (d *SQLDirectory) RecordTLSObservatoryBatch(rows []TLSObservatoryDelta) (err error) {
	if len(rows) == 0 {
		return nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	stmt, err := tx.Prepare(`INSERT INTO tls_observatory_daily (
		day, direction, protocol, domain_id, tls_version, tls_curve, tls_policy, outcome, sessions
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON DUPLICATE KEY UPDATE sessions = sessions + VALUES(sessions)`)
	if err != nil {
		return err
	}
	defer closeInto(stmt, &err)
	for i := range rows {
		r := normalizeTLSDelta(rows[i])
		if r.Sessions <= 0 {
			continue
		}
		if _, err = stmt.Exec(r.Day, r.Direction, r.Protocol, r.DomainID, r.TLSVersion, r.TLSCurve, r.TLSPolicy, r.Outcome, r.Sessions); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func normalizeTLSDelta(r TLSObservatoryDelta) TLSObservatoryDelta {
	r.Day = capString(strings.TrimSpace(r.Day), 10)
	if r.Day == "" {
		r.Day = time.Now().UTC().Format("2006-01-02")
	}
	r.Direction = capString(defaultStr(strings.ToLower(strings.TrimSpace(r.Direction)), "inbound"), 16)
	r.Protocol = capString(defaultStr(strings.ToLower(strings.TrimSpace(r.Protocol)), "smtp"), 24)
	r.TLSVersion = capString(strings.TrimSpace(r.TLSVersion), 24)
	r.TLSCurve = capString(strings.TrimSpace(r.TLSCurve), 64)
	r.TLSPolicy = capString(strings.ToLower(strings.TrimSpace(r.TLSPolicy)), 32)
	r.Outcome = capString(defaultStr(strings.ToLower(strings.TrimSpace(r.Outcome)), "success"), 16)
	if r.DomainID < 0 {
		r.DomainID = 0
	}
	return r
}

// PruneTLSObservatoryDaily removes daily TLS counters older than beforeDay (YYYY-MM-DD).
func (d *SQLDirectory) PruneTLSObservatoryDaily(beforeDay string) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM tls_observatory_daily WHERE day < ?`, strings.TrimSpace(beforeDay))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetDeliverabilityObservatory aggregates TLS, DANE/MTA-STS, bounce, and warmup health.
func (d *SQLDirectory) GetDeliverabilityObservatory(f DeliverabilityFilter) (DeliverabilityObservatoryReport, error) {
	days := normalizeObsDays(f.Days)
	rep := newEmptyObservatoryReport(days)
	if !f.AllScopes && len(f.DomainIDs) == 0 {
		return rep, nil
	}
	scopedIDs, ok := resolveObsDomainScope(f)
	if !ok {
		return rep, nil
	}
	if err := d.populateObsReport(f, scopedIDs, days, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func normalizeObsDays(days int) int {
	if days <= 0 || days > 90 {
		return 7
	}
	return days
}

func newEmptyObservatoryReport(days int) DeliverabilityObservatoryReport {
	return DeliverabilityObservatoryReport{
		Days: days,
		TLS: TLSSummaryStats{
			ByVersion:  map[string]int64{},
			ByCurve:    map[string]int64{},
			ByProtocol: map[string]int64{},
		},
		Bounces: BounceSummaryStats{ByCategory: map[string]int64{}},
	}
}

func (d *SQLDirectory) populateObsReport(f DeliverabilityFilter, scopedIDs []int64, days int, rep *DeliverabilityObservatoryReport) error {
	if st, _, err := d.GetTLSSettings(); err == nil {
		rep.PQCEnabled = st.PQCEnabled
	}
	startTime := time.Now().UTC().AddDate(0, 0, -(days - 1))
	startDay := startTime.Format("2006-01-02")
	startUnix := time.Date(startTime.Year(), startTime.Month(), startTime.Day(), 0, 0, 0, 0, time.UTC).Unix()
	if err := d.loadObsTLSCounters(f, scopedIDs, startDay, rep); err != nil {
		return err
	}
	if err := d.loadObsPolicyStats(f, scopedIDs, startUnix, rep); err != nil {
		return err
	}
	if err := d.loadObsBounceStats(f, scopedIDs, startUnix, rep); err != nil {
		return err
	}
	if f.IncludeWarmup && f.AllScopes {
		warmups, err := d.loadObsWarmupIPs()
		if err != nil {
			return err
		}
		rep.WarmupIPs = warmups
	}
	return nil
}

func resolveObsDomainScope(f DeliverabilityFilter) ([]int64, bool) {
	if f.DomainID <= 0 {
		return f.DomainIDs, true
	}
	if f.AllScopes {
		return []int64{f.DomainID}, true
	}
	if slices.Contains(f.DomainIDs, f.DomainID) {
		return []int64{f.DomainID}, true
	}
	return nil, false
}

func obsDomainClause(col string, all bool, ids []int64) (string, []any) {
	if all && len(ids) == 0 {
		return "", nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		ph[i] = "?"
		args[i] = ids[i]
	}
	return fmt.Sprintf(" AND %s IN (%s)", col, strings.Join(ph, ",")), args
}

func (d *SQLDirectory) loadObsTLSCounters(f DeliverabilityFilter, ids []int64, startDay string, rep *DeliverabilityObservatoryReport) (err error) {
	all := f.AllScopes && f.DomainID <= 0
	domSQL, domArgs := obsDomainClause("domain_id", all, ids)
	args := append([]any{startDay}, domArgs...)
	extra := ""
	if v := strings.ToLower(strings.TrimSpace(f.Direction)); v != "" {
		extra += " AND direction = ?"
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(f.Protocol)); v != "" {
		extra += " AND protocol = ?"
		args = append(args, v)
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(`SELECT day, protocol, tls_version, tls_curve, outcome, SUM(sessions)
		FROM tls_observatory_daily WHERE day >= ?`+domSQL+extra+`
		GROUP BY day, protocol, tls_version, tls_curve, outcome ORDER BY day ASC`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	dailyMap := map[string]*DeliverabilityDailyPoint{}
	if err = scanObsTLSRows(rows, rep, dailyMap); err != nil {
		return err
	}
	finalizeObsTLSRates(rep, dailyMap)
	return rows.Err()
}

func scanObsTLSRows(rows *sql.Rows, rep *DeliverabilityObservatoryReport, dailyMap map[string]*DeliverabilityDailyPoint) error {
	for rows.Next() {
		var day, proto, ver, curve, outcome string
		var cnt int64
		if err := rows.Scan(&day, &proto, &ver, &curve, &outcome, &cnt); err != nil {
			return err
		}
		accumulateTLSRow(day, proto, ver, curve, outcome, cnt, rep, dailyMap)
	}
	return nil
}

func accumulateTLSRow(day, proto, ver, curve, outcome string, cnt int64, rep *DeliverabilityObservatoryReport, dailyMap map[string]*DeliverabilityDailyPoint) {
	rep.TLS.TotalSessions += cnt
	if outcome == "failure" {
		rep.TLS.FailureSessions += cnt
	} else {
		rep.TLS.SuccessSessions += cnt
	}
	if isPQCCurveName(curve) {
		rep.TLS.PQCSessions += cnt
	}
	if ver == "TLS 1.3" {
		rep.TLS.TLS13Sessions += cnt
	}
	rep.TLS.ByVersion[defaultStr(ver, "unknown")] += cnt
	rep.TLS.ByCurve[defaultStr(curve, "unknown")] += cnt
	rep.TLS.ByProtocol[defaultStr(proto, "unknown")] += cnt
	pt, ok := dailyMap[day]
	if !ok {
		pt = &DeliverabilityDailyPoint{Day: day}
		dailyMap[day] = pt
		rep.Daily = append(rep.Daily, *pt)
	}
	pt.Sessions += cnt
	if isPQCCurveName(curve) {
		pt.PQC += cnt
	}
	if outcome == "failure" {
		pt.Failures += cnt
	}
}

func finalizeObsTLSRates(rep *DeliverabilityObservatoryReport, dailyMap map[string]*DeliverabilityDailyPoint) {
	for i := range rep.Daily {
		if pt, ok := dailyMap[rep.Daily[i].Day]; ok {
			rep.Daily[i] = *pt
		}
	}
	if rep.TLS.TotalSessions > 0 {
		rep.TLS.PQCSharePct = float64(rep.TLS.PQCSessions) * 100 / float64(rep.TLS.TotalSessions)
		rep.TLS.TLS13SharePct = float64(rep.TLS.TLS13Sessions) * 100 / float64(rep.TLS.TotalSessions)
	}
}

func isPQCCurveName(curve string) bool {
	c := strings.ToUpper(strings.TrimSpace(curve))
	return strings.Contains(c, "MLKEM")
}

func (d *SQLDirectory) loadObsPolicyStats(f DeliverabilityFilter, ids []int64, startUnix int64, rep *DeliverabilityObservatoryReport) error {
	agg := map[string]*PolicySummaryStats{}
	if err := d.mergeTLSRPTPolicies(f, ids, startUnix, agg); err != nil {
		return err
	}
	startDay := time.Unix(startUnix, 0).UTC().Format("2006-01-02")
	if err := d.mergeOutboundTLSPolicies(f, ids, startDay, agg); err != nil {
		return err
	}
	finalizePolicyStats(agg, rep)
	return nil
}

func (d *SQLDirectory) mergeTLSRPTPolicies(f DeliverabilityFilter, ids []int64, startUnix int64, agg map[string]*PolicySummaryStats) (err error) {
	all := f.AllScopes && f.DomainID <= 0
	domSQL, domArgs := obsDomainClause("p.domain_id", all, ids)
	args := append([]any{startUnix}, domArgs...)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(`SELECT t.policy_type, SUM(t.success_count), SUM(t.failure_count)
		FROM tlsrpt_report_policies t
		JOIN tlsrpt_reports p ON p.id = t.tlsrpt_report_id
		WHERE p.date_begin >= ?`+domSQL+` GROUP BY t.policy_type`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var pType string
		var okCnt, failCnt int64
		if err = rows.Scan(&pType, &okCnt, &failCnt); err != nil {
			return err
		}
		addPolicyCount(agg, pType, okCnt, failCnt)
	}
	return rows.Err()
}

func (d *SQLDirectory) mergeOutboundTLSPolicies(f DeliverabilityFilter, ids []int64, startDay string, agg map[string]*PolicySummaryStats) (err error) {
	all := f.AllScopes && f.DomainID <= 0
	domSQL, domArgs := obsDomainClause("domain_id", all, ids)
	args := append([]any{startDay}, domArgs...)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(`SELECT tls_policy, outcome, SUM(sessions)
		FROM tls_observatory_daily
		WHERE day >= ? AND tls_policy IN ('tlsa', 'sts')`+domSQL+`
		GROUP BY tls_policy, outcome`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var pType, outcome string
		var cnt int64
		if err = rows.Scan(&pType, &outcome, &cnt); err != nil {
			return err
		}
		if outcome == "failure" {
			addPolicyCount(agg, pType, 0, cnt)
		} else {
			addPolicyCount(agg, pType, cnt, 0)
		}
	}
	return rows.Err()
}

func addPolicyCount(agg map[string]*PolicySummaryStats, pType string, okCnt, failCnt int64) {
	key := strings.ToLower(strings.TrimSpace(pType))
	if key == "" {
		return
	}
	cur, exists := agg[key]
	if !exists {
		cur = &PolicySummaryStats{PolicyType: key}
		agg[key] = cur
	}
	cur.SuccessCount += okCnt
	cur.FailureCount += failCnt
}

func finalizePolicyStats(agg map[string]*PolicySummaryStats, rep *DeliverabilityObservatoryReport) {
	keys := make([]string, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var totOK, totFail int64
	for _, k := range keys {
		p := *agg[k]
		if p.SuccessCount+p.FailureCount > 0 {
			p.FailureRatePct = float64(p.FailureCount) * 100 / float64(p.SuccessCount+p.FailureCount)
		}
		rep.Policies = append(rep.Policies, p)
		totOK += p.SuccessCount
		totFail += p.FailureCount
	}
	if totOK+totFail > 0 {
		rep.PolicyFailPct = float64(totFail) * 100 / float64(totOK+totFail)
	}
}

func (d *SQLDirectory) loadObsBounceStats(f DeliverabilityFilter, ids []int64, startUnix int64, rep *DeliverabilityObservatoryReport) (err error) {
	all := f.AllScopes && f.DomainID <= 0
	scopeSQL := ""
	args := []any{startUnix}
	if !all {
		ph := make([]string, len(ids))
		for i := range ids {
			ph[i] = "?"
			args = append(args, ids[i])
		}
		for i := range ids {
			args = append(args, ids[i])
		}
		inList := strings.Join(ph, ",")
		scopeSQL = fmt.Sprintf(" AND (sender_domain_id IN (%s) OR recipient_domain_id IN (%s))", inList, inList)
	}
	rows, err := d.db.Query(`SELECT status, bounce_category, COUNT(*)
		FROM message_traces WHERE started_at >= ?`+scopeSQL+`
		GROUP BY status, bounce_category`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var status, cat string
		var cnt int64
		if err = rows.Scan(&status, &cat, &cnt); err != nil {
			return err
		}
		rep.Bounces.TotalMessages += cnt
		recordBounceAgg(status, cat, cnt, &rep.Bounces)
	}
	if rep.Bounces.TotalMessages > 0 {
		rep.Bounces.HardBouncePct = float64(rep.Bounces.HardBounces) * 100 / float64(rep.Bounces.TotalMessages)
	}
	return rows.Err()
}

func recordBounceAgg(status, cat string, cnt int64, b *BounceSummaryStats) {
	switch status {
	case TraceStatusBounced, TraceStatusRejected:
		b.HardBounces += cnt
		b.ByCategory[defaultStr(cat, BounceCatOtherPermanent)] += cnt
	case TraceStatusDeferred:
		b.SoftBounces += cnt
		b.ByCategory[defaultStr(cat, BounceCatOtherTransient)] += cnt
	}
}

func (d *SQLDirectory) loadObsWarmupIPs() ([]WarmupIPHealth, error) {
	pools, err := d.ListEgressIPPools()
	if err != nil {
		return nil, err
	}
	dnsblMap, err := d.loadDNSBLStatusByIP()
	if err != nil {
		return nil, err
	}
	var out []WarmupIPHealth
	for i := range pools {
		det, found, dErr := d.GetEgressIPPool(pools[i].ID)
		if dErr != nil {
			return nil, dErr
		}
		if !found {
			continue
		}
		for j := range det.IPs {
			out = append(out, buildWarmupIPHealth(pools[i].Name, det.IPs[j], dnsblMap))
		}
	}
	return out, nil
}

func (d *SQLDirectory) loadDNSBLStatusByIP() (map[string]string, error) {
	rows, err := d.ListDNSBLIPStatuses()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rows))
	for i := range rows {
		if rows[i].Status == DNSBLIPStatusListed {
			out[rows[i].IP] = "listed"
		} else {
			out[rows[i].IP] = "clean"
		}
	}
	return out, nil
}

func buildWarmupIPHealth(poolName string, ip EgressIPWithUsage, dnsblMap map[string]string) WarmupIPHealth {
	total := ip.Usage.SentToday + ip.Usage.TempFailToday + ip.Usage.PermFailToday
	errRate := 0.0
	if total > 0 {
		errRate = float64(ip.Usage.TempFailToday+ip.Usage.PermFailToday) * 100 / float64(total)
	}
	dnsbl := dnsblMap[ip.IP]
	if dnsbl == "" {
		dnsbl = "unknown"
	}
	return WarmupIPHealth{
		PoolName: poolName, IP: ip.IP, Enabled: ip.Enabled, Paused: ip.Paused,
		PauseReason: ip.PauseReason, WarmupActive: ip.WarmupActive, WarmupDay: ip.WarmupDay,
		DailyCap: ip.DailyCap, SentToday: ip.Usage.SentToday,
		TempFailToday: ip.Usage.TempFailToday, PermFailToday: ip.Usage.PermFailToday,
		ErrorRatePct: errRate, DNSBLStatus: dnsbl,
	}
}
