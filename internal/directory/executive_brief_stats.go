package directory

import (
	"database/sql"
	"strings"
)

// BriefTargetStat aggregates security incidents targeting one mailbox recipient.
type BriefTargetStat struct {
	Recipient     string `json:"recipient"`
	SpamBlocked   int    `json:"spam_blocked"`
	AVBlocked     int    `json:"av_blocked"`
	AntiBECHits   int    `json:"antibec_hits"`
	ZAPRemediated int    `json:"zap_remediated"`
	Total         int    `json:"total"`
}

// BriefNamedCount holds one label/count pair for breakdowns (viruses, DLP rules, actions).
type BriefNamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// BriefDomainAuthTraffic aggregates observed DMARC and TLS-RPT message/session counts for one domain.
type BriefDomainAuthTraffic struct {
	DomainID      int64  `json:"domain_id"`
	DomainName    string `json:"domain_name"`
	DMARCMessages int64  `json:"dmarc_messages"`
	SPFPass       int64  `json:"spf_pass"`
	DKIMPass      int64  `json:"dkim_pass"`
	DMARCPass     int64  `json:"dmarc_pass"`
	TLSSuccess    int64  `json:"tls_success"`
	TLSFailure    int64  `json:"tls_failure"`
	HasActiveDKIM bool   `json:"has_active_dkim"`
	DKIMSelector  string `json:"dkim_selector"`
	HasBIMIRoot   bool   `json:"has_bimi_root"`
}

// BriefMetrics holds raw MariaDB counts gathered for one scope and time window.
type BriefMetrics struct {
	TotalTraces     int
	DeliveredTraces int
	SpamBlocked     int
	BounceCount     int
	AVQuarantined   int
	AntiBECEvents   int
	ZAPRemediated   int
	PhishingReports int
	DLPBlock        int
	DLPQuarantine   int
	DLPWarn         int
	DLPAllow        int
	TopTargets      []BriefTargetStat
	TopViruses      []BriefNamedCount
	TopDLPRules     []BriefNamedCount
	AuthTraffic     []BriefDomainAuthTraffic
}

// QueryExecutiveBriefMetrics gathers security, DLP, delivery, and auth metrics for domainIDs inside [startUnix, endUnix).
func (d *SQLDirectory) QueryExecutiveBriefMetrics(domainIDs []int64, startUnix, endUnix int64) (BriefMetrics, error) {
	var m BriefMetrics
	if len(domainIDs) == 0 {
		return m, nil
	}
	if err := d.queryBriefTraceTotals(domainIDs, startUnix, endUnix, &m); err != nil {
		return m, err
	}
	if err := d.queryBriefThreatTotals(domainIDs, startUnix, endUnix, &m); err != nil {
		return m, err
	}
	if err := d.queryBriefDLPTotals(domainIDs, startUnix, endUnix, &m); err != nil {
		return m, err
	}
	targets, err := d.queryBriefTopTargets(domainIDs, startUnix, endUnix)
	if err != nil {
		return m, err
	}
	m.TopTargets = targets
	viruses, err := d.queryBriefTopViruses(domainIDs, startUnix, endUnix)
	if err != nil {
		return m, err
	}
	m.TopViruses = viruses
	rules, err := d.queryBriefTopDLPRules(domainIDs, startUnix, endUnix)
	if err != nil {
		return m, err
	}
	m.TopDLPRules = rules
	traffic, err := d.queryBriefAuthTraffic(domainIDs, startUnix, endUnix)
	if err != nil {
		return m, err
	}
	m.AuthTraffic = traffic
	return m, nil
}

func (d *SQLDirectory) queryBriefTraceTotals(domainIDs []int64, startUnix, endUnix int64, m *BriefMetrics) error {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := make([]any, 0, len(idArgs)*2+2)
	args = append(args, idArgs...)
	args = append(args, idArgs...)
	args = append(args, startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	row := d.db.QueryRow(
		`SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status IN ('delivered','relayed','accepted') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN spam_verdict IN ('spam','reject','quarantine') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('bounced','failed','rejected') THEN 1 ELSE 0 END), 0)
		 FROM message_traces
		 WHERE (recipient_domain_id IN (`+ph+`) OR sender_domain_id IN (`+ph+`))
		   AND started_at >= ? AND started_at < ?`, args...,
	)
	return row.Scan(&m.TotalTraces, &m.DeliveredTraces, &m.SpamBlocked, &m.BounceCount)
}

func (d *SQLDirectory) queryBriefThreatTotals(domainIDs []int64, startUnix, endUnix int64, m *BriefMetrics) error {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM av_quarantine WHERE domain_id IN (`+ph+`) AND created_at >= ? AND created_at < ?`, args...,
	).Scan(&m.AVQuarantined); err != nil {
		return err
	}
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM antibec_events WHERE domain_id IN (`+ph+`) AND occurred_at >= ? AND occurred_at < ?`, args...,
	).Scan(&m.AntiBECEvents); err != nil {
		return err
	}
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM zap_job_items WHERE domain_id IN (`+ph+`) AND processed_at >= ? AND processed_at < ? AND status IN ('quarantined','soft_deleted','remediated')`, args...,
	).Scan(&m.ZAPRemediated); err != nil {
		return err
	}
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	return d.db.QueryRow(
		`SELECT COUNT(*) FROM phishing_reports WHERE domain_id IN (`+ph+`) AND created_at >= ? AND created_at < ?`, args...,
	).Scan(&m.PhishingReports)
}

func (d *SQLDirectory) queryBriefDLPTotals(domainIDs []int64, startUnix, endUnix int64, m *BriefMetrics) error {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	row := d.db.QueryRow(
		`SELECT
			COALESCE(SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action IN ('quarantine','moderate') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'warn' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action IN ('allow','audit','override') THEN 1 ELSE 0 END), 0)
		 FROM dlp_incidents
		 WHERE domain_id IN (`+ph+`) AND created_at >= ? AND created_at < ?`, args...,
	)
	return row.Scan(&m.DLPBlock, &m.DLPQuarantine, &m.DLPWarn, &m.DLPAllow)
}

func (d *SQLDirectory) queryBriefTopTargets(domainIDs []int64, startUnix, endUnix int64) ([]BriefTargetStat, error) {
	stats := map[string]*BriefTargetStat{}
	add := func(addr string, field func(*BriefTargetStat, int), delta int) {
		norm := strings.ToLower(strings.TrimSpace(addr))
		if norm == "" {
			return
		}
		entry, ok := stats[norm]
		if !ok {
			entry = &BriefTargetStat{Recipient: norm}
			stats[norm] = entry
		}
		field(entry, delta)
		entry.Total += delta
	}
	if err := d.collectSpamTargets(domainIDs, startUnix, endUnix, add); err != nil {
		return nil, err
	}
	if err := d.collectAntiBECTargets(domainIDs, startUnix, endUnix, add); err != nil {
		return nil, err
	}
	if err := d.collectZAPTargets(domainIDs, startUnix, endUnix, add); err != nil {
		return nil, err
	}
	return sortTopTargets(stats, 10), nil
}

func (d *SQLDirectory) collectSpamTargets(domainIDs []int64, startUnix, endUnix int64, add func(string, func(*BriefTargetStat, int), int)) (err error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT LOWER(recipient), COUNT(*) FROM message_traces
		 WHERE recipient_domain_id IN (`+ph+`) AND started_at >= ? AND started_at < ?
		   AND spam_verdict IN ('spam','reject','quarantine') AND recipient <> ''
		 GROUP BY LOWER(recipient) LIMIT 100`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr string
		var cnt int
		if sErr := rows.Scan(&addr, &cnt); sErr != nil {
			return sErr
		}
		add(addr, func(s *BriefTargetStat, n int) { s.SpamBlocked += n }, cnt)
	}
	return rows.Err()
}

func (d *SQLDirectory) collectAntiBECTargets(domainIDs []int64, startUnix, endUnix int64, add func(string, func(*BriefTargetStat, int), int)) (err error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT LOWER(recipient), COUNT(*) FROM antibec_events
		 WHERE domain_id IN (`+ph+`) AND occurred_at >= ? AND occurred_at < ? AND recipient <> ''
		 GROUP BY LOWER(recipient) LIMIT 100`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr string
		var cnt int
		if sErr := rows.Scan(&addr, &cnt); sErr != nil {
			return sErr
		}
		add(addr, func(s *BriefTargetStat, n int) { s.AntiBECHits += n }, cnt)
	}
	return rows.Err()
}

func (d *SQLDirectory) collectZAPTargets(domainIDs []int64, startUnix, endUnix int64, add func(string, func(*BriefTargetStat, int), int)) (err error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT LOWER(mailbox), COUNT(*) FROM zap_job_items
		 WHERE domain_id IN (`+ph+`) AND processed_at >= ? AND processed_at < ?
		   AND status IN ('quarantined','soft_deleted','remediated') AND mailbox <> ''
		 GROUP BY LOWER(mailbox) LIMIT 100`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr string
		var cnt int
		if sErr := rows.Scan(&addr, &cnt); sErr != nil {
			return sErr
		}
		add(addr, func(s *BriefTargetStat, n int) { s.ZAPRemediated += n }, cnt)
	}
	return rows.Err()
}

func sortTopTargets(stats map[string]*BriefTargetStat, limit int) []BriefTargetStat {
	out := make([]BriefTargetStat, 0, len(stats))
	for _, item := range stats {
		out = append(out, *item)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].Total > out[i].Total || (out[j].Total == out[i].Total && out[j].Recipient < out[i].Recipient) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > limit {
		return out[:limit]
	}
	return out
}

func (d *SQLDirectory) queryBriefTopViruses(domainIDs []int64, startUnix, endUnix int64) ([]BriefNamedCount, error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	return d.queryNamedCounts(
		`SELECT virus_name, COUNT(*) FROM av_quarantine
		 WHERE domain_id IN (`+ph+`) AND created_at >= ? AND created_at < ? AND virus_name <> ''
		 GROUP BY virus_name ORDER BY COUNT(*) DESC, virus_name ASC LIMIT 8`, args...,
	)
}

func (d *SQLDirectory) queryBriefTopDLPRules(domainIDs []int64, startUnix, endUnix int64) ([]BriefNamedCount, error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	return d.queryNamedCounts(
		`SELECT rule_name, COUNT(*) FROM dlp_incidents
		 WHERE domain_id IN (`+ph+`) AND created_at >= ? AND created_at < ? AND rule_name <> ''
		 GROUP BY rule_name ORDER BY COUNT(*) DESC, rule_name ASC LIMIT 8`, args...,
	)
}

func (d *SQLDirectory) queryNamedCounts(query string, args ...any) (out []BriefNamedCount, err error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]BriefNamedCount, 0)
	for rows.Next() {
		var item BriefNamedCount
		if sErr := rows.Scan(&item.Name, &item.Count); sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) queryBriefAuthTraffic(domainIDs []int64, startUnix, endUnix int64) (out []BriefDomainAuthTraffic, err error) {
	byID := map[int64]*BriefDomainAuthTraffic{}
	if err := d.seedBriefDomainList(domainIDs, byID); err != nil {
		return nil, err
	}
	hasBIMI, err := d.hasBIMIRootCA()
	if err != nil {
		return nil, err
	}
	for _, entry := range byID {
		entry.HasBIMIRoot = hasBIMI
	}
	if err := d.fillBriefDMARCTraffic(domainIDs, startUnix, endUnix, byID); err != nil {
		return nil, err
	}
	if err := d.fillBriefTLSTraffic(domainIDs, startUnix, endUnix, byID); err != nil {
		return nil, err
	}
	return sortAuthTraffic(byID), nil
}

func (d *SQLDirectory) seedBriefDomainList(domainIDs []int64, byID map[int64]*BriefDomainAuthTraffic) (err error) {
	ph, args := buildIDPlaceholders(domainIDs)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT d.id, d.domainname, COALESCE((
		   SELECT k.selector FROM dkim_keys k
		    WHERE k.domain = d.domainname AND k.enabled = 1 AND k.active = 1
		    ORDER BY CASE WHEN k.key_type = 'rsa' THEN 0 ELSE 1 END, k.created_at DESC
		    LIMIT 1
		 ), '')
		 FROM domains d
		 WHERE d.id IN (`+ph+`)`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		var name, sel string
		if sErr := rows.Scan(&id, &name, &sel); sErr != nil {
			return sErr
		}
		byID[id] = &BriefDomainAuthTraffic{
			DomainID: id, DomainName: name,
			HasActiveDKIM: sel != "", DKIMSelector: sel,
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) hasBIMIRootCA() (bool, error) {
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM bimi_root_cas`).Scan(&cnt)
	if err != nil && err != sql.ErrNoRows {
		return false, err
	}
	return cnt > 0, nil
}

func (d *SQLDirectory) fillBriefDMARCTraffic(domainIDs []int64, startUnix, endUnix int64, byID map[int64]*BriefDomainAuthTraffic) (err error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT p.domain_id,
			COALESCE(SUM(r.msg_count), 0),
			COALESCE(SUM(CASE WHEN r.spf_eval = 'pass' THEN r.msg_count ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN r.dkim_eval = 'pass' THEN r.msg_count ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN r.spf_eval = 'pass' OR r.dkim_eval = 'pass' THEN r.msg_count ELSE 0 END), 0)
		 FROM dmarc_report_records r
		 JOIN dmarc_reports p ON p.id = r.dmarc_report_id
		 WHERE p.domain_id IN (`+ph+`) AND p.date_begin >= ? AND p.date_begin < ?
		 GROUP BY p.domain_id`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var domID, total, spf, dkim, dmarc int64
		if sErr := rows.Scan(&domID, &total, &spf, &dkim, &dmarc); sErr != nil {
			return sErr
		}
		if entry, ok := byID[domID]; ok {
			entry.DMARCMessages = total
			entry.SPFPass = spf
			entry.DKIMPass = dkim
			entry.DMARCPass = dmarc
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) fillBriefTLSTraffic(domainIDs []int64, startUnix, endUnix int64, byID map[int64]*BriefDomainAuthTraffic) (err error) {
	ph, idArgs := buildIDPlaceholders(domainIDs)
	args := append(append([]any(nil), idArgs...), startUnix, endUnix)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	rows, err := d.db.Query(
		`SELECT p.domain_id, COALESCE(SUM(t.success_count), 0), COALESCE(SUM(t.failure_count), 0)
		 FROM tlsrpt_report_policies t
		 JOIN tlsrpt_reports p ON p.id = t.tlsrpt_report_id
		 WHERE p.domain_id IN (`+ph+`) AND p.date_begin >= ? AND p.date_begin < ?
		 GROUP BY p.domain_id`, args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var domID, okCnt, failCnt int64
		if sErr := rows.Scan(&domID, &okCnt, &failCnt); sErr != nil {
			return sErr
		}
		if entry, ok := byID[domID]; ok {
			entry.TLSSuccess = okCnt
			entry.TLSFailure = failCnt
		}
	}
	return rows.Err()
}

func sortAuthTraffic(byID map[int64]*BriefDomainAuthTraffic) []BriefDomainAuthTraffic {
	out := make([]BriefDomainAuthTraffic, 0, len(byID))
	for _, entry := range byID {
		out = append(out, *entry)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].DomainName < out[i].DomainName {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
