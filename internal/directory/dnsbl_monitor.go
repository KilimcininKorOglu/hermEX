package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// DNSBL reputation monitor status and health constants.
const (
	DNSBLHealthUnknown      = "unknown"
	DNSBLHealthHealthy      = "healthy"
	DNSBLHealthUnhealthy    = "unhealthy"
	DNSBLHealthQueryBlocked = "query_blocked"

	DNSBLIPStatusUnknown = "unknown"
	DNSBLIPStatusClean   = "clean"
	DNSBLIPStatusListed  = "listed"
	DNSBLIPStatusError   = "error"

	DNSBLRunStatusClean   = "clean"
	DNSBLRunStatusListed  = "listed"
	DNSBLRunStatusPaused  = "paused"
	DNSBLRunStatusPartial = "partial"
	DNSBLRunStatusError   = "error"

	DNSBLPauseReasonPrefix = "dnsbl:"
)

// DNSBLMonitorSettings controls periodic DNSBL reputation checks and auto-pause behavior.
type DNSBLMonitorSettings struct {
	Enabled              bool     `json:"enabled"`
	IntervalMinutes      int      `json:"interval_minutes"`
	DNSTimeoutSec        int      `json:"dns_timeout_sec"`
	VerifyRFC5782        bool     `json:"verify_rfc5782"`
	IncludeServerIPs     bool     `json:"include_server_ips"`
	ExtraIPs             []string `json:"extra_ips"`
	AutoPauseEnabled     bool     `json:"auto_pause_enabled"`
	AutoPauseMinHits     int      `json:"auto_pause_min_hits"`
	PreventPauseLastIP   bool     `json:"prevent_pause_last_ip"`
	AutoResumeOnDelist   bool     `json:"auto_resume_on_delist"`
	NotifyOnDelist       bool     `json:"notify_on_delist"`
	AlertTargetIDs       []int64  `json:"alert_target_ids"`
	HistoryRetentionDays int      `json:"history_retention_days"`
	LastSweepAt          int64    `json:"last_sweep_at"`
	UpdatedAt            int64    `json:"updated_at"`
}

// DefaultDNSBLMonitorSettings returns the safe default configuration for DNSBL monitoring.
func DefaultDNSBLMonitorSettings() DNSBLMonitorSettings {
	return DNSBLMonitorSettings{
		Enabled:              true,
		IntervalMinutes:      30,
		DNSTimeoutSec:        5,
		VerifyRFC5782:        true,
		IncludeServerIPs:     true,
		ExtraIPs:             []string{},
		AutoPauseEnabled:     true,
		AutoPauseMinHits:     1,
		PreventPauseLastIP:   true,
		AutoResumeOnDelist:   false,
		NotifyOnDelist:       true,
		AlertTargetIDs:       []int64{},
		HistoryRetentionDays: 30,
	}
}

// DNSBLProvider describes one configured DNSBL zone (RFC 5782).
type DNSBLProvider struct {
	ID               int64    `json:"id"`
	Zone             string   `json:"zone"`
	Name             string   `json:"name"`
	InfoURL          string   `json:"info_url"`
	Enabled          bool     `json:"enabled"`
	Weight           int      `json:"weight"`
	IPv6Supported    bool     `json:"ipv6_supported"`
	ExpectedCodes    []string `json:"expected_codes"`
	QueryKey         string   `json:"-"`
	HasQueryKey      bool     `json:"has_query_key"`
	LastHealth       string   `json:"last_health"`
	LastHealthDetail string   `json:"last_health_detail"`
	LastCheckedAt    int64    `json:"last_checked_at"`
	CreatedAt        int64    `json:"created_at"`
	UpdatedAt        int64    `json:"updated_at"`
}

// DNSBLZoneHit records one positive DNSBL listing matched for a monitored IP.
type DNSBLZoneHit struct {
	Zone       string   `json:"zone"`
	Name       string   `json:"name"`
	InfoURL    string   `json:"info_url,omitempty"`
	Codes      []string `json:"codes"`
	TXTReasons []string `json:"txt_reasons,omitempty"`
	Weight     int      `json:"weight"`
}

// DNSBLIPStatus stores the latest DNSBL reputation snapshot for one IP address.
type DNSBLIPStatus struct {
	IP                 string         `json:"ip"`
	Sources            []string       `json:"sources"`
	EgressIPIDs        []int64        `json:"egress_ip_ids"`
	Status             string         `json:"status"`
	HitCount           int            `json:"hit_count"`
	ListedZones        []DNSBLZoneHit `json:"listed_zones"`
	AutoPaused         bool           `json:"auto_paused"`
	PauseSkippedReason string         `json:"pause_skipped_reason,omitempty"`
	FirstListedAt      int64          `json:"first_listed_at"`
	LastListedAt       int64          `json:"last_listed_at"`
	LastCleanAt        int64          `json:"last_clean_at"`
	LastCheckedAt      int64          `json:"last_checked_at"`
	UpdatedAt          int64          `json:"updated_at"`
}

// DNSBLCheckRun stores the summary and detailed JSON results of one DNSBL scan run.
type DNSBLCheckRun struct {
	ID                 int64  `json:"id"`
	TriggerType        string `json:"trigger_type"`
	Actor              string `json:"actor"`
	TargetIP           string `json:"target_ip,omitempty"`
	IPsChecked         int    `json:"ips_checked"`
	IPsListed          int    `json:"ips_listed"`
	IPsAutoPaused      int    `json:"ips_auto_paused"`
	IPsAutoResumed     int    `json:"ips_auto_resumed"`
	ProvidersChecked   int    `json:"providers_checked"`
	ProvidersUnhealthy int    `json:"providers_unhealthy"`
	Status             string `json:"status"`
	Summary            string `json:"summary"`
	ResultsJSON        string `json:"results_json,omitempty"`
	StartedAt          int64  `json:"started_at"`
	FinishedAt         int64  `json:"finished_at"`
}

// DNSBLMonitorStats summarizes current listed and auto-paused IP counts for metrics and alerts.
type DNSBLMonitorStats struct {
	TotalIPs           int `json:"total_ips"`
	ListedIPs          int `json:"listed_ips"`
	AutoPausedIPs      int `json:"auto_paused_ips"`
	UnhealthyProviders int `json:"unhealthy_providers"`
}

func validateDNSBLMonitorSettings(in DNSBLMonitorSettings) (DNSBLMonitorSettings, error) {
	if in.IntervalMinutes < 5 || in.IntervalMinutes > 1440 {
		return DNSBLMonitorSettings{}, errors.New("directory: dnsbl interval_minutes must be 5..1440")
	}
	if in.DNSTimeoutSec < 1 || in.DNSTimeoutSec > 30 {
		return DNSBLMonitorSettings{}, errors.New("directory: dnsbl dns_timeout_sec must be 1..30")
	}
	if in.AutoPauseMinHits < 1 || in.AutoPauseMinHits > 20 {
		return DNSBLMonitorSettings{}, errors.New("directory: dnsbl auto_pause_min_hits must be 1..20")
	}
	if in.HistoryRetentionDays < 1 || in.HistoryRetentionDays > 365 {
		return DNSBLMonitorSettings{}, errors.New("directory: dnsbl history_retention_days must be 1..365")
	}
	extraIPs, err := normalizeUniqueIPList(in.ExtraIPs)
	if err != nil {
		return DNSBLMonitorSettings{}, err
	}
	in.ExtraIPs = extraIPs
	in.AlertTargetIDs = normalizeUniqueIDs(in.AlertTargetIDs)
	return in, nil
}

func normalizeUniqueIPList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for i := range raw {
		trimmed := strings.TrimSpace(raw[i])
		if trimmed == "" {
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("directory: invalid extra IP %q", trimmed)
		}
		norm := addr.Unmap().String()
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}

func normalizeUniqueIDs(raw []int64) []int64 {
	out := make([]int64, 0, len(raw))
	for i := range raw {
		if raw[i] > 0 && !slices.Contains(out, raw[i]) {
			out = append(out, raw[i])
		}
	}
	return out
}

func validateDNSBLProvider(p DNSBLProvider) (DNSBLProvider, error) {
	zone, err := validateDNSBLZone(p.Zone)
	if err != nil {
		return DNSBLProvider{}, err
	}
	p.Zone = zone
	p.Name = strings.TrimSpace(p.Name)
	if err = validateDNSBLProviderNameAndURL(p.Name, p.InfoURL); err != nil {
		return DNSBLProvider{}, err
	}
	p.InfoURL = strings.TrimSpace(p.InfoURL)
	if p.Weight == 0 {
		p.Weight = 100
	}
	if p.Weight < 1 || p.Weight > 1000 {
		return DNSBLProvider{}, fmt.Errorf("directory: dnsbl provider weight %d must be 1..1000", p.Weight)
	}
	codes, err := validateExpectedLoopbackCodes(p.ExpectedCodes)
	if err != nil {
		return DNSBLProvider{}, err
	}
	p.ExpectedCodes = codes
	qkey, err := validateCommercialAPIKey("dnsbl query_key", p.QueryKey, true)
	if err != nil {
		return DNSBLProvider{}, err
	}
	p.QueryKey = qkey
	p.HasQueryKey = qkey != ""
	return p, nil
}

func validateDNSBLZone(raw string) (string, error) {
	zone, err := validateEgressFQDN(raw, "zone")
	if err != nil {
		return "", err
	}
	if zone == "" {
		return "", errors.New("directory: dnsbl zone is required")
	}
	return zone, nil
}

func validateDNSBLProviderNameAndURL(name, infoURL string) error {
	if name == "" || len([]rune(name)) > 128 || strings.ContainsAny(name, "\r\n") {
		return errors.New("directory: dnsbl provider name must be 1..128 printable characters")
	}
	return validateOptionalHTTPURL(infoURL)
}

func validateOptionalHTTPURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > 512 {
		return errors.New("directory: dnsbl info_url exceeds 512 characters")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("directory: invalid dnsbl info_url %q", trimmed)
	}
	return nil
}

func validateExpectedLoopbackCodes(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for i := range raw {
		trimmed := strings.TrimSpace(raw[i])
		if trimmed == "" {
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("directory: invalid expected DNSBL code %q", trimmed)
		}
		addr = addr.Unmap()
		if !addr.Is4() || addr.As4()[0] != 127 {
			return nil, fmt.Errorf("directory: expected DNSBL code %q must be in 127.0.0.0/8", trimmed)
		}
		norm := addr.String()
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}

func marshalJSONStringSlice(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func marshalJSONInt64Slice(v []int64) string {
	if v == nil {
		v = []int64{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func marshalJSONZoneHits(v []DNSBLZoneHit) string {
	if v == nil {
		v = []DNSBLZoneHit{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func decodeDNSBLStringSlice(raw string) []string {
	out := []string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	return out
}

func unmarshalInt64Slice(raw string) []int64 {
	out := []int64{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []int64{}
	}
	return out
}

func unmarshalZoneHits(raw string) []DNSBLZoneHit {
	out := []DNSBLZoneHit{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []DNSBLZoneHit{}
	}
	return out
}

// GetDNSBLMonitorSettings returns the singleton DNSBL monitor settings row,
// falling back to DefaultDNSBLMonitorSettings when the table has no row.
func (d *SQLDirectory) GetDNSBLMonitorSettings() (DNSBLMonitorSettings, error) {
	var s DNSBLMonitorSettings
	var en, vRFC, incSrv, autoP, prevLast, autoR, notDel int
	var extraJSON, targetJSON string
	err := d.db.QueryRow(`SELECT enabled, interval_minutes, dns_timeout_sec, verify_rfc5782,
		include_server_ips, extra_ips_json, auto_pause_enabled, auto_pause_min_hits,
		prevent_pause_last_ip, auto_resume_on_delist, notify_on_delist,
		alert_target_ids_json, history_retention_days, last_sweep_at, updated_at
		FROM dnsbl_monitor_settings WHERE id = 1`).Scan(
		&en, &s.IntervalMinutes, &s.DNSTimeoutSec, &vRFC,
		&incSrv, &extraJSON, &autoP, &s.AutoPauseMinHits,
		&prevLast, &autoR, &notDel,
		&targetJSON, &s.HistoryRetentionDays, &s.LastSweepAt, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultDNSBLMonitorSettings(), nil
	}
	if err != nil {
		return DNSBLMonitorSettings{}, err
	}
	s.Enabled = en != 0
	s.VerifyRFC5782 = vRFC != 0
	s.IncludeServerIPs = incSrv != 0
	s.ExtraIPs = decodeDNSBLStringSlice(extraJSON)
	s.AutoPauseEnabled = autoP != 0
	s.PreventPauseLastIP = prevLast != 0
	s.AutoResumeOnDelist = autoR != 0
	s.NotifyOnDelist = notDel != 0
	s.AlertTargetIDs = unmarshalInt64Slice(targetJSON)
	return s, nil
}

// SetDNSBLMonitorSettings validates and saves the singleton DNSBL monitor settings row.
func (d *SQLDirectory) SetDNSBLMonitorSettings(s DNSBLMonitorSettings) error {
	clean, err := validateDNSBLMonitorSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	return execDBNoResult(d.db, `INSERT INTO dnsbl_monitor_settings (
		id, enabled, interval_minutes, dns_timeout_sec, verify_rfc5782,
		include_server_ips, extra_ips_json, auto_pause_enabled, auto_pause_min_hits,
		prevent_pause_last_ip, auto_resume_on_delist, notify_on_delist,
		alert_target_ids_json, history_retention_days, last_sweep_at, updated_at
	) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON DUPLICATE KEY UPDATE
		enabled = VALUES(enabled), interval_minutes = VALUES(interval_minutes),
		dns_timeout_sec = VALUES(dns_timeout_sec), verify_rfc5782 = VALUES(verify_rfc5782),
		include_server_ips = VALUES(include_server_ips), extra_ips_json = VALUES(extra_ips_json),
		auto_pause_enabled = VALUES(auto_pause_enabled), auto_pause_min_hits = VALUES(auto_pause_min_hits),
		prevent_pause_last_ip = VALUES(prevent_pause_last_ip), auto_resume_on_delist = VALUES(auto_resume_on_delist),
		notify_on_delist = VALUES(notify_on_delist), alert_target_ids_json = VALUES(alert_target_ids_json),
		history_retention_days = VALUES(history_retention_days), updated_at = VALUES(updated_at)`,
		boolToInt(clean.Enabled), clean.IntervalMinutes, clean.DNSTimeoutSec, boolToInt(clean.VerifyRFC5782),
		boolToInt(clean.IncludeServerIPs), marshalJSONStringSlice(clean.ExtraIPs), boolToInt(clean.AutoPauseEnabled), clean.AutoPauseMinHits,
		boolToInt(clean.PreventPauseLastIP), boolToInt(clean.AutoResumeOnDelist), boolToInt(clean.NotifyOnDelist),
		marshalJSONInt64Slice(clean.AlertTargetIDs), clean.HistoryRetentionDays, clean.LastSweepAt, now,
	)
}

// UpdateDNSBLMonitorLastSweep records the timestamp of the most recent full sweep.
func (d *SQLDirectory) UpdateDNSBLMonitorLastSweep(ts int64) error {
	def := DefaultDNSBLMonitorSettings()
	return execDBNoResult(d.db, `INSERT INTO dnsbl_monitor_settings (
		id, enabled, interval_minutes, dns_timeout_sec, verify_rfc5782,
		include_server_ips, extra_ips_json, auto_pause_enabled, auto_pause_min_hits,
		prevent_pause_last_ip, auto_resume_on_delist, notify_on_delist,
		alert_target_ids_json, history_retention_days, last_sweep_at, updated_at
	) VALUES (1, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, '[]', ?, ?, ?)
	ON DUPLICATE KEY UPDATE last_sweep_at = VALUES(last_sweep_at), updated_at = VALUES(updated_at)`,
		boolToInt(def.Enabled), def.IntervalMinutes, def.DNSTimeoutSec, boolToInt(def.VerifyRFC5782),
		boolToInt(def.IncludeServerIPs), boolToInt(def.AutoPauseEnabled), def.AutoPauseMinHits,
		boolToInt(def.PreventPauseLastIP), boolToInt(def.AutoResumeOnDelist), boolToInt(def.NotifyOnDelist),
		def.HistoryRetentionDays, ts, ts,
	)
}

const dnsblProviderCols = `id, zone, name, info_url, enabled, weight, ipv6_supported, expected_codes_json, COALESCE(query_key, ''), last_health, last_health_detail, last_checked_at, created_at, updated_at`

func (d *SQLDirectory) scanDNSBLProvider(scan func(dest ...any) error) (DNSBLProvider, error) {
	var p DNSBLProvider
	var en, v6 int
	var codesJSON, encKey string
	if err := scan(
		&p.ID, &p.Zone, &p.Name, &p.InfoURL, &en, &p.Weight, &v6,
		&codesJSON, &encKey, &p.LastHealth, &p.LastHealthDetail, &p.LastCheckedAt, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return DNSBLProvider{}, err
	}
	p.Enabled = en != 0
	p.IPv6Supported = v6 != 0
	p.ExpectedCodes = decodeDNSBLStringSlice(codesJSON)
	if encKey != "" {
		u, err := d.unwrapKey(wrapDNSBLQueryKey, encKey)
		if err != nil {
			return DNSBLProvider{}, err
		}
		p.QueryKey = u.plain
		p.HasQueryKey = u.plain != ""
		if d.rewrapNeeded(u.wrapped) {
			if wrapped, wErr := d.wrapKey(wrapDNSBLQueryKey, u.plain); wErr == nil {
				if _, dbErr := d.db.Exec(`UPDATE dnsbl_providers SET query_key = ? WHERE id = ?`, wrapped, p.ID); dbErr != nil {
					return DNSBLProvider{}, dbErr
				}
			}
		}
	}
	return p, nil
}

// ListDNSBLProviders returns all configured DNSBL providers ordered by weight descending and zone.
func (d *SQLDirectory) ListDNSBLProviders() (out []DNSBLProvider, err error) {
	rows, err := d.db.Query(`SELECT ` + dnsblProviderCols + ` FROM dnsbl_providers ORDER BY weight DESC, zone`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, sErr := d.scanDNSBLProvider(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetDNSBLProvider returns one DNSBL provider by ID.
func (d *SQLDirectory) GetDNSBLProvider(id int64) (DNSBLProvider, bool, error) {
	p, err := d.scanDNSBLProvider(d.db.QueryRow(`SELECT `+dnsblProviderCols+` FROM dnsbl_providers WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSBLProvider{}, false, nil
	}
	return p, err == nil, err
}

// CreateDNSBLProvider validates and creates a DNSBL provider entry.
func (d *SQLDirectory) CreateDNSBLProvider(p DNSBLProvider) (int64, error) {
	clean, err := validateDNSBLProvider(p)
	if err != nil {
		return 0, err
	}
	encKey, err := d.wrapKey(wrapDNSBLQueryKey, clean.QueryKey)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(`INSERT INTO dnsbl_providers (
		zone, name, info_url, enabled, weight, ipv6_supported, expected_codes_json, query_key,
		last_health, last_health_detail, last_checked_at, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, ?, ?)`,
		clean.Zone, clean.Name, clean.InfoURL, boolToInt(clean.Enabled), clean.Weight,
		boolToInt(clean.IPv6Supported), marshalJSONStringSlice(clean.ExpectedCodes), encKey,
		DNSBLHealthUnknown, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateDNSBLProvider validates and updates an existing DNSBL provider entry.
func (d *SQLDirectory) UpdateDNSBLProvider(p DNSBLProvider) (bool, error) {
	if p.ID <= 0 {
		return false, errors.New("directory: dnsbl provider id must be positive")
	}
	clean, err := validateDNSBLProvider(p)
	if err != nil {
		return false, err
	}
	encKey, err := d.wrapKey(wrapDNSBLQueryKey, clean.QueryKey)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(`UPDATE dnsbl_providers SET
		zone = ?, name = ?, info_url = ?, enabled = ?, weight = ?, ipv6_supported = ?,
		expected_codes_json = ?, query_key = ?, updated_at = ? WHERE id = ?`,
		clean.Zone, clean.Name, clean.InfoURL, boolToInt(clean.Enabled), clean.Weight,
		boolToInt(clean.IPv6Supported), marshalJSONStringSlice(clean.ExpectedCodes), encKey,
		time.Now().UTC().Unix(), clean.ID,
	)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, `SELECT 1 FROM dnsbl_providers WHERE id = ?`, clean.ID)
}

// DeleteDNSBLProvider removes one DNSBL provider by ID.
func (d *SQLDirectory) DeleteDNSBLProvider(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM dnsbl_providers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateDNSBLProviderHealth records RFC 5782 health probe results for one provider.
func (d *SQLDirectory) UpdateDNSBLProviderHealth(id int64, health, detail string, checkedAt int64) error {
	cleanHealth := strings.TrimSpace(health)
	if cleanHealth == "" {
		cleanHealth = DNSBLHealthUnknown
	}
	cleanDetail := truncateRunes(strings.TrimSpace(detail), 512)
	return execDBNoResult(d.db, `UPDATE dnsbl_providers SET last_health = ?, last_health_detail = ?, last_checked_at = ?, updated_at = ? WHERE id = ?`,
		cleanHealth, cleanDetail, checkedAt, time.Now().UTC().Unix(), id)
}

const dnsblIPStatusCols = `ip, sources_json, egress_ip_ids_json, status, hit_count, listed_zones_json, auto_paused, pause_skipped_reason, first_listed_at, last_listed_at, last_clean_at, last_checked_at, updated_at`

func scanDNSBLIPStatus(scan func(dest ...any) error) (DNSBLIPStatus, error) {
	var st DNSBLIPStatus
	var srcJSON, idsJSON, hitsJSON string
	var autoP int
	if err := scan(
		&st.IP, &srcJSON, &idsJSON, &st.Status, &st.HitCount, &hitsJSON,
		&autoP, &st.PauseSkippedReason, &st.FirstListedAt, &st.LastListedAt,
		&st.LastCleanAt, &st.LastCheckedAt, &st.UpdatedAt,
	); err != nil {
		return DNSBLIPStatus{}, err
	}
	st.Sources = decodeDNSBLStringSlice(srcJSON)
	st.EgressIPIDs = unmarshalInt64Slice(idsJSON)
	st.ListedZones = unmarshalZoneHits(hitsJSON)
	st.AutoPaused = autoP != 0
	return st, nil
}

// ListDNSBLIPStatuses returns all persisted IP reputation status rows ordered by severity and IP.
func (d *SQLDirectory) ListDNSBLIPStatuses() (out []DNSBLIPStatus, err error) {
	rows, err := d.db.Query(`SELECT ` + dnsblIPStatusCols + ` FROM dnsbl_ip_status
		ORDER BY CASE status WHEN 'listed' THEN 0 WHEN 'error' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END, ip`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		st, sErr := scanDNSBLIPStatus(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// GetDNSBLIPStatus returns the persisted reputation status for one normalized IP.
func (d *SQLDirectory) GetDNSBLIPStatus(ip string) (DNSBLIPStatus, bool, error) {
	norm, err := normalizeEgressIPAddr(ip)
	if err != nil {
		return DNSBLIPStatus{}, false, nil
	}
	st, err := scanDNSBLIPStatus(d.db.QueryRow(`SELECT `+dnsblIPStatusCols+` FROM dnsbl_ip_status WHERE ip = ?`, norm).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSBLIPStatus{}, false, nil
	}
	return st, err == nil, err
}

// UpsertDNSBLIPStatus inserts or updates the reputation status for one monitored IP.
func (d *SQLDirectory) UpsertDNSBLIPStatus(st DNSBLIPStatus) error {
	norm, err := normalizeEgressIPAddr(st.IP)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	status := strings.TrimSpace(st.Status)
	if status == "" {
		status = DNSBLIPStatusUnknown
	}
	return execDBNoResult(d.db, `INSERT INTO dnsbl_ip_status (
		ip, sources_json, egress_ip_ids_json, status, hit_count, listed_zones_json,
		auto_paused, pause_skipped_reason, first_listed_at, last_listed_at, last_clean_at,
		last_checked_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON DUPLICATE KEY UPDATE
		sources_json = VALUES(sources_json), egress_ip_ids_json = VALUES(egress_ip_ids_json),
		status = VALUES(status), hit_count = VALUES(hit_count), listed_zones_json = VALUES(listed_zones_json),
		auto_paused = VALUES(auto_paused), pause_skipped_reason = VALUES(pause_skipped_reason),
		first_listed_at = VALUES(first_listed_at), last_listed_at = VALUES(last_listed_at),
		last_clean_at = VALUES(last_clean_at), last_checked_at = VALUES(last_checked_at), updated_at = VALUES(updated_at)`,
		norm, marshalJSONStringSlice(st.Sources), marshalJSONInt64Slice(st.EgressIPIDs),
		status, st.HitCount, marshalJSONZoneHits(st.ListedZones),
		boolToInt(st.AutoPaused), truncateRunes(strings.TrimSpace(st.PauseSkippedReason), 255),
		st.FirstListedAt, st.LastListedAt, st.LastCleanAt, st.LastCheckedAt, now,
	)
}

// GetDNSBLMonitorStats aggregates listed, auto-paused, and unhealthy provider counts.
func (d *SQLDirectory) GetDNSBLMonitorStats() (DNSBLMonitorStats, error) {
	var st DNSBLMonitorStats
	err := d.db.QueryRow(`SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN status = 'listed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN auto_paused = 1 THEN 1 ELSE 0 END), 0)
		FROM dnsbl_ip_status`).Scan(&st.TotalIPs, &st.ListedIPs, &st.AutoPausedIPs)
	if err != nil {
		return DNSBLMonitorStats{}, err
	}
	err = d.db.QueryRow(`SELECT COUNT(*) FROM dnsbl_providers WHERE enabled = 1 AND last_health IN ('unhealthy', 'query_blocked')`).Scan(&st.UnhealthyProviders)
	return st, err
}

const dnsblRunSummaryCols = `id, trigger_type, actor, target_ip, ips_checked, ips_listed, ips_auto_paused, ips_auto_resumed, providers_checked, providers_unhealthy, status, summary, started_at, finished_at`

func scanDNSBLRunSummary(scan func(dest ...any) error) (DNSBLCheckRun, error) {
	var r DNSBLCheckRun
	err := scan(
		&r.ID, &r.TriggerType, &r.Actor, &r.TargetIP, &r.IPsChecked, &r.IPsListed,
		&r.IPsAutoPaused, &r.IPsAutoResumed, &r.ProvidersChecked, &r.ProvidersUnhealthy,
		&r.Status, &r.Summary, &r.StartedAt, &r.FinishedAt,
	)
	return r, err
}

// InsertDNSBLCheckRun persists one completed DNSBL scan run record.
func (d *SQLDirectory) InsertDNSBLCheckRun(run DNSBLCheckRun) (int64, error) {
	results := strings.TrimSpace(run.ResultsJSON)
	if results == "" {
		results = "[]"
	}
	res, err := d.db.Exec(`INSERT INTO dnsbl_check_runs (
		trigger_type, actor, target_ip, ips_checked, ips_listed, ips_auto_paused,
		ips_auto_resumed, providers_checked, providers_unhealthy, status, summary,
		results_json, started_at, finished_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		truncateRunes(strings.TrimSpace(run.TriggerType), 32),
		truncateRunes(strings.TrimSpace(run.Actor), 191),
		truncateRunes(strings.TrimSpace(run.TargetIP), 64),
		run.IPsChecked, run.IPsListed, run.IPsAutoPaused, run.IPsAutoResumed,
		run.ProvidersChecked, run.ProvidersUnhealthy,
		truncateRunes(strings.TrimSpace(run.Status), 32),
		truncateRunes(strings.TrimSpace(run.Summary), 512),
		results, run.StartedAt, run.FinishedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListDNSBLCheckRuns returns recent DNSBL scan runs ordered newest first.
func (d *SQLDirectory) ListDNSBLCheckRuns(limit int) (out []DNSBLCheckRun, err error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := d.db.Query(`SELECT `+dnsblRunSummaryCols+` FROM dnsbl_check_runs ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, sErr := scanDNSBLRunSummary(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetDNSBLCheckRun returns one DNSBL scan run by ID including results JSON.
func (d *SQLDirectory) GetDNSBLCheckRun(id int64) (DNSBLCheckRun, bool, error) {
	var r DNSBLCheckRun
	err := d.db.QueryRow(`SELECT `+dnsblRunSummaryCols+`, results_json FROM dnsbl_check_runs WHERE id = ?`, id).Scan(
		&r.ID, &r.TriggerType, &r.Actor, &r.TargetIP, &r.IPsChecked, &r.IPsListed,
		&r.IPsAutoPaused, &r.IPsAutoResumed, &r.ProvidersChecked, &r.ProvidersUnhealthy,
		&r.Status, &r.Summary, &r.StartedAt, &r.FinishedAt, &r.ResultsJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSBLCheckRun{}, false, nil
	}
	return r, err == nil, err
}

// PruneDNSBLCheckRuns deletes scan run rows whose started_at is earlier than beforeUnix.
func (d *SQLDirectory) PruneDNSBLCheckRuns(beforeUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM dnsbl_check_runs WHERE started_at < ?`, beforeUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
