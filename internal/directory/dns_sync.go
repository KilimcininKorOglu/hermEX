package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Managed DNS synchronization modes.
const (
	DNSSyncModeDisabled   = "disabled"
	DNSSyncModeDetectOnly = "detect_only"
	DNSSyncModeAutoRepair = "auto_repair"
)

// Managed DNS synchronization record group identifiers.
const (
	DNSSyncGroupMX           = "mx"
	DNSSyncGroupSPF          = "spf"
	DNSSyncGroupDKIM         = "dkim"
	DNSSyncGroupDMARC        = "dmarc"
	DNSSyncGroupBIMI         = "bimi"
	DNSSyncGroupMTASTS       = "mtasts"
	DNSSyncGroupAutodiscover = "autodiscover"
	DNSSyncGroupWKD          = "wkd"
	DNSSyncGroupHKP          = "hkp"
	DNSSyncGroupDANE         = "dane"
	DNSSyncGroupACME         = "acme"
	DNSSyncGroupEgress       = "egress"
)

// Managed DNS synchronization defaults and run statuses.
const (
	DefaultDNSSyncCheckIntervalMinutes = 60
	DefaultDNSSyncTTLSeconds           = 300
	DefaultDNSSyncRetentionDays        = 30

	DNSSyncStatusInSync   = "in_sync"
	DNSSyncStatusDrift    = "drift"
	DNSSyncStatusRepaired = "repaired"
	DNSSyncStatusPartial  = "partial"
	DNSSyncStatusFailed   = "failed"
	DNSSyncStatusSkipped  = "skipped"

	DNSSyncTriggerManual    = "manual"
	DNSSyncTriggerScheduled = "scheduled"
	DNSSyncTriggerSweep     = "sweep"
)

// AllDNSSyncGroups returns all valid managed DNS record groups in stable display order.
func AllDNSSyncGroups() []string {
	return []string{
		DNSSyncGroupMX,
		DNSSyncGroupSPF,
		DNSSyncGroupDKIM,
		DNSSyncGroupDMARC,
		DNSSyncGroupBIMI,
		DNSSyncGroupMTASTS,
		DNSSyncGroupAutodiscover,
		DNSSyncGroupWKD,
		DNSSyncGroupHKP,
		DNSSyncGroupDANE,
		DNSSyncGroupACME,
		DNSSyncGroupEgress,
	}
}

// DefaultDNSSyncGroups returns record groups enabled by default for a domain policy.
// BIMI is excluded by default until a real logo URL is hosted; DANE and egress remain opt-in.
func DefaultDNSSyncGroups() []string {
	return []string{
		DNSSyncGroupMX,
		DNSSyncGroupSPF,
		DNSSyncGroupDKIM,
		DNSSyncGroupDMARC,
		DNSSyncGroupMTASTS,
		DNSSyncGroupAutodiscover,
		DNSSyncGroupWKD,
		DNSSyncGroupACME,
	}
}

// ValidDNSSyncMode reports whether mode is a supported synchronization mode.
func ValidDNSSyncMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case DNSSyncModeDisabled, DNSSyncModeDetectOnly, DNSSyncModeAutoRepair:
		return true
	default:
		return false
	}
}

// ValidDNSSyncGroup reports whether group is a recognized DNS sync record group.
func ValidDNSSyncGroup(group string) bool {
	return slices.Contains(AllDNSSyncGroups(), strings.ToLower(strings.TrimSpace(group)))
}

// DNSSyncSettings stores cluster-wide defaults for managed DNS synchronization.
type DNSSyncSettings struct {
	Enabled              bool  `json:"enabled"`
	CheckIntervalMinutes int   `json:"check_interval_minutes"`
	DefaultTTLSeconds    int   `json:"default_ttl_seconds"`
	RunRetentionDays     int   `json:"run_retention_days"`
	UpdatedAt            int64 `json:"updated_at"`
}

// DomainDNSSyncPolicy stores per-domain managed DNS synchronization settings and last state.
type DomainDNSSyncPolicy struct {
	DomainID             int64    `json:"domain_id"`
	DomainName           string   `json:"domain_name,omitempty"`
	Mode                 string   `json:"mode"`
	ProviderID           *int64   `json:"provider_id,omitempty"`
	ProviderName         string   `json:"provider_name,omitempty"`
	ZoneName             string   `json:"zone_name,omitempty"`
	RecordGroups         []string `json:"record_groups"`
	TTLSeconds           int      `json:"ttl_seconds"`
	CheckIntervalMinutes int      `json:"check_interval_minutes"`
	LastCheckedAt        int64    `json:"last_checked_at"`
	LastSyncedAt         int64    `json:"last_synced_at"`
	LastStatus           string   `json:"last_status"`
	LastDriftCount       int      `json:"last_drift_count"`
	LastError            string   `json:"last_error"`
	UpdatedAt            int64    `json:"updated_at"`
}

// DNSSyncRun records one dry-run, manual sync, or scheduled drift check execution.
type DNSSyncRun struct {
	ID             int64  `json:"id"`
	DomainID       int64  `json:"domain_id"`
	DomainName     string `json:"domain_name"`
	ProviderID     int64  `json:"provider_id"`
	ProviderName   string `json:"provider_name"`
	TriggerKind    string `json:"trigger_kind"`
	Mode           string `json:"mode"`
	DryRun         bool   `json:"dry_run"`
	Status         string `json:"status"`
	InSyncCount    int    `json:"in_sync_count"`
	DriftCount     int    `json:"drift_count"`
	AppliedCount   int    `json:"applied_count"`
	SkippedCount   int    `json:"skipped_count"`
	OutOfZoneCount int    `json:"out_of_zone_count"`
	ErrorCount     int    `json:"error_count"`
	DetailsJSON    string `json:"details_json,omitempty"`
	ErrorMessage   string `json:"error_message,omitempty"`
	StartedAt      int64  `json:"started_at"`
	FinishedAt     int64  `json:"finished_at"`
	Actor          string `json:"actor,omitempty"`
}

// DNSSyncRunFilter narrows ListDNSSyncRuns queries.
type DNSSyncRunFilter struct {
	DomainID int64
	Status   string
	Limit    int
}

// DNSSyncStats summarizes cluster-wide managed DNS sync health for metrics and alerts.
type DNSSyncStats struct {
	EnabledDomains int64 `json:"enabled_domains"`
	DriftDomains   int64 `json:"drift_domains"`
	DriftRecords   int64 `json:"drift_records"`
	FailedDomains  int64 `json:"failed_domains"`
}

// DefaultDNSSyncSettings returns baseline global settings when no row exists yet.
func DefaultDNSSyncSettings() DNSSyncSettings {
	return DNSSyncSettings{
		Enabled:              false,
		CheckIntervalMinutes: DefaultDNSSyncCheckIntervalMinutes,
		DefaultTTLSeconds:    DefaultDNSSyncTTLSeconds,
		RunRetentionDays:     DefaultDNSSyncRetentionDays,
	}
}

// DefaultDomainDNSSyncPolicy returns baseline disabled settings for a domain.
func DefaultDomainDNSSyncPolicy(domainID int64, domainName string) DomainDNSSyncPolicy {
	return DomainDNSSyncPolicy{
		DomainID:     domainID,
		DomainName:   domainName,
		Mode:         DNSSyncModeDisabled,
		RecordGroups: DefaultDNSSyncGroups(),
	}
}

// GetDNSSyncSettings loads global managed DNS sync settings.
func (d *SQLDirectory) GetDNSSyncSettings() (DNSSyncSettings, bool, error) {
	var st DNSSyncSettings
	var enabled int
	err := d.db.QueryRow(
		`SELECT enabled, check_interval_minutes, default_ttl_seconds, run_retention_days, updated_at
		 FROM dns_sync_settings WHERE id = 1`,
	).Scan(&enabled, &st.CheckIntervalMinutes, &st.DefaultTTLSeconds, &st.RunRetentionDays, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultDNSSyncSettings(), false, nil
	}
	if err != nil {
		return DNSSyncSettings{}, false, err
	}
	st.Enabled = enabled != 0
	return st, true, nil
}

// SetDNSSyncSettings validates and persists global managed DNS sync settings.
func (d *SQLDirectory) SetDNSSyncSettings(st DNSSyncSettings) error {
	norm, err := normalizeDNSSyncSettings(st)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO dns_sync_settings (id, enabled, check_interval_minutes, default_ttl_seconds, run_retention_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   check_interval_minutes = VALUES(check_interval_minutes),
		   default_ttl_seconds = VALUES(default_ttl_seconds),
		   run_retention_days = VALUES(run_retention_days),
		   updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled), norm.CheckIntervalMinutes, norm.DefaultTTLSeconds, norm.RunRetentionDays, norm.UpdatedAt,
	)
	return err
}

func normalizeDNSSyncSettings(st DNSSyncSettings) (DNSSyncSettings, error) {
	if st.CheckIntervalMinutes == 0 {
		st.CheckIntervalMinutes = DefaultDNSSyncCheckIntervalMinutes
	}
	if st.CheckIntervalMinutes < 5 || st.CheckIntervalMinutes > 10080 {
		return DNSSyncSettings{}, errors.New("directory: dns sync check_interval_minutes must be between 5 and 10080")
	}
	if st.DefaultTTLSeconds == 0 {
		st.DefaultTTLSeconds = DefaultDNSSyncTTLSeconds
	}
	if st.DefaultTTLSeconds < 30 || st.DefaultTTLSeconds > 86400 {
		return DNSSyncSettings{}, errors.New("directory: dns sync default_ttl_seconds must be between 30 and 86400")
	}
	if st.RunRetentionDays == 0 {
		st.RunRetentionDays = DefaultDNSSyncRetentionDays
	}
	if st.RunRetentionDays < 1 || st.RunRetentionDays > 3650 {
		return DNSSyncSettings{}, errors.New("directory: dns sync run_retention_days must be between 1 and 3650")
	}
	st.UpdatedAt = time.Now().UnixMilli()
	return st, nil
}

// GetDomainDNSSyncPolicy loads one domain's managed DNS sync policy, falling back to defaults when unset.
func (d *SQLDirectory) GetDomainDNSSyncPolicy(domainID int64) (DomainDNSSyncPolicy, bool, error) {
	var domainName string
	err := d.db.QueryRow(`SELECT domainname FROM domains WHERE id = ?`, domainID).Scan(&domainName)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainDNSSyncPolicy{}, false, nil
	}
	if err != nil {
		return DomainDNSSyncPolicy{}, false, err
	}
	row := d.db.QueryRow(
		`SELECT p.domain_id, p.mode, p.provider_id, COALESCE(pr.name, ''), p.zone_name, p.record_groups_json,
		        p.ttl_seconds, p.check_interval_minutes, p.last_checked_at, p.last_synced_at,
		        p.last_status, p.last_drift_count, p.last_error, p.updated_at
		 FROM domain_dns_sync_policies p
		 LEFT JOIN acme_dns_providers pr ON pr.id = p.provider_id
		 WHERE p.domain_id = ?`, domainID,
	)
	pol, scanErr := scanDomainDNSSyncPolicy(row)
	if errors.Is(scanErr, sql.ErrNoRows) {
		return DefaultDomainDNSSyncPolicy(domainID, domainName), true, nil
	}
	if scanErr != nil {
		return DomainDNSSyncPolicy{}, false, scanErr
	}
	pol.DomainName = domainName
	return pol, true, nil
}

// ListDomainDNSSyncPolicies returns managed DNS sync policy views for all domains.
func (d *SQLDirectory) ListDomainDNSSyncPolicies() (out []DomainDNSSyncPolicy, err error) {
	rows, err := d.db.Query(
		`SELECT dm.id, dm.domainname, COALESCE(p.mode, 'disabled'), p.provider_id, COALESCE(pr.name, ''),
		        COALESCE(p.zone_name, ''), COALESCE(p.record_groups_json, ''), COALESCE(p.ttl_seconds, 0),
		        COALESCE(p.check_interval_minutes, 0), COALESCE(p.last_checked_at, 0), COALESCE(p.last_synced_at, 0),
		        COALESCE(p.last_status, ''), COALESCE(p.last_drift_count, 0), COALESCE(p.last_error, ''), COALESCE(p.updated_at, 0)
		 FROM domains dm
		 LEFT JOIN domain_dns_sync_policies p ON p.domain_id = dm.id
		 LEFT JOIN acme_dns_providers pr ON pr.id = p.provider_id
		 ORDER BY dm.domainname ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		pol, sErr := scanDomainPolicyListRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, pol)
	}
	return out, rows.Err()
}

// SetDomainDNSSyncPolicy validates and stores a domain's managed DNS sync policy.
func (d *SQLDirectory) SetDomainDNSSyncPolicy(p DomainDNSSyncPolicy) (bool, error) {
	var exists int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE id = ?`, p.DomainID).Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	}
	norm, err := d.validateDomainDNSSyncPolicy(p)
	if err != nil {
		return false, err
	}
	groupsJSON, err := json.Marshal(norm.RecordGroups)
	if err != nil {
		return false, err
	}
	var provArg any
	if norm.ProviderID != nil && *norm.ProviderID > 0 {
		provArg = *norm.ProviderID
	}
	_, err = d.db.Exec(
		`INSERT INTO domain_dns_sync_policies (
			domain_id, mode, provider_id, zone_name, record_groups_json, ttl_seconds, check_interval_minutes, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			mode = VALUES(mode),
			provider_id = VALUES(provider_id),
			zone_name = VALUES(zone_name),
			record_groups_json = VALUES(record_groups_json),
			ttl_seconds = VALUES(ttl_seconds),
			check_interval_minutes = VALUES(check_interval_minutes),
			updated_at = VALUES(updated_at)`,
		norm.DomainID, norm.Mode, provArg, norm.ZoneName, string(groupsJSON),
		norm.TTLSeconds, norm.CheckIntervalMinutes, norm.UpdatedAt,
	)
	return err == nil, err
}

func (d *SQLDirectory) validateDomainDNSSyncPolicy(p DomainDNSSyncPolicy) (DomainDNSSyncPolicy, error) {
	out := p
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if out.Mode == "" {
		out.Mode = DNSSyncModeDisabled
	}
	if !ValidDNSSyncMode(out.Mode) {
		return DomainDNSSyncPolicy{}, fmt.Errorf("directory: invalid dns sync mode %q", p.Mode)
	}
	if err := validateDNSSyncPolicyFields(&out); err != nil {
		return DomainDNSSyncPolicy{}, err
	}
	if err := d.validateDNSSyncProviderRef(out.ProviderID); err != nil {
		return DomainDNSSyncPolicy{}, err
	}
	out.UpdatedAt = time.Now().UnixMilli()
	return out, nil
}

func validateDNSSyncPolicyFields(out *DomainDNSSyncPolicy) error {
	out.ZoneName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(out.ZoneName), "."))
	if out.ZoneName != "" && ValidateDomain(out.ZoneName) != nil {
		return fmt.Errorf("directory: invalid dns sync zone_name %q", out.ZoneName)
	}
	if out.TTLSeconds != 0 && (out.TTLSeconds < 30 || out.TTLSeconds > 86400) {
		return errors.New("directory: dns sync ttl_seconds must be 0 or between 30 and 86400")
	}
	if out.CheckIntervalMinutes != 0 && (out.CheckIntervalMinutes < 5 || out.CheckIntervalMinutes > 10080) {
		return errors.New("directory: dns sync check_interval_minutes must be 0 or between 5 and 10080")
	}
	groups, err := normalizeDNSSyncGroups(out.RecordGroups)
	if err != nil {
		return err
	}
	out.RecordGroups = groups
	return nil
}

func normalizeDNSSyncGroups(in []string) ([]string, error) {
	if len(in) == 0 {
		return DefaultDNSSyncGroups(), nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i := range in {
		g := strings.ToLower(strings.TrimSpace(in[i]))
		if g == "" {
			continue
		}
		if !ValidDNSSyncGroup(g) {
			return nil, fmt.Errorf("directory: invalid dns sync record group %q", in[i])
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("directory: at least one valid dns sync record group is required")
	}
	return out, nil
}

func (d *SQLDirectory) validateDNSSyncProviderRef(providerID *int64) error {
	if providerID == nil || *providerID <= 0 {
		return nil
	}
	prov, found, err := d.GetACMEDNSProvider(*providerID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("directory: dns provider %d not found", *providerID)
	}
	if strings.EqualFold(strings.TrimSpace(prov.Provider), ACMEDNSProviderAcmeDNS) {
		return errors.New("directory: acmedns provider only supports _acme-challenge TXT and cannot be used for managed DNS sync")
	}
	return nil
}

// UpdateDomainDNSSyncState updates last run timestamps, drift count, and status for a domain policy.
func (d *SQLDirectory) UpdateDomainDNSSyncState(domainID int64, status string, driftCount int, lastErr string, checkedAt, syncedAt int64) error {
	msg := strings.TrimSpace(lastErr)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	if syncedAt > 0 {
		_, err := d.db.Exec(
			`UPDATE domain_dns_sync_policies
			 SET last_checked_at = ?, last_synced_at = ?, last_status = ?, last_drift_count = ?, last_error = ?
			 WHERE domain_id = ?`,
			checkedAt, syncedAt, status, driftCount, msg, domainID,
		)
		return err
	}
	_, err := d.db.Exec(
		`UPDATE domain_dns_sync_policies
		 SET last_checked_at = ?, last_status = ?, last_drift_count = ?, last_error = ?
		 WHERE domain_id = ?`,
		checkedAt, status, driftCount, msg, domainID,
	)
	return err
}

// InsertDNSSyncRun appends a DNS sync execution record and returns its ID.
func (d *SQLDirectory) InsertDNSSyncRun(run DNSSyncRun) (int64, error) {
	msg := strings.TrimSpace(run.ErrorMessage)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	res, err := d.db.Exec(
		`INSERT INTO dns_sync_runs (
			domain_id, domain_name, provider_id, provider_name, trigger_kind, mode, dry_run, status,
			in_sync_count, drift_count, applied_count, skipped_count, out_of_zone_count, error_count,
			details_json, error_message, started_at, finished_at, actor
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.DomainID, run.DomainName, run.ProviderID, run.ProviderName, run.TriggerKind, run.Mode,
		boolToInt(run.DryRun), run.Status, run.InSyncCount, run.DriftCount, run.AppliedCount,
		run.SkippedCount, run.OutOfZoneCount, run.ErrorCount, run.DetailsJSON, msg,
		run.StartedAt, run.FinishedAt, run.Actor,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListDNSSyncRuns lists recent DNS sync executions filtered by domain or status.
func (d *SQLDirectory) ListDNSSyncRuns(filter DNSSyncRunFilter) (out []DNSSyncRun, err error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	query, args := buildDNSSyncRunsQuery(filter, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, sErr := scanDNSSyncRun(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func buildDNSSyncRunsQuery(filter DNSSyncRunFilter, limit int) (string, []any) {
	var conds []string
	var args []any
	if filter.DomainID > 0 {
		conds = append(conds, "domain_id = ?")
		args = append(args, filter.DomainID)
	}
	if st := strings.TrimSpace(filter.Status); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	q := `SELECT id, domain_id, domain_name, provider_id, provider_name, trigger_kind, mode, dry_run, status,
	      in_sync_count, drift_count, applied_count, skipped_count, out_of_zone_count, error_count,
	      '', error_message, started_at, finished_at, actor
	      FROM dns_sync_runs ` + where + ` ORDER BY id DESC LIMIT ?`
	return q, args
}

// GetDNSSyncRun loads one DNS sync execution including details_json.
func (d *SQLDirectory) GetDNSSyncRun(id int64) (DNSSyncRun, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, domain_id, domain_name, provider_id, provider_name, trigger_kind, mode, dry_run, status,
		 in_sync_count, drift_count, applied_count, skipped_count, out_of_zone_count, error_count,
		 details_json, error_message, started_at, finished_at, actor
		 FROM dns_sync_runs WHERE id = ?`, id,
	)
	r, err := scanDNSSyncRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSSyncRun{}, false, nil
	}
	if err != nil {
		return DNSSyncRun{}, false, err
	}
	return r, true, nil
}

// PruneDNSSyncRuns deletes DNS sync run history rows older than cutoffUnixMs.
func (d *SQLDirectory) PruneDNSSyncRuns(cutoffUnixMs int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM dns_sync_runs WHERE started_at < ?`, cutoffUnixMs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetDNSSyncStats returns aggregated drift and failure counters across enabled domains.
func (d *SQLDirectory) GetDNSSyncStats() (DNSSyncStats, error) {
	var st DNSSyncStats
	err := d.db.QueryRow(
		`SELECT
		   COALESCE(SUM(CASE WHEN mode <> 'disabled' THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN mode <> 'disabled' AND last_drift_count > 0 THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN mode <> 'disabled' THEN last_drift_count ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN mode <> 'disabled' AND last_status IN ('failed', 'partial') THEN 1 ELSE 0 END), 0)
		 FROM domain_dns_sync_policies`,
	).Scan(&st.EnabledDomains, &st.DriftDomains, &st.DriftRecords, &st.FailedDomains)
	return st, err
}

// CountFailedDNSSyncRunsSince counts failed or partial DNS sync runs started at or after sinceUnixMs.
func (d *SQLDirectory) CountFailedDNSSyncRunsSince(sinceUnixMs int64) (int64, error) {
	var cnt int64
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM dns_sync_runs WHERE status IN ('failed', 'partial') AND started_at >= ?`,
		sinceUnixMs,
	).Scan(&cnt)
	return cnt, err
}

func scanDomainDNSSyncPolicy(s rowScanner) (DomainDNSSyncPolicy, error) {
	var p DomainDNSSyncPolicy
	var provID sql.NullInt64
	var groupsJSON string
	err := s.Scan(
		&p.DomainID, &p.Mode, &provID, &p.ProviderName, &p.ZoneName, &groupsJSON,
		&p.TTLSeconds, &p.CheckIntervalMinutes, &p.LastCheckedAt, &p.LastSyncedAt,
		&p.LastStatus, &p.LastDriftCount, &p.LastError, &p.UpdatedAt,
	)
	if err != nil {
		return DomainDNSSyncPolicy{}, err
	}
	p.ProviderID = nullableInt64Ptr(provID)
	p.RecordGroups = decodeDNSSyncGroups(groupsJSON)
	return p, nil
}

func scanDomainPolicyListRow(s rowScanner) (DomainDNSSyncPolicy, error) {
	var p DomainDNSSyncPolicy
	var provID sql.NullInt64
	var groupsJSON string
	err := s.Scan(
		&p.DomainID, &p.DomainName, &p.Mode, &provID, &p.ProviderName, &p.ZoneName, &groupsJSON,
		&p.TTLSeconds, &p.CheckIntervalMinutes, &p.LastCheckedAt, &p.LastSyncedAt,
		&p.LastStatus, &p.LastDriftCount, &p.LastError, &p.UpdatedAt,
	)
	if err != nil {
		return DomainDNSSyncPolicy{}, err
	}
	p.ProviderID = nullableInt64Ptr(provID)
	p.RecordGroups = decodeDNSSyncGroups(groupsJSON)
	return p, nil
}

func decodeDNSSyncGroups(raw string) []string {
	var groups []string
	if strings.TrimSpace(raw) == "" {
		return DefaultDNSSyncGroups()
	}
	if err := json.Unmarshal([]byte(raw), &groups); err != nil || len(groups) == 0 {
		return DefaultDNSSyncGroups()
	}
	return groups
}

func scanDNSSyncRun(s rowScanner) (DNSSyncRun, error) {
	var r DNSSyncRun
	var dryRun int
	err := s.Scan(
		&r.ID, &r.DomainID, &r.DomainName, &r.ProviderID, &r.ProviderName, &r.TriggerKind,
		&r.Mode, &dryRun, &r.Status, &r.InSyncCount, &r.DriftCount, &r.AppliedCount,
		&r.SkippedCount, &r.OutOfZoneCount, &r.ErrorCount, &r.DetailsJSON, &r.ErrorMessage,
		&r.StartedAt, &r.FinishedAt, &r.Actor,
	)
	if err != nil {
		return DNSSyncRun{}, err
	}
	r.DryRun = dryRun != 0
	return r, nil
}
