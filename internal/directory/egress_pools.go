package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Warmup profile identifiers stored in egress_ips.warmup_profile.
const (
	WarmupProfileConservative = "conservative"
	WarmupProfileStandard     = "standard"
	WarmupProfileAggressive   = "aggressive"
	WarmupProfileCustom       = "custom"
)

// Assignment scope types stored in egress_pool_assignments.scope_type.
const (
	EgressScopeDomain = "domain"
	EgressScopeOrg    = "org"
)

var (
	warmupScheduleConservative = []int{
		50, 75, 100, 150, 225, 350, 500, 750, 1100, 1600,
		2300, 3200, 4500, 6200, 8500, 11500, 15000, 20000, 26000, 34000,
		45000, 60000, 80000, 105000, 135000, 175000, 225000, 290000, 375000, 500000,
	}
	warmupScheduleStandard = []int{
		100, 200, 400, 800, 1500, 3000, 6000, 12000, 24000, 45000,
		80000, 140000, 250000, 450000,
	}
	warmupScheduleAggressive = []int{
		500, 1500, 4500, 12000, 35000, 100000, 250000,
	}
)

// EgressIPPool groups one or more outbound source IPs under shared failover
// and strictness settings.
type EgressIPPool struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	IsDefault      bool   `json:"is_default"`
	OverflowPoolID *int64 `json:"overflow_pool_id"`
	StrictLocal    bool   `json:"strict_local"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// EgressIP is one outbound IPv4/IPv6 source address and its SMTP HELO/PTR and
// warmup configuration within an EgressIPPool.
type EgressIP struct {
	ID                      int64  `json:"id"`
	PoolID                  int64  `json:"pool_id"`
	IP                      string `json:"ip"`
	HeloName                string `json:"helo_name"`
	PTRHost                 string `json:"ptr_host"`
	ServerID                *int   `json:"server_id"`
	Weight                  int    `json:"weight"`
	Enabled                 bool   `json:"enabled"`
	Paused                  bool   `json:"paused"`
	PauseReason             string `json:"pause_reason"`
	WarmupEnabled           bool   `json:"warmup_enabled"`
	WarmupProfile           string `json:"warmup_profile"`
	WarmupScheduleJSON      string `json:"warmup_schedule_json"`
	WarmupStartedAt         int64  `json:"warmup_started_at"`
	WarmupHourlyPacing      bool   `json:"warmup_hourly_pacing"`
	WarmupAutoPause         bool   `json:"warmup_auto_pause"`
	WarmupErrorThresholdPct int    `json:"warmup_error_threshold_pct"`
	CreatedAt               int64  `json:"created_at"`
	UpdatedAt               int64  `json:"updated_at"`
}

// EgressIPPoolDetail combines a pool with its configured IPs and today's usage.
type EgressIPPoolDetail struct {
	Pool EgressIPPool        `json:"pool"`
	IPs  []EgressIPWithUsage `json:"ips"`
}

// EgressIPWithUsage pairs an egress IP configuration with its UTC day usage
// summary and computed warmup status.
type EgressIPWithUsage struct {
	EgressIP
	Usage        EgressIPUsage `json:"usage"`
	WarmupDay    int           `json:"warmup_day"`
	DailyCap     int           `json:"daily_cap"`
	HourlyCap    int           `json:"hourly_cap"`
	WarmupActive bool          `json:"warmup_active"`
}

// EgressIPUsage aggregates daily and current-hour counters for one egress IP.
type EgressIPUsage struct {
	IP            string `json:"ip"`
	UsageDay      string `json:"usage_day"`
	SentToday     int    `json:"sent_today"`
	SentHour      int    `json:"sent_hour"`
	TempFailToday int    `json:"temp_fail_today"`
	PermFailToday int    `json:"perm_fail_today"`
}

// EgressRuntimeSnapshot carries the active pools, IPs, and tenant assignments
// polled periodically by the outbound relay worker.
type EgressRuntimeSnapshot struct {
	Pools      []EgressIPPool
	IPs        []EgressIP
	DomainPool map[string]int64
	OrgPool    map[int64]int64
	DomainOrg  map[string]int64
}

// WarmupScheduleFor returns the daily send limits for a warmup profile.
func WarmupScheduleFor(profile, customJSON string) ([]int, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case WarmupProfileConservative:
		return append([]int(nil), warmupScheduleConservative...), nil
	case WarmupProfileStandard, "":
		return append([]int(nil), warmupScheduleStandard...), nil
	case WarmupProfileAggressive:
		return append([]int(nil), warmupScheduleAggressive...), nil
	case WarmupProfileCustom:
		return parseCustomWarmupSchedule(customJSON)
	default:
		return nil, fmt.Errorf("directory: unknown warmup profile %q", profile)
	}
}

func parseCustomWarmupSchedule(raw string) ([]int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("directory: custom warmup schedule requires a JSON array of daily caps")
	}
	var caps []int
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, fmt.Errorf("directory: invalid warmup_schedule_json: %w", err)
	}
	if len(caps) == 0 || len(caps) > 90 {
		return nil, errors.New("directory: custom warmup schedule must contain 1..90 daily caps")
	}
	for i := range caps {
		if caps[i] <= 0 || caps[i] > 100000000 {
			return nil, fmt.Errorf("directory: warmup day %d cap %d is out of range", i+1, caps[i])
		}
	}
	return caps, nil
}

// EvaluateWarmupCap computes the active warmup day index (1-based) and current
// daily and hourly send caps for an egress IP at now.
func EvaluateWarmupCap(ip EgressIP, now time.Time) (day, dailyCap, hourlyCap int, active bool) {
	if !ip.WarmupEnabled {
		return 0, 0, 0, false
	}
	sched, err := WarmupScheduleFor(ip.WarmupProfile, ip.WarmupScheduleJSON)
	if err != nil || len(sched) == 0 {
		return 0, 0, 0, false
	}
	start := time.Unix(ip.WarmupStartedAt, 0).UTC()
	if ip.WarmupStartedAt <= 0 {
		start = now.UTC()
	}
	startDay := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
	curDay := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	elapsed := max(int(curDay.Sub(startDay)/(24*time.Hour)), 0)
	if elapsed >= len(sched) {
		return len(sched), 0, 0, false
	}
	daily := sched[elapsed]
	hourly := 0
	if ip.WarmupHourlyPacing {
		hourly = max((daily+23)/24, 1)
	}
	return elapsed + 1, daily, hourly, true
}

func validatePoolInput(p EgressIPPool) (EgressIPPool, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Description = strings.TrimSpace(p.Description)
	if p.Name == "" || len([]rune(p.Name)) > 64 || strings.ContainsAny(p.Name, "\r\n") {
		return EgressIPPool{}, errors.New("directory: pool name must be 1..64 printable characters")
	}
	if len([]rune(p.Description)) > 255 {
		return EgressIPPool{}, errors.New("directory: pool description exceeds 255 characters")
	}
	if p.OverflowPoolID != nil && *p.OverflowPoolID <= 0 {
		return EgressIPPool{}, errors.New("directory: overflow_pool_id must be positive")
	}
	return p, nil
}

func validateEgressFQDN(raw, field string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" {
		return "", nil
	}
	if len(host) > 253 || !strings.Contains(host, ".") || strings.ContainsAny(host, " \t\r\n") {
		return "", fmt.Errorf("directory: invalid %s FQDN %q", field, raw)
	}
	if parsedAddr, pErr := netip.ParseAddr(host); pErr == nil && parsedAddr.IsValid() {
		return "", fmt.Errorf("directory: %s %q must be a domain name, not an IP", field, raw)
	}
	for label := range strings.SplitSeq(host, ".") {
		if !validHostLabel(label) {
			return "", fmt.Errorf("directory: invalid %s FQDN %q", field, raw)
		}
	}
	return host, nil
}

func normalizeEgressIPAddr(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("directory: invalid egress IP %q", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("directory: disallowed egress IP %q", raw)
	}
	return addr.String(), nil
}

func validateEgressIPInput(ip EgressIP) (EgressIP, error) {
	var err error
	if ip.PoolID <= 0 {
		return EgressIP{}, errors.New("directory: pool_id must be positive")
	}
	if ip.IP, err = normalizeEgressIPAddr(ip.IP); err != nil {
		return EgressIP{}, err
	}
	if ip.HeloName, err = validateEgressFQDN(ip.HeloName, "helo_name"); err != nil {
		return EgressIP{}, err
	}
	if ip.PTRHost, err = validateEgressFQDN(ip.PTRHost, "ptr_host"); err != nil {
		return EgressIP{}, err
	}
	if err = validateEgressIPNums(ip); err != nil {
		return EgressIP{}, err
	}
	return validateEgressIPWarmup(ip)
}

func validateEgressIPNums(ip EgressIP) error {
	if ip.Weight < 1 || ip.Weight > 10000 {
		return fmt.Errorf("directory: weight %d must be 1..10000", ip.Weight)
	}
	if ip.WarmupErrorThresholdPct < 1 || ip.WarmupErrorThresholdPct > 100 {
		return fmt.Errorf("directory: warmup_error_threshold_pct %d must be 1..100", ip.WarmupErrorThresholdPct)
	}
	if ip.ServerID != nil && (*ip.ServerID < 0 || *ip.ServerID > 255) {
		return fmt.Errorf("directory: server_id %d is outside 0..255", *ip.ServerID)
	}
	return nil
}

func validateEgressIPWarmup(ip EgressIP) (EgressIP, error) {
	ip.WarmupProfile = strings.ToLower(strings.TrimSpace(ip.WarmupProfile))
	if ip.WarmupProfile == "" {
		ip.WarmupProfile = WarmupProfileStandard
	}
	if err := validateEgressWarmupSchedule(ip); err != nil {
		return EgressIP{}, err
	}
	ip.PauseReason = strings.TrimSpace(ip.PauseReason)
	if len([]rune(ip.PauseReason)) > 255 {
		return EgressIP{}, errors.New("directory: pause_reason exceeds 255 characters")
	}
	return ip, nil
}

func validateEgressWarmupSchedule(ip EgressIP) error {
	if ip.WarmupProfile == WarmupProfileCustom || strings.TrimSpace(ip.WarmupScheduleJSON) != "" {
		if sched, err := parseCustomWarmupSchedule(ip.WarmupScheduleJSON); err != nil || len(sched) == 0 {
			return err
		}
	}
	if ip.WarmupProfile != WarmupProfileCustom {
		if sched, err := WarmupScheduleFor(ip.WarmupProfile, ""); err != nil || len(sched) == 0 {
			return err
		}
	}
	return nil
}

const poolSelectCols = `id, name, description, is_default, overflow_pool_id, strict_local, enabled, created_at, updated_at`

func scanEgressIPPool(scan func(dest ...any) error) (EgressIPPool, error) {
	var p EgressIPPool
	var isDef, strict, en int
	var over sql.NullInt64
	if err := scan(&p.ID, &p.Name, &p.Description, &isDef, &over, &strict, &en, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return EgressIPPool{}, err
	}
	p.IsDefault = isDef != 0
	p.StrictLocal = strict != 0
	p.Enabled = en != 0
	if over.Valid {
		v := over.Int64
		p.OverflowPoolID = &v
	}
	return p, nil
}

const egressIPSelectCols = `id, pool_id, ip, helo_name, ptr_host, server_id, weight, enabled, paused, pause_reason,
	warmup_enabled, warmup_profile, warmup_schedule_json, warmup_started_at, warmup_hourly_pacing,
	warmup_auto_pause, warmup_error_threshold_pct, created_at, updated_at`

func scanEgressIP(scan func(dest ...any) error) (EgressIP, error) {
	var e EgressIP
	var srvID sql.NullInt64
	var en, paused, wEn, wPace, wAuto int
	if err := scan(
		&e.ID, &e.PoolID, &e.IP, &e.HeloName, &e.PTRHost, &srvID, &e.Weight, &en, &paused, &e.PauseReason,
		&wEn, &e.WarmupProfile, &e.WarmupScheduleJSON, &e.WarmupStartedAt, &wPace,
		&wAuto, &e.WarmupErrorThresholdPct, &e.CreatedAt, &e.UpdatedAt,
	); err != nil {
		return EgressIP{}, err
	}
	e.Enabled = en != 0
	e.Paused = paused != 0
	e.WarmupEnabled = wEn != 0
	e.WarmupHourlyPacing = wPace != 0
	e.WarmupAutoPause = wAuto != 0
	if srvID.Valid {
		v := int(srvID.Int64)
		e.ServerID = &v
	}
	return e, nil
}

// ListEgressIPPools returns all configured egress IP pools ordered by default flag and name.
func (d *SQLDirectory) ListEgressIPPools() (out []EgressIPPool, err error) {
	rows, err := d.db.Query(`SELECT ` + poolSelectCols + ` FROM egress_ip_pools ORDER BY is_default DESC, name`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, sErr := scanEgressIPPool(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetEgressIPPool returns one pool, its configured IPs, and today's usage metrics.
func (d *SQLDirectory) GetEgressIPPool(poolID int64) (EgressIPPoolDetail, bool, error) {
	p, found, err := d.getEgressIPPoolRow(poolID)
	if err != nil || !found {
		return EgressIPPoolDetail{}, found, err
	}
	ips, err := d.listEgressIPsByPool(poolID)
	if err != nil {
		return EgressIPPoolDetail{}, false, err
	}
	now := time.Now().UTC()
	usageMap, err := d.GetEgressIPUsageToday(now)
	if err != nil {
		return EgressIPPoolDetail{}, false, err
	}
	out := EgressIPPoolDetail{Pool: p, IPs: make([]EgressIPWithUsage, 0, len(ips))}
	for i := range ips {
		out.IPs = append(out.IPs, buildEgressIPWithUsage(ips[i], usageMap[ips[i].IP], now))
	}
	return out, true, nil
}

func buildEgressIPWithUsage(ip EgressIP, usage EgressIPUsage, now time.Time) EgressIPWithUsage {
	day, dCap, hCap, active := EvaluateWarmupCap(ip, now)
	return EgressIPWithUsage{
		EgressIP:     ip,
		Usage:        usage,
		WarmupDay:    day,
		DailyCap:     dCap,
		HourlyCap:    hCap,
		WarmupActive: active,
	}
}

func (d *SQLDirectory) getEgressIPPoolRow(poolID int64) (EgressIPPool, bool, error) {
	p, err := scanEgressIPPool(d.db.QueryRow(`SELECT `+poolSelectCols+` FROM egress_ip_pools WHERE id = ?`, poolID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return EgressIPPool{}, false, nil
	}
	return p, err == nil, err
}

func (d *SQLDirectory) listEgressIPsByPool(poolID int64) (out []EgressIP, err error) {
	rows, err := d.db.Query(`SELECT `+egressIPSelectCols+` FROM egress_ips WHERE pool_id = ? ORDER BY weight DESC, ip`, poolID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, sErr := scanEgressIP(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) checkOverflowTarget(tx *sql.Tx, poolID int64, overflowID *int64) error {
	if overflowID == nil {
		return nil
	}
	if poolID > 0 && *overflowID == poolID {
		return errors.New("directory: overflow_pool_id cannot reference itself")
	}
	seen := map[int64]bool{}
	if poolID > 0 {
		seen[poolID] = true
	}
	cur := *overflowID
	for cur > 0 {
		if seen[cur] {
			return errors.New("directory: overflow_pool_id cycle detected")
		}
		seen[cur] = true
		var next sql.NullInt64
		err := tx.QueryRow(`SELECT overflow_pool_id FROM egress_ip_pools WHERE id = ?`, cur).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("directory: overflow pool %d not found", cur)
		}
		if err != nil {
			return err
		}
		if !next.Valid {
			return nil
		}
		cur = next.Int64
	}
	return nil
}

func execTxNoResult(tx *sql.Tx, query string, args ...any) error {
	res, err := tx.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, rErr := res.RowsAffected(); rErr != nil && n < 0 {
		return rErr
	}
	return nil
}

func execDBNoResult(db *sql.DB, query string, args ...any) error {
	res, err := db.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, rErr := res.RowsAffected(); rErr != nil && n < 0 {
		return rErr
	}
	return nil
}

// CreateEgressIPPool creates a new egress IP pool.
func (d *SQLDirectory) CreateEgressIPPool(p EgressIPPool) (id int64, err error) {
	if p, err = validatePoolInput(p); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err = d.checkOverflowTarget(tx, 0, p.OverflowPoolID); err != nil {
		return 0, err
	}
	if p.IsDefault {
		if err = execTxNoResult(tx, `UPDATE egress_ip_pools SET is_default = 0`); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`INSERT INTO egress_ip_pools (name, description, is_default, overflow_pool_id, strict_local, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.Description, boolToInt(p.IsDefault), nullInt64Ptr(p.OverflowPoolID), boolToInt(p.StrictLocal), boolToInt(p.Enabled), now, now)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// UpdateEgressIPPool updates an existing egress IP pool, enforcing single default and cycle-free overflow.
func (d *SQLDirectory) UpdateEgressIPPool(p EgressIPPool) (found bool, err error) {
	if p.ID <= 0 {
		return false, errors.New("directory: pool id must be positive")
	}
	if p, err = validatePoolInput(p); err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	var exists int
	if err = tx.QueryRow(`SELECT 1 FROM egress_ip_pools WHERE id = ?`, p.ID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err = d.checkOverflowTarget(tx, p.ID, p.OverflowPoolID); err != nil {
		return false, err
	}
	if p.IsDefault {
		if err = execTxNoResult(tx, `UPDATE egress_ip_pools SET is_default = 0 WHERE id <> ?`, p.ID); err != nil {
			return false, err
		}
	}
	if err = execTxNoResult(tx, `UPDATE egress_ip_pools SET name = ?, description = ?, is_default = ?, overflow_pool_id = ?, strict_local = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		p.Name, p.Description, boolToInt(p.IsDefault), nullInt64Ptr(p.OverflowPoolID), boolToInt(p.StrictLocal), boolToInt(p.Enabled), time.Now().Unix(), p.ID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// DeleteEgressIPPool removes a pool and clears any overflow_pool_id pointers referencing it.
func (d *SQLDirectory) DeleteEgressIPPool(poolID int64) (deleted bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if err = execTxNoResult(tx, `UPDATE egress_ip_pools SET overflow_pool_id = NULL WHERE overflow_pool_id = ?`, poolID); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM egress_ip_pools WHERE id = ?`, poolID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	return true, tx.Commit()
}

func (d *SQLDirectory) verifyEgressIPRefs(poolID int64, serverID *int) error {
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM egress_ip_pools WHERE id = ?`, poolID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: egress pool %d not found", poolID)
	} else if err != nil {
		return err
	}
	if serverID == nil {
		return nil
	}
	if err := d.db.QueryRow(`SELECT 1 FROM servers WHERE id = ?`, *serverID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: server %d not found", *serverID)
	} else if err != nil {
		return err
	}
	return nil
}

// AddEgressIP inserts a new egress IP entry into a pool.
func (d *SQLDirectory) AddEgressIP(ip EgressIP) (int64, error) {
	clean, err := validateEgressIPInput(ip)
	if err != nil {
		return 0, err
	}
	if err = d.verifyEgressIPRefs(clean.PoolID, clean.ServerID); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if clean.WarmupEnabled && clean.WarmupStartedAt <= 0 {
		clean.WarmupStartedAt = now
	}
	res, err := d.db.Exec(`INSERT INTO egress_ips (
		pool_id, ip, helo_name, ptr_host, server_id, weight, enabled, paused, pause_reason,
		warmup_enabled, warmup_profile, warmup_schedule_json, warmup_started_at,
		warmup_hourly_pacing, warmup_auto_pause, warmup_error_threshold_pct, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.PoolID, clean.IP, clean.HeloName, clean.PTRHost, nullIntPtr(clean.ServerID),
		clean.Weight, boolToInt(clean.Enabled), boolToInt(clean.Paused), clean.PauseReason,
		boolToInt(clean.WarmupEnabled), clean.WarmupProfile, clean.WarmupScheduleJSON, clean.WarmupStartedAt,
		boolToInt(clean.WarmupHourlyPacing), boolToInt(clean.WarmupAutoPause), clean.WarmupErrorThresholdPct,
		now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetEgressIP returns one egress IP by ID.
func (d *SQLDirectory) GetEgressIP(ipID int64) (EgressIP, bool, error) {
	item, err := scanEgressIP(d.db.QueryRow(`SELECT `+egressIPSelectCols+` FROM egress_ips WHERE id = ?`, ipID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return EgressIP{}, false, nil
	}
	return item, err == nil, err
}

// UpdateEgressIP updates an existing egress IP's binding and warmup settings.
func (d *SQLDirectory) UpdateEgressIP(ip EgressIP) (bool, error) {
	if ip.ID <= 0 {
		return false, errors.New("directory: egress IP id must be positive")
	}
	clean, err := validateEgressIPInput(ip)
	if err != nil {
		return false, err
	}
	if err = d.verifyEgressIPRefs(clean.PoolID, clean.ServerID); err != nil {
		return false, err
	}
	cur, found, err := d.GetEgressIP(clean.ID)
	if err != nil || !found {
		return found, err
	}
	startedAt := resolveWarmupStart(cur, clean, time.Now().Unix())
	err = execDBNoResult(d.db, `UPDATE egress_ips SET
		pool_id = ?, ip = ?, helo_name = ?, ptr_host = ?, server_id = ?, weight = ?, enabled = ?,
		paused = ?, pause_reason = ?, warmup_enabled = ?, warmup_profile = ?, warmup_schedule_json = ?,
		warmup_started_at = ?, warmup_hourly_pacing = ?, warmup_auto_pause = ?, warmup_error_threshold_pct = ?, updated_at = ?
		WHERE id = ?`,
		clean.PoolID, clean.IP, clean.HeloName, clean.PTRHost, nullIntPtr(clean.ServerID),
		clean.Weight, boolToInt(clean.Enabled), boolToInt(clean.Paused), clean.PauseReason,
		boolToInt(clean.WarmupEnabled), clean.WarmupProfile, clean.WarmupScheduleJSON, startedAt,
		boolToInt(clean.WarmupHourlyPacing), boolToInt(clean.WarmupAutoPause), clean.WarmupErrorThresholdPct,
		time.Now().Unix(), clean.ID)
	return err == nil, err
}

func resolveWarmupStart(cur, next EgressIP, now int64) int64 {
	if !next.WarmupEnabled {
		return next.WarmupStartedAt
	}
	if next.WarmupStartedAt > 0 {
		return next.WarmupStartedAt
	}
	if cur.WarmupStartedAt > 0 {
		return cur.WarmupStartedAt
	}
	return now
}

// DeleteEgressIP removes one egress IP by ID.
func (d *SQLDirectory) DeleteEgressIP(ipID int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM egress_ips WHERE id = ?`, ipID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetEgressIPPaused pauses or resumes an egress IP with an optional reason.
func (d *SQLDirectory) SetEgressIPPaused(ipID int64, paused bool, reason string) (bool, error) {
	cleanReason := strings.TrimSpace(reason)
	if !paused {
		cleanReason = ""
	}
	if len([]rune(cleanReason)) > 255 {
		return false, errors.New("directory: pause_reason exceeds 255 characters")
	}
	res, err := d.db.Exec(`UPDATE egress_ips SET paused = ?, pause_reason = ?, updated_at = ? WHERE id = ?`,
		boolToInt(paused), cleanReason, time.Now().Unix(), ipID)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, `SELECT 1 FROM egress_ips WHERE id = ?`, ipID)
}

// ResetEgressIPWarmup restarts the warmup schedule clock from now and clears auto-pause.
func (d *SQLDirectory) ResetEgressIPWarmup(ipID int64) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(`UPDATE egress_ips SET warmup_started_at = ?, paused = 0, pause_reason = '', updated_at = ? WHERE id = ?`,
		now, now, ipID)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, `SELECT 1 FROM egress_ips WHERE id = ?`, ipID)
}

// GetEgressPoolAssignment returns the explicitly assigned pool ID for domain or org.
func (d *SQLDirectory) GetEgressPoolAssignment(scopeType string, scopeID int64) (int64, bool, error) {
	if scopeType != EgressScopeDomain && scopeType != EgressScopeOrg {
		return 0, false, fmt.Errorf("directory: invalid egress scope_type %q", scopeType)
	}
	var poolID int64
	err := d.db.QueryRow(`SELECT pool_id FROM egress_pool_assignments WHERE scope_type = ? AND scope_id = ?`,
		scopeType, scopeID).Scan(&poolID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return poolID, err == nil, err
}

// SetEgressPoolAssignment assigns a pool to a domain or org, or clears the assignment when poolID == 0.
func (d *SQLDirectory) SetEgressPoolAssignment(scopeType string, scopeID, poolID int64) error {
	if scopeID <= 0 {
		return errors.New("directory: scope_id must be positive")
	}
	if err := d.verifyEgressAssignmentScope(scopeType, scopeID); err != nil {
		return err
	}
	if poolID == 0 {
		return execDBNoResult(d.db, `DELETE FROM egress_pool_assignments WHERE scope_type = ? AND scope_id = ?`, scopeType, scopeID)
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM egress_ip_pools WHERE id = ?`, poolID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: egress pool %d not found", poolID)
	} else if err != nil {
		return err
	}
	return execDBNoResult(d.db, `INSERT INTO egress_pool_assignments (scope_type, scope_id, pool_id, updated_at) VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE pool_id = VALUES(pool_id), updated_at = VALUES(updated_at)`,
		scopeType, scopeID, poolID, time.Now().Unix())
}

func (d *SQLDirectory) verifyEgressAssignmentScope(scopeType string, scopeID int64) error {
	var query string
	switch scopeType {
	case EgressScopeDomain:
		query = domainExistsQuery
	case EgressScopeOrg:
		query = orgExistsQuery
	default:
		return fmt.Errorf("directory: invalid egress scope_type %q", scopeType)
	}
	var one int
	if err := d.db.QueryRow(query, scopeID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: %s %d not found", scopeType, scopeID)
	} else if err != nil {
		return err
	}
	return nil
}

// ResolveDomainEgressIPs resolves the effective active pool name and enabled IPs for domain
// following the precedence: domain assignment -> org assignment -> default pool.
func (d *SQLDirectory) ResolveDomainEgressIPs(domain string) (string, []EgressIP, error) {
	domID, orgID, found, err := d.DomainScope(domain)
	if err != nil || !found {
		return "", nil, err
	}
	pool, ok, err := d.resolveEffectivePool(domID, orgID)
	if err != nil || !ok {
		return "", nil, err
	}
	all, err := d.listEgressIPsByPool(pool.ID)
	if err != nil {
		return "", nil, err
	}
	active := make([]EgressIP, 0, len(all))
	for i := range all {
		if all[i].Enabled {
			active = append(active, all[i])
		}
	}
	return pool.Name, active, nil
}

func (d *SQLDirectory) resolveEffectivePool(domainID, orgID int64) (EgressIPPool, bool, error) {
	if pool, ok, err := d.poolAssignedTo(EgressScopeDomain, domainID); err != nil || ok {
		return pool, ok, err
	}
	if orgID > 0 {
		if pool, ok, err := d.poolAssignedTo(EgressScopeOrg, orgID); err != nil || ok {
			return pool, ok, err
		}
	}
	p, err := scanEgressIPPool(d.db.QueryRow(`SELECT ` + poolSelectCols + ` FROM egress_ip_pools WHERE is_default = 1 AND enabled = 1 LIMIT 1`).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return EgressIPPool{}, false, nil
	}
	return p, err == nil, err
}

func (d *SQLDirectory) poolAssignedTo(scopeType string, scopeID int64) (EgressIPPool, bool, error) {
	// #nosec G202 -- poolSelectCols is a static column list; values are parameterized
	p, err := scanEgressIPPool(d.db.QueryRow(`SELECT p.`+strings.ReplaceAll(poolSelectCols, ", ", ", p.")+`
		FROM egress_pool_assignments a
		JOIN egress_ip_pools p ON p.id = a.pool_id
		WHERE a.scope_type = ? AND a.scope_id = ? AND p.enabled = 1`, scopeType, scopeID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return EgressIPPool{}, false, nil
	}
	return p, err == nil, err
}

// LoadEgressRuntimeSnapshot loads all pools, IPs, assignments, and domain->org mappings.
func (d *SQLDirectory) LoadEgressRuntimeSnapshot() (EgressRuntimeSnapshot, error) {
	pools, err := d.ListEgressIPPools()
	if err != nil {
		return EgressRuntimeSnapshot{}, err
	}
	ips, err := d.listAllEgressIPs()
	if err != nil {
		return EgressRuntimeSnapshot{}, err
	}
	domPool, orgPool, err := d.loadEgressAssignments()
	if err != nil {
		return EgressRuntimeSnapshot{}, err
	}
	domOrg, err := d.loadDomainOrgMap()
	if err != nil {
		return EgressRuntimeSnapshot{}, err
	}
	return EgressRuntimeSnapshot{
		Pools: pools, IPs: ips,
		DomainPool: domPool, OrgPool: orgPool, DomainOrg: domOrg,
	}, nil
}

// ListAllEgressIPs returns every configured egress IP across all pools ordered by pool, weight, and ID.
func (d *SQLDirectory) ListAllEgressIPs() ([]EgressIP, error) {
	return d.listAllEgressIPs()
}

func (d *SQLDirectory) listAllEgressIPs() (out []EgressIP, err error) {
	rows, err := d.db.Query(`SELECT ` + egressIPSelectCols + ` FROM egress_ips ORDER BY pool_id, weight DESC, id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, sErr := scanEgressIP(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) loadEgressAssignments() (domPool map[string]int64, orgPool map[int64]int64, err error) {
	domPool = map[string]int64{}
	orgPool = map[int64]int64{}
	rows, err := d.db.Query(`SELECT a.scope_type, a.scope_id, a.pool_id, COALESCE(d.domainname, '')
		FROM egress_pool_assignments a
		LEFT JOIN domains d ON a.scope_type = 'domain' AND d.id = a.scope_id`)
	if err != nil {
		return nil, nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var scopeType, domName string
		var scopeID, poolID int64
		if sErr := rows.Scan(&scopeType, &scopeID, &poolID, &domName); sErr != nil {
			return nil, nil, sErr
		}
		if scopeType == EgressScopeDomain && domName != "" {
			domPool[strings.ToLower(domName)] = poolID
		} else if scopeType == EgressScopeOrg {
			orgPool[scopeID] = poolID
		}
	}
	return domPool, orgPool, rows.Err()
}

func (d *SQLDirectory) loadDomainOrgMap() (out map[string]int64, err error) {
	out = map[string]int64{}
	rows, err := d.db.Query(`SELECT domainname, org_id FROM domains WHERE org_id > 0`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var dom string
		var orgID int64
		if sErr := rows.Scan(&dom, &orgID); sErr != nil {
			return nil, sErr
		}
		out[strings.ToLower(dom)] = orgID
	}
	return out, rows.Err()
}

// TryConsumeEgressQuota atomically checks daily and hourly warmup quotas for ip at now
// and reserves one unit if capacity remains.
func (d *SQLDirectory) TryConsumeEgressQuota(ip string, now time.Time, dailyCap, hourlyCap int) (allowed bool, nextSlot time.Time, err error) {
	normIP, err := normalizeEgressIPAddr(ip)
	if err != nil {
		return false, time.Time{}, err
	}
	u := now.UTC()
	dayStr := u.Format("2006-01-02")
	hour := u.Hour()
	tx, err := d.db.Begin()
	if err != nil {
		return false, time.Time{}, err
	}
	defer rollbackTx(tx, &err)
	daySent, hourSent, err := queryDayHourSent(tx, normIP, dayStr, hour)
	if err != nil {
		return false, time.Time{}, err
	}
	if slot, limited := checkWarmupQuotaSlot(u, daySent, hourSent, dailyCap, hourlyCap); limited {
		return false, slot, nil
	}
	if err = execTxNoResult(tx, `INSERT INTO egress_ip_usage (ip, usage_day, usage_hour, sent_count, updated_at)
		VALUES (?, ?, ?, 1, ?) ON DUPLICATE KEY UPDATE sent_count = sent_count + 1, updated_at = VALUES(updated_at)`,
		normIP, dayStr, hour, u.Unix()); err != nil {
		return false, time.Time{}, err
	}
	if err = tx.Commit(); err != nil {
		return false, time.Time{}, err
	}
	return true, time.Time{}, nil
}

func queryDayHourSent(tx *sql.Tx, ip, dayStr string, targetHour int) (daySent, hourSent int, err error) {
	rows, err := tx.Query(`SELECT usage_hour, sent_count + temp_fail_count + perm_fail_count FROM egress_ip_usage WHERE ip = ? AND usage_day = ? FOR UPDATE`, ip, dayStr)
	if err != nil {
		return 0, 0, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var h, cnt int
		if sErr := rows.Scan(&h, &cnt); sErr != nil {
			return 0, 0, sErr
		}
		daySent += cnt
		if h == targetHour {
			hourSent = cnt
		}
	}
	return daySent, hourSent, rows.Err()
}

func checkWarmupQuotaSlot(u time.Time, daySent, hourSent, dailyCap, hourlyCap int) (time.Time, bool) {
	if dailyCap > 0 && daySent >= dailyCap {
		return time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC), true
	}
	if hourlyCap > 0 && hourSent >= hourlyCap {
		return time.Date(u.Year(), u.Month(), u.Day(), u.Hour()+1, 0, 0, 0, time.UTC), true
	}
	return time.Time{}, false
}

// RecordEgressOutcome adjusts sent/temp_fail/perm_fail counters for ip and
// returns the cumulative UTC day totals for auto-pause threshold checks.
func (d *SQLDirectory) RecordEgressOutcome(ip string, now time.Time, sentDelta int, tempFail, permFail bool) (daySent, dayTemp, dayPerm int, err error) {
	normIP, err := normalizeEgressIPAddr(ip)
	if err != nil {
		return 0, 0, 0, err
	}
	u := now.UTC()
	dayStr := u.Format("2006-01-02")
	tInc, pInc := boolToInt(tempFail), boolToInt(permFail)
	initSent := max(sentDelta, 0)
	if err = execDBNoResult(d.db, `INSERT INTO egress_ip_usage (ip, usage_day, usage_hour, sent_count, temp_fail_count, perm_fail_count, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			sent_count = GREATEST(CAST(sent_count AS SIGNED) + ?, 0),
			temp_fail_count = temp_fail_count + VALUES(temp_fail_count),
			perm_fail_count = perm_fail_count + VALUES(perm_fail_count),
			updated_at = VALUES(updated_at)`,
		normIP, dayStr, u.Hour(), initSent, tInc, pInc, u.Unix(), sentDelta); err != nil {
		return 0, 0, 0, err
	}
	err = d.db.QueryRow(`SELECT COALESCE(SUM(sent_count), 0), COALESCE(SUM(temp_fail_count), 0), COALESCE(SUM(perm_fail_count), 0)
		FROM egress_ip_usage WHERE ip = ? AND usage_day = ?`, normIP, dayStr).Scan(&daySent, &dayTemp, &dayPerm)
	return daySent, dayTemp, dayPerm, err
}

// GetEgressIPUsageToday returns UTC day usage totals keyed by normalized IP.
func (d *SQLDirectory) GetEgressIPUsageToday(now time.Time) (out map[string]EgressIPUsage, err error) {
	out = map[string]EgressIPUsage{}
	u := now.UTC()
	dayStr := u.Format("2006-01-02")
	curHour := u.Hour()
	rows, err := d.db.Query(`SELECT ip,
		COALESCE(SUM(sent_count), 0),
		COALESCE(SUM(CASE WHEN usage_hour = ? THEN sent_count ELSE 0 END), 0),
		COALESCE(SUM(temp_fail_count), 0),
		COALESCE(SUM(perm_fail_count), 0)
		FROM egress_ip_usage WHERE usage_day = ? GROUP BY ip`, curHour, dayStr)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var uRow EgressIPUsage
		uRow.UsageDay = dayStr
		if sErr := rows.Scan(&uRow.IP, &uRow.SentToday, &uRow.SentHour, &uRow.TempFailToday, &uRow.PermFailToday); sErr != nil {
			return nil, sErr
		}
		out[uRow.IP] = uRow
	}
	return out, rows.Err()
}

// PruneEgressUsage removes daily usage counters older than beforeDay (YYYY-MM-DD).
func (d *SQLDirectory) PruneEgressUsage(beforeDay string) error {
	return execDBNoResult(d.db, `DELETE FROM egress_ip_usage WHERE usage_day < ?`, strings.TrimSpace(beforeDay))
}

func nullInt64Ptr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullIntPtr(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}
