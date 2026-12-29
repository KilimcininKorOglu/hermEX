package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// IP defense failure kinds, ban sources, and event actions.
const (
	IPDefenseKindAuthFail     = "auth_fail"
	IPDefenseKindSMTPRcptEnum = "smtp_rcpt_enum"
	IPDefenseKindSMTPEnum     = "smtp_enum"
	IPDefenseKindWebUserEnum  = "web_user_enum"

	IPDefenseSourceAuto   = "auto"
	IPDefenseSourceManual = "manual"

	IPDefenseActionFail   = "fail"
	IPDefenseActionBan    = "ban"
	IPDefenseActionUnban  = "unban"
	IPDefenseActionBlock  = "block"
	IPDefenseActionTarpit = "tarpit"
	IPDefenseActionExempt = "exempt"

	LockIPDefensePrune = "hermex_ip_defense_prune"
)

// IPDefenseSettings stores singleton tuning for automatic IP banning and SMTP/Auth tarpitting.
type IPDefenseSettings struct {
	Enabled                  bool  `json:"enabled"`
	AuthFailThreshold        int   `json:"auth_fail_threshold"`
	RcptEnumThreshold        int   `json:"rcpt_enum_threshold"`
	VrfyEnumThreshold        int   `json:"vrfy_enum_threshold"`
	WebEnumThreshold         int   `json:"web_enum_threshold"`
	WindowSeconds            int   `json:"window_seconds"`
	BanStep1Seconds          int   `json:"ban_step1_seconds"`
	BanStep2Seconds          int   `json:"ban_step2_seconds"`
	BanStep3Seconds          int   `json:"ban_step3_seconds"`
	BanEscalationWindowHours int   `json:"ban_escalation_window_hours"`
	TarpitEnabled            bool  `json:"tarpit_enabled"`
	TarpitBaseMS             int   `json:"tarpit_base_ms"`
	TarpitMaxMS              int   `json:"tarpit_max_ms"`
	TarpitMaxConcurrent      int   `json:"tarpit_max_concurrent"`
	ExemptLoopback           bool  `json:"exempt_loopback"`
	ExemptPrivate            bool  `json:"exempt_private"`
	EventRetentionDays       int   `json:"event_retention_days"`
	UpdatedAt                int64 `json:"updated_at"`
}

// IPDefenseBan describes one active, expired, or permanent IP/CIDR ban.
type IPDefenseBan struct {
	ID              int64  `json:"id"`
	Target          string `json:"target"`
	Reason          string `json:"reason"`
	Source          string `json:"source"`
	Protocol        string `json:"protocol"`
	Kind            string `json:"kind"`
	HitCount        int    `json:"hit_count"`
	EscalationLevel int    `json:"escalation_level"`
	Permanent       bool   `json:"permanent"`
	FirstSeenAt     int64  `json:"first_seen_at"`
	LastSeenAt      int64  `json:"last_seen_at"`
	ExpiresAt       int64  `json:"expires_at"`
	CreatedBy       string `json:"created_by"`
}

// IPDefenseAllowEntry exempts an IP or CIDR prefix from banning and tarpitting.
type IPDefenseAllowEntry struct {
	ID        int64  `json:"id"`
	Target    string `json:"target"`
	Note      string `json:"note"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

// IPDefenseEvent records one failure, ban, unban, block, or tarpit event.
type IPDefenseEvent struct {
	ID              int64  `json:"id"`
	ClientKey       string `json:"client_key"`
	RemoteIP        string `json:"remote_ip"`
	Protocol        string `json:"protocol"`
	Kind            string `json:"kind"`
	Action          string `json:"action"`
	TargetUser      string `json:"target_user"`
	Reason          string `json:"reason"`
	EscalationLevel int    `json:"escalation_level"`
	ExpiresAt       int64  `json:"expires_at"`
	OccurredAt      int64  `json:"occurred_at"`
}

// IPDefenseEventFilter filters event log queries.
type IPDefenseEventFilter struct {
	ClientKey string
	Protocol  string
	Kind      string
	Action    string
	Limit     int
	Offset    int
}

// IPDefenseStats summarizes live ban and recent event counts.
type IPDefenseStats struct {
	ActiveBans     int64 `json:"active_bans"`
	PermanentBans  int64 `json:"permanent_bans"`
	AllowlistCount int64 `json:"allowlist_count"`
	Fails24h       int64 `json:"fails_24h"`
	Bans24h        int64 `json:"bans_24h"`
	Blocks24h      int64 `json:"blocks_24h"`
}

// IPDefenseFailureResult reports the outcome of recording one failure event.
type IPDefenseFailureResult struct {
	ClientKey       string `json:"client_key"`
	Exempt          bool   `json:"exempt"`
	ExemptReason    string `json:"exempt_reason,omitempty"`
	HitCount        int    `json:"hit_count"`
	Threshold       int    `json:"threshold"`
	Banned          bool   `json:"banned"`
	EscalationLevel int    `json:"escalation_level"`
	ExpiresAt       int64  `json:"expires_at"`
}

// DefaultIPDefenseSettings returns conservative defaults with progressive banning and tarpit enabled.
func DefaultIPDefenseSettings() IPDefenseSettings {
	return IPDefenseSettings{
		Enabled:                  true,
		AuthFailThreshold:        15,
		RcptEnumThreshold:        10,
		VrfyEnumThreshold:        5,
		WebEnumThreshold:         10,
		WindowSeconds:            600,
		BanStep1Seconds:          900,
		BanStep2Seconds:          3600,
		BanStep3Seconds:          86400,
		BanEscalationWindowHours: 24,
		TarpitEnabled:            true,
		TarpitBaseMS:             500,
		TarpitMaxMS:              5000,
		TarpitMaxConcurrent:      64,
		ExemptLoopback:           true,
		ExemptPrivate:            false,
		EventRetentionDays:       30,
	}
}

// ValidateIPDefenseSettings checks numeric bounds for all defense policy fields.
func ValidateIPDefenseSettings(s IPDefenseSettings) error {
	if err := validateIPDefenseThresholds(s); err != nil {
		return err
	}
	return validateIPDefenseTimings(s)
}

func validateIPDefenseThresholds(s IPDefenseSettings) error {
	if s.AuthFailThreshold < 1 || s.AuthFailThreshold > 10000 {
		return errors.New("auth_fail_threshold must be 1..10000")
	}
	if s.RcptEnumThreshold < 1 || s.RcptEnumThreshold > 10000 {
		return errors.New("rcpt_enum_threshold must be 1..10000")
	}
	if s.VrfyEnumThreshold < 1 || s.VrfyEnumThreshold > 10000 {
		return errors.New("vrfy_enum_threshold must be 1..10000")
	}
	if s.WebEnumThreshold < 1 || s.WebEnumThreshold > 10000 {
		return errors.New("web_enum_threshold must be 1..10000")
	}
	return nil
}

func validateIPDefenseTimings(s IPDefenseSettings) error {
	if err := validateIPDefenseBanWindow(s); err != nil {
		return err
	}
	return validateIPDefenseTarpitAndRetention(s)
}

func validateIPDefenseBanWindow(s IPDefenseSettings) error {
	if s.WindowSeconds < 10 || s.WindowSeconds > 86400 {
		return errors.New("window_seconds must be 10..86400")
	}
	if s.BanStep1Seconds < 30 || s.BanStep2Seconds < s.BanStep1Seconds || s.BanStep3Seconds < s.BanStep2Seconds {
		return errors.New("ban steps must be >= 30 and non-decreasing")
	}
	if s.BanStep3Seconds > 30*86400 {
		return errors.New("ban_step3_seconds must be <= 2592000")
	}
	if s.BanEscalationWindowHours < 1 || s.BanEscalationWindowHours > 720 {
		return errors.New("ban_escalation_window_hours must be 1..720")
	}
	return nil
}

func validateIPDefenseTarpitAndRetention(s IPDefenseSettings) error {
	if s.TarpitBaseMS < 0 || s.TarpitMaxMS < s.TarpitBaseMS || s.TarpitMaxMS > 30000 {
		return errors.New("tarpit_base_ms/tarpit_max_ms out of range (0..30000)")
	}
	if s.TarpitMaxConcurrent < 1 || s.TarpitMaxConcurrent > 4096 {
		return errors.New("tarpit_max_concurrent must be 1..4096")
	}
	if s.EventRetentionDays < 1 || s.EventRetentionDays > 365 {
		return errors.New("event_retention_days must be 1..365")
	}
	return nil
}

// ThresholdForKind returns the configured failure threshold for kind.
func (s IPDefenseSettings) ThresholdForKind(kind string) int {
	switch kind {
	case IPDefenseKindSMTPRcptEnum:
		return s.RcptEnumThreshold
	case IPDefenseKindSMTPEnum:
		return s.VrfyEnumThreshold
	case IPDefenseKindWebUserEnum:
		return s.WebEnumThreshold
	default:
		return s.AuthFailThreshold
	}
}

// BanDurationForLevel returns the progressive ban duration in seconds for escalation level >= 1.
func (s IPDefenseSettings) BanDurationForLevel(level int) int64 {
	switch {
	case level <= 1:
		return int64(s.BanStep1Seconds)
	case level == 2:
		return int64(s.BanStep2Seconds)
	default:
		return int64(s.BanStep3Seconds)
	}
}

// ParseIPAddr parses a bare IP or host:port string into an unmapped netip.Addr.
func ParseIPAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ClientKeyForIP returns the normalized counter key: IPv4 /32 or IPv6 /64 prefix.
func ClientKeyForIP(raw string) string {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		addr := p.Addr().Unmap()
		if addr.Is4() && p.Bits() == 32 {
			return addr.String()
		}
		return netip.PrefixFrom(addr, p.Bits()).Masked().String()
	}
	addr, ok := ParseIPAddr(s)
	if !ok {
		return ""
	}
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// NormalizeIPOrCIDR normalizes a single IP or CIDR prefix for storage and matching.
func NormalizeIPOrCIDR(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return "", false
			}
			return netip.PrefixFrom(p.Addr().Unmap(), bits).Masked().String(), true
		}
		return p.Masked().String(), true
	}
	addr, ok := ParseIPAddr(s)
	if !ok {
		return "", false
	}
	return addr.String(), true
}

// IsLoopbackTarget reports whether raw is a loopback IP or prefix contained in loopback.
func IsLoopbackTarget(raw string) bool {
	if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
		return p.Addr().Unmap().IsLoopback()
	}
	addr, ok := ParseIPAddr(raw)
	return ok && addr.IsLoopback()
}

// TargetMatchesIP reports whether target (single IP or CIDR) covers rawIP.
func TargetMatchesIP(target, rawIP string) bool {
	addr, ok := ParseIPAddr(rawIP)
	if !ok {
		return false
	}
	if p, err := netip.ParsePrefix(target); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Contains(addr)
	}
	tAddr, ok := ParseIPAddr(target)
	return ok && tAddr == addr
}

// IsIPExempt checks loopback, optional RFC1918/private exemption, and allowlist entries.
func IsIPExempt(rawIP string, cfg IPDefenseSettings, allow []IPDefenseAllowEntry) (bool, string) {
	addr, ok := ParseIPAddr(rawIP)
	if !ok {
		return false, ""
	}
	if cfg.ExemptLoopback && addr.IsLoopback() {
		return true, "loopback"
	}
	if cfg.ExemptPrivate && (addr.IsPrivate() || addr.IsLinkLocalUnicast()) {
		return true, "private"
	}
	ipStr := addr.String()
	for i := range allow {
		if TargetMatchesIP(allow[i].Target, ipStr) {
			return true, "allowlist"
		}
	}
	return false, ""
}

// GetIPDefenseSettings reads the singleton policy row, returning defaults if absent.
func (d *SQLDirectory) GetIPDefenseSettings() (IPDefenseSettings, error) {
	var s IPDefenseSettings
	err := d.db.QueryRow(`
		SELECT enabled, auth_fail_threshold, rcpt_enum_threshold, vrfy_enum_threshold,
		       web_enum_threshold, window_seconds, ban_step1_seconds, ban_step2_seconds,
		       ban_step3_seconds, ban_escalation_window_hours, tarpit_enabled,
		       tarpit_base_ms, tarpit_max_ms, tarpit_max_concurrent,
		       exempt_loopback, exempt_private, event_retention_days, updated_at
		  FROM ip_defense_settings
		 WHERE id = 1`).Scan(
		&s.Enabled, &s.AuthFailThreshold, &s.RcptEnumThreshold, &s.VrfyEnumThreshold,
		&s.WebEnumThreshold, &s.WindowSeconds, &s.BanStep1Seconds, &s.BanStep2Seconds,
		&s.BanStep3Seconds, &s.BanEscalationWindowHours, &s.TarpitEnabled,
		&s.TarpitBaseMS, &s.TarpitMaxMS, &s.TarpitMaxConcurrent,
		&s.ExemptLoopback, &s.ExemptPrivate, &s.EventRetentionDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultIPDefenseSettings(), nil
	}
	if err != nil {
		return IPDefenseSettings{}, err
	}
	return s, nil
}

// SetIPDefenseSettings validates and persists the singleton defense policy row.
func (d *SQLDirectory) SetIPDefenseSettings(s IPDefenseSettings) error {
	if err := ValidateIPDefenseSettings(s); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(`
		INSERT INTO ip_defense_settings (
			id, enabled, auth_fail_threshold, rcpt_enum_threshold, vrfy_enum_threshold,
			web_enum_threshold, window_seconds, ban_step1_seconds, ban_step2_seconds,
			ban_step3_seconds, ban_escalation_window_hours, tarpit_enabled,
			tarpit_base_ms, tarpit_max_ms, tarpit_max_concurrent,
			exempt_loopback, exempt_private, event_retention_days, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			auth_fail_threshold = VALUES(auth_fail_threshold),
			rcpt_enum_threshold = VALUES(rcpt_enum_threshold),
			vrfy_enum_threshold = VALUES(vrfy_enum_threshold),
			web_enum_threshold = VALUES(web_enum_threshold),
			window_seconds = VALUES(window_seconds),
			ban_step1_seconds = VALUES(ban_step1_seconds),
			ban_step2_seconds = VALUES(ban_step2_seconds),
			ban_step3_seconds = VALUES(ban_step3_seconds),
			ban_escalation_window_hours = VALUES(ban_escalation_window_hours),
			tarpit_enabled = VALUES(tarpit_enabled),
			tarpit_base_ms = VALUES(tarpit_base_ms),
			tarpit_max_ms = VALUES(tarpit_max_ms),
			tarpit_max_concurrent = VALUES(tarpit_max_concurrent),
			exempt_loopback = VALUES(exempt_loopback),
			exempt_private = VALUES(exempt_private),
			event_retention_days = VALUES(event_retention_days),
			updated_at = VALUES(updated_at)`,
		s.Enabled, s.AuthFailThreshold, s.RcptEnumThreshold, s.VrfyEnumThreshold,
		s.WebEnumThreshold, s.WindowSeconds, s.BanStep1Seconds, s.BanStep2Seconds,
		s.BanStep3Seconds, s.BanEscalationWindowHours, s.TarpitEnabled,
		s.TarpitBaseMS, s.TarpitMaxMS, s.TarpitMaxConcurrent,
		s.ExemptLoopback, s.ExemptPrivate, s.EventRetentionDays, now,
	)
	return err
}

// ListIPDefenseBans lists active bans (or all including expired when includeExpired is true).
func (d *SQLDirectory) ListIPDefenseBans(includeExpired bool, nowUnix int64) (out []IPDefenseBan, err error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	query := `SELECT id, target, reason, source, protocol, kind, hit_count, escalation_level,
	                 permanent, first_seen_at, last_seen_at, expires_at, created_by
	            FROM ip_defense_bans`
	args := []any{}
	if !includeExpired {
		query += ` WHERE permanent = 1 OR expires_at > ?`
		args = append(args, nowUnix)
	}
	query += ` ORDER BY last_seen_at DESC, id DESC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []IPDefenseBan{}
	for rows.Next() {
		var b IPDefenseBan
		if err := rows.Scan(&b.ID, &b.Target, &b.Reason, &b.Source, &b.Protocol, &b.Kind,
			&b.HitCount, &b.EscalationLevel, &b.Permanent, &b.FirstSeenAt, &b.LastSeenAt,
			&b.ExpiresAt, &b.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetIPDefenseBan looks up a single ban by numeric ID.
func (d *SQLDirectory) GetIPDefenseBan(id int64) (IPDefenseBan, bool, error) {
	var b IPDefenseBan
	err := d.db.QueryRow(`
		SELECT id, target, reason, source, protocol, kind, hit_count, escalation_level,
		       permanent, first_seen_at, last_seen_at, expires_at, created_by
		  FROM ip_defense_bans WHERE id = ?`, id).Scan(
		&b.ID, &b.Target, &b.Reason, &b.Source, &b.Protocol, &b.Kind,
		&b.HitCount, &b.EscalationLevel, &b.Permanent, &b.FirstSeenAt, &b.LastSeenAt,
		&b.ExpiresAt, &b.CreatedBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return IPDefenseBan{}, false, nil
	}
	if err != nil {
		return IPDefenseBan{}, false, err
	}
	return b, true, nil
}

// UpsertIPDefenseBan creates or updates an IP/CIDR ban, refusing loopback targets.
func (d *SQLDirectory) UpsertIPDefenseBan(in IPDefenseBan) (IPDefenseBan, error) {
	norm, ok := NormalizeIPOrCIDR(in.Target)
	if !ok {
		return IPDefenseBan{}, fmt.Errorf("invalid IP or CIDR: %q", in.Target)
	}
	if IsLoopbackTarget(norm) {
		return IPDefenseBan{}, fmt.Errorf("refusing to ban loopback target %q", norm)
	}
	in = prepareIPDefenseBan(in, norm, time.Now().UTC().Unix())
	if _, err := d.db.Exec(`
		INSERT INTO ip_defense_bans (
			target, reason, source, protocol, kind, hit_count, escalation_level,
			permanent, first_seen_at, last_seen_at, expires_at, created_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			reason = VALUES(reason),
			source = VALUES(source),
			protocol = VALUES(protocol),
			kind = VALUES(kind),
			hit_count = GREATEST(hit_count, VALUES(hit_count)),
			escalation_level = VALUES(escalation_level),
			permanent = VALUES(permanent),
			last_seen_at = VALUES(last_seen_at),
			expires_at = VALUES(expires_at),
			created_by = VALUES(created_by)`,
		in.Target, in.Reason, in.Source, in.Protocol, in.Kind, in.HitCount, in.EscalationLevel,
		in.Permanent, in.FirstSeenAt, in.LastSeenAt, in.ExpiresAt, in.CreatedBy,
	); err != nil {
		return IPDefenseBan{}, err
	}
	return d.getIPDefenseBanByTarget(norm)
}

func prepareIPDefenseBan(in IPDefenseBan, norm string, now int64) IPDefenseBan {
	in.Target = norm
	if in.Source == "" {
		in.Source = IPDefenseSourceManual
	}
	if in.HitCount < 1 {
		in.HitCount = 1
	}
	if in.EscalationLevel < 1 {
		in.EscalationLevel = 1
	}
	if in.FirstSeenAt <= 0 {
		in.FirstSeenAt = now
	}
	in.LastSeenAt = now
	if in.Permanent {
		in.ExpiresAt = 0
	} else if in.ExpiresAt <= now {
		in.ExpiresAt = now + 3600
	}
	in.Reason = clampUTF8(in.Reason, 512)
	return in
}

func (d *SQLDirectory) getIPDefenseBanByTarget(target string) (IPDefenseBan, error) {
	var b IPDefenseBan
	err := d.db.QueryRow(`
		SELECT id, target, reason, source, protocol, kind, hit_count, escalation_level,
		       permanent, first_seen_at, last_seen_at, expires_at, created_by
		  FROM ip_defense_bans WHERE target = ?`, target).Scan(
		&b.ID, &b.Target, &b.Reason, &b.Source, &b.Protocol, &b.Kind,
		&b.HitCount, &b.EscalationLevel, &b.Permanent, &b.FirstSeenAt, &b.LastSeenAt,
		&b.ExpiresAt, &b.CreatedBy,
	)
	return b, err
}

// DeleteIPDefenseBan removes a ban by numeric ID.
func (d *SQLDirectory) DeleteIPDefenseBan(id int64) (IPDefenseBan, bool, error) {
	cur, found, err := d.GetIPDefenseBan(id)
	if err != nil || !found {
		return IPDefenseBan{}, false, err
	}
	res, err := d.db.Exec(`DELETE FROM ip_defense_bans WHERE id = ?`, id)
	if err != nil {
		return IPDefenseBan{}, false, err
	}
	n, err := res.RowsAffected()
	return cur, n > 0, err
}

// DeleteIPDefenseBanByTarget removes a ban matching target IP/CIDR.
func (d *SQLDirectory) DeleteIPDefenseBanByTarget(raw string) (IPDefenseBan, bool, error) {
	norm, ok := NormalizeIPOrCIDR(raw)
	if !ok {
		return IPDefenseBan{}, false, fmt.Errorf("invalid IP or CIDR: %q", raw)
	}
	cur, err := d.getIPDefenseBanByTarget(norm)
	if errors.Is(err, sql.ErrNoRows) {
		return IPDefenseBan{}, false, nil
	}
	if err != nil {
		return IPDefenseBan{}, false, err
	}
	res, err := d.db.Exec(`DELETE FROM ip_defense_bans WHERE id = ?`, cur.ID)
	if err != nil {
		return IPDefenseBan{}, false, err
	}
	n, err := res.RowsAffected()
	return cur, n > 0, err
}

// ListIPDefenseAllowlist lists all allowlisted IP/CIDR entries.
func (d *SQLDirectory) ListIPDefenseAllowlist() (out []IPDefenseAllowEntry, err error) {
	rows, err := d.db.Query(`SELECT id, target, note, created_by, created_at FROM ip_defense_allowlist ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []IPDefenseAllowEntry{}
	for rows.Next() {
		var e IPDefenseAllowEntry
		if err := rows.Scan(&e.ID, &e.Target, &e.Note, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreateIPDefenseAllowEntry adds or updates an allowlisted IP/CIDR target.
func (d *SQLDirectory) CreateIPDefenseAllowEntry(in IPDefenseAllowEntry) (IPDefenseAllowEntry, error) {
	norm, ok := NormalizeIPOrCIDR(in.Target)
	if !ok {
		return IPDefenseAllowEntry{}, fmt.Errorf("invalid IP or CIDR: %q", in.Target)
	}
	now := time.Now().UTC().Unix()
	note := clampUTF8(strings.TrimSpace(in.Note), 512)
	if _, err := d.db.Exec(`
		INSERT INTO ip_defense_allowlist (target, note, created_by, created_at)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE note = VALUES(note), created_by = VALUES(created_by)`,
		norm, note, in.CreatedBy, now); err != nil {
		return IPDefenseAllowEntry{}, err
	}
	var out IPDefenseAllowEntry
	err := d.db.QueryRow(`SELECT id, target, note, created_by, created_at FROM ip_defense_allowlist WHERE target = ?`, norm).
		Scan(&out.ID, &out.Target, &out.Note, &out.CreatedBy, &out.CreatedAt)
	return out, err
}

// DeleteIPDefenseAllowEntry removes an allowlist entry by ID.
func (d *SQLDirectory) DeleteIPDefenseAllowEntry(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ip_defense_allowlist WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RecordIPDefenseEvent inserts one event row.
func (d *SQLDirectory) RecordIPDefenseEvent(ev IPDefenseEvent) error {
	if ev.OccurredAt <= 0 {
		ev.OccurredAt = time.Now().UTC().Unix()
	}
	_, err := d.db.Exec(`
		INSERT INTO ip_defense_events (
			client_key, remote_ip, protocol, kind, action, target_user,
			reason, escalation_level, expires_at, occurred_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clampUTF8(ev.ClientKey, 64), clampUTF8(ev.RemoteIP, 64), clampUTF8(ev.Protocol, 32),
		clampUTF8(ev.Kind, 32), clampUTF8(ev.Action, 32), clampUTF8(ev.TargetUser, 255),
		clampUTF8(ev.Reason, 512), ev.EscalationLevel, ev.ExpiresAt, ev.OccurredAt,
	)
	return err
}

// RecordIPDefenseFailure atomically increments the shared failure counter and applies progressive banning.
func (d *SQLDirectory) RecordIPDefenseFailure(kind, protocol, remoteIP, targetUser string, nowUnix int64) (res IPDefenseFailureResult, err error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	clientKey := ClientKeyForIP(remoteIP)
	if clientKey == "" {
		return IPDefenseFailureResult{}, nil
	}
	cfg, err := d.GetIPDefenseSettings()
	if err != nil {
		return IPDefenseFailureResult{}, err
	}
	allow, err := d.ListIPDefenseAllowlist()
	if err != nil {
		return IPDefenseFailureResult{}, err
	}
	if exempt, why := IsIPExempt(remoteIP, cfg, allow); exempt {
		return IPDefenseFailureResult{ClientKey: clientKey, Exempt: true, ExemptReason: why}, nil
	}
	return d.applyIPDefenseFailureTx(cfg, clientKey, kind, protocol, remoteIP, targetUser, nowUnix)
}

func (d *SQLDirectory) applyIPDefenseFailureTx(
	cfg IPDefenseSettings, clientKey, kind, protocol, remoteIP, targetUser string, nowUnix int64,
) (res IPDefenseFailureResult, err error) {
	thresh := cfg.ThresholdForKind(kind)
	res = IPDefenseFailureResult{ClientKey: clientKey, Threshold: thresh}
	tx, err := d.db.Begin()
	if err != nil {
		return res, err
	}
	defer rollbackTx(tx, &err)
	hitCount, err := bumpIPDefenseCounterTx(tx, clientKey, kind, int64(cfg.WindowSeconds), nowUnix)
	if err != nil {
		return res, err
	}
	res.HitCount = hitCount
	if cfg.Enabled && hitCount >= thresh {
		level, expiresAt, bErr := escalateIPDefenseBanTx(tx, cfg, clientKey, kind, protocol, hitCount, nowUnix)
		if bErr != nil {
			return res, bErr
		}
		res.Banned, res.EscalationLevel, res.ExpiresAt = true, level, expiresAt
	}
	if err := insertIPDefenseEventTx(tx, IPDefenseEvent{
		ClientKey: clientKey, RemoteIP: remoteIP, Protocol: protocol, Kind: kind,
		Action: failureEventAction(res.Banned), TargetUser: targetUser,
		Reason:          failureReason(kind, protocol, hitCount, thresh, res.Banned),
		EscalationLevel: res.EscalationLevel, ExpiresAt: res.ExpiresAt, OccurredAt: nowUnix,
	}); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	if res.Banned {
		d.notifyIPDefenseBan(clientKey, protocol, kind, res.EscalationLevel, res.ExpiresAt, hitCount)
	}
	return res, nil
}

func failureEventAction(banned bool) string {
	if banned {
		return IPDefenseActionBan
	}
	return IPDefenseActionFail
}

func failureReason(kind, protocol string, hits, thresh int, banned bool) string {
	if banned {
		return fmt.Sprintf("auto-ban after %d/%d %s events on %s", hits, thresh, kind, protocol)
	}
	return fmt.Sprintf("%s on %s (%d/%d)", kind, protocol, hits, thresh)
}

func bumpIPDefenseCounterTx(tx *sql.Tx, clientKey, kind string, windowSec, nowUnix int64) (int, error) {
	var hits int
	var winStart int64
	err := tx.QueryRow(
		`SELECT hit_count, window_start FROM ip_defense_counters WHERE client_key = ? AND kind = ? FOR UPDATE`,
		clientKey, kind,
	).Scan(&hits, &winStart)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.Exec(
			`INSERT INTO ip_defense_counters (client_key, kind, hit_count, window_start, last_hit_at) VALUES (?, ?, 1, ?, ?)`,
			clientKey, kind, nowUnix, nowUnix,
		)
		return 1, err
	}
	if err != nil {
		return 0, err
	}
	if nowUnix-winStart >= windowSec {
		hits, winStart = 1, nowUnix
	} else {
		hits++
	}
	_, err = tx.Exec(
		`UPDATE ip_defense_counters SET hit_count = ?, window_start = ?, last_hit_at = ? WHERE client_key = ? AND kind = ?`,
		hits, winStart, nowUnix, clientKey, kind,
	)
	return hits, err
}

func escalateIPDefenseBanTx(tx *sql.Tx, cfg IPDefenseSettings, clientKey, kind, protocol string, hits int, nowUnix int64) (int, int64, error) {
	var curLevel int
	var lastSeen, curExp int64
	var permanent bool
	err := tx.QueryRow(
		`SELECT escalation_level, last_seen_at, expires_at, permanent FROM ip_defense_bans WHERE target = ? FOR UPDATE`,
		clientKey,
	).Scan(&curLevel, &lastSeen, &curExp, &permanent)
	if permanent {
		return curLevel, 0, nil
	}
	escWin := int64(cfg.BanEscalationWindowHours) * 3600
	level := 1
	if err == nil {
		if nowUnix-lastSeen <= escWin {
			level = curLevel + 1
		}
		if curExp > nowUnix {
			level = max(curLevel, 1)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	expiresAt := nowUnix + cfg.BanDurationForLevel(level)
	if err == nil && curExp > expiresAt {
		expiresAt = curExp
	}
	reason := fmt.Sprintf("auto-ban level %d: %s on %s (%d hits)", level, kind, protocol, hits)
	if _, execErr := tx.Exec(`
		INSERT INTO ip_defense_bans (
			target, reason, source, protocol, kind, hit_count, escalation_level,
			permanent, first_seen_at, last_seen_at, expires_at, created_by
		) VALUES (?, ?, 'auto', ?, ?, ?, ?, 0, ?, ?, ?, 'ip-defense')
		ON DUPLICATE KEY UPDATE
			reason = VALUES(reason),
			source = 'auto',
			protocol = VALUES(protocol),
			kind = VALUES(kind),
			hit_count = GREATEST(hit_count, VALUES(hit_count)),
			escalation_level = VALUES(escalation_level),
			last_seen_at = VALUES(last_seen_at),
			expires_at = VALUES(expires_at)`,
		clientKey, reason, protocol, kind, hits, level, nowUnix, nowUnix, expiresAt,
	); execErr != nil {
		return 0, 0, execErr
	}
	return level, expiresAt, nil
}

func insertIPDefenseEventTx(tx *sql.Tx, ev IPDefenseEvent) error {
	_, err := tx.Exec(`
		INSERT INTO ip_defense_events (
			client_key, remote_ip, protocol, kind, action, target_user,
			reason, escalation_level, expires_at, occurred_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clampUTF8(ev.ClientKey, 64), clampUTF8(ev.RemoteIP, 64), clampUTF8(ev.Protocol, 32),
		clampUTF8(ev.Kind, 32), clampUTF8(ev.Action, 32), clampUTF8(ev.TargetUser, 255),
		clampUTF8(ev.Reason, 512), ev.EscalationLevel, ev.ExpiresAt, ev.OccurredAt,
	)
	return err
}

func (d *SQLDirectory) notifyIPDefenseBan(clientKey, protocol, kind string, level int, expiresAt int64, hits int) {
	d.EmitWebhookEvent(WebhookEvent{
		EventType: WebhookEventSecurityIPBanned,
		Data: map[string]any{
			"target": clientKey, "protocol": protocol, "kind": kind,
			"escalation_level": level, "expires_at": expiresAt, "hit_count": hits,
		},
	})
}

// ListIPDefenseEvents queries recent IP defense events matching filter.
func (d *SQLDirectory) ListIPDefenseEvents(f IPDefenseEventFilter) (out []IPDefenseEvent, err error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := max(f.Offset, 0)
	where, args := buildIPDefenseEventWhere(f)
	args = append(args, limit, offset)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(`
		SELECT id, client_key, remote_ip, protocol, kind, action, target_user,
		       reason, escalation_level, expires_at, occurred_at
		  FROM ip_defense_events`+where+`
		 ORDER BY occurred_at DESC, id DESC
		 LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []IPDefenseEvent{}
	for rows.Next() {
		var ev IPDefenseEvent
		if err := rows.Scan(&ev.ID, &ev.ClientKey, &ev.RemoteIP, &ev.Protocol, &ev.Kind,
			&ev.Action, &ev.TargetUser, &ev.Reason, &ev.EscalationLevel, &ev.ExpiresAt,
			&ev.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func buildIPDefenseEventWhere(f IPDefenseEventFilter) (string, []any) {
	var clauses []string
	var args []any
	if ck := strings.TrimSpace(f.ClientKey); ck != "" {
		clauses = append(clauses, "client_key = ?")
		args = append(args, ClientKeyForIP(ck))
	}
	if p := strings.TrimSpace(f.Protocol); p != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, p)
	}
	if k := strings.TrimSpace(f.Kind); k != "" {
		clauses = append(clauses, "kind = ?")
		args = append(args, k)
	}
	if a := strings.TrimSpace(f.Action); a != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, a)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// GetIPDefenseStats returns active ban counts and 24-hour event totals.
func (d *SQLDirectory) GetIPDefenseStats(nowUnix int64) (IPDefenseStats, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	since := nowUnix - 86400
	var st IPDefenseStats
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_bans WHERE permanent = 1 OR expires_at > ?`, nowUnix).Scan(&st.ActiveBans); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_bans WHERE permanent = 1`).Scan(&st.PermanentBans); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_allowlist`).Scan(&st.AllowlistCount); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_events WHERE action = 'fail' AND occurred_at >= ?`, since).Scan(&st.Fails24h); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_events WHERE action = 'ban' AND occurred_at >= ?`, since).Scan(&st.Bans24h); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ip_defense_events WHERE action = 'block' AND occurred_at >= ?`, since).Scan(&st.Blocks24h); err != nil {
		return st, err
	}
	return st, nil
}

// PruneIPDefenseData removes expired non-permanent bans, stale counters, and aged events.
func (d *SQLDirectory) PruneIPDefenseData(nowUnix int64) (bansRemoved, countersRemoved, eventsRemoved int64, err error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	cfg, err := d.GetIPDefenseSettings()
	if err != nil {
		return 0, 0, 0, err
	}
	// Keep expired auto-ban rows through the escalation window so repeat offenders escalate.
	banCutoff := nowUnix - int64(cfg.BanEscalationWindowHours)*3600
	resB, err := d.db.Exec(`DELETE FROM ip_defense_bans WHERE permanent = 0 AND expires_at > 0 AND expires_at < ? AND last_seen_at < ?`, nowUnix, banCutoff)
	if err != nil {
		return 0, 0, 0, err
	}
	bansRemoved, err = resB.RowsAffected()
	if err != nil {
		return 0, 0, 0, err
	}
	counterCutoff := nowUnix - int64(max(cfg.WindowSeconds, 3600))
	resC, err := d.db.Exec(`DELETE FROM ip_defense_counters WHERE last_hit_at < ?`, counterCutoff)
	if err != nil {
		return bansRemoved, 0, 0, err
	}
	countersRemoved, err = resC.RowsAffected()
	if err != nil {
		return bansRemoved, 0, 0, err
	}
	evCutoff := nowUnix - int64(cfg.EventRetentionDays)*86400
	resE, err := d.db.Exec(`DELETE FROM ip_defense_events WHERE occurred_at < ?`, evCutoff)
	if err != nil {
		return bansRemoved, countersRemoved, 0, err
	}
	eventsRemoved, err = resE.RowsAffected()
	return bansRemoved, countersRemoved, eventsRemoved, err
}

func clampUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}
