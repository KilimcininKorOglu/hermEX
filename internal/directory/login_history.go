package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net"
	"strings"
	"time"

	"hermex/internal/geoip"
)

// Login history outcomes.
const (
	LoginOutcomeSuccess = "success"
	LoginOutcomeFailure = "failure"
)

// LoginEventInput describes one authentication attempt across any protocol.
type LoginEventInput struct {
	Email      string
	Protocol   string
	AuthMethod string
	Outcome    string
	ClientIP   string
	UserAgent  string
	AtUnix     int64
}

// LoginEvent represents one persisted row in login_history.
type LoginEvent struct {
	ID              int64  `json:"id"`
	UserID          int64  `json:"user_id,omitempty"`
	Email           string `json:"email"`
	Protocol        string `json:"protocol"`
	AuthMethod      string `json:"auth_method"`
	Outcome         string `json:"outcome"`
	ClientIP        string `json:"client_ip"`
	IPPrefix        string `json:"ip_prefix"`
	LocationLabel   string `json:"location_label"`
	CountryCode     string `json:"country_code"`
	UserAgent       string `json:"user_agent"`
	DeviceLabel     string `json:"device_label"`
	DeviceFP        string `json:"device_fp"`
	IsNewDevice     bool   `json:"is_new_device"`
	IsSuspicious    bool   `json:"is_suspicious"`
	AlertReason     string `json:"alert_reason"`
	AlertDismissed  bool   `json:"alert_dismissed"`
	AlertNotifiedAt int64  `json:"alert_notified_at"`
	CreatedAt       int64  `json:"created_at"`
}

// LoginHistoryFilter narrows ListLoginHistory results.
type LoginHistoryFilter struct {
	Email      string
	Protocol   string
	Outcome    string
	AlertsOnly bool
	Limit      int
}

// LoginHistoryRecorder is implemented by directories that record login history.
type LoginHistoryRecorder interface {
	RecordLoginEvent(in LoginEventInput) (LoginEvent, bool, error)
}

// RecordProtocolLogin records a protocol authentication attempt when auth
// implements LoginHistoryRecorder; errors are ignored by callers on hot auth paths
// only after logging, so this helper logs nothing and lets daemons stay decoupled.
func RecordProtocolLogin(auth any, in LoginEventInput) {
	rec, ok := auth.(LoginHistoryRecorder)
	if !ok || strings.TrimSpace(in.Email) == "" {
		return
	}
	if _, _, err := rec.RecordLoginEvent(in); err != nil {
		// Auth path must never fail closed due to login history telemetry.
		return
	}
}

// RecordLoginEvent resolves IP location, computes device fingerprint, deduplicates
// repeated successes inside dedup_window_sec, flags new devices and post-failure
// logins, and persists the event. recorded is false when disabled or deduplicated.
func (d *SQLDirectory) RecordLoginEvent(in LoginEventInput) (LoginEvent, bool, error) {
	cfg, _, err := d.GetSecurityCenterSettings()
	if err != nil {
		return LoginEvent{}, false, err
	}
	if !cfg.Enabled {
		return LoginEvent{}, false, nil
	}
	ev := d.buildLoginEvent(in, cfg.GeoIPMMDBPath)
	if ev.Email == "" {
		return LoginEvent{}, false, nil
	}
	if ev.Outcome == LoginOutcomeSuccess && cfg.DedupWindowSec > 0 {
		dup, dErr := d.hasRecentDuplicateSuccess(ev.Email, ev.Protocol, ev.DeviceFP, ev.CreatedAt-int64(cfg.DedupWindowSec))
		if dErr == nil && dup {
			return LoginEvent{}, false, nil
		}
	}
	if ev.Outcome == LoginOutcomeSuccess {
		d.evaluateLoginRisk(&ev, cfg)
	}
	id, err := d.insertLoginEvent(ev)
	if err != nil {
		return LoginEvent{}, false, err
	}
	ev.ID = id
	return ev, true, nil
}

func (d *SQLDirectory) buildLoginEvent(in LoginEventInput, mmdbPath string) LoginEvent {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if canon, found := d.CanonicalAccount(email); found && canon != "" {
		email = strings.ToLower(strings.TrimSpace(canon))
	}
	var uid int64
	if id, found, err := d.userIDFor(email); err == nil && found {
		uid = id
	}
	ip := bareIP(in.ClientIP)
	proto := clipText(strings.ToLower(strings.TrimSpace(in.Protocol)), 24)
	ua := clipText(strings.TrimSpace(in.UserAgent), 512)
	method := clipText(strings.ToLower(strings.TrimSpace(in.AuthMethod)), 32)
	if method == "" {
		method = "password"
	}
	outcome := LoginOutcomeFailure
	if strings.EqualFold(strings.TrimSpace(in.Outcome), LoginOutcomeSuccess) {
		outcome = LoginOutcomeSuccess
	}
	prefix := geoip.IPPrefix(ip)
	loc, locErr := geoip.Lookup(mmdbPath, ip)
	if locErr != nil && loc.Label == "" {
		loc.Label = geoip.ClassifyIP(ip)
	}
	dev := loginDeviceLabel(proto, ua)
	at := in.AtUnix
	if at <= 0 {
		at = time.Now().Unix()
	}
	sum := sha256.Sum256([]byte(prefix + "|" + proto + "|" + dev))
	return LoginEvent{
		UserID:        uid,
		Email:         clipText(email, 255),
		Protocol:      proto,
		AuthMethod:    method,
		Outcome:       outcome,
		ClientIP:      clipText(ip, 64),
		IPPrefix:      clipText(prefix, 64),
		LocationLabel: clipText(loc.Label, 160),
		CountryCode:   clipText(loc.CountryCode, 8),
		UserAgent:     ua,
		DeviceLabel:   clipText(dev, 128),
		DeviceFP:      hex.EncodeToString(sum[:]),
		CreatedAt:     at,
	}
}

func (d *SQLDirectory) hasRecentDuplicateSuccess(email, proto, fp string, sinceUnix int64) (bool, error) {
	var one int
	err := d.db.QueryRow(
		`SELECT 1 FROM login_history
		  WHERE email = ? AND protocol = ? AND outcome = ? AND device_fp = ? AND created_at >= ?
		  LIMIT 1`,
		email, proto, LoginOutcomeSuccess, fp, sinceUnix,
	).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

func (d *SQLDirectory) evaluateLoginRisk(ev *LoginEvent, cfg SecurityCenterSettings) {
	var totalSuccess, fpSuccess int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM login_history WHERE email = ? AND outcome = ?`,
		ev.Email, LoginOutcomeSuccess,
	).Scan(&totalSuccess); err == nil && totalSuccess > 0 {
		if fErr := d.db.QueryRow(
			`SELECT COUNT(*) FROM login_history WHERE email = ? AND outcome = ? AND device_fp = ?`,
			ev.Email, LoginOutcomeSuccess, ev.DeviceFP,
		).Scan(&fpSuccess); fErr == nil && fpSuccess == 0 {
			ev.IsNewDevice = true
		}
	}
	since := ev.CreatedAt - int64(cfg.SuspiciousWindowMin)*60
	var fails int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM login_history
		  WHERE email = ? AND outcome = ? AND protocol = ? AND ip_prefix = ? AND created_at >= ?`,
		ev.Email, LoginOutcomeFailure, ev.Protocol, ev.IPPrefix, since,
	).Scan(&fails); err == nil && fails >= cfg.SuspiciousFailThreshold {
		ev.IsSuspicious = true
	}
	ev.AlertReason = buildLoginAlertReason(ev.IsNewDevice, ev.IsSuspicious)
}

func buildLoginAlertReason(isNew, isSusp bool) string {
	switch {
	case isNew && isSusp:
		return "new_device_after_failures"
	case isSusp:
		return "after_failures"
	case isNew:
		return "new_device"
	default:
		return ""
	}
}

func (d *SQLDirectory) insertLoginEvent(ev LoginEvent) (int64, error) {
	var uidArg any
	if ev.UserID > 0 {
		uidArg = ev.UserID
	}
	res, err := d.db.Exec(
		`INSERT INTO login_history (
			user_id, email, protocol, auth_method, outcome, client_ip, ip_prefix,
			location_label, country_code, user_agent, device_label, device_fp,
			is_new_device, is_suspicious, alert_reason, alert_dismissed, alert_notified_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
		uidArg, ev.Email, ev.Protocol, ev.AuthMethod, ev.Outcome, ev.ClientIP, ev.IPPrefix,
		ev.LocationLabel, ev.CountryCode, ev.UserAgent, ev.DeviceLabel, ev.DeviceFP,
		boolToInt(ev.IsNewDevice), boolToInt(ev.IsSuspicious), ev.AlertReason, ev.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const loginHistorySelectCols = `id, COALESCE(user_id, 0), email, protocol, auth_method, outcome,
	client_ip, ip_prefix, location_label, country_code, user_agent, device_label, device_fp,
	is_new_device, is_suspicious, alert_reason, alert_dismissed, alert_notified_at, created_at`

func scanLoginEvents(rows *sql.Rows) (out []LoginEvent, err error) {
	defer closeRows(rows, &err)
	out = []LoginEvent{}
	for rows.Next() {
		var ev LoginEvent
		var isNew, isSusp, dismissed int
		if sErr := rows.Scan(
			&ev.ID, &ev.UserID, &ev.Email, &ev.Protocol, &ev.AuthMethod, &ev.Outcome,
			&ev.ClientIP, &ev.IPPrefix, &ev.LocationLabel, &ev.CountryCode, &ev.UserAgent, &ev.DeviceLabel, &ev.DeviceFP,
			&isNew, &isSusp, &ev.AlertReason, &dismissed, &ev.AlertNotifiedAt, &ev.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		ev.IsNewDevice = isNew != 0
		ev.IsSuspicious = isSusp != 0
		ev.AlertDismissed = dismissed != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListLoginHistory returns recent login_history rows matching f.
func (d *SQLDirectory) ListLoginHistory(f LoginHistoryFilter) ([]LoginEvent, error) {
	var conds []string
	var args []any
	if email := strings.ToLower(strings.TrimSpace(f.Email)); email != "" {
		conds = append(conds, `email = ?`)
		args = append(args, email)
	}
	if proto := strings.ToLower(strings.TrimSpace(f.Protocol)); proto != "" {
		conds = append(conds, `protocol = ?`)
		args = append(args, proto)
	}
	if out := strings.ToLower(strings.TrimSpace(f.Outcome)); out != "" {
		conds = append(conds, `outcome = ?`)
		args = append(args, out)
	}
	if f.AlertsOnly {
		conds = append(conds, `(is_new_device = 1 OR is_suspicious = 1) AND alert_dismissed = 0`)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	args = append(args, limit)
	rows, err := d.readQuery(
		`SELECT `+loginHistorySelectCols+` FROM login_history`+where+` ORDER BY created_at DESC, id DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	return scanLoginEvents(rows)
}

// ListUnnotifiedLoginAlerts returns new-device/suspicious rows awaiting email notification.
func (d *SQLDirectory) ListUnnotifiedLoginAlerts(limit int) ([]LoginEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT `+loginHistorySelectCols+` FROM login_history
		  WHERE alert_notified_at = 0 AND (is_new_device = 1 OR is_suspicious = 1)
		  ORDER BY id ASC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	return scanLoginEvents(rows)
}

// MarkLoginAlertNotified marks one login alert processed for email notification.
func (d *SQLDirectory) MarkLoginAlertNotified(id, whenUnix int64) error {
	_, err := d.db.Exec(`UPDATE login_history SET alert_notified_at = ? WHERE id = ?`, whenUnix, id)
	return err
}

// DismissLoginAlerts clears unresolved alert banners for email (one id when id > 0, all when id == 0).
func (d *SQLDirectory) DismissLoginAlerts(email string, id int64) (int64, error) {
	canon := strings.ToLower(strings.TrimSpace(email))
	var res sql.Result
	var err error
	if id > 0 {
		res, err = d.db.Exec(
			`UPDATE login_history SET alert_dismissed = 1 WHERE id = ? AND email = ? AND alert_dismissed = 0`,
			id, canon,
		)
	} else {
		res, err = d.db.Exec(
			`UPDATE login_history SET alert_dismissed = 1 WHERE email = ? AND (is_new_device = 1 OR is_suspicious = 1) AND alert_dismissed = 0`,
			canon,
		)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeOldLoginHistory deletes login_history rows older than cutoffUnix.
func (d *SQLDirectory) PurgeOldLoginHistory(cutoffUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM login_history WHERE created_at < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func bareIP(raw string) string {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

func loginDeviceLabel(proto, ua string) string {
	l := strings.ToLower(ua)
	if l != "" {
		browser := loginBrowser(l)
		osName := loginOS(l)
		if osName != "" {
			return browser + " on " + osName
		}
		return browser
	}
	return strings.ToUpper(proto) + " client"
}

func loginBrowser(l string) string {
	switch {
	case strings.Contains(l, "edg/"):
		return "Edge"
	case strings.Contains(l, "chrome/") && !strings.Contains(l, "chromium"):
		return "Chrome"
	case strings.Contains(l, "firefox/"):
		return "Firefox"
	case strings.Contains(l, "safari/") && !strings.Contains(l, "chrome"):
		return "Safari"
	case strings.Contains(l, "thunderbird"):
		return "Thunderbird"
	case strings.Contains(l, "outlook"):
		return "Outlook"
	case strings.Contains(l, "iphone"), strings.Contains(l, "applemail"):
		return "Apple Mail"
	default:
		return loginScriptClient(l)
	}
}

func loginScriptClient(l string) string {
	switch {
	case strings.Contains(l, "curl/"):
		return "curl"
	case strings.Contains(l, "wget/"):
		return "wget"
	case strings.Contains(l, "python/") || strings.Contains(l, "python-"):
		return "Python"
	case strings.Contains(l, "go-http-client"):
		return "Go HTTP Client"
	default:
		return "Client"
	}
}

func loginOS(l string) string {
	switch {
	case strings.Contains(l, "iphone"), strings.Contains(l, "ipad"):
		return "iOS"
	case strings.Contains(l, "android"):
		return "Android"
	case strings.Contains(l, "mac os"), strings.Contains(l, "macintosh"):
		return "macOS"
	case strings.Contains(l, "windows"):
		return "Windows"
	case strings.Contains(l, "linux"):
		return "Linux"
	default:
		return ""
	}
}
