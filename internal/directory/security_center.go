package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Security center defaults and validation bounds.
const (
	DefSecFailThreshold = 3
	MinSecFailThreshold = 1
	MaxSecFailThreshold = 50
	DefSecWindowMin     = 15
	MinSecWindowMin     = 1
	MaxSecWindowMin     = 1440
	DefSecRetentionDays = 90
	MinSecRetentionDays = 1
	MaxSecRetentionDays = 3650
	DefSecDedupSec      = 60
	MinSecDedupSec      = 0
	MaxSecDedupSec      = 3600
)

// ErrInvalidSecurityCenterSettings reports out-of-range security center policy values.
var ErrInvalidSecurityCenterSettings = errors.New("directory: invalid security center settings")

// SecurityCenterSettings stores global policy for login history, GeoIP lookup,
// new-device/suspicious detection, and alert emails.
type SecurityCenterSettings struct {
	Enabled                 bool   `json:"enabled"`
	GeoIPMMDBPath           string `json:"geoip_mmdb_path"`
	AlertEmailEnabled       bool   `json:"alert_email_enabled"`
	SuspiciousFailThreshold int    `json:"suspicious_fail_threshold"`
	SuspiciousWindowMin     int    `json:"suspicious_window_min"`
	RetentionDays           int    `json:"retention_days"`
	DedupWindowSec          int    `json:"dedup_window_sec"`
	UpdatedAt               int64  `json:"updated_at"`
}

// RevokeAllSummary reports counts revoked by RevokeAllUserAccess.
type RevokeAllSummary struct {
	WebmailSessions int64 `json:"webmail_sessions"`
	AdminSessions   int64 `json:"admin_sessions"`
	OAuthGrants     int64 `json:"oauth_grants"`
	AppPasswords    int64 `json:"app_passwords"`
	UserMCPTokens   int64 `json:"user_mcp_tokens"`
}

// SecurityAccessCounts summarizes active credentials and sessions for one user.
type SecurityAccessCounts struct {
	WebmailSessions int64 `json:"webmail_sessions"`
	AdminSessions   int64 `json:"admin_sessions"`
	OAuthGrants     int64 `json:"oauth_grants"`
	AppPasswords    int64 `json:"app_passwords"`
	UserMCPTokens   int64 `json:"user_mcp_tokens"`
}

// DefaultSecurityCenterSettings returns the default security center policy.
func DefaultSecurityCenterSettings() SecurityCenterSettings {
	return SecurityCenterSettings{
		Enabled:                 true,
		GeoIPMMDBPath:           "",
		AlertEmailEnabled:       true,
		SuspiciousFailThreshold: DefSecFailThreshold,
		SuspiciousWindowMin:     DefSecWindowMin,
		RetentionDays:           DefSecRetentionDays,
		DedupWindowSec:          DefSecDedupSec,
	}
}

// NormalizeAndValidateSecurityCenterSettings fills zero defaults and enforces bounds.
func NormalizeAndValidateSecurityCenterSettings(s SecurityCenterSettings) (SecurityCenterSettings, error) {
	s.GeoIPMMDBPath = strings.TrimSpace(s.GeoIPMMDBPath)
	if len(s.GeoIPMMDBPath) > 512 || strings.ContainsRune(s.GeoIPMMDBPath, 0) {
		return SecurityCenterSettings{}, ErrInvalidSecurityCenterSettings
	}
	s = applySecCenterDefaults(s)
	if err := validateSecCenterBounds(s); err != nil {
		return SecurityCenterSettings{}, err
	}
	return s, nil
}

func applySecCenterDefaults(s SecurityCenterSettings) SecurityCenterSettings {
	if s.SuspiciousFailThreshold == 0 {
		s.SuspiciousFailThreshold = DefSecFailThreshold
	}
	if s.SuspiciousWindowMin == 0 {
		s.SuspiciousWindowMin = DefSecWindowMin
	}
	if s.RetentionDays == 0 {
		s.RetentionDays = DefSecRetentionDays
	}
	return s
}

func validateSecCenterBounds(s SecurityCenterSettings) error {
	if s.SuspiciousFailThreshold < MinSecFailThreshold || s.SuspiciousFailThreshold > MaxSecFailThreshold {
		return ErrInvalidSecurityCenterSettings
	}
	if s.SuspiciousWindowMin < MinSecWindowMin || s.SuspiciousWindowMin > MaxSecWindowMin {
		return ErrInvalidSecurityCenterSettings
	}
	if s.RetentionDays < MinSecRetentionDays || s.RetentionDays > MaxSecRetentionDays {
		return ErrInvalidSecurityCenterSettings
	}
	if s.DedupWindowSec < MinSecDedupSec || s.DedupWindowSec > MaxSecDedupSec {
		return ErrInvalidSecurityCenterSettings
	}
	return nil
}

// GetSecurityCenterSettings reads the global security center singleton.
func (d *SQLDirectory) GetSecurityCenterSettings() (SecurityCenterSettings, bool, error) {
	var s SecurityCenterSettings
	var enabled, alertEmail int
	err := d.db.QueryRow(
		`SELECT enabled, geoip_mmdb_path, alert_email_enabled,
		        suspicious_fail_threshold, suspicious_window_min, retention_days, dedup_window_sec, updated_at
		   FROM security_center_settings WHERE id = 1`,
	).Scan(&enabled, &s.GeoIPMMDBPath, &alertEmail,
		&s.SuspiciousFailThreshold, &s.SuspiciousWindowMin, &s.RetentionDays, &s.DedupWindowSec, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSecurityCenterSettings(), false, nil
	}
	if err != nil {
		return SecurityCenterSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.AlertEmailEnabled = alertEmail != 0
	return s, true, nil
}

// SetSecurityCenterSettings validates and stores the global security center singleton.
func (d *SQLDirectory) SetSecurityCenterSettings(s SecurityCenterSettings) error {
	norm, err := NormalizeAndValidateSecurityCenterSettings(s)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO security_center_settings (
			id, enabled, geoip_mmdb_path, alert_email_enabled,
			suspicious_fail_threshold, suspicious_window_min, retention_days, dedup_window_sec, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			geoip_mmdb_path = VALUES(geoip_mmdb_path),
			alert_email_enabled = VALUES(alert_email_enabled),
			suspicious_fail_threshold = VALUES(suspicious_fail_threshold),
			suspicious_window_min = VALUES(suspicious_window_min),
			retention_days = VALUES(retention_days),
			dedup_window_sec = VALUES(dedup_window_sec),
			updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled), norm.GeoIPMMDBPath, boolToInt(norm.AlertEmailEnabled),
		norm.SuspiciousFailThreshold, norm.SuspiciousWindowMin, norm.RetentionDays, norm.DedupWindowSec, time.Now().Unix(),
	)
	return err
}

// GetUserSecurityEmailAlerts returns whether email alerts are enabled for email (default true).
func (d *SQLDirectory) GetUserSecurityEmailAlerts(email string) (bool, error) {
	uid, found, err := d.userIDFor(email)
	if err != nil || !found {
		return true, err
	}
	var enabled int
	qErr := d.db.QueryRow(`SELECT email_alerts FROM user_security_prefs WHERE user_id = ?`, uid).Scan(&enabled)
	if errors.Is(qErr, sql.ErrNoRows) {
		return true, nil
	}
	if qErr != nil {
		return true, qErr
	}
	return enabled != 0, nil
}

// SetUserSecurityEmailAlerts updates the user's new-device/suspicious email alert toggle.
func (d *SQLDirectory) SetUserSecurityEmailAlerts(email string, enabled bool) error {
	uid, found, err := d.userIDFor(email)
	if err != nil {
		return err
	}
	if !found {
		return sql.ErrNoRows
	}
	_, err = d.db.Exec(
		`INSERT INTO user_security_prefs (user_id, email_alerts, updated_at) VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE email_alerts = VALUES(email_alerts), updated_at = VALUES(updated_at)`,
		uid, boolToInt(enabled), time.Now().Unix(),
	)
	return err
}

// RevokeAllOAuthGrantsForUser marks all active OAuth2 grants for email revoked.
func (d *SQLDirectory) RevokeAllOAuthGrantsForUser(email string) (int64, error) {
	uid, found, err := d.userIDFor(email)
	if err != nil || !found {
		return 0, err
	}
	res, err := d.db.Exec(`UPDATE oauth_grants SET revoked = 1 WHERE user_id = ? AND revoked = 0`, uid)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteAllAppPasswordsForUser deletes all client app passwords for email.
func (d *SQLDirectory) DeleteAllAppPasswordsForUser(email string) (int64, error) {
	uid, found, err := d.userIDFor(email)
	if err != nil || !found {
		return 0, err
	}
	res, err := d.db.Exec(`DELETE FROM app_passwords WHERE user_id = ?`, uid)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteAllUserMCPTokensForUser deletes all personal MCP Bearer tokens for email.
func (d *SQLDirectory) DeleteAllUserMCPTokensForUser(email string) (int64, error) {
	uid, found, err := d.userIDFor(email)
	if err != nil || !found {
		return 0, err
	}
	res, err := d.db.Exec(`DELETE FROM user_mcp_tokens WHERE user_id = ?`, uid)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeAllUserAccess revokes webmail sessions (optionally keeping keepWebmailJTI),
// admin sessions, OAuth2 grants, app passwords, and personal MCP tokens for email.
func (d *SQLDirectory) RevokeAllUserAccess(email, keepWebmailJTI string) (RevokeAllSummary, error) {
	var out RevokeAllSummary
	canon := strings.ToLower(strings.TrimSpace(email))
	var err error
	if keepWebmailJTI != "" {
		out.WebmailSessions, err = d.DeleteOtherWebmailSessions(canon, keepWebmailJTI)
	} else {
		out.WebmailSessions, err = d.DeleteWebmailSessionsFor(canon)
	}
	if err != nil {
		return out, err
	}
	out.AdminSessions, err = d.CountedDeleteAdminSessionsFor(canon)
	if err != nil {
		return out, err
	}
	out.OAuthGrants, err = d.RevokeAllOAuthGrantsForUser(canon)
	if err != nil {
		return out, err
	}
	out.AppPasswords, err = d.DeleteAllAppPasswordsForUser(canon)
	if err != nil {
		return out, err
	}
	out.UserMCPTokens, err = d.DeleteAllUserMCPTokensForUser(canon)
	return out, err
}

// GetUserSecurityCounts returns active session and token counts for email.
func (d *SQLDirectory) GetUserSecurityCounts(email string, nowUnix int64) (SecurityAccessCounts, error) {
	var c SecurityAccessCounts
	canon := strings.ToLower(strings.TrimSpace(email))
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM webmail_sessions WHERE email = ? AND expires_at > ?`, canon, nowUnix).Scan(&c.WebmailSessions); err != nil {
		return c, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE login = ? AND expires_at > ?`, canon, nowUnix).Scan(&c.AdminSessions); err != nil {
		return c, err
	}
	uid, found, err := d.userIDFor(canon)
	if err != nil || !found {
		return c, err
	}
	return d.fillUserTokenCounts(uid, nowUnix, c)
}

func (d *SQLDirectory) fillUserTokenCounts(uid, nowUnix int64, c SecurityAccessCounts) (SecurityAccessCounts, error) {
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM oauth_grants WHERE user_id = ? AND revoked = 0 AND (expires_at = 0 OR expires_at > ?)`, uid, nowUnix).Scan(&c.OAuthGrants); err != nil {
		return c, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM app_passwords WHERE user_id = ?`, uid).Scan(&c.AppPasswords); err != nil {
		return c, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM user_mcp_tokens WHERE user_id = ? AND (expires_at = 0 OR expires_at > ?)`, uid, nowUnix).Scan(&c.UserMCPTokens); err != nil {
		return c, err
	}
	return c, nil
}
