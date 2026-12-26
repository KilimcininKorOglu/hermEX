package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	SieveRuleModeInherit    = ""
	SieveRuleModeSieveFirst = "sieve_first"
	SieveRuleModeSieveOnly  = "sieve_only"
	SieveRuleModeRulesFirst = "rules_first"

	DefaultSieveRuleMode          = SieveRuleModeSieveFirst
	DefaultSieveMaxScriptBytes    = int64(64 << 10)
	DefaultSieveMaxScripts        = 20
	DefaultSieveMaxActions        = 32
	DefaultSieveMaxRedirects      = 4
	DefaultSieveMinVacationSec    = 60
	DefaultSieveMaxVacationSec    = 7776000 // 90 days (RFC 6131)
	MinAllowedMaxVacationSec      = 86400   // RFC 6131 §2 site max must be >= 1 day
	DefaultENotifyMaxPerMessage   = 5
	MaxAllowedENotifyPerMessage   = 32
	DefaultENotifyWebhookEnabled  = false
	DefaultENotifyWebhookInternal = false

	DefaultJMAPMaxRequestBytes      = int64(10 << 20)
	DefaultJMAPMaxUploadBytes       = int64(50 << 20)
	DefaultJMAPMaxConcurrentReq     = 4
	DefaultJMAPMaxCallsInRequest    = 16
	DefaultJMAPMaxObjectsInGet      = 500
	DefaultJMAPMaxObjectsInSet      = 500
	DefaultJMAPPushRetentionMillis  = int64(24 * 60 * 60 * 1000)
	DefaultJMAPPushEnabled          = true
	DefaultJMAPWebSocketEnabled     = true
	DefaultJMAPMaxSizeBlobSet       = int64(50 << 20)
	DefaultJMAPMaxPushSubscriptions = 16
)

// SieveSettings holds operator-configurable ManageSieve/Sieve quotas and the
// system-wide evaluation order against Exchange inbox rules.
type SieveSettings struct {
	RuleMode                    string
	MaxScriptBytes              int64
	MaxScripts                  int
	MaxActions                  int
	MaxRedirects                int
	MinVacationSeconds          int
	MaxVacationSeconds          int
	DefaultIMAPSieveScript      string
	ENotifyMaxPerMessage        int
	ENotifyWebhookEnabled       bool
	ENotifyWebhookAllowInternal bool
}

// JMAPSettings holds operator-configurable JMAP protocol caps announced in the
// Session object and enforced on every HTTP request.
type JMAPSettings struct {
	MaxRequestBytes       int64
	MaxUploadBytes        int64
	MaxConcurrentRequests int
	MaxCallsInRequest     int
	MaxObjectsInGet       int
	MaxObjectsInSet       int
	PushEnabled           bool
	WebSocketEnabled      bool
	MaxSizeBlobSet        int64
	MaxPushSubscriptions  int
}

// JMAPPushSubscription stores one RFC 8620 §7.2 webhook subscription per account.
type JMAPPushSubscription struct {
	ID               string
	Username         string
	DeviceClientID   string
	URL              string
	KeysP256dh       string
	KeysAuth         string
	VerificationCode string
	Verified         bool
	ExpiresAt        int64
	Types            []string
	CreatedAt        int64
}

// ValidSieveRuleMode reports whether mode is one of the concrete rule modes.
func ValidSieveRuleMode(mode string) bool {
	switch strings.TrimSpace(mode) {
	case SieveRuleModeSieveFirst, SieveRuleModeSieveOnly, SieveRuleModeRulesFirst:
		return true
	default:
		return false
	}
}

// ValidDomainSieveRuleMode reports whether a domain-level override is valid
// (empty means inherit the system default).
func ValidDomainSieveRuleMode(mode string) bool {
	if strings.TrimSpace(mode) == "" {
		return true
	}
	return ValidSieveRuleMode(mode)
}

// GetSieveSettings reads the stored global Sieve settings row (id = 1).
func (d *SQLDirectory) GetSieveSettings() (SieveSettings, bool, error) {
	var s SieveSettings
	var whEnabled, whInternal int
	err := d.db.QueryRow(
		`SELECT rule_mode, max_script_bytes, max_scripts, max_actions, max_redirects,
		        min_vacation_seconds, max_vacation_seconds, default_imapsieve_script,
		        enotify_max_per_message, enotify_webhook_enabled, enotify_webhook_allow_internal
		   FROM sieve_settings WHERE id = 1`,
	).Scan(&s.RuleMode, &s.MaxScriptBytes, &s.MaxScripts, &s.MaxActions, &s.MaxRedirects,
		&s.MinVacationSeconds, &s.MaxVacationSeconds, &s.DefaultIMAPSieveScript,
		&s.ENotifyMaxPerMessage, &whEnabled, &whInternal)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveSettings{}, false, nil
	}
	if err != nil {
		return SieveSettings{}, false, err
	}
	s.ENotifyWebhookEnabled = whEnabled != 0
	s.ENotifyWebhookAllowInternal = whInternal != 0
	return s, true, nil
}

func validateSieveSettingsRow(s SieveSettings) (string, int, error) {
	mode := strings.TrimSpace(s.RuleMode)
	if mode == "" {
		mode = DefaultSieveRuleMode
	}
	if !ValidSieveRuleMode(mode) {
		return "", 0, fmt.Errorf("directory: invalid sieve rule mode %q", s.RuleMode)
	}
	if err := checkNonNegativeInts(
		s.MaxScriptBytes, int64(s.MaxScripts), int64(s.MaxActions), int64(s.MaxRedirects),
		int64(s.MinVacationSeconds), int64(s.MaxVacationSeconds),
	); err != nil {
		return "", 0, err
	}
	if err := validateSieveVacationAndENotify(s); err != nil {
		return "", 0, err
	}
	maxNotify := s.ENotifyMaxPerMessage
	if maxNotify == 0 {
		maxNotify = DefaultENotifyMaxPerMessage
	}
	return mode, maxNotify, nil
}

func validateSieveVacationAndENotify(s SieveSettings) error {
	if s.MaxVacationSeconds > 0 && s.MaxVacationSeconds < MinAllowedMaxVacationSec {
		return fmt.Errorf("directory: max_vacation_seconds must be at least %d seconds", MinAllowedMaxVacationSec)
	}
	if s.MaxVacationSeconds > 0 && s.MinVacationSeconds > s.MaxVacationSeconds {
		return errors.New("directory: min_vacation_seconds cannot exceed max_vacation_seconds")
	}
	if s.ENotifyMaxPerMessage < 0 || s.ENotifyMaxPerMessage > MaxAllowedENotifyPerMessage {
		return fmt.Errorf("directory: enotify_max_per_message must be between 1 and %d", MaxAllowedENotifyPerMessage)
	}
	return nil
}

// SetSieveSettings validates and persists the global Sieve settings row.
func (d *SQLDirectory) SetSieveSettings(s SieveSettings) error {
	mode, maxNotify, err := validateSieveSettingsRow(s)
	if err != nil {
		return err
	}
	defIMAP := strings.TrimSpace(s.DefaultIMAPSieveScript)
	_, err = d.db.Exec(
		`INSERT INTO sieve_settings
		   (id, rule_mode, max_script_bytes, max_scripts, max_actions, max_redirects,
		    min_vacation_seconds, max_vacation_seconds, default_imapsieve_script,
		    enotify_max_per_message, enotify_webhook_enabled, enotify_webhook_allow_internal, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   rule_mode = VALUES(rule_mode),
		   max_script_bytes = VALUES(max_script_bytes),
		   max_scripts = VALUES(max_scripts),
		   max_actions = VALUES(max_actions),
		   max_redirects = VALUES(max_redirects),
		   min_vacation_seconds = VALUES(min_vacation_seconds),
		   max_vacation_seconds = VALUES(max_vacation_seconds),
		   default_imapsieve_script = VALUES(default_imapsieve_script),
		   enotify_max_per_message = VALUES(enotify_max_per_message),
		   enotify_webhook_enabled = VALUES(enotify_webhook_enabled),
		   enotify_webhook_allow_internal = VALUES(enotify_webhook_allow_internal),
		   updated_at = VALUES(updated_at)`,
		mode, s.MaxScriptBytes, s.MaxScripts, s.MaxActions, s.MaxRedirects,
		s.MinVacationSeconds, s.MaxVacationSeconds, defIMAP,
		maxNotify, boolToInt(s.ENotifyWebhookEnabled), boolToInt(s.ENotifyWebhookAllowInternal),
		time.Now().UnixMilli(),
	)
	return err
}

// EffectiveSieveRuleMode resolves the effective rule ordering mode for domain by
// checking the domain's override first and falling back to the system setting.
func (d *SQLDirectory) EffectiveSieveRuleMode(domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain != "" {
		var domMode string
		err := d.db.QueryRow(`SELECT sieve_rule_mode FROM domains WHERE domainname = ?`, domain).Scan(&domMode)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return DefaultSieveRuleMode, err
		}
		if ValidSieveRuleMode(domMode) {
			return domMode, nil
		}
	}
	s, found, err := d.GetSieveSettings()
	if err != nil {
		return DefaultSieveRuleMode, err
	}
	if found && ValidSieveRuleMode(s.RuleMode) {
		return s.RuleMode, nil
	}
	return DefaultSieveRuleMode, nil
}

// GetJMAPSettings reads the stored global JMAP limits row (id = 1).
func (d *SQLDirectory) GetJMAPSettings() (JMAPSettings, bool, error) {
	var s JMAPSettings
	var pushInt, wsInt int
	err := d.db.QueryRow(
		`SELECT max_request_bytes, max_upload_bytes, max_concurrent_requests,
		        max_calls_in_request, max_objects_in_get, max_objects_in_set,
		        push_enabled, websocket_enabled, max_size_blob_set, max_push_subscriptions
		   FROM jmap_settings WHERE id = 1`,
	).Scan(
		&s.MaxRequestBytes, &s.MaxUploadBytes, &s.MaxConcurrentRequests,
		&s.MaxCallsInRequest, &s.MaxObjectsInGet, &s.MaxObjectsInSet,
		&pushInt, &wsInt, &s.MaxSizeBlobSet, &s.MaxPushSubscriptions,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPSettings{}, false, nil
	}
	if err != nil {
		return JMAPSettings{}, false, err
	}
	s.PushEnabled = pushInt != 0
	s.WebSocketEnabled = wsInt != 0
	return s, true, nil
}

// SetJMAPSettings validates and persists the global JMAP limits row.
func (d *SQLDirectory) SetJMAPSettings(s JMAPSettings) error {
	if err := checkNonNegativeInts(
		s.MaxRequestBytes, s.MaxUploadBytes,
		int64(s.MaxConcurrentRequests), int64(s.MaxCallsInRequest),
		int64(s.MaxObjectsInGet), int64(s.MaxObjectsInSet),
		s.MaxSizeBlobSet, int64(s.MaxPushSubscriptions),
	); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO jmap_settings
		   (id, max_request_bytes, max_upload_bytes, max_concurrent_requests,
		    max_calls_in_request, max_objects_in_get, max_objects_in_set,
		    push_enabled, websocket_enabled, max_size_blob_set, max_push_subscriptions, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   max_request_bytes = VALUES(max_request_bytes),
		   max_upload_bytes = VALUES(max_upload_bytes),
		   max_concurrent_requests = VALUES(max_concurrent_requests),
		   max_calls_in_request = VALUES(max_calls_in_request),
		   max_objects_in_get = VALUES(max_objects_in_get),
		   max_objects_in_set = VALUES(max_objects_in_set),
		   push_enabled = VALUES(push_enabled),
		   websocket_enabled = VALUES(websocket_enabled),
		   max_size_blob_set = VALUES(max_size_blob_set),
		   max_push_subscriptions = VALUES(max_push_subscriptions),
		   updated_at = VALUES(updated_at)`,
		s.MaxRequestBytes, s.MaxUploadBytes, s.MaxConcurrentRequests,
		s.MaxCallsInRequest, s.MaxObjectsInGet, s.MaxObjectsInSet,
		boolToInt(s.PushEnabled), boolToInt(s.WebSocketEnabled),
		s.MaxSizeBlobSet, s.MaxPushSubscriptions, time.Now().UnixMilli(),
	)
	return err
}

func checkNonNegativeInts(vals ...int64) error {
	for _, v := range vals {
		if v < 0 {
			return errors.New("directory: limit value cannot be negative")
		}
	}
	return nil
}

// CreateJMAPPushSubscription inserts one account's push webhook subscription.
func (d *SQLDirectory) CreateJMAPPushSubscription(sub JMAPPushSubscription) error {
	if strings.TrimSpace(sub.ID) == "" || strings.TrimSpace(sub.Username) == "" || strings.TrimSpace(sub.URL) == "" {
		return errors.New("directory: push subscription requires id, username, and url")
	}
	typesRaw, err := json.Marshal(sub.Types)
	if err != nil {
		return err
	}
	if sub.CreatedAt == 0 {
		sub.CreatedAt = time.Now().Unix()
	}
	_, err = d.db.Exec(
		`INSERT INTO jmap_push_subscriptions
		   (id, username, device_client_id, url, keys_p256dh, keys_auth, verification_code, verified, expires_at, types_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.ID, strings.ToLower(strings.TrimSpace(sub.Username)), sub.DeviceClientID,
		sub.URL, sub.KeysP256dh, sub.KeysAuth, sub.VerificationCode,
		boolToInt(sub.Verified), sub.ExpiresAt, string(typesRaw), sub.CreatedAt,
	)
	return err
}

// GetJMAPPushSubscription returns a subscription scoped strictly to username.
func (d *SQLDirectory) GetJMAPPushSubscription(username, id string) (JMAPPushSubscription, bool, error) {
	var sub JMAPPushSubscription
	var verified int
	var typesRaw string
	err := d.db.QueryRow(
		`SELECT id, username, device_client_id, url, keys_p256dh, keys_auth,
		        verification_code, verified, expires_at, types_json, created_at
		   FROM jmap_push_subscriptions WHERE username = ? AND id = ?`,
		strings.ToLower(strings.TrimSpace(username)), id,
	).Scan(
		&sub.ID, &sub.Username, &sub.DeviceClientID, &sub.URL, &sub.KeysP256dh,
		&sub.KeysAuth, &sub.VerificationCode, &verified, &sub.ExpiresAt, &typesRaw, &sub.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPPushSubscription{}, false, nil
	}
	if err != nil {
		return JMAPPushSubscription{}, false, err
	}
	sub.Verified = verified != 0
	if err := decodeTypesJSON(typesRaw, &sub.Types); err != nil {
		return JMAPPushSubscription{}, false, err
	}
	return sub, true, nil
}

// ListJMAPPushSubscriptions returns every push subscription owned by username.
func (d *SQLDirectory) ListJMAPPushSubscriptions(username string) (out []JMAPPushSubscription, err error) {
	rows, err := d.db.Query(
		`SELECT id, username, device_client_id, url, keys_p256dh, keys_auth,
		        verification_code, verified, expires_at, types_json, created_at
		   FROM jmap_push_subscriptions WHERE username = ? ORDER BY created_at, id`,
		strings.ToLower(strings.TrimSpace(username)),
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		sub, scanErr := scanPushSubscription(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func scanPushSubscription(rows *sql.Rows) (JMAPPushSubscription, error) {
	var sub JMAPPushSubscription
	var verified int
	var typesRaw string
	if err := rows.Scan(
		&sub.ID, &sub.Username, &sub.DeviceClientID, &sub.URL, &sub.KeysP256dh,
		&sub.KeysAuth, &sub.VerificationCode, &verified, &sub.ExpiresAt, &typesRaw, &sub.CreatedAt,
	); err != nil {
		return JMAPPushSubscription{}, err
	}
	sub.Verified = verified != 0
	if err := decodeTypesJSON(typesRaw, &sub.Types); err != nil {
		return JMAPPushSubscription{}, err
	}
	return sub, nil
}

func decodeTypesJSON(raw string, out *[]string) error {
	if raw == "" || raw == "null" {
		*out = nil
		return nil
	}
	return json.Unmarshal([]byte(raw), out)
}

// VerifyJMAPPushSubscription marks a subscription verified when the code matches.
func (d *SQLDirectory) VerifyJMAPPushSubscription(username, id, code string) (bool, error) {
	if code == "" {
		return false, nil
	}
	res, err := d.db.Exec(
		`UPDATE jmap_push_subscriptions SET verified = 1
		  WHERE username = ? AND id = ? AND verification_code = ?`,
		strings.ToLower(strings.TrimSpace(username)), id, code,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateJMAPPushSubscription updates expires_at and types scoped to username.
func (d *SQLDirectory) UpdateJMAPPushSubscription(username, id string, expiresAt int64, types []string) (bool, error) {
	typesRaw, err := json.Marshal(types)
	if err != nil {
		return false, err
	}
	normUser := strings.ToLower(strings.TrimSpace(username))
	res, err := d.db.Exec(
		`UPDATE jmap_push_subscriptions SET expires_at = ?, types_json = ?
		  WHERE username = ? AND id = ?`,
		expiresAt, string(typesRaw), normUser, id,
	)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return n > 0, err
	}
	var one int
	err = d.db.QueryRow(`SELECT 1 FROM jmap_push_subscriptions WHERE username = ? AND id = ?`, normUser, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// DeleteJMAPPushSubscription removes a subscription owned by username.
func (d *SQLDirectory) DeleteJMAPPushSubscription(username, id string) (bool, error) {
	res, err := d.db.Exec(
		`DELETE FROM jmap_push_subscriptions WHERE username = ? AND id = ?`,
		strings.ToLower(strings.TrimSpace(username)), id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListActiveJMAPPushSubscriptions returns all verified, unexpired subscriptions.
func (d *SQLDirectory) ListActiveJMAPPushSubscriptions(nowUnix int64) (out []JMAPPushSubscription, err error) {
	rows, err := d.db.Query(
		`SELECT id, username, device_client_id, url, keys_p256dh, keys_auth,
		        verification_code, verified, expires_at, types_json, created_at
		   FROM jmap_push_subscriptions
		  WHERE verified = 1 AND (expires_at = 0 OR expires_at > ?)
		  ORDER BY created_at, id`,
		nowUnix,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return collectPushSubscriptions(rows)
}

// ListActiveJMAPPushSubscriptionsByHomeserver returns verified, unexpired
// subscriptions whose owning user resides on nodeID (or all if nodeID == 0).
func (d *SQLDirectory) ListActiveJMAPPushSubscriptionsByHomeserver(nodeID int, nowUnix int64) (out []JMAPPushSubscription, err error) {
	rows, err := d.db.Query(
		`SELECT s.id, s.username, s.device_client_id, s.url, s.keys_p256dh, s.keys_auth,
		        s.verification_code, s.verified, s.expires_at, s.types_json, s.created_at
		   FROM jmap_push_subscriptions s
		   JOIN users u ON u.username = s.username
		  WHERE s.verified = 1 AND (s.expires_at = 0 OR s.expires_at > ?)
		    AND (u.homeserver = ? OR ? = 0)
		  ORDER BY s.created_at, s.id`,
		nowUnix, nodeID, nodeID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return collectPushSubscriptions(rows)
}

func collectPushSubscriptions(rows *sql.Rows) ([]JMAPPushSubscription, error) {
	var out []JMAPPushSubscription
	for rows.Next() {
		sub, scanErr := scanPushSubscription(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// DeleteExpiredJMAPPushSubscriptions removes expired JMAP push subscriptions.
func (d *SQLDirectory) DeleteExpiredJMAPPushSubscriptions(nowUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM jmap_push_subscriptions WHERE expires_at > 0 AND expires_at <= ?`, nowUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
