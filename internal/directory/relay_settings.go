package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Default relay lane weights, per-lane retry backoffs, and SMTP extension caps.
const (
	DefaultRelayBackoffSeconds      = 300
	DefaultRelayMaxAttempts         = 10
	DefaultLaneHighWeight           = 60
	DefaultLaneNormalWeight         = 30
	DefaultLaneBulkWeight           = 10
	DefaultHighBackoffSeconds       = 60
	DefaultBulkBackoffSeconds       = 900
	DefaultFutureReleaseMaxSeconds  = 604800
	DefaultFutureReleaseUserQuota   = 50
	DefaultFutureReleaseSystemQuota = 1000
	DefaultDeliverByMinSeconds      = 60
	DefaultSMTPMailMax              = 100
	DefaultSMTPRcptMax              = 1000
	DefaultSMTPRcptDomainMax        = 100
	MaxFutureReleaseIntervalSeconds = 999999999
	MaxSMTPLimitsValue              = 999999
	DefaultSafetyNetRetentionHours  = 48
	DefaultSafetyNetMaxMessageMB    = 25
	DefaultSafetyNetMaxStorageMB    = 2048
	MaxSafetyNetRetentionHours      = 168
	MaxSafetyNetMessageMB           = 100
	MinSafetyNetStorageMB           = 64
	MaxSafetyNetStorageMB           = 1048576
	MaxGreetPauseMS                 = 15000
	MaxNoSolicitingKeywordsLen      = 1000
	MaxSMTPPolicyCIDRs              = 256
)

// RelaySettings is the operator-editable outbound delivery retry, RFC 6710
// priority-lane, RFC 4865 FUTURERELEASE, RFC 2852 DELIVERBY, RFC 9422 LIMITS,
// and post-delivery Safety Net retention policy. It is stored as a single row;
// the MTA polls it and applies changes without a restart.
type RelaySettings struct {
	BackoffSeconds           int      `json:"backoff_seconds"`
	MaxAttempts              int      `json:"max_attempts"`
	DSNDelaySeconds          int      `json:"dsn_delay_seconds"`
	LaneHighWeight           int      `json:"lane_high_weight"`
	LaneNormalWeight         int      `json:"lane_normal_weight"`
	LaneBulkWeight           int      `json:"lane_bulk_weight"`
	HighBackoffSeconds       int      `json:"high_backoff_seconds"`
	BulkBackoffSeconds       int      `json:"bulk_backoff_seconds"`
	FutureReleaseEnabled     *bool    `json:"future_release_enabled,omitempty"`
	FutureReleaseMaxSeconds  int      `json:"future_release_max_seconds"`
	FutureReleaseUserQuota   int      `json:"future_release_user_quota"`
	FutureReleaseSystemQuota int      `json:"future_release_system_quota"`
	DeliverByEnabled         *bool    `json:"deliverby_enabled,omitempty"`
	DeliverByMinSeconds      int      `json:"deliverby_min_seconds"`
	SMTPMailMax              int      `json:"smtp_mail_max"`
	SMTPRcptMax              int      `json:"smtp_rcpt_max"`
	SMTPRcptDomainMax        int      `json:"smtp_rcpt_domain_max"`
	SafetyNetEnabled         *bool    `json:"safety_net_enabled,omitempty"`
	SafetyNetRetentionHours  int      `json:"safety_net_retention_hours"`
	SafetyNetMaxMessageMB    int      `json:"safety_net_max_message_mb"`
	SafetyNetMaxStorageMB    int      `json:"safety_net_max_storage_mb"`
	RRVSEnabled              *bool    `json:"rrvs_enabled,omitempty"`
	RRVSRejectUnknown        bool     `json:"rrvs_reject_unknown"`
	NoSolicitingEnabled      bool     `json:"no_soliciting_enabled"`
	NoSolicitingKeywords     []string `json:"no_soliciting_keywords"`
	XClientTrustedCIDRs      []string `json:"xclient_trusted_cidrs"`
	XClientAllowLogin        bool     `json:"xclient_allow_login"`
	GreetPauseMS             int      `json:"greet_pause_ms"`
	GreetPauseExemptCIDRs    []string `json:"greet_pause_exempt_cidrs"`
}

// IsFutureReleaseEnabled reports whether RFC 4865 FUTURERELEASE is enabled (default true).
func (s RelaySettings) IsFutureReleaseEnabled() bool {
	return s.FutureReleaseEnabled == nil || *s.FutureReleaseEnabled
}

// IsDeliverByEnabled reports whether RFC 2852 DELIVERBY is enabled (default true).
func (s RelaySettings) IsDeliverByEnabled() bool {
	return s.DeliverByEnabled == nil || *s.DeliverByEnabled
}

// IsSafetyNetEnabled reports whether post-delivery Safety Net capture is enabled (default true).
func (s RelaySettings) IsSafetyNetEnabled() bool {
	return s.SafetyNetEnabled == nil || *s.SafetyNetEnabled
}

// IsRRVSEnabled reports whether RFC 7293 RRVS is enabled (default true).
func (s RelaySettings) IsRRVSEnabled() bool {
	return s.RRVSEnabled == nil || *s.RRVSEnabled
}

func boolPtr(v bool) *bool { return &v }

// NormalizeRelaySettings fills unset lane weights, backoffs, and SMTP extension
// defaults while preserving explicit boolean disables.
func NormalizeRelaySettings(s RelaySettings) RelaySettings {
	normalizeRelayLaneFields(&s)
	normalizeRelayExtensionFields(&s)
	normalizeSafetyNetFields(&s)
	normalizeSMTPInboundFields(&s)
	return s
}

func normalizeSMTPInboundFields(s *RelaySettings) {
	if s.RRVSEnabled == nil {
		s.RRVSEnabled = boolPtr(true)
	}
	s.NoSolicitingKeywords = dedupTrimStrings(s.NoSolicitingKeywords)
	s.XClientTrustedCIDRs = dedupTrimStrings(s.XClientTrustedCIDRs)
	s.GreetPauseExemptCIDRs = dedupTrimStrings(s.GreetPauseExemptCIDRs)
}

func normalizeSafetyNetFields(s *RelaySettings) {
	if s.SafetyNetEnabled == nil {
		s.SafetyNetEnabled = boolPtr(true)
	}
	if s.SafetyNetRetentionHours == 0 {
		s.SafetyNetRetentionHours = DefaultSafetyNetRetentionHours
	}
	if s.SafetyNetMaxMessageMB == 0 {
		s.SafetyNetMaxMessageMB = DefaultSafetyNetMaxMessageMB
	}
	if s.SafetyNetMaxStorageMB == 0 {
		s.SafetyNetMaxStorageMB = DefaultSafetyNetMaxStorageMB
	}
}

func normalizeRelayLaneFields(s *RelaySettings) {
	if s.LaneHighWeight == 0 && s.LaneNormalWeight == 0 && s.LaneBulkWeight == 0 {
		s.LaneHighWeight = DefaultLaneHighWeight
		s.LaneNormalWeight = DefaultLaneNormalWeight
		s.LaneBulkWeight = DefaultLaneBulkWeight
	}
	if s.HighBackoffSeconds <= 0 {
		s.HighBackoffSeconds = DefaultHighBackoffSeconds
	}
	if s.BulkBackoffSeconds <= 0 {
		s.BulkBackoffSeconds = DefaultBulkBackoffSeconds
	}
}

func normalizeRelayExtensionFields(s *RelaySettings) {
	if s.FutureReleaseEnabled == nil {
		s.FutureReleaseEnabled = boolPtr(true)
	}
	if s.FutureReleaseMaxSeconds == 0 {
		s.FutureReleaseMaxSeconds = DefaultFutureReleaseMaxSeconds
	}
	if s.FutureReleaseUserQuota == 0 {
		s.FutureReleaseUserQuota = DefaultFutureReleaseUserQuota
	}
	if s.FutureReleaseSystemQuota == 0 {
		s.FutureReleaseSystemQuota = DefaultFutureReleaseSystemQuota
	}
	if s.DeliverByEnabled == nil {
		s.DeliverByEnabled = boolPtr(true)
	}
	if s.DeliverByMinSeconds == 0 {
		s.DeliverByMinSeconds = DefaultDeliverByMinSeconds
	}
	if s.SMTPMailMax == 0 {
		s.SMTPMailMax = DefaultSMTPMailMax
	}
	if s.SMTPRcptMax == 0 {
		s.SMTPRcptMax = DefaultSMTPRcptMax
	}
	if s.SMTPRcptDomainMax == 0 {
		s.SMTPRcptDomainMax = DefaultSMTPRcptDomainMax
	}
}

// ValidateRelaySettings checks bounds on retry counts, backoffs, lane weights,
// and SMTP extension limits.
func ValidateRelaySettings(s RelaySettings) error {
	if err := validateRelayRetryAndLanes(s); err != nil {
		return err
	}
	if err := validateFutureReleaseLimits(s); err != nil {
		return err
	}
	if err := validateDeliverByAndSMTPLimits(s); err != nil {
		return err
	}
	if err := validateSafetyNetSettings(s); err != nil {
		return err
	}
	return validateSMTPInboundSettings(s)
}

func validateSMTPInboundSettings(s RelaySettings) error {
	if s.GreetPauseMS < 0 || s.GreetPauseMS > MaxGreetPauseMS {
		return fmt.Errorf("directory: greet_pause_ms must be between 0 and %d", MaxGreetPauseMS)
	}
	if err := validateSolicitKeywords(s.NoSolicitingKeywords); err != nil {
		return err
	}
	if err := validatePolicyCIDRs("xclient_trusted_cidrs", s.XClientTrustedCIDRs); err != nil {
		return err
	}
	return validatePolicyCIDRs("greet_pause_exempt_cidrs", s.GreetPauseExemptCIDRs)
}

func validateSolicitKeywords(keywords []string) error {
	joined := strings.Join(keywords, ",")
	if len(joined) > MaxNoSolicitingKeywordsLen {
		return fmt.Errorf("directory: no_soliciting_keywords exceeds %d characters", MaxNoSolicitingKeywordsLen)
	}
	for _, kw := range keywords {
		if !IsValidSolicitKeyword(kw) {
			return fmt.Errorf("directory: invalid solicitation keyword %q", kw)
		}
	}
	return nil
}

// IsValidSolicitKeyword reports whether kw satisfies RFC 3865 §2.2 word ABNF:
// ALPHA *( "." / "-" / "_" / ":" / ALPHA / DIGIT ).
func IsValidSolicitKeyword(kw string) bool {
	if kw == "" || len(kw) > MaxNoSolicitingKeywordsLen {
		return false
	}
	if !isASCIIAlpha(kw[0]) {
		return false
	}
	for i := 1; i < len(kw); i++ {
		if !isSolicitWordChar(kw[i]) {
			return false
		}
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isSolicitWordChar(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':'
}

func validatePolicyCIDRs(field string, cidrs []string) error {
	if len(cidrs) > MaxSMTPPolicyCIDRs {
		return fmt.Errorf("directory: %s exceeds maximum of %d entries", field, MaxSMTPPolicyCIDRs)
	}
	for _, raw := range cidrs {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("directory: invalid %s CIDR %q", field, raw)
		}
	}
	return nil
}

func validateSafetyNetSettings(s RelaySettings) error {
	if s.SafetyNetRetentionHours < 1 || s.SafetyNetRetentionHours > MaxSafetyNetRetentionHours {
		return errors.New("directory: safety net retention hours must be between 1 and 168")
	}
	if s.SafetyNetMaxMessageMB < 1 || s.SafetyNetMaxMessageMB > MaxSafetyNetMessageMB {
		return errors.New("directory: safety net max message size MB must be between 1 and 100")
	}
	if s.SafetyNetMaxStorageMB < MinSafetyNetStorageMB || s.SafetyNetMaxStorageMB > MaxSafetyNetStorageMB {
		return errors.New("directory: safety net max storage MB must be between 64 and 1048576")
	}
	if s.SafetyNetMaxMessageMB > s.SafetyNetMaxStorageMB {
		return errors.New("directory: safety net max message MB cannot exceed max storage MB")
	}
	return nil
}

func validateRelayRetryAndLanes(s RelaySettings) error {
	if s.BackoffSeconds < 1 || s.MaxAttempts < 1 {
		return errors.New("directory: the relay backoff and attempt count must be at least 1")
	}
	if s.DSNDelaySeconds < 0 {
		return errors.New("directory: the DSN delay interval cannot be negative")
	}
	if s.LaneHighWeight < 0 || s.LaneNormalWeight < 0 || s.LaneBulkWeight < 0 {
		return errors.New("directory: relay lane weights cannot be negative")
	}
	if s.LaneHighWeight+s.LaneNormalWeight+s.LaneBulkWeight <= 0 {
		return errors.New("directory: at least one relay lane weight must be greater than zero")
	}
	if s.HighBackoffSeconds < 1 || s.BulkBackoffSeconds < 1 {
		return errors.New("directory: per-lane backoff seconds must be at least 1")
	}
	return nil
}

func validateFutureReleaseLimits(s RelaySettings) error {
	if s.FutureReleaseMaxSeconds < 1 || s.FutureReleaseMaxSeconds > MaxFutureReleaseIntervalSeconds {
		return errors.New("directory: future release max seconds must be between 1 and 999999999")
	}
	if s.FutureReleaseUserQuota < 1 || s.FutureReleaseSystemQuota < 1 {
		return errors.New("directory: future release quotas must be at least 1")
	}
	if s.FutureReleaseUserQuota > s.FutureReleaseSystemQuota {
		return errors.New("directory: future release user quota cannot exceed system quota")
	}
	return nil
}

func validateDeliverByAndSMTPLimits(s RelaySettings) error {
	if s.DeliverByMinSeconds < 1 || s.DeliverByMinSeconds > MaxFutureReleaseIntervalSeconds {
		return errors.New("directory: deliver-by min seconds must be between 1 and 999999999")
	}
	for _, n := range []int{s.SMTPMailMax, s.SMTPRcptMax, s.SMTPRcptDomainMax} {
		if n < 1 || n > MaxSMTPLimitsValue {
			return errors.New("directory: SMTP LIMITS values must be between 1 and 999999")
		}
	}
	return nil
}

// GetRelaySettings returns the stored relay settings and whether a row has been saved.
// When none has, found is false and the caller keeps the relay worker's built-in defaults.
func (d *SQLDirectory) GetRelaySettings() (RelaySettings, bool, error) {
	var s RelaySettings
	var frEnabled, dbEnabled, snEnabled, rrvsEnabled, rrvsRejectUnk, noSolEnabled, xcAllowLogin int
	var noSolJSON, xcCIDRsJSON, gpExemptJSON string
	err := d.db.QueryRow(`
		SELECT backoff_seconds, max_attempts, dsn_delay_seconds,
		       lane_high_weight, lane_normal_weight, lane_bulk_weight,
		       high_backoff_seconds, bulk_backoff_seconds,
		       future_release_enabled, future_release_max_seconds,
		       future_release_user_quota, future_release_system_quota,
		       deliverby_enabled, deliverby_min_seconds,
		       smtp_mail_max, smtp_rcpt_max, smtp_rcpt_domain_max,
		       safety_net_enabled, safety_net_retention_hours,
		       safety_net_max_message_mb, safety_net_max_storage_mb,
		       rrvs_enabled, rrvs_reject_unknown,
		       no_soliciting_enabled, no_soliciting_keywords_json,
		       xclient_trusted_cidrs_json, xclient_allow_login,
		       greet_pause_ms, greet_pause_exempt_cidrs_json
		  FROM relay_settings WHERE id = 1`).
		Scan(
			&s.BackoffSeconds, &s.MaxAttempts, &s.DSNDelaySeconds,
			&s.LaneHighWeight, &s.LaneNormalWeight, &s.LaneBulkWeight,
			&s.HighBackoffSeconds, &s.BulkBackoffSeconds,
			&frEnabled, &s.FutureReleaseMaxSeconds,
			&s.FutureReleaseUserQuota, &s.FutureReleaseSystemQuota,
			&dbEnabled, &s.DeliverByMinSeconds,
			&s.SMTPMailMax, &s.SMTPRcptMax, &s.SMTPRcptDomainMax,
			&snEnabled, &s.SafetyNetRetentionHours,
			&s.SafetyNetMaxMessageMB, &s.SafetyNetMaxStorageMB,
			&rrvsEnabled, &rrvsRejectUnk,
			&noSolEnabled, &noSolJSON,
			&xcCIDRsJSON, &xcAllowLogin,
			&s.GreetPauseMS, &gpExemptJSON,
		)
	if errors.Is(err, sql.ErrNoRows) {
		return RelaySettings{}, false, nil
	}
	if err != nil {
		return RelaySettings{}, false, err
	}
	s.FutureReleaseEnabled = boolPtr(frEnabled != 0)
	s.DeliverByEnabled = boolPtr(dbEnabled != 0)
	s.SafetyNetEnabled = boolPtr(snEnabled != 0)
	s.RRVSEnabled = boolPtr(rrvsEnabled != 0)
	s.RRVSRejectUnknown = rrvsRejectUnk != 0
	s.NoSolicitingEnabled = noSolEnabled != 0
	s.XClientAllowLogin = xcAllowLogin != 0
	if err := decodeRelayStringSlices(&s, noSolJSON, xcCIDRsJSON, gpExemptJSON); err != nil {
		return RelaySettings{}, false, err
	}
	return NormalizeRelaySettings(s), true, nil
}

func decodeRelayStringSlices(s *RelaySettings, noSolJSON, xcCIDRsJSON, gpExemptJSON string) error {
	if err := unmarshalJSONSlice(noSolJSON, &s.NoSolicitingKeywords, "no_soliciting_keywords"); err != nil {
		return err
	}
	if err := unmarshalJSONSlice(xcCIDRsJSON, &s.XClientTrustedCIDRs, "xclient_trusted_cidrs"); err != nil {
		return err
	}
	return unmarshalJSONSlice(gpExemptJSON, &s.GreetPauseExemptCIDRs, "greet_pause_exempt_cidrs")
}

func unmarshalJSONSlice(raw string, dst *[]string, field string) error {
	*dst = []string{}
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("directory: parse relay %s: %w", field, err)
	}
	return nil
}

// SetRelaySettings persists the relay settings, upserting the single row so the MTA's
// poll observes the change and applies it without a restart.
func (d *SQLDirectory) SetRelaySettings(s RelaySettings) error {
	s = NormalizeRelaySettings(s)
	if err := ValidateRelaySettings(s); err != nil {
		return err
	}
	noSolJSON, xcCIDRsJSON, gpExemptJSON, err := encodeRelayStringSlices(s)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO relay_settings (
			id, backoff_seconds, max_attempts, dsn_delay_seconds,
			lane_high_weight, lane_normal_weight, lane_bulk_weight,
			high_backoff_seconds, bulk_backoff_seconds,
			future_release_enabled, future_release_max_seconds,
			future_release_user_quota, future_release_system_quota,
			deliverby_enabled, deliverby_min_seconds,
			smtp_mail_max, smtp_rcpt_max, smtp_rcpt_domain_max,
			safety_net_enabled, safety_net_retention_hours,
			safety_net_max_message_mb, safety_net_max_storage_mb,
			rrvs_enabled, rrvs_reject_unknown,
			no_soliciting_enabled, no_soliciting_keywords_json,
			xclient_trusted_cidrs_json, xclient_allow_login,
			greet_pause_ms, greet_pause_exempt_cidrs_json, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
			backoff_seconds = VALUES(backoff_seconds),
			max_attempts = VALUES(max_attempts),
			dsn_delay_seconds = VALUES(dsn_delay_seconds),
			lane_high_weight = VALUES(lane_high_weight),
			lane_normal_weight = VALUES(lane_normal_weight),
			lane_bulk_weight = VALUES(lane_bulk_weight),
			high_backoff_seconds = VALUES(high_backoff_seconds),
			bulk_backoff_seconds = VALUES(bulk_backoff_seconds),
			future_release_enabled = VALUES(future_release_enabled),
			future_release_max_seconds = VALUES(future_release_max_seconds),
			future_release_user_quota = VALUES(future_release_user_quota),
			future_release_system_quota = VALUES(future_release_system_quota),
			deliverby_enabled = VALUES(deliverby_enabled),
			deliverby_min_seconds = VALUES(deliverby_min_seconds),
			smtp_mail_max = VALUES(smtp_mail_max),
			smtp_rcpt_max = VALUES(smtp_rcpt_max),
			smtp_rcpt_domain_max = VALUES(smtp_rcpt_domain_max),
			safety_net_enabled = VALUES(safety_net_enabled),
			safety_net_retention_hours = VALUES(safety_net_retention_hours),
			safety_net_max_message_mb = VALUES(safety_net_max_message_mb),
			safety_net_max_storage_mb = VALUES(safety_net_max_storage_mb),
			rrvs_enabled = VALUES(rrvs_enabled),
			rrvs_reject_unknown = VALUES(rrvs_reject_unknown),
			no_soliciting_enabled = VALUES(no_soliciting_enabled),
			no_soliciting_keywords_json = VALUES(no_soliciting_keywords_json),
			xclient_trusted_cidrs_json = VALUES(xclient_trusted_cidrs_json),
			xclient_allow_login = VALUES(xclient_allow_login),
			greet_pause_ms = VALUES(greet_pause_ms),
			greet_pause_exempt_cidrs_json = VALUES(greet_pause_exempt_cidrs_json),
			updated_at = VALUES(updated_at)`,
		s.BackoffSeconds, s.MaxAttempts, s.DSNDelaySeconds,
		s.LaneHighWeight, s.LaneNormalWeight, s.LaneBulkWeight,
		s.HighBackoffSeconds, s.BulkBackoffSeconds,
		boolToInt(s.IsFutureReleaseEnabled()), s.FutureReleaseMaxSeconds,
		s.FutureReleaseUserQuota, s.FutureReleaseSystemQuota,
		boolToInt(s.IsDeliverByEnabled()), s.DeliverByMinSeconds,
		s.SMTPMailMax, s.SMTPRcptMax, s.SMTPRcptDomainMax,
		boolToInt(s.IsSafetyNetEnabled()), s.SafetyNetRetentionHours,
		s.SafetyNetMaxMessageMB, s.SafetyNetMaxStorageMB,
		boolToInt(s.IsRRVSEnabled()), boolToInt(s.RRVSRejectUnknown),
		boolToInt(s.NoSolicitingEnabled), noSolJSON,
		xcCIDRsJSON, boolToInt(s.XClientAllowLogin),
		s.GreetPauseMS, gpExemptJSON,
		time.Now().UnixMilli())
	return err
}

func encodeRelayStringSlices(s RelaySettings) (noSol, xcCIDRs, gpExempt string, err error) {
	b1, err := json.Marshal(s.NoSolicitingKeywords)
	if err != nil {
		return "", "", "", fmt.Errorf("directory: encode no_soliciting_keywords: %w", err)
	}
	b2, err := json.Marshal(s.XClientTrustedCIDRs)
	if err != nil {
		return "", "", "", fmt.Errorf("directory: encode xclient_trusted_cidrs: %w", err)
	}
	b3, err := json.Marshal(s.GreetPauseExemptCIDRs)
	if err != nil {
		return "", "", "", fmt.Errorf("directory: encode greet_pause_exempt_cidrs: %w", err)
	}
	return string(b1), string(b2), string(b3), nil
}

// DomainDefaultRelayPriority returns the configured default RFC 6710 MT-PRIORITY
// for domain (or ok=false when unset).
func (d *SQLDirectory) DomainDefaultRelayPriority(domain string) (int, bool, error) {
	name := strings.ToLower(strings.TrimSpace(domain))
	if name == "" {
		return 0, false, nil
	}
	var prio sql.NullInt64
	err := d.db.QueryRow(`SELECT default_relay_priority FROM domains WHERE domainname = ?`, name).Scan(&prio)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !prio.Valid {
		return 0, false, nil
	}
	return int(prio.Int64), true, nil
}
