package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Mobile push provider, protocol, scope, payload mode, and status constants.
const (
	MobilePushScopeGlobal = "global"
	MobilePushScopeDomain = "domain"

	MobilePushProviderAPNs        = "apns"
	MobilePushProviderFCM         = "fcm"
	MobilePushProviderUnifiedPush = "unifiedpush"

	MobilePushProtocolREST       = "rest"
	MobilePushProtocolIMAPXApple = "imap_xapple"
	MobilePushProtocolWebmail    = "webmail"
	MobilePushProtocolJMAP       = "jmap"

	MobilePushPayloadWakeup  = "wakeup"
	MobilePushPayloadPreview = "preview"

	MobilePushAPNSAuthToken = "token"
	MobilePushAPNSAuthCert  = "cert"

	MobilePushAPNSPodProd    = "production"
	MobilePushAPNSPodSandbox = "sandbox"

	MobilePushDeviceActive  = "active"
	MobilePushDevicePaused  = "paused"
	MobilePushDeviceInvalid = "invalid"

	MobilePushDeliveryPending   = "pending"
	MobilePushDeliveryRetry     = "retry"
	MobilePushDeliveryDelivered = "delivered"
	MobilePushDeliveryFailed    = "failed"
	MobilePushDeliveryDeadToken = "dead_token"

	MobilePushEventMailNew = "mail.new"
	MobilePushEventTest    = "test"

	defaultMobilePushCoalesceSeconds = 5
	defaultMobilePushMaxDevices      = 10
	defaultMobilePushMaxAttempts     = 5
	defaultMobilePushRetentionDays   = 14
)

// ErrMobilePushDeviceLimit reports that a user exceeded max_devices_per_user.
var ErrMobilePushDeviceLimit = errors.New("directory: mobile push device limit exceeded")

// ErrMobilePushDisabled reports that mobile push or the requested provider is disabled.
var ErrMobilePushDisabled = errors.New("directory: mobile push provider is disabled")

// MobilePushConfig stores global or domain-scoped APNs, FCM, and UnifiedPush settings.
type MobilePushConfig struct {
	ID                    int64  `json:"id"`
	ScopeType             string `json:"scope_type"`
	DomainID              int64  `json:"domain_id"`
	DomainName            string `json:"domain_name,omitempty"`
	Enabled               bool   `json:"enabled"`
	PayloadMode           string `json:"payload_mode"`
	CoalesceSeconds       int    `json:"coalesce_seconds"`
	MaxDevicesPerUser     int    `json:"max_devices_per_user"`
	MaxAttempts           int    `json:"max_attempts"`
	DeliveryRetentionDays int    `json:"delivery_retention_days"`

	APNSEnabled          bool   `json:"apns_enabled"`
	APNSAuthMode         string `json:"apns_auth_mode"`
	APNSEnvironment      string `json:"apns_environment"`
	APNSTeamID           string `json:"apns_team_id"`
	APNSKeyID            string `json:"apns_key_id"`
	APNSTopic            string `json:"apns_topic"`
	APNSPrivateKeyPEM    string `json:"apns_private_key_pem,omitempty"`
	APNSCertPEM          string `json:"apns_cert_pem,omitempty"`
	APNSCertKeyPEM       string `json:"apns_cert_key_pem,omitempty"`
	APNSEndpointOverride string `json:"apns_endpoint_override,omitempty"`
	HasAPNSPrivateKey    bool   `json:"has_apns_private_key"`
	HasAPNSCert          bool   `json:"has_apns_cert"`
	HasAPNSCertKey       bool   `json:"has_apns_cert_key"`
	ClearAPNSPrivateKey  bool   `json:"clear_apns_private_key,omitempty"`
	ClearAPNSCert        bool   `json:"clear_apns_cert,omitempty"`

	FCMEnabled          bool   `json:"fcm_enabled"`
	FCMProjectID        string `json:"fcm_project_id"`
	FCMServiceAccount   string `json:"fcm_service_account_json,omitempty"`
	FCMEndpointOverride string `json:"fcm_endpoint_override,omitempty"`
	FCMTokenURLOverride string `json:"fcm_token_url_override,omitempty"`
	HasFCMServiceAcct   bool   `json:"has_fcm_service_account"`
	ClearFCMServiceAcct bool   `json:"clear_fcm_service_account,omitempty"`

	UnifiedPushEnabled           bool   `json:"unifiedpush_enabled"`
	UnifiedPushAllowedHosts      string `json:"unifiedpush_allowed_hosts"`
	UnifiedPushBlockedHosts      string `json:"unifiedpush_blocked_hosts"`
	UnifiedPushRequireEncryption bool   `json:"unifiedpush_require_encryption"`
	UnifiedPushVAPIDEnabled      bool   `json:"unifiedpush_vapid_enabled"`
	UnifiedPushAllowInternal     bool   `json:"unifiedpush_allow_internal"`

	UpdatedAt int64 `json:"updated_at"`
}

// Redacted returns a copy with all private keys and service account JSON stripped.
func (c MobilePushConfig) Redacted() MobilePushConfig {
	c.HasAPNSPrivateKey = c.HasAPNSPrivateKey || strings.TrimSpace(c.APNSPrivateKeyPEM) != ""
	c.HasAPNSCert = c.HasAPNSCert || strings.TrimSpace(c.APNSCertPEM) != ""
	c.HasAPNSCertKey = c.HasAPNSCertKey || strings.TrimSpace(c.APNSCertKeyPEM) != ""
	c.HasFCMServiceAcct = c.HasFCMServiceAcct || strings.TrimSpace(c.FCMServiceAccount) != ""
	c.APNSPrivateKeyPEM = ""
	c.APNSCertPEM = ""
	c.APNSCertKeyPEM = ""
	c.FCMServiceAccount = ""
	c.ClearAPNSPrivateKey = false
	c.ClearAPNSCert = false
	c.ClearFCMServiceAcct = false
	return c
}

// MobilePushDevice represents one registered iOS, Android, or UnifiedPush device.
type MobilePushDevice struct {
	ID                  int64    `json:"id"`
	DomainID            int64    `json:"domain_id"`
	DomainName          string   `json:"domain_name,omitempty"`
	Username            string   `json:"username"`
	Provider            string   `json:"provider"`
	Protocol            string   `json:"protocol"`
	DeviceName          string   `json:"device_name"`
	DeviceToken         string   `json:"device_token,omitempty"`
	TokenPreview        string   `json:"token_preview,omitempty"`
	TokenHash           string   `json:"token_hash"`
	AccountID           string   `json:"account_id,omitempty"`
	Subtopic            string   `json:"subtopic,omitempty"`
	Topic               string   `json:"topic,omitempty"`
	Mailboxes           []string `json:"mailboxes,omitempty"`
	P256dh              string   `json:"p256dh,omitempty"`
	AuthSecret          string   `json:"auth_secret,omitempty"`
	HasEncryption       bool     `json:"has_encryption"`
	PayloadModeOverride string   `json:"payload_mode_override,omitempty"`
	Active              bool     `json:"active"`
	Status              string   `json:"status"`
	ConsecutiveFailures int      `json:"consecutive_failures"`
	LastError           string   `json:"last_error,omitempty"`
	LastPushedAt        int64    `json:"last_pushed_at"`
	LastSeenAt          int64    `json:"last_seen_at"`
	CreatedAt           int64    `json:"created_at"`
	UpdatedAt           int64    `json:"updated_at"`
}

// Redacted strips full push tokens and decryption secrets for UI/API listing.
func (d MobilePushDevice) Redacted() MobilePushDevice {
	d.TokenPreview = mobilePushTokenPreview(d.Provider, d.DeviceToken)
	d.HasEncryption = d.P256dh != "" && d.AuthSecret != ""
	d.DeviceToken = ""
	d.P256dh = ""
	d.AuthSecret = ""
	return d
}

// MobilePushDelivery represents one queued or completed mobile push notification.
type MobilePushDelivery struct {
	ID              int64  `json:"id"`
	DeviceID        int64  `json:"device_id"`
	DomainID        int64  `json:"domain_id"`
	Username        string `json:"username"`
	Provider        string `json:"provider"`
	EventType       string `json:"event_type"`
	Mailbox         string `json:"mailbox"`
	CoalescedCount  int    `json:"coalesced_count"`
	UnreadCount     int    `json:"unread_count"`
	PreviewSender   string `json:"preview_sender,omitempty"`
	PreviewSubject  string `json:"preview_subject,omitempty"`
	Status          string `json:"status"`
	Attempts        int    `json:"attempts"`
	HTTPStatus      int    `json:"http_status"`
	ResponsePreview string `json:"response_preview,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	NextAttemptAt   int64  `json:"next_attempt_at"`
	CreatedAt       int64  `json:"created_at"`
	DeliveredAt     int64  `json:"delivered_at"`
}

// MobilePushDeviceFilter filters registered devices.
type MobilePushDeviceFilter struct {
	DomainID int64
	Username string
	Provider string
	Status   string
	Limit    int
}

// MobilePushDeliveryFilter filters queued and historical deliveries.
type MobilePushDeliveryFilter struct {
	DomainID int64
	Username string
	Provider string
	Status   string
	Limit    int
}

// MobilePushSummary aggregates active device and delivery statistics.
type MobilePushSummary struct {
	ActiveDevices     int64 `json:"active_devices"`
	InvalidDevices    int64 `json:"invalid_devices"`
	APNSDevices       int64 `json:"apns_devices"`
	FCMDevices        int64 `json:"fcm_devices"`
	UnifiedPushDev    int64 `json:"unifiedpush_devices"`
	PendingDeliveries int64 `json:"pending_deliveries"`
	DeliveredCount    int64 `json:"delivered_count"`
	FailedCount       int64 `json:"failed_count"`
	DeadTokenCount    int64 `json:"dead_token_count"`
}

// DefaultMobilePushConfig returns the safe wakeup-only default configuration.
func DefaultMobilePushConfig(scopeType string, domainID int64) MobilePushConfig {
	scope := strings.ToLower(strings.TrimSpace(scopeType))
	if scope != MobilePushScopeDomain {
		scope = MobilePushScopeGlobal
		domainID = 0
	}
	return MobilePushConfig{
		ScopeType:               scope,
		DomainID:                domainID,
		Enabled:                 false,
		PayloadMode:             MobilePushPayloadWakeup,
		CoalesceSeconds:         defaultMobilePushCoalesceSeconds,
		MaxDevicesPerUser:       defaultMobilePushMaxDevices,
		MaxAttempts:             defaultMobilePushMaxAttempts,
		DeliveryRetentionDays:   defaultMobilePushRetentionDays,
		APNSAuthMode:            MobilePushAPNSAuthToken,
		APNSEnvironment:         MobilePushAPNSPodProd,
		UnifiedPushVAPIDEnabled: true,
	}
}

// NormalizeMobilePushConfig fills zero defaults and canonicalizes enum fields.
func NormalizeMobilePushConfig(c MobilePushConfig) MobilePushConfig {
	c.ScopeType = strings.ToLower(strings.TrimSpace(c.ScopeType))
	if c.ScopeType == "" {
		c.ScopeType = MobilePushScopeGlobal
	}
	if c.ScopeType == MobilePushScopeGlobal {
		c.DomainID = 0
	}
	c.PayloadMode = normalizeChoice(c.PayloadMode, MobilePushPayloadWakeup)
	c.APNSAuthMode = normalizeChoice(c.APNSAuthMode, MobilePushAPNSAuthToken)
	c.APNSEnvironment = normalizeChoice(c.APNSEnvironment, MobilePushAPNSPodProd)
	c.APNSTeamID = strings.TrimSpace(c.APNSTeamID)
	c.APNSKeyID = strings.TrimSpace(c.APNSKeyID)
	c.APNSTopic = strings.TrimSpace(c.APNSTopic)
	c.APNSEndpointOverride = strings.TrimRight(strings.TrimSpace(c.APNSEndpointOverride), "/")
	c.FCMProjectID = strings.TrimSpace(c.FCMProjectID)
	c.FCMEndpointOverride = strings.TrimRight(strings.TrimSpace(c.FCMEndpointOverride), "/")
	c.FCMTokenURLOverride = strings.TrimSpace(c.FCMTokenURLOverride)
	c.UnifiedPushAllowedHosts = strings.TrimSpace(c.UnifiedPushAllowedHosts)
	c.UnifiedPushBlockedHosts = strings.TrimSpace(c.UnifiedPushBlockedHosts)
	if c.CoalesceSeconds < 0 {
		c.CoalesceSeconds = 0
	}
	if c.CoalesceSeconds == 0 {
		c.CoalesceSeconds = defaultMobilePushCoalesceSeconds
	}
	if c.MaxDevicesPerUser <= 0 {
		c.MaxDevicesPerUser = defaultMobilePushMaxDevices
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = defaultMobilePushMaxAttempts
	}
	if c.DeliveryRetentionDays <= 0 {
		c.DeliveryRetentionDays = defaultMobilePushRetentionDays
	}
	return c
}

func normalizeChoice(raw, fallback string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return fallback
	}
	return v
}

// ValidateMobilePushConfig validates scopes, bounds, enums, and override URLs.
func ValidateMobilePushConfig(c MobilePushConfig) error {
	if c.ScopeType != MobilePushScopeGlobal && c.ScopeType != MobilePushScopeDomain {
		return errors.New("mobile push scope_type must be global or domain")
	}
	if c.ScopeType == MobilePushScopeDomain && c.DomainID <= 0 {
		return errors.New("mobile push domain scope requires domain_id > 0")
	}
	if err := validateMobilePushEnums(c); err != nil {
		return err
	}
	if err := validateMobilePushBounds(c); err != nil {
		return err
	}
	return validateMobilePushURLs(c)
}

func validateMobilePushEnums(c MobilePushConfig) error {
	if c.PayloadMode != MobilePushPayloadWakeup && c.PayloadMode != MobilePushPayloadPreview {
		return errors.New("payload_mode must be wakeup or preview")
	}
	if c.APNSAuthMode != MobilePushAPNSAuthToken && c.APNSAuthMode != MobilePushAPNSAuthCert {
		return errors.New("apns_auth_mode must be token or cert")
	}
	if c.APNSEnvironment != MobilePushAPNSPodProd && c.APNSEnvironment != MobilePushAPNSPodSandbox {
		return errors.New("apns_environment must be production or sandbox")
	}
	return nil
}

func validateMobilePushBounds(c MobilePushConfig) error {
	if c.CoalesceSeconds < 1 || c.CoalesceSeconds > 300 {
		return errors.New("coalesce_seconds must be between 1 and 300")
	}
	if c.MaxDevicesPerUser < 1 || c.MaxDevicesPerUser > 100 {
		return errors.New("max_devices_per_user must be between 1 and 100")
	}
	if c.MaxAttempts < 1 || c.MaxAttempts > 20 {
		return errors.New("max_attempts must be between 1 and 20")
	}
	if c.DeliveryRetentionDays < 1 || c.DeliveryRetentionDays > 365 {
		return errors.New("delivery_retention_days must be between 1 and 365")
	}
	return nil
}

func validateMobilePushURLs(c MobilePushConfig) error {
	for _, raw := range []string{c.APNSEndpointOverride, c.FCMEndpointOverride, c.FCMTokenURLOverride} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("invalid override URL %q", raw)
		}
	}
	return nil
}

// ValidateMobilePushDevice checks provider, protocol, token, and payload override.
func ValidateMobilePushDevice(dev MobilePushDevice) error {
	if strings.TrimSpace(dev.Username) == "" {
		return errors.New("username is required")
	}
	if !validMobilePushProvider(dev.Provider) {
		return errors.New("provider must be apns, fcm, or unifiedpush")
	}
	if strings.TrimSpace(dev.DeviceToken) == "" {
		return errors.New("device_token is required")
	}
	if len(dev.DeviceToken) > 2048 {
		return errors.New("device_token is too long")
	}
	if dev.PayloadModeOverride != "" && dev.PayloadModeOverride != MobilePushPayloadWakeup && dev.PayloadModeOverride != MobilePushPayloadPreview {
		return errors.New("payload_mode_override must be empty, wakeup, or preview")
	}
	if (dev.P256dh == "") != (dev.AuthSecret == "") {
		return errors.New("both p256dh and auth_secret must be supplied together")
	}
	return nil
}

func validMobilePushProvider(p string) bool {
	return p == MobilePushProviderAPNs || p == MobilePushProviderFCM || p == MobilePushProviderUnifiedPush
}

func mobilePushTokenHash(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func mobilePushTokenPreview(provider, token string) string {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return ""
	}
	if provider == MobilePushProviderUnifiedPush {
		if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host + "/..."
		}
	}
	if len(trimmed) <= 12 {
		return "****"
	}
	return trimmed[:6] + "..." + trimmed[len(trimmed)-4:]
}

func truncatePushStr(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxLen {
		return trimmed
	}
	return trimmed[:maxLen]
}

// GetMobilePushConfig returns the stored config for scopeType/domainID.
func (d *SQLDirectory) GetMobilePushConfig(scopeType string, domainID int64) (MobilePushConfig, bool, error) {
	scope := strings.ToLower(strings.TrimSpace(scopeType))
	if scope != MobilePushScopeDomain {
		scope = MobilePushScopeGlobal
		domainID = 0
	}
	row := d.db.QueryRow(mobilePushConfigSelect+` WHERE c.scope_type = ? AND c.domain_id = ?`, scope, domainID)
	cfg, err := d.scanMobilePushConfig(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMobilePushConfig(scope, domainID), false, nil
	}
	if err != nil {
		return MobilePushConfig{}, false, err
	}
	return cfg, true, nil
}

// ListMobilePushConfigs lists the global config and all domain overrides.
func (d *SQLDirectory) ListMobilePushConfigs() (out []MobilePushConfig, err error) {
	rows, err := d.db.Query(mobilePushConfigSelect + ` ORDER BY c.scope_type DESC, c.domain_id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		cfg, serr := d.scanMobilePushConfig(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, cfg)
	}
	return out, rows.Err()
}

// ResolveEffectiveMobilePushConfig returns the domain override if present, else global.
func (d *SQLDirectory) ResolveEffectiveMobilePushConfig(domainID int64) (MobilePushConfig, error) {
	if domainID > 0 {
		cfg, found, err := d.GetMobilePushConfig(MobilePushScopeDomain, domainID)
		if err != nil {
			return MobilePushConfig{}, err
		}
		if found {
			return cfg, nil
		}
	}
	cfg, _, err := d.GetMobilePushConfig(MobilePushScopeGlobal, 0)
	return cfg, err
}

// ResolveEffectiveAPNSConfig reports whether APNs is enabled for username and its topic.
// An empty username checks the global configuration for pre-auth IMAP CAPABILITY.
func (d *SQLDirectory) ResolveEffectiveAPNSConfig(username string) (enabled bool, topic string, err error) {
	domID := int64(0)
	if strings.TrimSpace(username) != "" {
		var found bool
		var derr error
		domID, found, derr = d.userDomainID(username)
		if derr != nil || !found {
			return false, "", derr
		}
	}
	cfg, rerr := d.ResolveEffectiveMobilePushConfig(domID)
	if rerr != nil {
		return false, "", rerr
	}
	if !cfg.Enabled || !cfg.APNSEnabled {
		return false, "", nil
	}
	return true, cfg.APNSTopic, nil
}

// UpsertMobilePushConfig stores or updates a global or domain mobile push config,
// preserving existing wrapped secrets when omitted and wrapping new ones with KeyWrapSecret.
func (d *SQLDirectory) UpsertMobilePushConfig(cfg MobilePushConfig) (MobilePushConfig, error) {
	cfg = NormalizeMobilePushConfig(cfg)
	if err := ValidateMobilePushConfig(cfg); err != nil {
		return MobilePushConfig{}, err
	}
	existing, _, err := d.GetMobilePushConfig(cfg.ScopeType, cfg.DomainID)
	if err != nil {
		return MobilePushConfig{}, err
	}
	merged := mergeMobilePushSecrets(cfg, existing)
	apnsKey, err := d.wrapKey(wrapMobilePushAPNSKey, merged.APNSPrivateKeyPEM)
	if err != nil {
		return MobilePushConfig{}, err
	}
	apnsCertKey, err := d.wrapKey(wrapMobilePushAPNSCertKey, merged.APNSCertKeyPEM)
	if err != nil {
		return MobilePushConfig{}, err
	}
	fcmSA, err := d.wrapKey(wrapMobilePushFCMSA, merged.FCMServiceAccount)
	if err != nil {
		return MobilePushConfig{}, err
	}
	now := time.Now().Unix()
	if err := d.execUpsertMobilePushConfig(merged, apnsKey, apnsCertKey, fcmSA, now); err != nil {
		return MobilePushConfig{}, err
	}
	saved, _, gerr := d.GetMobilePushConfig(merged.ScopeType, merged.DomainID)
	return saved, gerr
}

func mergeMobilePushSecrets(next, existing MobilePushConfig) MobilePushConfig {
	next.APNSPrivateKeyPEM = resolveSecretField(next.APNSPrivateKeyPEM, existing.APNSPrivateKeyPEM, next.ClearAPNSPrivateKey)
	next.APNSCertPEM = resolveSecretField(next.APNSCertPEM, existing.APNSCertPEM, next.ClearAPNSCert)
	next.APNSCertKeyPEM = resolveSecretField(next.APNSCertKeyPEM, existing.APNSCertKeyPEM, next.ClearAPNSCert)
	next.FCMServiceAccount = resolveSecretField(next.FCMServiceAccount, existing.FCMServiceAccount, next.ClearFCMServiceAcct)
	return next
}

func resolveSecretField(incoming, existing string, clear bool) string {
	if clear {
		return ""
	}
	if strings.TrimSpace(incoming) != "" {
		return strings.TrimSpace(incoming)
	}
	return existing
}

func (d *SQLDirectory) execUpsertMobilePushConfig(c MobilePushConfig, apnsKey, apnsCertKey, fcmSA string, now int64) error {
	_, err := d.db.Exec(`
		INSERT INTO mobile_push_configs (
			scope_type, domain_id, enabled, payload_mode, coalesce_seconds,
			max_devices_per_user, max_attempts, delivery_retention_days,
			apns_enabled, apns_auth_mode, apns_environment, apns_team_id, apns_key_id, apns_topic,
			apns_private_key_pem, apns_cert_pem, apns_cert_key_pem, apns_endpoint_override,
			fcm_enabled, fcm_project_id, fcm_service_account_json, fcm_endpoint_override, fcm_token_url_override,
			unifiedpush_enabled, unifiedpush_allowed_hosts, unifiedpush_blocked_hosts,
			unifiedpush_require_encryption, unifiedpush_vapid_enabled, unifiedpush_allow_internal,
			updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			payload_mode = VALUES(payload_mode),
			coalesce_seconds = VALUES(coalesce_seconds),
			max_devices_per_user = VALUES(max_devices_per_user),
			max_attempts = VALUES(max_attempts),
			delivery_retention_days = VALUES(delivery_retention_days),
			apns_enabled = VALUES(apns_enabled),
			apns_auth_mode = VALUES(apns_auth_mode),
			apns_environment = VALUES(apns_environment),
			apns_team_id = VALUES(apns_team_id),
			apns_key_id = VALUES(apns_key_id),
			apns_topic = VALUES(apns_topic),
			apns_private_key_pem = VALUES(apns_private_key_pem),
			apns_cert_pem = VALUES(apns_cert_pem),
			apns_cert_key_pem = VALUES(apns_cert_key_pem),
			apns_endpoint_override = VALUES(apns_endpoint_override),
			fcm_enabled = VALUES(fcm_enabled),
			fcm_project_id = VALUES(fcm_project_id),
			fcm_service_account_json = VALUES(fcm_service_account_json),
			fcm_endpoint_override = VALUES(fcm_endpoint_override),
			fcm_token_url_override = VALUES(fcm_token_url_override),
			unifiedpush_enabled = VALUES(unifiedpush_enabled),
			unifiedpush_allowed_hosts = VALUES(unifiedpush_allowed_hosts),
			unifiedpush_blocked_hosts = VALUES(unifiedpush_blocked_hosts),
			unifiedpush_require_encryption = VALUES(unifiedpush_require_encryption),
			unifiedpush_vapid_enabled = VALUES(unifiedpush_vapid_enabled),
			unifiedpush_allow_internal = VALUES(unifiedpush_allow_internal),
			updated_at = VALUES(updated_at)`,
		c.ScopeType, c.DomainID, boolToInt(c.Enabled), c.PayloadMode, c.CoalesceSeconds,
		c.MaxDevicesPerUser, c.MaxAttempts, c.DeliveryRetentionDays,
		boolToInt(c.APNSEnabled), c.APNSAuthMode, c.APNSEnvironment, c.APNSTeamID, c.APNSKeyID, c.APNSTopic,
		apnsKey, c.APNSCertPEM, apnsCertKey, c.APNSEndpointOverride,
		boolToInt(c.FCMEnabled), c.FCMProjectID, fcmSA, c.FCMEndpointOverride, c.FCMTokenURLOverride,
		boolToInt(c.UnifiedPushEnabled), c.UnifiedPushAllowedHosts, c.UnifiedPushBlockedHosts,
		boolToInt(c.UnifiedPushRequireEncryption), boolToInt(c.UnifiedPushVAPIDEnabled), boolToInt(c.UnifiedPushAllowInternal),
		now,
	)
	return err
}

// DeleteMobilePushConfig removes a domain override so the domain inherits global settings.
func (d *SQLDirectory) DeleteMobilePushConfig(domainID int64) (bool, error) {
	if domainID <= 0 {
		return false, errors.New("domain_id must be > 0")
	}
	res, err := d.db.Exec(`DELETE FROM mobile_push_configs WHERE scope_type = ? AND domain_id = ?`, MobilePushScopeDomain, domainID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

const mobilePushConfigSelect = `
	SELECT c.id, c.scope_type, c.domain_id, COALESCE(d.domainname, ''), c.enabled, c.payload_mode,
		c.coalesce_seconds, c.max_devices_per_user, c.max_attempts, c.delivery_retention_days,
		c.apns_enabled, c.apns_auth_mode, c.apns_environment, c.apns_team_id, c.apns_key_id, c.apns_topic,
		c.apns_private_key_pem, c.apns_cert_pem, c.apns_cert_key_pem, c.apns_endpoint_override,
		c.fcm_enabled, c.fcm_project_id, c.fcm_service_account_json, c.fcm_endpoint_override, c.fcm_token_url_override,
		c.unifiedpush_enabled, c.unifiedpush_allowed_hosts, c.unifiedpush_blocked_hosts,
		c.unifiedpush_require_encryption, c.unifiedpush_vapid_enabled, c.unifiedpush_allow_internal,
		c.updated_at
	FROM mobile_push_configs c
	LEFT JOIN domains d ON d.id = c.domain_id`

type mobilePushScanner interface {
	Scan(dest ...any) error
}

func (d *SQLDirectory) scanMobilePushConfig(s mobilePushScanner) (MobilePushConfig, error) {
	var c MobilePushConfig
	var enabled, apnsEn, fcmEn, upEn, upReqEnc, upVAPID, upAllowInt int
	var rawAPNSKey, rawCertKey, rawFCMSA string
	err := s.Scan(
		&c.ID, &c.ScopeType, &c.DomainID, &c.DomainName, &enabled, &c.PayloadMode,
		&c.CoalesceSeconds, &c.MaxDevicesPerUser, &c.MaxAttempts, &c.DeliveryRetentionDays,
		&apnsEn, &c.APNSAuthMode, &c.APNSEnvironment, &c.APNSTeamID, &c.APNSKeyID, &c.APNSTopic,
		&rawAPNSKey, &c.APNSCertPEM, &rawCertKey, &c.APNSEndpointOverride,
		&fcmEn, &c.FCMProjectID, &rawFCMSA, &c.FCMEndpointOverride, &c.FCMTokenURLOverride,
		&upEn, &c.UnifiedPushAllowedHosts, &c.UnifiedPushBlockedHosts,
		&upReqEnc, &upVAPID, &upAllowInt,
		&c.UpdatedAt,
	)
	if err != nil {
		return MobilePushConfig{}, err
	}
	c.Enabled = enabled != 0
	c.APNSEnabled = apnsEn != 0
	c.FCMEnabled = fcmEn != 0
	c.UnifiedPushEnabled = upEn != 0
	c.UnifiedPushRequireEncryption = upReqEnc != 0
	c.UnifiedPushVAPIDEnabled = upVAPID != 0
	c.UnifiedPushAllowInternal = upAllowInt != 0
	return d.unwrapMobilePushSecrets(c, rawAPNSKey, rawCertKey, rawFCMSA)
}

func (d *SQLDirectory) unwrapMobilePushSecrets(c MobilePushConfig, rawAPNSKey, rawCertKey, rawFCMSA string) (MobilePushConfig, error) {
	k1, err := d.unwrapKey(wrapMobilePushAPNSKey, rawAPNSKey)
	if err != nil {
		return MobilePushConfig{}, err
	}
	k2, err := d.unwrapKey(wrapMobilePushAPNSCertKey, rawCertKey)
	if err != nil {
		return MobilePushConfig{}, err
	}
	k3, err := d.unwrapKey(wrapMobilePushFCMSA, rawFCMSA)
	if err != nil {
		return MobilePushConfig{}, err
	}
	c.APNSPrivateKeyPEM = k1.plain
	c.APNSCertKeyPEM = k2.plain
	c.FCMServiceAccount = k3.plain
	c.HasAPNSPrivateKey = c.APNSPrivateKeyPEM != ""
	c.HasAPNSCert = strings.TrimSpace(c.APNSCertPEM) != ""
	c.HasAPNSCertKey = c.APNSCertKeyPEM != ""
	c.HasFCMServiceAcct = c.FCMServiceAccount != ""
	return c, nil
}

func (d *SQLDirectory) userDomainID(username string) (int64, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(username))
	if addr == "" {
		return 0, false, nil
	}
	var domID int64
	err := d.db.QueryRow(`SELECT domain_id FROM users WHERE username = ? LIMIT 1`, addr).Scan(&domID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return domID, true, nil
}

// UpsertMobilePushDevice registers or refreshes a user's mobile push token/endpoint.
func (d *SQLDirectory) UpsertMobilePushDevice(dev MobilePushDevice) (MobilePushDevice, error) {
	dev = normalizeMobilePushDevice(dev)
	if err := ValidateMobilePushDevice(dev); err != nil {
		return MobilePushDevice{}, err
	}
	domID, err := d.resolveDeviceDomainID(dev)
	if err != nil {
		return MobilePushDevice{}, err
	}
	dev.DomainID = domID
	dev.TokenHash = mobilePushTokenHash(dev.DeviceToken)
	cfg, err := d.ResolveEffectiveMobilePushConfig(domID)
	if err != nil {
		return MobilePushDevice{}, err
	}
	if err := checkProviderAllowed(cfg, dev.Provider); err != nil {
		return MobilePushDevice{}, err
	}
	if err := d.checkDeviceLimit(dev.Username, dev.Provider, dev.TokenHash, cfg.MaxDevicesPerUser); err != nil {
		return MobilePushDevice{}, err
	}
	return d.persistMobilePushDevice(dev)
}

func normalizeMobilePushDevice(dev MobilePushDevice) MobilePushDevice {
	dev.Username = strings.ToLower(strings.TrimSpace(dev.Username))
	dev.Provider = strings.ToLower(strings.TrimSpace(dev.Provider))
	dev.Protocol = normalizeChoice(dev.Protocol, MobilePushProtocolREST)
	dev.DeviceName = truncatePushStr(dev.DeviceName, 128)
	dev.DeviceToken = strings.TrimSpace(dev.DeviceToken)
	dev.AccountID = truncatePushStr(dev.AccountID, 128)
	dev.Subtopic = truncatePushStr(dev.Subtopic, 255)
	dev.Topic = truncatePushStr(dev.Topic, 255)
	dev.P256dh = strings.TrimSpace(dev.P256dh)
	dev.AuthSecret = strings.TrimSpace(dev.AuthSecret)
	dev.PayloadModeOverride = strings.ToLower(strings.TrimSpace(dev.PayloadModeOverride))
	if dev.Status == "" {
		dev.Status = MobilePushDeviceActive
	}
	return dev
}

func (d *SQLDirectory) resolveDeviceDomainID(dev MobilePushDevice) (int64, error) {
	if dev.DomainID > 0 {
		return dev.DomainID, nil
	}
	domID, _, err := d.userDomainID(dev.Username)
	return domID, err
}

func checkProviderAllowed(cfg MobilePushConfig, provider string) error {
	if !cfg.Enabled {
		return ErrMobilePushDisabled
	}
	switch provider {
	case MobilePushProviderAPNs:
		if !cfg.APNSEnabled {
			return ErrMobilePushDisabled
		}
	case MobilePushProviderFCM:
		if !cfg.FCMEnabled {
			return ErrMobilePushDisabled
		}
	case MobilePushProviderUnifiedPush:
		if !cfg.UnifiedPushEnabled {
			return ErrMobilePushDisabled
		}
	}
	return nil
}

func (d *SQLDirectory) checkDeviceLimit(username, provider, tokenHash string, maxDevices int) error {
	var exists int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM mobile_push_devices WHERE username = ? AND provider = ? AND token_hash = ?`,
		username, provider, tokenHash,
	).Scan(&exists)
	if err != nil {
		return err
	}
	if exists > 0 || maxDevices <= 0 {
		return nil
	}
	var count int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM mobile_push_devices WHERE username = ? AND active = 1`,
		username,
	).Scan(&count); err != nil {
		return err
	}
	if count >= maxDevices {
		return ErrMobilePushDeviceLimit
	}
	return nil
}

func (d *SQLDirectory) persistMobilePushDevice(dev MobilePushDevice) (MobilePushDevice, error) {
	now := time.Now().Unix()
	mboxesBytes, err := json.Marshal(dev.Mailboxes)
	if err != nil {
		return MobilePushDevice{}, err
	}
	mboxes := string(mboxesBytes)
	if len(dev.Mailboxes) == 0 {
		mboxes = "[]"
	}
	_, err = d.db.Exec(`
		INSERT INTO mobile_push_devices (
			domain_id, username, provider, protocol, device_name, device_token, token_hash,
			account_id, subtopic, topic, mailboxes_json, p256dh, auth_secret,
			payload_mode_override, active, status, consecutive_failures, last_error,
			last_pushed_at, last_seen_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', 0, '', 0, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			domain_id = VALUES(domain_id),
			protocol = VALUES(protocol),
			device_name = IF(VALUES(device_name) != '', VALUES(device_name), device_name),
			device_token = VALUES(device_token),
			account_id = VALUES(account_id),
			subtopic = VALUES(subtopic),
			topic = VALUES(topic),
			mailboxes_json = VALUES(mailboxes_json),
			p256dh = VALUES(p256dh),
			auth_secret = VALUES(auth_secret),
			payload_mode_override = VALUES(payload_mode_override),
			active = 1,
			status = 'active',
			consecutive_failures = 0,
			last_error = '',
			last_seen_at = VALUES(last_seen_at),
			updated_at = VALUES(updated_at)`,
		dev.DomainID, dev.Username, dev.Provider, dev.Protocol, dev.DeviceName, dev.DeviceToken, dev.TokenHash,
		dev.AccountID, dev.Subtopic, dev.Topic, mboxes, dev.P256dh, dev.AuthSecret,
		dev.PayloadModeOverride, now, now, now,
	)
	if err != nil {
		return MobilePushDevice{}, err
	}
	var id int64
	err = d.db.QueryRow(
		`SELECT id FROM mobile_push_devices WHERE username = ? AND provider = ? AND token_hash = ?`,
		dev.Username, dev.Provider, dev.TokenHash,
	).Scan(&id)
	if err != nil {
		return MobilePushDevice{}, err
	}
	saved, _, gerr := d.GetMobilePushDevice(id)
	return saved, gerr
}

const mobilePushDeviceSelect = `
	SELECT dev.id, dev.domain_id, COALESCE(d.domainname, ''), dev.username, dev.provider, dev.protocol,
		dev.device_name, dev.device_token, dev.token_hash, dev.account_id, dev.subtopic, dev.topic,
		dev.mailboxes_json, dev.p256dh, dev.auth_secret, dev.payload_mode_override,
		dev.active, dev.status, dev.consecutive_failures, dev.last_error,
		dev.last_pushed_at, dev.last_seen_at, dev.created_at, dev.updated_at
	FROM mobile_push_devices dev
	LEFT JOIN domains d ON d.id = dev.domain_id`

func scanMobilePushDevice(s mobilePushScanner) (MobilePushDevice, error) {
	var dev MobilePushDevice
	var mboxesRaw string
	var active int
	err := s.Scan(
		&dev.ID, &dev.DomainID, &dev.DomainName, &dev.Username, &dev.Provider, &dev.Protocol,
		&dev.DeviceName, &dev.DeviceToken, &dev.TokenHash, &dev.AccountID, &dev.Subtopic, &dev.Topic,
		&mboxesRaw, &dev.P256dh, &dev.AuthSecret, &dev.PayloadModeOverride,
		&active, &dev.Status, &dev.ConsecutiveFailures, &dev.LastError,
		&dev.LastPushedAt, &dev.LastSeenAt, &dev.CreatedAt, &dev.UpdatedAt,
	)
	if err != nil {
		return MobilePushDevice{}, err
	}
	dev.Active = active != 0
	dev.HasEncryption = dev.P256dh != "" && dev.AuthSecret != ""
	dev.TokenPreview = mobilePushTokenPreview(dev.Provider, dev.DeviceToken)
	if mboxesRaw != "" {
		if jerr := json.Unmarshal([]byte(mboxesRaw), &dev.Mailboxes); jerr != nil {
			dev.Mailboxes = nil
		}
	}
	return dev, nil
}

// GetMobilePushDevice fetches one mobile push device by ID.
func (d *SQLDirectory) GetMobilePushDevice(id int64) (MobilePushDevice, bool, error) {
	row := d.db.QueryRow(mobilePushDeviceSelect+` WHERE dev.id = ?`, id)
	dev, err := scanMobilePushDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MobilePushDevice{}, false, nil
	}
	if err != nil {
		return MobilePushDevice{}, false, err
	}
	return dev, true, nil
}

// ListMobilePushDevices returns devices matching f ordered newest first.
func (d *SQLDirectory) ListMobilePushDevices(f MobilePushDeviceFilter) (out []MobilePushDevice, err error) {
	where, args := buildDeviceWhere(f)
	limit := clampPushLimit(f.Limit, 100, 500)
	args = append(args, limit)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(mobilePushDeviceSelect+where+` ORDER BY dev.updated_at DESC, dev.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		dev, serr := scanMobilePushDevice(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, dev)
	}
	return out, rows.Err()
}

func buildDeviceWhere(f MobilePushDeviceFilter) (string, []any) {
	var clauses []string
	var args []any
	if f.DomainID > 0 {
		clauses = append(clauses, "dev.domain_id = ?")
		args = append(args, f.DomainID)
	}
	if u := strings.ToLower(strings.TrimSpace(f.Username)); u != "" {
		clauses = append(clauses, "dev.username = ?")
		args = append(args, u)
	}
	if p := strings.ToLower(strings.TrimSpace(f.Provider)); p != "" {
		clauses = append(clauses, "dev.provider = ?")
		args = append(args, p)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		clauses = append(clauses, "dev.status = ?")
		args = append(args, st)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func clampPushLimit(val, def, maxVal int) int {
	if val <= 0 {
		return def
	}
	return min(val, maxVal)
}

// DeleteMobilePushDevice deletes any device by ID (admin scope checked by caller).
func (d *SQLDirectory) DeleteMobilePushDevice(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM mobile_push_devices WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteUserMobilePushDevice deletes a device only if it belongs to username.
func (d *SQLDirectory) DeleteUserMobilePushDevice(username string, id int64) (bool, error) {
	res, err := d.db.Exec(
		`DELETE FROM mobile_push_devices WHERE id = ? AND username = ?`,
		id, strings.ToLower(strings.TrimSpace(username)),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneInvalidMobilePushDevices deletes deactivated invalid devices optionally scoped to a domain.
func (d *SQLDirectory) PruneInvalidMobilePushDevices(domainID int64) (int64, error) {
	if domainID > 0 {
		res, err := d.db.Exec(`DELETE FROM mobile_push_devices WHERE status = 'invalid' AND domain_id = ?`, domainID)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	res, err := d.db.Exec(`DELETE FROM mobile_push_devices WHERE status = 'invalid'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// EnqueueMobilePushNotification inserts or coalesces one pending delivery per active device.
// In wakeup mode (or for imap_xapple devices), sender and subject are never stored.
func (d *SQLDirectory) EnqueueMobilePushNotification(username, mailbox, sender, subject string, unread int, now int64) (int, error) {
	addr := strings.ToLower(strings.TrimSpace(username))
	if addr == "" {
		return 0, nil
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	cfg, devs, ok, err := d.loadPushTargets(addr)
	if err != nil || !ok {
		return 0, err
	}
	return d.enqueueAcrossDevices(cfg, devs, normalizePushMailbox(mailbox), sender, subject, unread, now)
}

func (d *SQLDirectory) loadPushTargets(addr string) (MobilePushConfig, []MobilePushDevice, bool, error) {
	domID, found, err := d.userDomainID(addr)
	if err != nil || !found {
		return MobilePushConfig{}, nil, false, err
	}
	cfg, err := d.ResolveEffectiveMobilePushConfig(domID)
	if err != nil || !cfg.Enabled {
		return MobilePushConfig{}, nil, false, err
	}
	devs, err := d.ListMobilePushDevices(MobilePushDeviceFilter{Username: addr, Status: MobilePushDeviceActive, Limit: 100})
	if err != nil {
		return MobilePushConfig{}, nil, false, err
	}
	return cfg, devs, len(devs) > 0, nil
}

func (d *SQLDirectory) enqueueAcrossDevices(cfg MobilePushConfig, devs []MobilePushDevice, mbox, sender, subject string, unread int, now int64) (int, error) {
	enqueued := 0
	for i := range devs {
		ok, qerr := d.enqueueForOneDevice(cfg, devs[i], mbox, sender, subject, unread, now)
		if qerr != nil {
			return enqueued, qerr
		}
		if ok {
			enqueued++
		}
	}
	return enqueued, nil
}

func normalizePushMailbox(mailbox string) string {
	m := strings.TrimSpace(mailbox)
	if m == "" {
		return "INBOX"
	}
	return truncatePushStr(m, 128)
}

func (d *SQLDirectory) enqueueForOneDevice(cfg MobilePushConfig, dev MobilePushDevice, mbox, sender, subject string, unread int, now int64) (bool, error) {
	if !dev.Active || !providerEnabledInConfig(cfg, dev.Provider) {
		return false, nil
	}
	if !deviceWatchesMailbox(dev.Mailboxes, mbox) {
		return false, nil
	}
	pSender, pSubject := resolvePushPreview(cfg, dev, sender, subject)
	updated, err := d.tryCoalescePendingDelivery(dev.ID, mbox, unread, pSender, pSubject)
	if err != nil {
		return false, err
	}
	if updated {
		return true, nil
	}
	nextAt := now + int64(cfg.CoalesceSeconds)
	_, err = d.db.Exec(`
		INSERT INTO mobile_push_deliveries (
			device_id, domain_id, username, provider, event_type, mailbox,
			coalesced_count, unread_count, preview_sender, preview_subject,
			status, attempts, next_attempt_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'pending', 0, ?, ?)`,
		dev.ID, dev.DomainID, dev.Username, dev.Provider, MobilePushEventMailNew, mbox,
		unread, pSender, pSubject, nextAt, now,
	)
	return err == nil, err
}

func providerEnabledInConfig(cfg MobilePushConfig, provider string) bool {
	switch provider {
	case MobilePushProviderAPNs:
		return cfg.APNSEnabled
	case MobilePushProviderFCM:
		return cfg.FCMEnabled
	case MobilePushProviderUnifiedPush:
		return cfg.UnifiedPushEnabled
	}
	return false
}

func deviceWatchesMailbox(mailboxes []string, target string) bool {
	if len(mailboxes) == 0 {
		return strings.EqualFold(target, "INBOX")
	}
	for i := range mailboxes {
		if strings.EqualFold(strings.TrimSpace(mailboxes[i]), target) || strings.TrimSpace(mailboxes[i]) == "*" {
			return true
		}
	}
	return false
}

func resolvePushPreview(cfg MobilePushConfig, dev MobilePushDevice, sender, subject string) (string, string) {
	if dev.Protocol == MobilePushProtocolIMAPXApple {
		return "", ""
	}
	mode := cfg.PayloadMode
	if dev.PayloadModeOverride == MobilePushPayloadWakeup {
		mode = MobilePushPayloadWakeup
	}
	if mode != MobilePushPayloadPreview {
		return "", ""
	}
	return truncatePushStr(sender, 255), truncatePushStr(subject, 255)
}

func (d *SQLDirectory) tryCoalescePendingDelivery(deviceID int64, mbox string, unread int, pSender, pSubject string) (bool, error) {
	res, err := d.db.Exec(`
		UPDATE mobile_push_deliveries
		SET coalesced_count = coalesced_count + 1,
			unread_count = ?,
			preview_sender = ?,
			preview_subject = ?
		WHERE device_id = ? AND mailbox = ? AND status = 'pending' AND event_type = ?`,
		unread, pSender, pSubject, deviceID, mbox, MobilePushEventMailNew,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListDueMobilePushDeliveries returns pending or retry deliveries whose next_attempt_at <= now.
func (d *SQLDirectory) ListDueMobilePushDeliveries(now int64, limit int) (out []MobilePushDelivery, err error) {
	lim := clampPushLimit(limit, 50, 500)
	rows, err := d.db.Query(mobilePushDeliverySelect+`
		WHERE status IN ('pending', 'retry') AND next_attempt_at <= ?
		ORDER BY next_attempt_at ASC, id ASC LIMIT ?`, now, lim)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanMobilePushDelivery(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListMobilePushDeliveries returns recent delivery records matching f.
func (d *SQLDirectory) ListMobilePushDeliveries(f MobilePushDeliveryFilter) (out []MobilePushDelivery, err error) {
	where, args := buildDeliveryWhere(f)
	args = append(args, clampPushLimit(f.Limit, 100, 500))
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	rows, err := d.db.Query(mobilePushDeliverySelect+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanMobilePushDelivery(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func buildDeliveryWhere(f MobilePushDeliveryFilter) (string, []any) {
	var clauses []string
	var args []any
	if f.DomainID > 0 {
		clauses = append(clauses, "domain_id = ?")
		args = append(args, f.DomainID)
	}
	if u := strings.ToLower(strings.TrimSpace(f.Username)); u != "" {
		clauses = append(clauses, "username = ?")
		args = append(args, u)
	}
	if p := strings.ToLower(strings.TrimSpace(f.Provider)); p != "" {
		clauses = append(clauses, "provider = ?")
		args = append(args, p)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

const mobilePushDeliverySelect = `
	SELECT id, device_id, domain_id, username, provider, event_type, mailbox,
		coalesced_count, unread_count, preview_sender, preview_subject,
		status, attempts, http_status, response_preview, last_error,
		next_attempt_at, created_at, delivered_at
	FROM mobile_push_deliveries`

func scanMobilePushDelivery(s mobilePushScanner) (MobilePushDelivery, error) {
	var item MobilePushDelivery
	err := s.Scan(
		&item.ID, &item.DeviceID, &item.DomainID, &item.Username, &item.Provider, &item.EventType, &item.Mailbox,
		&item.CoalescedCount, &item.UnreadCount, &item.PreviewSender, &item.PreviewSubject,
		&item.Status, &item.Attempts, &item.HTTPStatus, &item.ResponsePreview, &item.LastError,
		&item.NextAttemptAt, &item.CreatedAt, &item.DeliveredAt,
	)
	return item, err
}

// MarkMobilePushDelivered records successful delivery and clears device failures.
func (d *SQLDirectory) MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error {
	_, err := d.db.Exec(`
		UPDATE mobile_push_deliveries
		SET status = 'delivered', attempts = attempts + 1, http_status = ?, response_preview = ?, last_error = '', delivered_at = ?
		WHERE id = ?`, httpStatus, truncatePushStr(preview, 512), now, deliveryID)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`
		UPDATE mobile_push_devices
		SET consecutive_failures = 0, last_error = '', last_pushed_at = ?, updated_at = ?
		WHERE id = ?`, now, now, deviceID)
	return err
}

// MarkMobilePushRetry schedules a retry with exponential backoff metadata.
func (d *SQLDirectory) MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error {
	msg := truncatePushStr(errMsg, 512)
	_, err := d.db.Exec(`
		UPDATE mobile_push_deliveries
		SET status = 'retry', attempts = ?, http_status = ?, response_preview = ?, last_error = ?, next_attempt_at = ?
		WHERE id = ?`, attempts, httpStatus, truncatePushStr(preview, 512), msg, nextAttempt, deliveryID)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`
		UPDATE mobile_push_devices
		SET consecutive_failures = consecutive_failures + 1, last_error = ?, updated_at = ?
		WHERE id = ?`, msg, now, deviceID)
	return err
}

// MarkMobilePushFailed marks a delivery permanently failed without deactivating the device.
func (d *SQLDirectory) MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	msg := truncatePushStr(errMsg, 512)
	_, err := d.db.Exec(`
		UPDATE mobile_push_deliveries
		SET status = 'failed', attempts = ?, http_status = ?, response_preview = ?, last_error = ?
		WHERE id = ?`, attempts, httpStatus, truncatePushStr(preview, 512), msg, deliveryID)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`
		UPDATE mobile_push_devices
		SET consecutive_failures = consecutive_failures + 1, last_error = ?, updated_at = ?
		WHERE id = ?`, msg, now, deviceID)
	return err
}

// MarkMobilePushDeadToken records dead_token delivery failure and disables the device.
func (d *SQLDirectory) MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	msg := truncatePushStr(errMsg, 512)
	_, err := d.db.Exec(`
		UPDATE mobile_push_deliveries
		SET status = 'dead_token', attempts = ?, http_status = ?, response_preview = ?, last_error = ?
		WHERE id = ?`, attempts, httpStatus, truncatePushStr(preview, 512), msg, deliveryID)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`
		UPDATE mobile_push_devices
		SET active = 0, status = 'invalid', consecutive_failures = consecutive_failures + 1, last_error = ?, updated_at = ?
		WHERE id = ?`, msg, now, deviceID)
	return err
}

// RecordMobilePushTestDelivery logs an immediate synthetic test push result.
func (d *SQLDirectory) RecordMobilePushTestDelivery(dev MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error {
	deliveredAt := int64(0)
	if status == MobilePushDeliveryDelivered {
		deliveredAt = now
	}
	_, err := d.db.Exec(`
		INSERT INTO mobile_push_deliveries (
			device_id, domain_id, username, provider, event_type, mailbox,
			coalesced_count, unread_count, preview_sender, preview_subject,
			status, attempts, http_status, response_preview, last_error,
			next_attempt_at, created_at, delivered_at
		) VALUES (?, ?, ?, ?, ?, 'INBOX', 1, 0, '', '', ?, 1, ?, ?, ?, ?, ?, ?)`,
		dev.ID, dev.DomainID, dev.Username, dev.Provider, MobilePushEventTest,
		status, httpStatus, truncatePushStr(preview, 512), truncatePushStr(errMsg, 512),
		now, now, deliveredAt,
	)
	if err != nil {
		return err
	}
	if status == MobilePushDeliveryDeadToken {
		_, err = d.db.Exec(`UPDATE mobile_push_devices SET active = 0, status = 'invalid', last_error = ?, updated_at = ? WHERE id = ?`, truncatePushStr(errMsg, 512), now, dev.ID)
		return err
	}
	if status == MobilePushDeliveryDelivered {
		_, err = d.db.Exec(`UPDATE mobile_push_devices SET consecutive_failures = 0, last_error = '', last_pushed_at = ?, updated_at = ? WHERE id = ?`, now, now, dev.ID)
		return err
	}
	return nil
}

// PruneMobilePushDeliveries removes terminal deliveries older than beforeCreatedAt.
func (d *SQLDirectory) PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error) {
	res, err := d.db.Exec(`
		DELETE FROM mobile_push_deliveries
		WHERE created_at < ? AND status IN ('delivered', 'failed', 'dead_token')`, beforeCreatedAt)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetMobilePushSummary returns device and delivery counters optionally scoped to domainID.
func (d *SQLDirectory) GetMobilePushSummary(domainID int64, since int64) (MobilePushSummary, error) {
	var out MobilePushSummary
	if err := d.fillDeviceSummary(&out, domainID); err != nil {
		return out, err
	}
	if err := d.fillDeliverySummary(&out, domainID, since); err != nil {
		return out, err
	}
	return out, nil
}

func (d *SQLDirectory) fillDeviceSummary(out *MobilePushSummary, domainID int64) error {
	q := `SELECT
		COALESCE(SUM(CASE WHEN active = 1 AND status = 'active' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'invalid' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN active = 1 AND provider = 'apns' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN active = 1 AND provider = 'fcm' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN active = 1 AND provider = 'unifiedpush' THEN 1 ELSE 0 END), 0)
	FROM mobile_push_devices`
	var args []any
	if domainID > 0 {
		q += ` WHERE domain_id = ?`
		args = append(args, domainID)
	}
	return d.db.QueryRow(q, args...).Scan(
		&out.ActiveDevices, &out.InvalidDevices, &out.APNSDevices, &out.FCMDevices, &out.UnifiedPushDev,
	)
}

func (d *SQLDirectory) fillDeliverySummary(out *MobilePushSummary, domainID int64, since int64) error {
	q := `SELECT
		COALESCE(SUM(CASE WHEN status IN ('pending', 'retry') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'dead_token' THEN 1 ELSE 0 END), 0)
	FROM mobile_push_deliveries WHERE created_at >= ?`
	args := []any{since}
	if domainID > 0 {
		q += ` AND domain_id = ?`
		args = append(args, domainID)
	}
	return d.db.QueryRow(q, args...).Scan(
		&out.PendingDeliveries, &out.DeliveredCount, &out.FailedCount, &out.DeadTokenCount,
	)
}

// ParseCSVHostList splits comma or whitespace-separated host entries into lowercase names.
func ParseCSVHostList(raw string) []string {
	var out []string
	for part := range strings.FieldsFuncSeq(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		h := strings.ToLower(strings.TrimSpace(part))
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}
