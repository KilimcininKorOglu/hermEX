package directory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"hermex/internal/logging"
)

// Webhook subscription scopes, delivery statuses, and event catalog constants.
const (
	WebhookScopeGlobal = "global"
	WebhookScopeDomain = "domain"

	WebhookDeliveryPending    = "pending"
	WebhookDeliveryRetry      = "retry"
	WebhookDeliveryDelivered  = "delivered"
	WebhookDeliveryDeadLetter = "dead_letter"

	DefaultWebhookMaxAttempts        = 5
	MaxWebhookMaxAttempts            = 10
	DefaultWebhookAutoPauseThreshold = 20
	DefaultWebhookSecretGraceHours   = 24
	DefaultWebhookRetentionDays      = 30

	WebhookEventMailDeliveredInbound         = "mail.delivered.inbound"
	WebhookEventMailDeliveredOutbound        = "mail.delivered.outbound"
	WebhookEventMailBounced                  = "mail.bounced"
	WebhookEventMailDeferred                 = "mail.deferred"
	WebhookEventDLPViolation                 = "dlp.violation"
	WebhookEventQuarantineAVHeld             = "quarantine.av.held"
	WebhookEventQuarantineAVReleased         = "quarantine.av.released"
	WebhookEventQuarantineAVDeleted          = "quarantine.av.deleted"
	WebhookEventQuarantineAVReleaseReq       = "quarantine.av.release_requested"
	WebhookEventQuarantineAVReleaseDenied    = "quarantine.av.release_denied"
	WebhookEventQuarantineSpamHeld           = "quarantine.spam.held"
	WebhookEventQuarantinePhishingReported   = "quarantine.phishing.reported"
	WebhookEventQuarantinePhishingDecided    = "quarantine.phishing.decided"
	WebhookEventZAPCompleted                 = "security.zap.completed"
	WebhookEventZAPRolledBack                = "security.zap.rolled_back"
	WebhookEventBECDetected                  = "security.bec.detected"
	WebhookEventSecuritySpamTrapHit          = "security.spam_trap.hit"
	WebhookEventSecuritySpamTrapBlocked      = "security.spam_trap.blocked"
	WebhookEventSecurityIPBanned             = "security.ip.banned"
	WebhookEventSecurityIPUnbanned           = "security.ip.unbanned"
	WebhookEventDirectoryUserCreated         = "directory.user.created"
	WebhookEventDirectoryUserUpdated         = "directory.user.updated"
	WebhookEventDirectoryUserDeleted         = "directory.user.deleted"
	WebhookEventDirectoryUserPasswordChange  = "directory.user.password_changed"
	WebhookEventDirectoryDomainCreated       = "directory.domain.created"
	WebhookEventDirectoryDomainUpdated       = "directory.domain.updated"
	WebhookEventDirectoryDomainDeleted       = "directory.domain.deleted"
	WebhookEventDirectoryGrantExpiring       = "directory.grant.expiring"
	WebhookEventDirectoryGrantExpired        = "directory.grant.expired"
	WebhookEventDirectorySPFDrift            = "directory.spf.drift"
	WebhookEventDNSSyncDrift                 = "dns.sync.drift"
	WebhookEventDNSSyncRepaired              = "dns.sync.repaired"
	WebhookEventDNSSyncFailed                = "dns.sync.failed"
	WebhookEventMailboxQuotaWarning          = "mailbox.quota.warning"
	WebhookEventMailboxQuotaCleared          = "mailbox.quota.cleared"
	WebhookEventClusterPodDrainStarted       = "cluster.pod.drain_started"
	WebhookEventClusterPodMaintenanceEntered = "cluster.pod.maintenance_entered"
	WebhookEventClusterPodDrainFailed        = "cluster.pod.drain_failed"
	WebhookEventClusterPodResumed            = "cluster.pod.resumed"
	WebhookEventEgressDNSBLListed            = "egress.dnsbl.listed"
	WebhookEventEgressDNSBLDelisted          = "egress.dnsbl.delisted"
	WebhookEventEgressDNSBLAutoPaused        = "egress.dnsbl.auto_paused"
	WebhookEventEgressDNSBLAutoResumed       = "egress.dnsbl.auto_resumed"
	WebhookEventConfigDriftDetected          = "config.drift.detected"
	WebhookEventConfigApplied                = "config.applied"
	WebhookEventTest                         = "webhook.test"
)

// AllWebhookEventTypes lists concrete event types in stable order.
func AllWebhookEventTypes() []string {
	return []string{
		WebhookEventMailDeliveredInbound,
		WebhookEventMailDeliveredOutbound,
		WebhookEventMailBounced,
		WebhookEventMailDeferred,
		WebhookEventDLPViolation,
		WebhookEventQuarantineAVHeld,
		WebhookEventQuarantineAVReleased,
		WebhookEventQuarantineAVDeleted,
		WebhookEventQuarantineAVReleaseReq,
		WebhookEventQuarantineAVReleaseDenied,
		WebhookEventQuarantineSpamHeld,
		WebhookEventQuarantinePhishingReported,
		WebhookEventQuarantinePhishingDecided,
		WebhookEventZAPCompleted,
		WebhookEventZAPRolledBack,
		WebhookEventBECDetected,
		WebhookEventSecuritySpamTrapHit,
		WebhookEventSecuritySpamTrapBlocked,
		WebhookEventSecurityIPBanned,
		WebhookEventSecurityIPUnbanned,
		WebhookEventDirectoryUserCreated,
		WebhookEventDirectoryUserUpdated,
		WebhookEventDirectoryUserDeleted,
		WebhookEventDirectoryUserPasswordChange,
		WebhookEventDirectoryDomainCreated,
		WebhookEventDirectoryDomainUpdated,
		WebhookEventDirectoryDomainDeleted,
		WebhookEventDirectoryGrantExpiring,
		WebhookEventDirectoryGrantExpired,
		WebhookEventDirectorySPFDrift,
		WebhookEventDNSSyncDrift,
		WebhookEventDNSSyncRepaired,
		WebhookEventDNSSyncFailed,
		WebhookEventMailboxQuotaWarning,
		WebhookEventMailboxQuotaCleared,
		WebhookEventClusterPodDrainStarted,
		WebhookEventClusterPodMaintenanceEntered,
		WebhookEventClusterPodDrainFailed,
		WebhookEventClusterPodResumed,
		WebhookEventEgressDNSBLListed,
		WebhookEventEgressDNSBLDelisted,
		WebhookEventEgressDNSBLAutoPaused,
		WebhookEventEgressDNSBLAutoResumed,
		WebhookEventConfigDriftDetected,
		WebhookEventConfigApplied,
		WebhookEventTest,
	}
}

// AllWebhookPatterns lists wildcards and concrete event types accepted in subscriptions.
func AllWebhookPatterns() []string {
	out := []string{"*", "mail.*", "mailbox.*", "mailbox.quota.*", "cluster.*", "cluster.pod.*", "egress.*", "egress.dnsbl.*", "config.*", "dlp.*", "quarantine.*", "quarantine.av.*", "quarantine.phishing.*", "security.*", "security.zap.*", "security.bec.*", "directory.*", "directory.user.*", "directory.domain.*", "directory.grant.*", "directory.spf.*", "dns.*", "dns.sync.*"}
	return append(out, AllWebhookEventTypes()...)
}

// ValidWebhookEventPattern reports whether pat is an exact event type or valid wildcard.
func ValidWebhookEventPattern(pat string) bool {
	return slices.Contains(AllWebhookPatterns(), strings.TrimSpace(pat))
}

// WebhookEventMatches reports whether any pattern in patterns matches eventType.
func WebhookEventMatches(patterns []string, eventType string) bool {
	for idx := range patterns {
		if singleWebhookPatternMatch(patterns[idx], eventType) {
			return true
		}
	}
	return false
}

func singleWebhookPatternMatch(pat, eventType string) bool {
	pat = strings.TrimSpace(pat)
	if pat == "*" || pat == eventType {
		return true
	}
	if prefix, ok := strings.CutSuffix(pat, ".*"); ok && prefix != "" {
		return strings.HasPrefix(eventType, prefix+".")
	}
	return false
}

// WebhookSubscription configures an event-driven signed HTTPS/HTTP webhook endpoint.
type WebhookSubscription struct {
	ID                  int64    `json:"id"`
	Name                string   `json:"name"`
	ScopeType           string   `json:"scope_type"`
	DomainID            int64    `json:"domain_id"`
	DomainName          string   `json:"domain_name"`
	URL                 string   `json:"url"`
	Secret              string   `json:"-"`
	SecretSet           bool     `json:"secret_set"`
	PrevSecret          string   `json:"-"`
	PrevSecretActive    bool     `json:"prev_secret_active"`
	PrevExpiresAt       int64    `json:"prev_expires_at"`
	Events              []string `json:"events"`
	CustomHeaders       string   `json:"-"`
	CustomHeadersSet    bool     `json:"custom_headers_set"`
	Enabled             bool     `json:"enabled"`
	Paused              bool     `json:"paused"`
	PausedReason        string   `json:"paused_reason"`
	AllowInternal       bool     `json:"allow_internal"`
	IncludeSubject      bool     `json:"include_subject"`
	MaxAttempts         int      `json:"max_attempts"`
	ConsecutiveFailures int      `json:"consecutive_failures"`
	LastDeliveryAt      int64    `json:"last_delivery_at"`
	LastStatusCode      int      `json:"last_status_code"`
	LastError           string   `json:"last_error"`
	CreatedAt           int64    `json:"created_at"`
	UpdatedAt           int64    `json:"updated_at"`
}

// WebhookDelivery records one queued or completed event delivery in the MariaDB outbox.
type WebhookDelivery struct {
	ID               int64  `json:"id"`
	SubscriptionID   int64  `json:"subscription_id"`
	SubscriptionName string `json:"subscription_name"`
	DeliveryUID      string `json:"delivery_uid"`
	EventType        string `json:"event_type"`
	DomainID         int64  `json:"domain_id"`
	DomainName       string `json:"domain_name"`
	PayloadJSON      string `json:"payload_json,omitempty"`
	Status           string `json:"status"`
	Attempts         int    `json:"attempts"`
	MaxAttempts      int    `json:"max_attempts"`
	NextAttemptAt    int64  `json:"next_attempt_at"`
	LastStatusCode   int    `json:"last_status_code"`
	LastError        string `json:"last_error"`
	ResponsePreview  string `json:"response_preview"`
	OccurredAt       int64  `json:"occurred_at"`
	DeliveredAt      int64  `json:"delivered_at"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
}

// WebhookEvent describes one domain or global event emitted by hermEX daemons.
type WebhookEvent struct {
	EventType  string
	DomainID   int64
	DomainName string
	Actor      string
	Subject    string
	Data       map[string]any
	OccurredAt int64
}

// WebhookDeliveryFilter narrows queries to ListWebhookDeliveries.
type WebhookDeliveryFilter struct {
	SubscriptionID int64
	DomainIDs      []int64
	All            bool
	Status         string
	EventType      string
	Limit          int
}

const webhookSubCols = `id, name, scope_type, domain_id, domain_name, url, secret_enc, prev_secret_enc, prev_expires_at,
	events_json, custom_headers_enc, enabled, paused, paused_reason, allow_internal, include_subject,
	max_attempts, consecutive_fails, last_delivery_at, last_status_code, last_error, created_at, updated_at`

const webhookDeliveryCols = `d.id, d.subscription_id, COALESCE(s.name, ''), d.delivery_uid, d.event_type, d.domain_id, d.domain_name,
	d.payload_json, d.status, d.attempts, d.max_attempts, d.next_attempt_at, d.last_status_code,
	d.last_error, d.response_preview, d.occurred_at, d.delivered_at, d.created_at, d.updated_at`

func normalizeWebhookSubscription(s WebhookSubscription) (WebhookSubscription, error) {
	s.Name = strings.TrimSpace(s.Name)
	s.ScopeType = strings.ToLower(strings.TrimSpace(s.ScopeType))
	s.DomainName = strings.ToLower(strings.TrimSpace(s.DomainName))
	s.URL = strings.TrimSpace(s.URL)
	if s.Name == "" || s.URL == "" {
		return s, errors.New("directory: webhook name and url are required")
	}
	if err := validateWebhookScope(&s); err != nil {
		return s, err
	}
	cleanEvents, err := normalizeWebhookEvents(s.Events)
	if err != nil {
		return s, err
	}
	s.Events = cleanEvents
	s.MaxAttempts = clampWebhookAttempts(s.MaxAttempts)
	return s, nil
}

func validateWebhookScope(s *WebhookSubscription) error {
	if s.ScopeType == "" {
		s.ScopeType = WebhookScopeGlobal
	}
	switch s.ScopeType {
	case WebhookScopeGlobal:
		s.DomainID = 0
		s.DomainName = ""
		return nil
	case WebhookScopeDomain:
		if s.DomainID <= 0 {
			return errors.New("directory: domain_id is required for domain-scoped webhooks")
		}
		return nil
	default:
		return fmt.Errorf("directory: invalid webhook scope_type %q", s.ScopeType)
	}
}

func clampWebhookAttempts(n int) int {
	if n <= 0 {
		return DefaultWebhookMaxAttempts
	}
	if n > MaxWebhookMaxAttempts {
		return MaxWebhookMaxAttempts
	}
	return n
}

func normalizeWebhookEvents(events []string) ([]string, error) {
	seen := make(map[string]bool, len(events))
	out := make([]string, 0, len(events))
	for idx := range events {
		p := strings.TrimSpace(events[idx])
		if p == "" {
			continue
		}
		if !ValidWebhookEventPattern(p) {
			return nil, fmt.Errorf("directory: unsupported webhook event pattern %q", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("directory: at least one webhook event pattern is required")
	}
	return out, nil
}

func (d *SQLDirectory) scanWebhookSub(row interface{ Scan(...any) error }) (WebhookSubscription, error) {
	var s WebhookSubscription
	var encSec, encPrev, eventsRaw, encHdrs string
	var en, paused, allowInt, inclSubj int
	err := row.Scan(
		&s.ID, &s.Name, &s.ScopeType, &s.DomainID, &s.DomainName, &s.URL,
		&encSec, &encPrev, &s.PrevExpiresAt, &eventsRaw, &encHdrs,
		&en, &paused, &s.PausedReason, &allowInt, &inclSubj,
		&s.MaxAttempts, &s.ConsecutiveFailures, &s.LastDeliveryAt,
		&s.LastStatusCode, &s.LastError, &s.CreatedAt, &s.UpdatedAt,
	)
	if err != nil {
		return WebhookSubscription{}, err
	}
	if err := d.unwrapWebhookSubFields(&s, encSec, encPrev, encHdrs); err != nil {
		return WebhookSubscription{}, err
	}
	s.Enabled = en != 0
	s.Paused = paused != 0
	s.AllowInternal = allowInt != 0
	s.IncludeSubject = inclSubj != 0
	s.PrevSecretActive = s.PrevSecret != "" && s.PrevExpiresAt > time.Now().Unix()
	if err := json.Unmarshal([]byte(eventsRaw), &s.Events); err != nil {
		s.Events = nil
	}
	return s, nil
}

func (d *SQLDirectory) unwrapWebhookSubFields(s *WebhookSubscription, encSec, encPrev, encHdrs string) error {
	sec, err := d.unwrapKey(wrapWebhookSecret, encSec)
	if err != nil {
		return err
	}
	prev, err := d.unwrapKey(wrapWebhookPrevSecret, encPrev)
	if err != nil {
		return err
	}
	hdrs, err := d.unwrapKey(wrapWebhookHeaders, encHdrs)
	if err != nil {
		return err
	}
	s.Secret = sec.plain
	s.SecretSet = sec.plain != ""
	s.PrevSecret = prev.plain
	s.CustomHeaders = hdrs.plain
	s.CustomHeadersSet = hdrs.plain != ""
	return nil
}

func (d *SQLDirectory) resolveWebhookDomainName(domainID int64) string {
	if domainID <= 0 {
		return ""
	}
	var name string
	if err := d.db.QueryRow(`SELECT domainname FROM domains WHERE id = ?`, domainID).Scan(&name); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// ListWebhookSubscriptions returns subscriptions visible to all or scoped domainIDs.
func (d *SQLDirectory) ListWebhookSubscriptions(all bool, domainIDs []int64) ([]WebhookSubscription, error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	where := ""
	var args []any
	if !all {
		ph := strings.Repeat("?,", len(domainIDs))
		ph = ph[:len(ph)-1]
		where = ` WHERE scope_type = 'domain' AND domain_id IN (` + ph + `)`
		for idx := range domainIDs {
			args = append(args, domainIDs[idx])
		}
	}
	q := `SELECT ` + webhookSubCols + ` FROM webhook_subscriptions` + where + ` ORDER BY scope_type, domain_id, name, id`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (WebhookSubscription, error) {
		return d.scanWebhookSub(rows)
	})
}

// GetWebhookSubscription returns one webhook subscription by ID.
func (d *SQLDirectory) GetWebhookSubscription(id int64) (WebhookSubscription, bool, error) {
	row := d.db.QueryRow(`SELECT `+webhookSubCols+` FROM webhook_subscriptions WHERE id = ?`, id)
	s, err := d.scanWebhookSub(row)
	if errors.Is(err, sql.ErrNoRows) {
		return WebhookSubscription{}, false, nil
	}
	if err != nil {
		return WebhookSubscription{}, false, err
	}
	return s, true, nil
}

// CreateWebhookSubscription stores a new webhook subscription with encrypted secrets and headers.
func (d *SQLDirectory) CreateWebhookSubscription(s WebhookSubscription) (int64, error) {
	clean, err := normalizeWebhookSubscription(s)
	if err != nil {
		return 0, err
	}
	if clean.Secret == "" {
		return 0, errors.New("directory: webhook secret is required")
	}
	if clean.DomainID > 0 && clean.DomainName == "" {
		clean.DomainName = d.resolveWebhookDomainName(clean.DomainID)
	}
	secEnc, prevEnc, hdrEnc, evJSON, err := d.marshalWebhookSubSecrets(clean)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO webhook_subscriptions
		   (name, scope_type, domain_id, domain_name, url, secret_enc, prev_secret_enc, prev_expires_at,
		    events_json, custom_headers_enc, enabled, paused, paused_reason, allow_internal, include_subject,
		    max_attempts, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?, ?, ?)`,
		clean.Name, clean.ScopeType, clean.DomainID, clean.DomainName, clean.URL,
		secEnc, prevEnc, clean.PrevExpiresAt, evJSON, hdrEnc,
		boolInt(clean.Enabled), boolInt(clean.AllowInternal), boolInt(clean.IncludeSubject),
		clean.MaxAttempts, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *SQLDirectory) marshalWebhookSubSecrets(s WebhookSubscription) (secEnc, prevEnc, hdrEnc, evJSON string, err error) {
	secEnc, err = d.wrapKey(wrapWebhookSecret, s.Secret)
	if err != nil {
		return "", "", "", "", err
	}
	prevEnc, err = d.wrapKey(wrapWebhookPrevSecret, s.PrevSecret)
	if err != nil {
		return "", "", "", "", err
	}
	hdrEnc, err = d.wrapKey(wrapWebhookHeaders, s.CustomHeaders)
	if err != nil {
		return "", "", "", "", err
	}
	evBytes, err := json.Marshal(s.Events)
	if err != nil {
		return "", "", "", "", err
	}
	return secEnc, prevEnc, hdrEnc, string(evBytes), nil
}

// UpdateWebhookSubscription updates subscription settings while preserving secrets/headers if left empty.
func (d *SQLDirectory) UpdateWebhookSubscription(s WebhookSubscription) (bool, error) {
	clean, err := normalizeWebhookSubscription(s)
	if err != nil {
		return false, err
	}
	cur, found, err := d.GetWebhookSubscription(clean.ID)
	if err != nil || !found {
		return false, err
	}
	preserveWebhookSecrets(&clean, cur)
	if clean.DomainID > 0 && clean.DomainName == "" {
		clean.DomainName = d.resolveWebhookDomainName(clean.DomainID)
	}
	secEnc, prevEnc, hdrEnc, evJSON, err := d.marshalWebhookSubSecrets(clean)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE webhook_subscriptions
		    SET name=?, scope_type=?, domain_id=?, domain_name=?, url=?, secret_enc=?, prev_secret_enc=?,
		        prev_expires_at=?, events_json=?, custom_headers_enc=?, enabled=?, allow_internal=?,
		        include_subject=?, max_attempts=?, updated_at=?
		  WHERE id=?`,
		clean.Name, clean.ScopeType, clean.DomainID, clean.DomainName, clean.URL,
		secEnc, prevEnc, clean.PrevExpiresAt, evJSON, hdrEnc,
		boolInt(clean.Enabled), boolInt(clean.AllowInternal), boolInt(clean.IncludeSubject),
		clean.MaxAttempts, time.Now().Unix(), clean.ID)
}

func preserveWebhookSecrets(clean *WebhookSubscription, cur WebhookSubscription) {
	if clean.Secret == "" {
		clean.Secret = cur.Secret
	}
	if clean.PrevSecret == "" {
		clean.PrevSecret = cur.PrevSecret
		clean.PrevExpiresAt = cur.PrevExpiresAt
	}
	if clean.CustomHeaders == "" {
		clean.CustomHeaders = cur.CustomHeaders
	}
}

// RotateWebhookSecret replaces the primary signing secret while retaining the old one until prevExpiresAt.
func (d *SQLDirectory) RotateWebhookSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error) {
	if strings.TrimSpace(newSecret) == "" {
		return false, errors.New("directory: new webhook secret is required")
	}
	cur, found, err := d.GetWebhookSubscription(id)
	if err != nil || !found {
		return false, err
	}
	secEnc, err := d.wrapKey(wrapWebhookSecret, newSecret)
	if err != nil {
		return false, err
	}
	prevEnc, err := d.wrapKey(wrapWebhookPrevSecret, cur.Secret)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE webhook_subscriptions SET secret_enc=?, prev_secret_enc=?, prev_expires_at=?, updated_at=? WHERE id=?`,
		secEnc, prevEnc, prevExpiresAt, time.Now().Unix(), id)
}

// SetWebhookPaused toggles circuit-breaker pause state on a subscription.
func (d *SQLDirectory) SetWebhookPaused(id int64, paused bool, reason string) (bool, error) {
	if !paused {
		reason = ""
	}
	return execRowsAffected(d.db,
		`UPDATE webhook_subscriptions
		    SET paused=?, paused_reason=?, consecutive_fails=CASE WHEN ?=0 THEN 0 ELSE consecutive_fails END, updated_at=?
		  WHERE id=?`,
		boolInt(paused), capString(reason, 255), boolInt(paused), time.Now().Unix(), id)
}

// DeleteWebhookSubscription removes one webhook subscription and cascades its deliveries.
func (d *SQLDirectory) DeleteWebhookSubscription(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM webhook_subscriptions WHERE id = ?`, id)
}

func newDeliveryUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "msg_" + hex.EncodeToString(raw[:]), nil
}

func buildWebhookDeliveryPayload(sub WebhookSubscription, ev WebhookEvent, uid string) ([]byte, error) {
	data := make(map[string]any, len(ev.Data)+1)
	maps.Copy(data, ev.Data)
	if sub.IncludeSubject && ev.Subject != "" {
		data["subject"] = capString(ev.Subject, 255)
	}
	envelope := map[string]any{
		"id":          uid,
		"event":       ev.EventType,
		"occurred_at": ev.OccurredAt,
		"domain_id":   ev.DomainID,
		"domain":      ev.DomainName,
		"actor":       ev.Actor,
		"data":        data,
	}
	return json.Marshal(envelope)
}

// EnqueueWebhookEvent persists one pending delivery row per matching active subscription.
func (d *SQLDirectory) EnqueueWebhookEvent(ev WebhookEvent) (int, error) {
	if ev.EventType == "" {
		return 0, errors.New("directory: event_type is required")
	}
	if ev.OccurredAt <= 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	if ev.DomainID > 0 && ev.DomainName == "" {
		ev.DomainName = d.resolveWebhookDomainName(ev.DomainID)
	}
	subs, err := d.listMatchingActiveWebhookSubs(ev.DomainID, ev.EventType)
	if err != nil || len(subs) == 0 {
		return 0, err
	}
	return d.insertMatchedWebhookDeliveries(subs, ev)
}

func (d *SQLDirectory) listMatchingActiveWebhookSubs(domainID int64, eventType string) ([]WebhookSubscription, error) {
	q := `SELECT ` + webhookSubCols + ` FROM webhook_subscriptions
		WHERE enabled = 1 AND paused = 0 AND (scope_type = 'global' OR (scope_type = 'domain' AND domain_id = ?))
		ORDER BY id`
	all, err := queryRows(d.db, q, []any{domainID}, func(rows *sql.Rows) (WebhookSubscription, error) {
		return d.scanWebhookSub(rows)
	})
	if err != nil {
		return nil, err
	}
	var matched []WebhookSubscription
	for idx := range all {
		if WebhookEventMatches(all[idx].Events, eventType) {
			matched = append(matched, all[idx])
		}
	}
	return matched, nil
}

func (d *SQLDirectory) insertMatchedWebhookDeliveries(subs []WebhookSubscription, ev WebhookEvent) (int, error) {
	now := time.Now().Unix()
	count := 0
	for idx := range subs {
		sub := subs[idx]
		uid, err := newDeliveryUID()
		if err != nil {
			return count, err
		}
		payload, err := buildWebhookDeliveryPayload(sub, ev, uid)
		if err != nil {
			return count, err
		}
		_, ierr := d.db.Exec(
			`INSERT INTO webhook_deliveries
			   (subscription_id, delivery_uid, event_type, domain_id, domain_name, payload_json, status,
			    attempts, max_attempts, next_attempt_at, occurred_at, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
			sub.ID, uid, ev.EventType, ev.DomainID, capString(ev.DomainName, 255), string(payload),
			WebhookDeliveryPending, clampWebhookAttempts(sub.MaxAttempts), now, ev.OccurredAt, now, now)
		if ierr != nil {
			return count, ierr
		}
		count++
	}
	return count, nil
}

// EmitWebhookEvent enqueues ev best-effort without failing the caller on transient errors.
func (d *SQLDirectory) EmitWebhookEvent(ev WebhookEvent) {
	if d == nil || d.db == nil {
		return
	}
	if _, err := d.EnqueueWebhookEvent(ev); err != nil {
		d.warn("webhook.enqueue_fail", err, logging.Fields{"event": ev.EventType})
	}
}

func scanWebhookDelivery(row interface{ Scan(...any) error }) (WebhookDelivery, error) {
	var deliv WebhookDelivery
	err := row.Scan(
		&deliv.ID, &deliv.SubscriptionID, &deliv.SubscriptionName, &deliv.DeliveryUID,
		&deliv.EventType, &deliv.DomainID, &deliv.DomainName, &deliv.PayloadJSON,
		&deliv.Status, &deliv.Attempts, &deliv.MaxAttempts, &deliv.NextAttemptAt,
		&deliv.LastStatusCode, &deliv.LastError, &deliv.ResponsePreview,
		&deliv.OccurredAt, &deliv.DeliveredAt, &deliv.CreatedAt, &deliv.UpdatedAt,
	)
	return deliv, err
}

// ListDueWebhookDeliveries returns pending/retry deliveries ready for dispatch at now.
func (d *SQLDirectory) ListDueWebhookDeliveries(now int64, limit int) ([]WebhookDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + webhookDeliveryCols + `
		FROM webhook_deliveries d
		JOIN webhook_subscriptions s ON s.id = d.subscription_id
		WHERE d.status IN ('pending', 'retry') AND d.next_attempt_at <= ? AND s.enabled = 1 AND s.paused = 0
		ORDER BY d.next_attempt_at ASC, d.id ASC
		LIMIT ?`
	return queryRows(d.db, q, []any{now, limit}, func(rows *sql.Rows) (WebhookDelivery, error) {
		return scanWebhookDelivery(rows)
	})
}

// MarkWebhookDeliverySuccess records a successful 2xx webhook response and resets failure counters.
func (d *SQLDirectory) MarkWebhookDeliverySuccess(deliveryID, subID int64, statusCode int, preview string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE webhook_deliveries
		    SET status=?, attempts=attempts+1, last_status_code=?, last_error='', response_preview=?,
		        delivered_at=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryDelivered, statusCode, capString(preview, 512), now, now, deliveryID); err != nil {
		return err
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE webhook_subscriptions
		    SET consecutive_fails=0, last_delivery_at=?, last_status_code=?, last_error='', updated_at=?
		  WHERE id=?`,
		now, statusCode, now, subID)
}

// MarkWebhookDeliveryRetry schedules a delivery retry and updates subscription health telemetry.
func (d *SQLDirectory) MarkWebhookDeliveryRetry(deliveryID, subID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE webhook_deliveries
		    SET status=?, attempts=?, next_attempt_at=?, last_status_code=?, last_error=?, response_preview=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryRetry, attempts, nextAttemptAt, statusCode, capString(errMsg, 512), capString(preview, 512), now, deliveryID); err != nil {
		return err
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE webhook_subscriptions
		    SET consecutive_fails=consecutive_fails+1, last_delivery_at=?, last_status_code=?, last_error=?, updated_at=?
		  WHERE id=?`,
		now, statusCode, capString(errMsg, 512), now, subID)
}

// MarkWebhookDeliveryDeadLetter permanently retires one delivery and auto-pauses when threshold/force applies.
func (d *SQLDirectory) MarkWebhookDeliveryDeadLetter(deliveryID, subID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE webhook_deliveries
		    SET status=?, attempts=?, last_status_code=?, last_error=?, response_preview=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryDeadLetter, attempts, statusCode, capString(errMsg, 512), capString(preview, 512), now, deliveryID); err != nil {
		return err
	}
	if err := execNoRes(d.db, context.Background(),
		`UPDATE webhook_subscriptions
		    SET consecutive_fails=consecutive_fails+1, last_delivery_at=?, last_status_code=?, last_error=?, updated_at=?
		  WHERE id=?`,
		now, statusCode, capString(errMsg, 512), now, subID); err != nil {
		return err
	}
	return d.applyWebhookAutoPause(subID, autoPauseThreshold, forcePauseReason, now)
}

func (d *SQLDirectory) applyWebhookAutoPause(subID int64, autoPauseThreshold int, forcePauseReason string, now int64) error {
	if forcePauseReason != "" {
		return execNoRes(d.db, context.Background(),
			`UPDATE webhook_subscriptions SET paused=1, paused_reason=?, updated_at=? WHERE id=?`,
			capString(forcePauseReason, 255), now, subID)
	}
	if autoPauseThreshold > 0 {
		reason := fmt.Sprintf("auto-paused after %d consecutive failures", autoPauseThreshold)
		return execNoRes(d.db, context.Background(),
			`UPDATE webhook_subscriptions SET paused=1, paused_reason=?, updated_at=?
			  WHERE id=? AND consecutive_fails >= ? AND paused=0`,
			capString(reason, 255), now, subID, autoPauseThreshold)
	}
	return nil
}

// ListWebhookDeliveries lists recent webhook deliveries filtered by scope, subscription, status, or event.
func (d *SQLDirectory) ListWebhookDeliveries(f WebhookDeliveryFilter) ([]WebhookDelivery, error) {
	if !f.All && len(f.DomainIDs) == 0 {
		return nil, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	where, args := buildWebhookDeliveryWhere(f)
	args = append(args, limit)
	q := `SELECT ` + webhookDeliveryCols + ` FROM webhook_deliveries d LEFT JOIN webhook_subscriptions s ON s.id = d.subscription_id` +
		where + ` ORDER BY d.id DESC LIMIT ?`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (WebhookDelivery, error) {
		return scanWebhookDelivery(rows)
	})
}

func buildWebhookDeliveryWhere(f WebhookDeliveryFilter) (string, []any) {
	var conds []string
	var args []any
	if !f.All {
		ph := strings.Repeat("?,", len(f.DomainIDs))
		ph = ph[:len(ph)-1]
		conds = append(conds, `(s.scope_type = 'domain' AND s.domain_id IN (`+ph+`))`)
		for idx := range f.DomainIDs {
			args = append(args, f.DomainIDs[idx])
		}
	}
	if f.SubscriptionID > 0 {
		conds = append(conds, `d.subscription_id = ?`)
		args = append(args, f.SubscriptionID)
	}
	if strings.TrimSpace(f.Status) != "" {
		conds = append(conds, `d.status = ?`)
		args = append(args, strings.TrimSpace(f.Status))
	}
	if strings.TrimSpace(f.EventType) != "" {
		conds = append(conds, `d.event_type = ?`)
		args = append(args, strings.TrimSpace(f.EventType))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// GetWebhookDelivery retrieves one delivery record by ID.
func (d *SQLDirectory) GetWebhookDelivery(id int64) (WebhookDelivery, bool, error) {
	q := `SELECT ` + webhookDeliveryCols + ` FROM webhook_deliveries d LEFT JOIN webhook_subscriptions s ON s.id = d.subscription_id WHERE d.id = ?`
	row := d.db.QueryRow(q, id)
	deliv, err := scanWebhookDelivery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return WebhookDelivery{}, false, nil
	}
	if err != nil {
		return WebhookDelivery{}, false, err
	}
	return deliv, true, nil
}

// ReplayWebhookDelivery requeues a single delivery for immediate dispatch.
func (d *SQLDirectory) ReplayWebhookDelivery(id, now int64) (bool, error) {
	return execRowsAffected(d.db,
		`UPDATE webhook_deliveries
		    SET status=?, attempts=0, next_attempt_at=?, last_status_code=0, last_error='', response_preview='', updated_at=?
		  WHERE id=?`,
		WebhookDeliveryPending, now, now, id)
}

// ReplaySubscriptionDeadLetters requeues all dead-letter deliveries belonging to subID.
func (d *SQLDirectory) ReplaySubscriptionDeadLetters(subID, now int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE webhook_deliveries
		    SET status=?, attempts=0, next_attempt_at=?, last_status_code=0, last_error='', response_preview='', updated_at=?
		  WHERE subscription_id=? AND status=?`,
		WebhookDeliveryPending, now, now, subID, WebhookDeliveryDeadLetter)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneWebhookDeliveriesBefore deletes terminal deliveries older than cutoff unix seconds.
func (d *SQLDirectory) PruneWebhookDeliveriesBefore(cutoff int64) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM webhook_deliveries WHERE status IN (?, ?) AND occurred_at < ?`,
		WebhookDeliveryDelivered, WebhookDeliveryDeadLetter, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
