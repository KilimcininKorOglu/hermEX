package directory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Inbound mail-to-API routing modes, templates, attachment modes, and defaults.
const (
	InboundDeliveryModeCopy    = "copy"
	InboundDeliveryModeConsume = "consume"

	InboundTemplateGeneric     = "generic"
	InboundTemplateGitHubIssue = "github_issue"
	InboundTemplateJiraIssue   = "jira_issue"
	InboundTemplateLinearIssue = "linear_issue"
	InboundTemplateERPInvoice  = "erp_invoice"

	InboundAttachMetadataOnly = "metadata_only"
	InboundAttachSignedURL    = "signed_url"
	InboundAttachInlineBase64 = "inline_base64"

	DefaultInboundInlineMaxBytes = 2 << 20
	MaxInboundInlineMaxBytes     = 5 << 20
	DefaultInboundSignedURLTTL   = 3600
	MinInboundSignedURLTTL       = 60
	MaxInboundSignedURLTTL       = 7 * 24 * 3600
	DefaultInboundMaxAttempts    = 5
	MaxInboundMaxAttempts        = 10
	DefaultInboundRetentionDays  = 30
	DefaultInboundAutoPause      = 20
)

var validInboundTemplates = []string{
	InboundTemplateGeneric,
	InboundTemplateGitHubIssue,
	InboundTemplateJiraIssue,
	InboundTemplateLinearIssue,
	InboundTemplateERPInvoice,
}

var validInboundAttachModes = []string{
	InboundAttachMetadataOnly,
	InboundAttachSignedURL,
	InboundAttachInlineBase64,
}

// InboundRoute defines one inbound mail-to-webhook routing rule scoped to a hosted domain.
type InboundRoute struct {
	ID                  int64  `json:"id"`
	DomainID            int64  `json:"domain_id"`
	DomainName          string `json:"domain_name"`
	Name                string `json:"name"`
	RecipientPattern    string `json:"recipient_pattern"`
	SenderPattern       string `json:"sender_pattern"`
	SubjectPattern      string `json:"subject_pattern"`
	RequireAttachment   bool   `json:"require_attachment"`
	DeliveryMode        string `json:"delivery_mode"`
	SkipSpam            bool   `json:"skip_spam"`
	Priority            int    `json:"priority"`
	StopProcessing      bool   `json:"stop_processing"`
	TargetURL           string `json:"target_url"`
	Template            string `json:"template"`
	TemplateConfig      string `json:"template_config"`
	AttachmentMode      string `json:"attachment_mode"`
	InlineMaxBytes      int    `json:"inline_max_bytes"`
	SignedURLTTLSec     int    `json:"signed_url_ttl_sec"`
	Secret              string `json:"-"`
	SecretSet           bool   `json:"secret_set"`
	PrevSecret          string `json:"-"`
	PrevSecretActive    bool   `json:"prev_secret_active"`
	PrevExpiresAt       int64  `json:"prev_expires_at"`
	AuthHeader          string `json:"-"`
	AuthHeaderSet       bool   `json:"auth_header_set"`
	CustomHeaders       string `json:"-"`
	CustomHeadersSet    bool   `json:"custom_headers_set"`
	Enabled             bool   `json:"enabled"`
	Paused              bool   `json:"paused"`
	PausedReason        string `json:"paused_reason"`
	AllowInternal       bool   `json:"allow_internal"`
	MaxAttempts         int    `json:"max_attempts"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastDeliveryAt      int64  `json:"last_delivery_at"`
	LastStatusCode      int    `json:"last_status_code"`
	LastError           string `json:"last_error"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// InboundRouteDelivery records one queued or completed inbound-route webhook delivery.
type InboundRouteDelivery struct {
	ID              int64  `json:"id"`
	RouteID         int64  `json:"route_id"`
	RouteName       string `json:"route_name"`
	DeliveryUID     string `json:"delivery_uid"`
	DomainID        int64  `json:"domain_id"`
	DomainName      string `json:"domain_name"`
	EnvelopeFrom    string `json:"envelope_from"`
	Recipient       string `json:"recipient"`
	MessageID       string `json:"message_id"`
	Subject         string `json:"subject"`
	Template        string `json:"template"`
	DeliveryMode    string `json:"delivery_mode"`
	PayloadJSON     string `json:"payload_json,omitempty"`
	AttachmentCount int    `json:"attachment_count"`
	Status          string `json:"status"`
	Attempts        int    `json:"attempts"`
	MaxAttempts     int    `json:"max_attempts"`
	NextAttemptAt   int64  `json:"next_attempt_at"`
	LastStatusCode  int    `json:"last_status_code"`
	LastError       string `json:"last_error"`
	ResponsePreview string `json:"response_preview"`
	OccurredAt      int64  `json:"occurred_at"`
	DeliveredAt     int64  `json:"delivered_at"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// InboundRouteAttachment stores an encrypted temporary attachment payload for signed URL retrieval.
type InboundRouteAttachment struct {
	UID         string `json:"uid"`
	RouteID     int64  `json:"route_id"`
	DeliveryUID string `json:"delivery_uid"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256Hex   string `json:"sha256_hex"`
	Data        []byte `json:"-"`
	ExpiresAt   int64  `json:"expires_at"`
	CreatedAt   int64  `json:"created_at"`
}

// InboundRouteDeliveryFilter narrows queries to ListInboundRouteDeliveries.
type InboundRouteDeliveryFilter struct {
	RouteID   int64
	DomainIDs []int64
	All       bool
	Status    string
	Limit     int
}

const inboundRouteCols = `id, domain_id, domain_name, name, recipient_pattern, sender_pattern, subject_pattern,
	require_attachment, delivery_mode, skip_spam, priority, stop_processing, target_url, template, template_config,
	attachment_mode, inline_max_bytes, signed_url_ttl_sec, secret_enc, prev_secret_enc, prev_expires_at,
	auth_header_enc, custom_headers_enc, enabled, paused, paused_reason, allow_internal, max_attempts,
	consecutive_fails, last_delivery_at, last_status_code, last_error, created_at, updated_at`

const inboundDeliveryCols = `d.id, d.route_id, COALESCE(r.name, ''), d.delivery_uid, d.domain_id, d.domain_name,
	d.envelope_from, d.recipient, d.message_id, d.subject, d.template, d.delivery_mode, d.payload_json,
	d.attachment_count, d.status, d.attempts, d.max_attempts, d.next_attempt_at, d.last_status_code,
	d.last_error, d.response_preview, d.occurred_at, d.delivered_at, d.created_at, d.updated_at`

func ValidInboundTemplate(t string) bool {
	return slices.Contains(validInboundTemplates, strings.ToLower(strings.TrimSpace(t)))
}

func ValidInboundAttachmentMode(m string) bool {
	return slices.Contains(validInboundAttachModes, strings.ToLower(strings.TrimSpace(m)))
}

func ValidInboundDeliveryMode(m string) bool {
	mode := strings.ToLower(strings.TrimSpace(m))
	return mode == InboundDeliveryModeCopy || mode == InboundDeliveryModeConsume
}

func normalizeInboundRoute(r InboundRoute) (InboundRoute, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.DomainName = strings.ToLower(strings.TrimSpace(r.DomainName))
	r.RecipientPattern = strings.ToLower(strings.TrimSpace(r.RecipientPattern))
	r.SenderPattern = strings.ToLower(strings.TrimSpace(r.SenderPattern))
	r.SubjectPattern = strings.TrimSpace(r.SubjectPattern)
	r.TargetURL = strings.TrimSpace(r.TargetURL)
	if r.DomainID <= 0 {
		return r, errors.New("directory: domain_id is required for inbound routes")
	}
	if r.Name == "" || r.RecipientPattern == "" || r.TargetURL == "" {
		return r, errors.New("directory: name, recipient_pattern, and target_url are required")
	}
	if err := applyInboundRouteDefaults(&r); err != nil {
		return r, err
	}
	r.MaxAttempts = clampInboundAttempts(r.MaxAttempts)
	r.InlineMaxBytes = clampInboundInlineBytes(r.InlineMaxBytes)
	r.SignedURLTTLSec = clampInboundSignedTTL(r.SignedURLTTLSec)
	return r, nil
}

func applyInboundRouteDefaults(r *InboundRoute) error {
	if r.DeliveryMode == "" {
		r.DeliveryMode = InboundDeliveryModeCopy
	}
	r.DeliveryMode = strings.ToLower(strings.TrimSpace(r.DeliveryMode))
	if !ValidInboundDeliveryMode(r.DeliveryMode) {
		return fmt.Errorf("directory: invalid delivery_mode %q", r.DeliveryMode)
	}
	if r.Template == "" {
		r.Template = InboundTemplateGeneric
	}
	r.Template = strings.ToLower(strings.TrimSpace(r.Template))
	if !ValidInboundTemplate(r.Template) {
		return fmt.Errorf("directory: invalid inbound template %q", r.Template)
	}
	if r.AttachmentMode == "" {
		r.AttachmentMode = InboundAttachMetadataOnly
	}
	r.AttachmentMode = strings.ToLower(strings.TrimSpace(r.AttachmentMode))
	if !ValidInboundAttachmentMode(r.AttachmentMode) {
		return fmt.Errorf("directory: invalid attachment_mode %q", r.AttachmentMode)
	}
	if strings.TrimSpace(r.TemplateConfig) == "" {
		r.TemplateConfig = "{}"
	}
	return nil
}

func clampInboundAttempts(n int) int {
	if n <= 0 {
		return DefaultInboundMaxAttempts
	}
	if n > MaxInboundMaxAttempts {
		return MaxInboundMaxAttempts
	}
	return n
}

func clampInboundInlineBytes(n int) int {
	if n <= 0 {
		return DefaultInboundInlineMaxBytes
	}
	if n > MaxInboundInlineMaxBytes {
		return MaxInboundInlineMaxBytes
	}
	return n
}

func clampInboundSignedTTL(n int) int {
	if n <= 0 {
		return DefaultInboundSignedURLTTL
	}
	if n < MinInboundSignedURLTTL {
		return MinInboundSignedURLTTL
	}
	if n > MaxInboundSignedURLTTL {
		return MaxInboundSignedURLTTL
	}
	return n
}

func (d *SQLDirectory) scanInboundRoute(row interface{ Scan(...any) error }) (InboundRoute, error) {
	var r InboundRoute
	var reqAtt, skipSpam, stopProc, en, paused, allowInt int
	var encSec, encPrev, encAuth, encHdrs string
	err := row.Scan(
		&r.ID, &r.DomainID, &r.DomainName, &r.Name, &r.RecipientPattern, &r.SenderPattern,
		&r.SubjectPattern, &reqAtt, &r.DeliveryMode, &skipSpam, &r.Priority, &stopProc,
		&r.TargetURL, &r.Template, &r.TemplateConfig, &r.AttachmentMode, &r.InlineMaxBytes,
		&r.SignedURLTTLSec, &encSec, &encPrev, &r.PrevExpiresAt, &encAuth, &encHdrs,
		&en, &paused, &r.PausedReason, &allowInt, &r.MaxAttempts, &r.ConsecutiveFailures,
		&r.LastDeliveryAt, &r.LastStatusCode, &r.LastError, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return InboundRoute{}, err
	}
	if err = d.unwrapInboundRouteFields(&r, encSec, encPrev, encAuth, encHdrs); err != nil {
		return InboundRoute{}, err
	}
	r.RequireAttachment = reqAtt != 0
	r.SkipSpam = skipSpam != 0
	r.StopProcessing = stopProc != 0
	r.Enabled = en != 0
	r.Paused = paused != 0
	r.AllowInternal = allowInt != 0
	r.PrevSecretActive = r.PrevSecret != "" && r.PrevExpiresAt > time.Now().Unix()
	return r, nil
}

func (d *SQLDirectory) unwrapInboundRouteFields(r *InboundRoute, encSec, encPrev, encAuth, encHdrs string) error {
	sec, err := d.unwrapKey(wrapInboundRouteSecret, encSec)
	if err != nil {
		return err
	}
	prev, err := d.unwrapKey(wrapInboundRoutePrevSecret, encPrev)
	if err != nil {
		return err
	}
	auth, err := d.unwrapKey(wrapInboundRouteAuthHeader, encAuth)
	if err != nil {
		return err
	}
	hdrs, err := d.unwrapKey(wrapInboundRouteHeaders, encHdrs)
	if err != nil {
		return err
	}
	r.Secret, r.SecretSet = sec.plain, sec.plain != ""
	r.PrevSecret = prev.plain
	r.AuthHeader, r.AuthHeaderSet = auth.plain, strings.TrimSpace(auth.plain) != ""
	r.CustomHeaders, r.CustomHeadersSet = hdrs.plain, strings.TrimSpace(hdrs.plain) != ""
	return nil
}

func (d *SQLDirectory) marshalInboundRouteSecrets(r InboundRoute) (secEnc, prevEnc, authEnc, hdrEnc string, err error) {
	secEnc, err = d.wrapKey(wrapInboundRouteSecret, r.Secret)
	if err != nil {
		return "", "", "", "", err
	}
	prevEnc, err = d.wrapKey(wrapInboundRoutePrevSecret, r.PrevSecret)
	if err != nil {
		return "", "", "", "", err
	}
	authEnc, err = d.wrapKey(wrapInboundRouteAuthHeader, r.AuthHeader)
	if err != nil {
		return "", "", "", "", err
	}
	hdrEnc, err = d.wrapKey(wrapInboundRouteHeaders, r.CustomHeaders)
	if err != nil {
		return "", "", "", "", err
	}
	return secEnc, prevEnc, authEnc, hdrEnc, nil
}

// ListInboundRoutes returns routes visible to all or scoped domainIDs.
func (d *SQLDirectory) ListInboundRoutes(all bool, domainIDs []int64) ([]InboundRoute, error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	where := ""
	var args []any
	if !all {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(domainIDs)), ",")
		where = ` WHERE domain_id IN (` + ph + `)`
		for i := range domainIDs {
			args = append(args, domainIDs[i])
		}
	}
	q := `SELECT ` + inboundRouteCols + ` FROM inbound_routes` + where + ` ORDER BY domain_id, priority, id`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (InboundRoute, error) {
		return d.scanInboundRoute(rows)
	})
}

// ListActiveInboundRoutesForDomain returns enabled, unpaused routes for domainName
// and any hosted parent domains, ordered most-specific first then by priority.
func (d *SQLDirectory) ListActiveInboundRoutesForDomain(domainName string) ([]InboundRoute, error) {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainName), "."))
	cands := CandidateParentDomains(dom)
	if len(cands) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(cands)), ",")
	args := make([]any, 0, len(cands)+1)
	for i := range cands {
		args = append(args, cands[i])
	}
	args = append(args, dom)
	// #nosec G201 -- placeholders match len(cands) exactly
	q := `SELECT ` + inboundRouteCols + ` FROM inbound_routes
		WHERE domain_name IN (` + ph + `) AND enabled = 1 AND paused = 0
		ORDER BY CASE WHEN domain_name = ? THEN 0 ELSE 1 END, LENGTH(domain_name) DESC, priority ASC, id ASC`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (InboundRoute, error) {
		return d.scanInboundRoute(rows)
	})
}

// GetInboundRoute fetches one inbound route by ID.
func (d *SQLDirectory) GetInboundRoute(id int64) (InboundRoute, bool, error) {
	row := d.db.QueryRow(`SELECT `+inboundRouteCols+` FROM inbound_routes WHERE id = ?`, id)
	r, err := d.scanInboundRoute(row)
	if errors.Is(err, sql.ErrNoRows) {
		return InboundRoute{}, false, nil
	}
	if err != nil {
		return InboundRoute{}, false, err
	}
	return r, true, nil
}

// CreateInboundRoute inserts a new inbound route with encrypted secrets and headers.
func (d *SQLDirectory) CreateInboundRoute(in InboundRoute) (int64, error) {
	clean, err := normalizeInboundRoute(in)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(clean.Secret) == "" {
		return 0, errors.New("directory: inbound route signing secret is required")
	}
	if clean.DomainName == "" {
		clean.DomainName = d.resolveWebhookDomainName(clean.DomainID)
	}
	secEnc, prevEnc, authEnc, hdrEnc, err := d.marshalInboundRouteSecrets(clean)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO inbound_routes
		   (domain_id, domain_name, name, recipient_pattern, sender_pattern, subject_pattern,
		    require_attachment, delivery_mode, skip_spam, priority, stop_processing, target_url,
		    template, template_config, attachment_mode, inline_max_bytes, signed_url_ttl_sec,
		    secret_enc, prev_secret_enc, prev_expires_at, auth_header_enc, custom_headers_enc,
		    enabled, paused, paused_reason, allow_internal, max_attempts, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?, ?)`,
		clean.DomainID, clean.DomainName, capString(clean.Name, 128), capString(clean.RecipientPattern, 255),
		capString(clean.SenderPattern, 255), capString(clean.SubjectPattern, 255), boolInt(clean.RequireAttachment),
		clean.DeliveryMode, boolInt(clean.SkipSpam), clean.Priority, boolInt(clean.StopProcessing),
		capString(clean.TargetURL, 1024), clean.Template, clean.TemplateConfig, clean.AttachmentMode,
		clean.InlineMaxBytes, clean.SignedURLTTLSec, secEnc, prevEnc, clean.PrevExpiresAt, authEnc, hdrEnc,
		boolInt(clean.Enabled), boolInt(clean.AllowInternal), clean.MaxAttempts, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateInboundRoute updates an existing inbound route while preserving omitted secrets and headers.
func (d *SQLDirectory) UpdateInboundRoute(in InboundRoute) (bool, error) {
	clean, err := normalizeInboundRoute(in)
	if err != nil {
		return false, err
	}
	cur, found, err := d.GetInboundRoute(clean.ID)
	if err != nil || !found {
		return false, err
	}
	preserveInboundSecrets(&clean, cur)
	if clean.DomainName == "" {
		clean.DomainName = d.resolveWebhookDomainName(clean.DomainID)
	}
	secEnc, prevEnc, authEnc, hdrEnc, err := d.marshalInboundRouteSecrets(clean)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE inbound_routes
		    SET domain_id=?, domain_name=?, name=?, recipient_pattern=?, sender_pattern=?, subject_pattern=?,
		        require_attachment=?, delivery_mode=?, skip_spam=?, priority=?, stop_processing=?, target_url=?,
		        template=?, template_config=?, attachment_mode=?, inline_max_bytes=?, signed_url_ttl_sec=?,
		        secret_enc=?, prev_secret_enc=?, prev_expires_at=?, auth_header_enc=?, custom_headers_enc=?,
		        enabled=?, allow_internal=?, max_attempts=?, updated_at=?
		  WHERE id=?`,
		clean.DomainID, clean.DomainName, capString(clean.Name, 128), capString(clean.RecipientPattern, 255),
		capString(clean.SenderPattern, 255), capString(clean.SubjectPattern, 255), boolInt(clean.RequireAttachment),
		clean.DeliveryMode, boolInt(clean.SkipSpam), clean.Priority, boolInt(clean.StopProcessing),
		capString(clean.TargetURL, 1024), clean.Template, clean.TemplateConfig, clean.AttachmentMode,
		clean.InlineMaxBytes, clean.SignedURLTTLSec, secEnc, prevEnc, clean.PrevExpiresAt, authEnc, hdrEnc,
		boolInt(clean.Enabled), boolInt(clean.AllowInternal), clean.MaxAttempts, time.Now().Unix(), clean.ID,
	)
}

func preserveInboundSecrets(clean *InboundRoute, cur InboundRoute) {
	if clean.Secret == "" {
		clean.Secret = cur.Secret
	}
	if clean.PrevSecret == "" {
		clean.PrevSecret = cur.PrevSecret
		clean.PrevExpiresAt = cur.PrevExpiresAt
	}
	if clean.AuthHeader == "" {
		clean.AuthHeader = cur.AuthHeader
	}
	if clean.CustomHeaders == "" {
		clean.CustomHeaders = cur.CustomHeaders
	}
}

// RotateInboundRouteSecret swaps the signing secret while keeping the previous secret until prevExpiresAt.
func (d *SQLDirectory) RotateInboundRouteSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error) {
	if strings.TrimSpace(newSecret) == "" {
		return false, errors.New("directory: new inbound route secret is required")
	}
	cur, found, err := d.GetInboundRoute(id)
	if err != nil || !found {
		return false, err
	}
	secEnc, err := d.wrapKey(wrapInboundRouteSecret, newSecret)
	if err != nil {
		return false, err
	}
	prevEnc, err := d.wrapKey(wrapInboundRoutePrevSecret, cur.Secret)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE inbound_routes SET secret_enc=?, prev_secret_enc=?, prev_expires_at=?, updated_at=? WHERE id=?`,
		secEnc, prevEnc, prevExpiresAt, time.Now().Unix(), id,
	)
}

// SetInboundRoutePaused pauses or resumes delivery for one inbound route.
func (d *SQLDirectory) SetInboundRoutePaused(id int64, paused bool, reason string) (bool, error) {
	if !paused {
		reason = ""
	}
	return execRowsAffected(d.db,
		`UPDATE inbound_routes
		    SET paused=?, paused_reason=?, consecutive_fails=CASE WHEN ?=0 THEN 0 ELSE consecutive_fails END, updated_at=?
		  WHERE id=?`,
		boolInt(paused), capString(reason, 255), boolInt(paused), time.Now().Unix(), id,
	)
}

// DeleteInboundRoute deletes an inbound route and cascades deliveries and attachments.
func (d *SQLDirectory) DeleteInboundRoute(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM inbound_routes WHERE id = ?`, id)
}

func newInboundUID(prefix string) (string, error) {
	var raw [16]byte
	n, err := rand.Read(raw[:])
	if err != nil {
		return "", err
	}
	if n != len(raw) {
		return "", errors.New("directory: short random read")
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

// EnqueueInboundRouteDelivery inserts one pending outbox row for an inbound route match.
func (d *SQLDirectory) EnqueueInboundRouteDelivery(deliv InboundRouteDelivery) (int64, string, error) {
	if deliv.RouteID <= 0 || strings.TrimSpace(deliv.Recipient) == "" {
		return 0, "", errors.New("directory: route_id and recipient are required")
	}
	uid := strings.TrimSpace(deliv.DeliveryUID)
	if uid == "" {
		gen, err := newInboundUID("inb_")
		if err != nil {
			return 0, "", err
		}
		uid = gen
	}
	now := time.Now().Unix()
	if deliv.OccurredAt <= 0 {
		deliv.OccurredAt = now
	}
	if deliv.MaxAttempts <= 0 {
		deliv.MaxAttempts = DefaultInboundMaxAttempts
	}
	res, err := d.db.Exec(
		`INSERT INTO inbound_route_deliveries
		   (route_id, delivery_uid, domain_id, domain_name, envelope_from, recipient, message_id,
		    subject, template, delivery_mode, payload_json, attachment_count, status, attempts,
		    max_attempts, next_attempt_at, occurred_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
		deliv.RouteID, uid, deliv.DomainID, capString(deliv.DomainName, 255),
		capString(deliv.EnvelopeFrom, 255), capString(deliv.Recipient, 255),
		capString(deliv.MessageID, 255), capString(deliv.Subject, 255),
		capString(deliv.Template, 32), capString(deliv.DeliveryMode, 16),
		deliv.PayloadJSON, deliv.AttachmentCount, WebhookDeliveryPending,
		clampInboundAttempts(deliv.MaxAttempts), now, deliv.OccurredAt, now, now,
	)
	if err != nil {
		return 0, "", err
	}
	id, err := res.LastInsertId()
	return id, uid, err
}

func scanInboundDelivery(row interface{ Scan(...any) error }) (InboundRouteDelivery, error) {
	var d InboundRouteDelivery
	err := row.Scan(
		&d.ID, &d.RouteID, &d.RouteName, &d.DeliveryUID, &d.DomainID, &d.DomainName,
		&d.EnvelopeFrom, &d.Recipient, &d.MessageID, &d.Subject, &d.Template, &d.DeliveryMode,
		&d.PayloadJSON, &d.AttachmentCount, &d.Status, &d.Attempts, &d.MaxAttempts,
		&d.NextAttemptAt, &d.LastStatusCode, &d.LastError, &d.ResponsePreview,
		&d.OccurredAt, &d.DeliveredAt, &d.CreatedAt, &d.UpdatedAt,
	)
	return d, err
}

// ListDueInboundRouteDeliveries fetches pending/retry deliveries ready for dispatch at now.
func (d *SQLDirectory) ListDueInboundRouteDeliveries(now int64, limit int) ([]InboundRouteDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + inboundDeliveryCols + `
		FROM inbound_route_deliveries d
		JOIN inbound_routes r ON r.id = d.route_id
		WHERE d.status IN ('pending', 'retry') AND d.next_attempt_at <= ? AND r.enabled = 1 AND r.paused = 0
		ORDER BY d.next_attempt_at ASC, d.id ASC
		LIMIT ?`
	return queryRows(d.db, q, []any{now, limit}, func(rows *sql.Rows) (InboundRouteDelivery, error) {
		return scanInboundDelivery(rows)
	})
}

// MarkInboundRouteDeliverySuccess records a 2xx outcome and resets consecutive failure counters.
func (d *SQLDirectory) MarkInboundRouteDeliverySuccess(deliveryID, routeID int64, statusCode int, preview string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE inbound_route_deliveries
		    SET status=?, attempts=attempts+1, last_status_code=?, last_error='', response_preview=?,
		        delivered_at=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryDelivered, statusCode, capString(preview, 512), now, now, deliveryID); err != nil {
		return err
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE inbound_routes SET consecutive_fails=0, last_delivery_at=?, last_status_code=?, last_error='', updated_at=? WHERE id=?`,
		now, statusCode, now, routeID)
}

// MarkInboundRouteDeliveryRetry schedules a retry attempt after a transient failure.
func (d *SQLDirectory) MarkInboundRouteDeliveryRetry(deliveryID, routeID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE inbound_route_deliveries
		    SET status=?, attempts=?, next_attempt_at=?, last_status_code=?, last_error=?, response_preview=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryRetry, attempts, nextAttemptAt, statusCode, capString(errMsg, 512), capString(preview, 512), now, deliveryID); err != nil {
		return err
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE inbound_routes SET consecutive_fails=consecutive_fails+1, last_delivery_at=?, last_status_code=?, last_error=?, updated_at=? WHERE id=?`,
		now, statusCode, capString(errMsg, 512), now, routeID)
}

// MarkInboundRouteDeliveryDeadLetter moves a delivery to dead_letter and auto-pauses when warranted.
func (d *SQLDirectory) MarkInboundRouteDeliveryDeadLetter(deliveryID, routeID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error {
	if err := execNoRes(d.db, context.Background(),
		`UPDATE inbound_route_deliveries
		    SET status=?, attempts=?, last_status_code=?, last_error=?, response_preview=?, updated_at=?
		  WHERE id=?`,
		WebhookDeliveryDeadLetter, attempts, statusCode, capString(errMsg, 512), capString(preview, 512), now, deliveryID); err != nil {
		return err
	}
	if err := execNoRes(d.db, context.Background(),
		`UPDATE inbound_routes SET consecutive_fails=consecutive_fails+1, last_delivery_at=?, last_status_code=?, last_error=?, updated_at=? WHERE id=?`,
		now, statusCode, capString(errMsg, 512), now, routeID); err != nil {
		return err
	}
	return d.applyInboundAutoPause(routeID, autoPauseThreshold, forcePauseReason, now)
}

func (d *SQLDirectory) applyInboundAutoPause(routeID int64, threshold int, forceReason string, now int64) error {
	if forceReason != "" {
		return execNoRes(d.db, context.Background(),
			`UPDATE inbound_routes SET paused=1, paused_reason=?, updated_at=? WHERE id=?`,
			capString(forceReason, 255), now, routeID)
	}
	if threshold > 0 {
		reason := fmt.Sprintf("auto-paused after %d consecutive failures", threshold)
		return execNoRes(d.db, context.Background(),
			`UPDATE inbound_routes SET paused=1, paused_reason=?, updated_at=? WHERE id=? AND consecutive_fails >= ? AND paused=0`,
			capString(reason, 255), now, routeID, threshold)
	}
	return nil
}

// ListInboundRouteDeliveries lists recent deliveries matching f.
func (d *SQLDirectory) ListInboundRouteDeliveries(f InboundRouteDeliveryFilter) ([]InboundRouteDelivery, error) {
	if !f.All && len(f.DomainIDs) == 0 {
		return nil, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	where, args := buildInboundDeliveryWhere(f)
	args = append(args, limit)
	q := `SELECT ` + inboundDeliveryCols + ` FROM inbound_route_deliveries d LEFT JOIN inbound_routes r ON r.id = d.route_id` +
		where + ` ORDER BY d.id DESC LIMIT ?`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (InboundRouteDelivery, error) {
		return scanInboundDelivery(rows)
	})
}

func buildInboundDeliveryWhere(f InboundRouteDeliveryFilter) (string, []any) {
	var conds []string
	var args []any
	if !f.All {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.DomainIDs)), ",")
		conds = append(conds, `d.domain_id IN (`+ph+`)`)
		for i := range f.DomainIDs {
			args = append(args, f.DomainIDs[i])
		}
	}
	if f.RouteID > 0 {
		conds = append(conds, `d.route_id = ?`)
		args = append(args, f.RouteID)
	}
	if st := strings.TrimSpace(f.Status); st != "" {
		conds = append(conds, `d.status = ?`)
		args = append(args, st)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// GetInboundRouteDelivery fetches one delivery record by ID.
func (d *SQLDirectory) GetInboundRouteDelivery(id int64) (InboundRouteDelivery, bool, error) {
	q := `SELECT ` + inboundDeliveryCols + ` FROM inbound_route_deliveries d LEFT JOIN inbound_routes r ON r.id = d.route_id WHERE d.id = ?`
	deliv, err := scanInboundDelivery(d.db.QueryRow(q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return InboundRouteDelivery{}, false, nil
	}
	if err != nil {
		return InboundRouteDelivery{}, false, err
	}
	return deliv, true, nil
}

// ReplayInboundRouteDelivery resets one delivery back to pending for immediate dispatch.
func (d *SQLDirectory) ReplayInboundRouteDelivery(id, now int64) (bool, error) {
	return execRowsAffected(d.db,
		`UPDATE inbound_route_deliveries
		    SET status=?, attempts=0, next_attempt_at=?, last_status_code=0, last_error='', response_preview='', updated_at=?
		  WHERE id=?`,
		WebhookDeliveryPending, now, now, id)
}

// ReplayInboundRouteDeadLetters resets all dead-letter deliveries for routeID back to pending.
func (d *SQLDirectory) ReplayInboundRouteDeadLetters(routeID, now int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE inbound_route_deliveries
		    SET status=?, attempts=0, next_attempt_at=?, last_status_code=0, last_error='', response_preview='', updated_at=?
		  WHERE route_id=? AND status=?`,
		WebhookDeliveryPending, now, now, routeID, WebhookDeliveryDeadLetter)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneInboundRouteDeliveriesBefore deletes terminal deliveries older than cutoff unix seconds.
func (d *SQLDirectory) PruneInboundRouteDeliveriesBefore(cutoff int64) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM inbound_route_deliveries WHERE status IN (?, ?) AND occurred_at < ?`,
		WebhookDeliveryDelivered, WebhookDeliveryDeadLetter, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// StoreInboundRouteAttachment saves an encrypted temporary attachment payload for signed URL retrieval.
func (d *SQLDirectory) StoreInboundRouteAttachment(att InboundRouteAttachment) error {
	if strings.TrimSpace(att.UID) == "" || att.RouteID <= 0 {
		return errors.New("directory: attachment uid and route_id are required")
	}
	enc, err := d.wrapKey(wrapInboundRouteAttachment, base64.StdEncoding.EncodeToString(att.Data))
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if att.CreatedAt <= 0 {
		att.CreatedAt = now
	}
	_, err = d.db.Exec(
		`INSERT INTO inbound_route_attachments
		   (uid, route_id, delivery_uid, filename, content_type, size_bytes, sha256_hex, content_enc, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		att.UID, att.RouteID, att.DeliveryUID, capString(att.Filename, 255),
		capString(att.ContentType, 128), att.SizeBytes, capString(att.SHA256Hex, 64),
		enc, att.ExpiresAt, att.CreatedAt,
	)
	return err
}

// GetInboundRouteAttachment loads and decrypts one temporary attachment by UID.
func (d *SQLDirectory) GetInboundRouteAttachment(uid string) (InboundRouteAttachment, bool, error) {
	var att InboundRouteAttachment
	var enc string
	err := d.db.QueryRow(
		`SELECT uid, route_id, delivery_uid, filename, content_type, size_bytes, sha256_hex, content_enc, expires_at, created_at
		   FROM inbound_route_attachments WHERE uid = ?`,
		strings.TrimSpace(uid),
	).Scan(&att.UID, &att.RouteID, &att.DeliveryUID, &att.Filename, &att.ContentType, &att.SizeBytes, &att.SHA256Hex, &enc, &att.ExpiresAt, &att.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return InboundRouteAttachment{}, false, nil
	}
	if err != nil {
		return InboundRouteAttachment{}, false, err
	}
	unwrapped, err := d.unwrapKey(wrapInboundRouteAttachment, enc)
	if err != nil {
		return InboundRouteAttachment{}, false, err
	}
	raw, err := base64.StdEncoding.DecodeString(unwrapped.plain)
	if err != nil {
		return InboundRouteAttachment{}, false, fmt.Errorf("directory: decode attachment: %w", err)
	}
	att.Data = raw
	return att, true, nil
}

// PruneExpiredInboundRouteAttachments removes expired temporary attachment blobs.
func (d *SQLDirectory) PruneExpiredInboundRouteAttachments(now int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM inbound_route_attachments WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
