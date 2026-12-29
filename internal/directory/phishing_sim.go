package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"
)

const (
	// PhishingSimModeLinkClick tracks clicks and immediately displays training guidance.
	PhishingSimModeLinkClick = "link_click"
	// PhishingSimModeCredentialHarvest shows a simulated login form without reading submitted credentials.
	// #nosec G101 -- mode identifier constant, not a credential
	PhishingSimModeCredentialHarvest = "credential_harvest"

	// PhishingSimScopeGlobal identifies built-in or system-wide templates.
	PhishingSimScopeGlobal = "global"
	// PhishingSimScopeOrg scopes templates or campaigns to an organization ID.
	PhishingSimScopeOrg = "org"
	// PhishingSimScopeDomain scopes templates or campaigns to a domain ID.
	PhishingSimScopeDomain = "domain"

	// PhishingSimTargetDomain targets every active mailbox user in one domain or org.
	PhishingSimTargetDomain = "domain"
	// PhishingSimTargetGroup expands one distribution group address inside the campaign scope.
	PhishingSimTargetGroup = "group"
	// PhishingSimTargetUsers targets an explicit list of user email addresses inside the campaign scope.
	PhishingSimTargetUsers = "users"

	// PhishingSimStatusDraft is a saved campaign not yet scheduled or launched.
	PhishingSimStatusDraft = "draft"
	// PhishingSimStatusScheduled waits for scheduled_at to be reached by the worker.
	PhishingSimStatusScheduled = "scheduled"
	// PhishingSimStatusRunning indicates active campaign delivery and tracking.
	PhishingSimStatusRunning = "running"
	// PhishingSimStatusCompleted indicates an expired or finished campaign.
	PhishingSimStatusCompleted = "completed"
	// PhishingSimStatusCancelled indicates an operator-cancelled campaign.
	PhishingSimStatusCancelled = "cancelled"

	// PhishingSimEventSent records direct mailbox delivery success.
	PhishingSimEventSent = "sent"
	// PhishingSimEventDeliveryFailed records direct mailbox delivery failure.
	PhishingSimEventDeliveryFailed = "delivery_failed"
	// PhishingSimEventClicked records a landing link GET hit.
	PhishingSimEventClicked = "clicked"
	// PhishingSimEventSubmitted records a simulated credential form POST without storing form content.
	PhishingSimEventSubmitted = "submitted"
	// PhishingSimEventReported records a Webmail Report Phishing correlation hit.
	PhishingSimEventReported = "reported"

	// MaxPhishingSimTargets caps recipients resolved for a single simulation campaign.
	MaxPhishingSimTargets = 5000
	// ErrPhishingSimBuiltinImmutable signals an attempted edit or delete on a built-in template.
	ErrPhishingSimBuiltinImmutable = "directory: built-in phishing simulation template cannot be modified or deleted"
)

// PhishingSimTemplate describes one reusable simulated phishing message and training card.
type PhishingSimTemplate struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Lang          string   `json:"lang"`
	SenderName    string   `json:"sender_name"`
	SenderEmail   string   `json:"sender_email"`
	Subject       string   `json:"subject"`
	HTMLBody      string   `json:"html_body"`
	TextBody      string   `json:"text_body"`
	TrainingTitle string   `json:"training_title"`
	TrainingBody  string   `json:"training_body"`
	RedFlags      []string `json:"red_flags"`
	IsBuiltin     bool     `json:"is_builtin"`
	ScopeType     string   `json:"scope_type"`
	ScopeID       int64    `json:"scope_id"`
	CreatedBy     string   `json:"created_by"`
	CreatedAt     int64    `json:"created_at"`
	UpdatedAt     int64    `json:"updated_at"`
}

// PhishingSimCampaign defines one awareness campaign targeting a domain, group, or user list.
type PhishingSimCampaign struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	TemplateID   int64    `json:"template_id"`
	ScopeType    string   `json:"scope_type"`
	ScopeID      int64    `json:"scope_id"`
	TargetType   string   `json:"target_type"`
	TargetValue  string   `json:"target_value"`
	TargetUsers  []string `json:"target_users"`
	BaseURL      string   `json:"base_url"`
	Lang         string   `json:"lang"`
	Status       string   `json:"status"`
	ScheduledAt  int64    `json:"scheduled_at"`
	StartedAt    int64    `json:"started_at"`
	ExpiresAt    int64    `json:"expires_at"`
	CompletedAt  int64    `json:"completed_at"`
	TotalTargets int      `json:"total_targets"`
	SentCount    int      `json:"sent_count"`
	FailedCount  int      `json:"failed_count"`
	CreatedBy    string   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
}

// PhishingSimTarget holds one recipient's opaque tracking token and event timestamps.
type PhishingSimTarget struct {
	ID             int64  `json:"id"`
	CampaignID     int64  `json:"campaign_id"`
	RecipientEmail string `json:"recipient_email"`
	UserID         int64  `json:"user_id"`
	Token          string `json:"token,omitempty"`
	MessageID      string `json:"message_id"`
	Delivered      bool   `json:"delivered"`
	DeliveryError  string `json:"delivery_error"`
	SentAt         int64  `json:"sent_at"`
	ClickedAt      int64  `json:"clicked_at"`
	SubmittedAt    int64  `json:"submitted_at"`
	ReportedAt     int64  `json:"reported_at"`
	CreatedAt      int64  `json:"created_at"`
}

// PhishingSimTargetLookup joins a target row with campaign and template training metadata.
type PhishingSimTargetLookup struct {
	TargetID       int64    `json:"target_id"`
	CampaignID     int64    `json:"campaign_id"`
	CampaignName   string   `json:"campaign_name"`
	CampaignStatus string   `json:"campaign_status"`
	ExpiresAt      int64    `json:"expires_at"`
	RecipientEmail string   `json:"recipient_email"`
	Mode           string   `json:"mode"`
	Lang           string   `json:"lang"`
	Token          string   `json:"token"`
	TrainingTitle  string   `json:"training_title"`
	TrainingBody   string   `json:"training_body"`
	RedFlags       []string `json:"red_flags"`
	ClickedAt      int64    `json:"clicked_at"`
	SubmittedAt    int64    `json:"submitted_at"`
	ReportedAt     int64    `json:"reported_at"`
}

// PhishingSimEvent records one auditable simulation interaction without credentials.
type PhishingSimEvent struct {
	ID             int64  `json:"id"`
	CampaignID     int64  `json:"campaign_id"`
	TargetID       int64  `json:"target_id"`
	RecipientEmail string `json:"recipient_email"`
	EventType      string `json:"event_type"`
	ClientIP       string `json:"client_ip"`
	UserAgent      string `json:"user_agent"`
	Detail         string `json:"detail"`
	CreatedAt      int64  `json:"created_at"`
}

// PhishingSimMetrics summarizes delivery, click, submit, and report counts and rates.
type PhishingSimMetrics struct {
	CampaignID     int64   `json:"campaign_id"`
	CampaignName   string  `json:"campaign_name"`
	Status         string  `json:"status"`
	TotalTargets   int     `json:"total_targets"`
	DeliveredCount int     `json:"delivered_count"`
	FailedCount    int     `json:"failed_count"`
	ClickedCount   int     `json:"clicked_count"`
	SubmittedCount int     `json:"submitted_count"`
	ReportedCount  int     `json:"reported_count"`
	ClickRatePct   float64 `json:"click_rate_pct"`
	SubmitRatePct  float64 `json:"submit_rate_pct"`
	ReportRatePct  float64 `json:"report_rate_pct"`
}

// NormalizePhishingSimTemplate trims strings and fills default mode/lang/scope fields.
func NormalizePhishingSimTemplate(in PhishingSimTemplate) PhishingSimTemplate {
	in.Name = strings.TrimSpace(in.Name)
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if in.Mode == "" {
		in.Mode = PhishingSimModeLinkClick
	}
	in.Lang = strings.ToLower(strings.TrimSpace(in.Lang))
	if in.Lang == "" {
		in.Lang = "en"
	}
	in.SenderName = strings.TrimSpace(in.SenderName)
	in.SenderEmail = strings.ToLower(strings.TrimSpace(in.SenderEmail))
	in.Subject = strings.TrimSpace(in.Subject)
	in.TrainingTitle = strings.TrimSpace(in.TrainingTitle)
	in.TrainingBody = strings.TrimSpace(in.TrainingBody)
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType == "" {
		in.ScopeType = PhishingSimScopeGlobal
	}
	in.RedFlags = cleanStringList(in.RedFlags, 20, 240)
	return in
}

func cleanStringList(in []string, maxItems, maxLen int) []string {
	out := make([]string, 0, len(in))
	for i := range in {
		v := capString(strings.TrimSpace(in[i]), maxLen)
		if v == "" {
			continue
		}
		out = append(out, v)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

// ValidatePhishingSimTemplate checks template fields against protocol and safety limits.
func ValidatePhishingSimTemplate(in PhishingSimTemplate) error {
	if in.Name == "" || len([]rune(in.Name)) > 128 {
		return errors.New("directory: template name must be 1..128 characters")
	}
	if in.Mode != PhishingSimModeLinkClick && in.Mode != PhishingSimModeCredentialHarvest {
		return errors.New("directory: invalid phishing simulation mode")
	}
	if in.Lang != "en" && in.Lang != "tr" {
		return errors.New("directory: language must be en or tr")
	}
	if _, err := mail.ParseAddress(in.SenderEmail); err != nil {
		return errors.New("directory: valid sender_email is required")
	}
	return validateSimTemplateBody(in)
}

func validateSimTemplateBody(in PhishingSimTemplate) error {
	if in.Subject == "" || len([]rune(in.Subject)) > 255 {
		return errors.New("directory: subject must be 1..255 characters")
	}
	if strings.TrimSpace(in.HTMLBody) == "" && strings.TrimSpace(in.TextBody) == "" {
		return errors.New("directory: html_body or text_body is required")
	}
	if in.TrainingTitle == "" || in.TrainingBody == "" {
		return errors.New("directory: training_title and training_body are required")
	}
	if !validPhishingSimScope(in.ScopeType, in.ScopeID, true) {
		return errors.New("directory: invalid template scope")
	}
	return nil
}

func validPhishingSimScope(scopeType string, scopeID int64, allowGlobal bool) bool {
	switch scopeType {
	case PhishingSimScopeGlobal:
		return allowGlobal && scopeID == 0
	case PhishingSimScopeOrg, PhishingSimScopeDomain:
		return scopeID > 0
	default:
		return false
	}
}

// NormalizePhishingSimCampaign trims fields and normalizes target lists and defaults.
func NormalizePhishingSimCampaign(in PhishingSimCampaign) PhishingSimCampaign {
	in.Name = strings.TrimSpace(in.Name)
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	in.TargetType = strings.ToLower(strings.TrimSpace(in.TargetType))
	if in.TargetType == "" {
		in.TargetType = PhishingSimTargetDomain
	}
	in.TargetValue = strings.ToLower(strings.TrimSpace(in.TargetValue))
	in.TargetUsers = normalizeRecipientSlice(in.TargetUsers)
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	in.Lang = strings.ToLower(strings.TrimSpace(in.Lang))
	if in.Lang == "" {
		in.Lang = "en"
	}
	if in.Status == "" {
		if in.ScheduledAt > 0 {
			in.Status = PhishingSimStatusScheduled
		} else {
			in.Status = PhishingSimStatusDraft
		}
	}
	return in
}

// ValidatePhishingSimCampaign verifies scope, target selector, and URL safety.
func ValidatePhishingSimCampaign(in PhishingSimCampaign) error {
	if in.Name == "" || len([]rune(in.Name)) > 128 {
		return errors.New("directory: campaign name must be 1..128 characters")
	}
	if in.TemplateID <= 0 {
		return errors.New("directory: template_id is required")
	}
	if !validPhishingSimScope(in.ScopeType, in.ScopeID, false) {
		return errors.New("directory: campaign scope must be org or domain with positive scope_id")
	}
	if in.Lang != "en" && in.Lang != "tr" {
		return errors.New("directory: language must be en or tr")
	}
	return validateSimCampaignTargetsAndURL(in)
}

func validateSimCampaignTargetsAndURL(in PhishingSimCampaign) error {
	switch in.TargetType {
	case PhishingSimTargetDomain:
	case PhishingSimTargetGroup:
		if _, err := mail.ParseAddress(in.TargetValue); err != nil {
			return errors.New("directory: group target_value must be a valid distribution list email")
		}
	case PhishingSimTargetUsers:
		if len(in.TargetUsers) == 0 || len(in.TargetUsers) > MaxPhishingSimTargets {
			return errors.New("directory: target_users must contain 1..5000 recipients")
		}
		for i := range in.TargetUsers {
			if _, err := mail.ParseAddress(in.TargetUsers[i]); err != nil {
				return fmt.Errorf("directory: invalid target email %q", in.TargetUsers[i])
			}
		}
	default:
		return errors.New("directory: target_type must be domain, group, or users")
	}
	return validateSimBaseURL(in.BaseURL)
}

func validateSimBaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("directory: base_url must be an absolute http or https URL")
	}
	return nil
}

// ListPhishingSimTemplates returns built-in and custom simulation templates ordered by id.
func (d *SQLDirectory) ListPhishingSimTemplates() (out []PhishingSimTemplate, err error) {
	rows, err := d.db.Query(
		`SELECT id, name, mode, lang, sender_name, sender_email, subject,
		        html_body, text_body, training_title, training_body, red_flags_json,
		        is_builtin, scope_type, scope_id, created_by, created_at, updated_at
		   FROM phishing_sim_templates
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]PhishingSimTemplate, 0)
	for rows.Next() {
		t, sErr := scanPhishingSimTemplate(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetPhishingSimTemplate loads one simulation template by ID.
func (d *SQLDirectory) GetPhishingSimTemplate(id int64) (PhishingSimTemplate, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, mode, lang, sender_name, sender_email, subject,
		        html_body, text_body, training_title, training_body, red_flags_json,
		        is_builtin, scope_type, scope_id, created_by, created_at, updated_at
		   FROM phishing_sim_templates WHERE id = ?`, id,
	)
	t, err := scanPhishingSimTemplate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PhishingSimTemplate{}, false, nil
	}
	if err != nil {
		return PhishingSimTemplate{}, false, err
	}
	return t, true, nil
}

func scanPhishingSimTemplate(s rowScanner) (PhishingSimTemplate, error) {
	var t PhishingSimTemplate
	var flagsJSON string
	var builtin int
	err := s.Scan(
		&t.ID, &t.Name, &t.Mode, &t.Lang, &t.SenderName, &t.SenderEmail, &t.Subject,
		&t.HTMLBody, &t.TextBody, &t.TrainingTitle, &t.TrainingBody, &flagsJSON,
		&builtin, &t.ScopeType, &t.ScopeID, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return PhishingSimTemplate{}, err
	}
	t.IsBuiltin = builtin != 0
	if flagsJSON != "" {
		if uErr := json.Unmarshal([]byte(flagsJSON), &t.RedFlags); uErr != nil {
			return PhishingSimTemplate{}, uErr
		}
	}
	if t.RedFlags == nil {
		t.RedFlags = []string{}
	}
	return t, nil
}

// CreatePhishingSimTemplate stores one custom simulation template.
func (d *SQLDirectory) CreatePhishingSimTemplate(in PhishingSimTemplate) (PhishingSimTemplate, error) {
	in = NormalizePhishingSimTemplate(in)
	if err := ValidatePhishingSimTemplate(in); err != nil {
		return PhishingSimTemplate{}, err
	}
	flagsBytes, err := json.Marshal(in.RedFlags)
	if err != nil {
		return PhishingSimTemplate{}, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO phishing_sim_templates
		 (name, mode, lang, sender_name, sender_email, subject, html_body, text_body,
		  training_title, training_body, red_flags_json, is_builtin, scope_type, scope_id,
		  created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
		in.Name, in.Mode, in.Lang, in.SenderName, in.SenderEmail, in.Subject, in.HTMLBody, in.TextBody,
		in.TrainingTitle, in.TrainingBody, string(flagsBytes), in.ScopeType, in.ScopeID,
		capString(in.CreatedBy, 320), now, now,
	)
	if err != nil {
		return PhishingSimTemplate{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return PhishingSimTemplate{}, err
	}
	in.ID = id
	in.IsBuiltin = false
	in.CreatedAt = now
	in.UpdatedAt = now
	return in, nil
}

// UpdatePhishingSimTemplate modifies a custom simulation template, refusing built-ins.
func (d *SQLDirectory) UpdatePhishingSimTemplate(in PhishingSimTemplate) (PhishingSimTemplate, bool, error) {
	cur, found, err := d.GetPhishingSimTemplate(in.ID)
	if err != nil || !found {
		return PhishingSimTemplate{}, false, err
	}
	if cur.IsBuiltin {
		return PhishingSimTemplate{}, true, errors.New(ErrPhishingSimBuiltinImmutable)
	}
	in = NormalizePhishingSimTemplate(in)
	if err := ValidatePhishingSimTemplate(in); err != nil {
		return PhishingSimTemplate{}, true, err
	}
	flagsBytes, err := json.Marshal(in.RedFlags)
	if err != nil {
		return PhishingSimTemplate{}, true, err
	}
	now := time.Now().UTC().Unix()
	if _, err := d.db.Exec(
		`UPDATE phishing_sim_templates
		    SET name=?, mode=?, lang=?, sender_name=?, sender_email=?, subject=?,
		        html_body=?, text_body=?, training_title=?, training_body=?,
		        red_flags_json=?, scope_type=?, scope_id=?, updated_at=?
		  WHERE id=? AND is_builtin=0`,
		in.Name, in.Mode, in.Lang, in.SenderName, in.SenderEmail, in.Subject,
		in.HTMLBody, in.TextBody, in.TrainingTitle, in.TrainingBody,
		string(flagsBytes), in.ScopeType, in.ScopeID, now, in.ID,
	); err != nil {
		return PhishingSimTemplate{}, true, err
	}
	in.CreatedBy = cur.CreatedBy
	in.CreatedAt = cur.CreatedAt
	in.UpdatedAt = now
	in.IsBuiltin = false
	return in, true, nil
}

// DeletePhishingSimTemplate deletes a custom simulation template, refusing built-ins.
func (d *SQLDirectory) DeletePhishingSimTemplate(id int64) (bool, error) {
	cur, found, err := d.GetPhishingSimTemplate(id)
	if err != nil || !found {
		return false, err
	}
	if cur.IsBuiltin {
		return true, errors.New(ErrPhishingSimBuiltinImmutable)
	}
	res, err := d.db.Exec(`DELETE FROM phishing_sim_templates WHERE id = ? AND is_builtin = 0`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListPhishingSimCampaigns lists all awareness campaigns newest first.
func (d *SQLDirectory) ListPhishingSimCampaigns() (out []PhishingSimCampaign, err error) {
	rows, err := d.db.Query(
		`SELECT id, name, template_id, scope_type, scope_id, target_type, target_value,
		        target_users_json, base_url, lang, status, scheduled_at, started_at,
		        expires_at, completed_at, total_targets, sent_count, failed_count,
		        created_by, created_at, updated_at
		   FROM phishing_sim_campaigns
		  ORDER BY id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]PhishingSimCampaign, 0)
	for rows.Next() {
		c, sErr := scanPhishingSimCampaign(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetPhishingSimCampaign loads one awareness campaign by ID.
func (d *SQLDirectory) GetPhishingSimCampaign(id int64) (PhishingSimCampaign, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, template_id, scope_type, scope_id, target_type, target_value,
		        target_users_json, base_url, lang, status, scheduled_at, started_at,
		        expires_at, completed_at, total_targets, sent_count, failed_count,
		        created_by, created_at, updated_at
		   FROM phishing_sim_campaigns WHERE id = ?`, id,
	)
	c, err := scanPhishingSimCampaign(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PhishingSimCampaign{}, false, nil
	}
	if err != nil {
		return PhishingSimCampaign{}, false, err
	}
	return c, true, nil
}

func scanPhishingSimCampaign(s rowScanner) (PhishingSimCampaign, error) {
	var c PhishingSimCampaign
	var usersJSON string
	err := s.Scan(
		&c.ID, &c.Name, &c.TemplateID, &c.ScopeType, &c.ScopeID, &c.TargetType, &c.TargetValue,
		&usersJSON, &c.BaseURL, &c.Lang, &c.Status, &c.ScheduledAt, &c.StartedAt,
		&c.ExpiresAt, &c.CompletedAt, &c.TotalTargets, &c.SentCount, &c.FailedCount,
		&c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return PhishingSimCampaign{}, err
	}
	if usersJSON != "" {
		if uErr := json.Unmarshal([]byte(usersJSON), &c.TargetUsers); uErr != nil {
			return PhishingSimCampaign{}, uErr
		}
	}
	if c.TargetUsers == nil {
		c.TargetUsers = []string{}
	}
	return c, nil
}

// CreatePhishingSimCampaign creates a new draft or scheduled awareness campaign.
func (d *SQLDirectory) CreatePhishingSimCampaign(in PhishingSimCampaign) (PhishingSimCampaign, error) {
	in = NormalizePhishingSimCampaign(in)
	if err := ValidatePhishingSimCampaign(in); err != nil {
		return PhishingSimCampaign{}, err
	}
	usersBytes, err := json.Marshal(in.TargetUsers)
	if err != nil {
		return PhishingSimCampaign{}, err
	}
	now := time.Now().UTC().Unix()
	if in.ExpiresAt == 0 {
		in.ExpiresAt = now + int64(30*24*3600)
	}
	status := PhishingSimStatusDraft
	if in.ScheduledAt > 0 {
		status = PhishingSimStatusScheduled
	}
	res, err := d.db.Exec(
		`INSERT INTO phishing_sim_campaigns
		 (name, template_id, scope_type, scope_id, target_type, target_value,
		  target_users_json, base_url, lang, status, scheduled_at, started_at,
		  expires_at, completed_at, total_targets, sent_count, failed_count,
		  created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 0, 0, 0, ?, ?, ?)`,
		in.Name, in.TemplateID, in.ScopeType, in.ScopeID, in.TargetType, in.TargetValue,
		string(usersBytes), in.BaseURL, in.Lang, status, in.ScheduledAt,
		in.ExpiresAt, capString(in.CreatedBy, 320), now, now,
	)
	if err != nil {
		return PhishingSimCampaign{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return PhishingSimCampaign{}, err
	}
	in.ID = id
	in.Status = status
	in.CreatedAt = now
	in.UpdatedAt = now
	return in, nil
}

// CancelPhishingSimCampaign marks a non-completed campaign as cancelled.
func (d *SQLDirectory) CancelPhishingSimCampaign(id, nowUnix int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE phishing_sim_campaigns
		    SET status = ?, completed_at = ?, updated_at = ?
		  WHERE id = ? AND status NOT IN (?, ?)`,
		PhishingSimStatusCancelled, nowUnix, nowUnix, id,
		PhishingSimStatusCompleted, PhishingSimStatusCancelled,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeletePhishingSimCampaign removes a campaign and cascades its targets and events.
func (d *SQLDirectory) DeletePhishingSimCampaign(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM phishing_sim_campaigns WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// MarkPhishingSimCampaignStatus updates campaign status and delivery summary counters.
func (d *SQLDirectory) MarkPhishingSimCampaignStatus(id int64, status string, startedAt, completedAt int64, total, sent, failed int) error {
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(
		`UPDATE phishing_sim_campaigns
		    SET status=?, started_at=?, completed_at=?, total_targets=?, sent_count=?, failed_count=?, updated_at=?
		  WHERE id=?`,
		status, startedAt, completedAt, total, sent, failed, now, id,
	)
	return err
}

// InsertPhishingSimTargets persists campaign target tokens and returns rows with assigned IDs.
func (d *SQLDirectory) InsertPhishingSimTargets(campaignID int64, targets []PhishingSimTarget) ([]PhishingSimTarget, error) {
	now := time.Now().UTC().Unix()
	out := make([]PhishingSimTarget, 0, len(targets))
	for i := range targets {
		t := targets[i]
		t.CampaignID = campaignID
		t.CreatedAt = now
		res, err := d.db.Exec(
			`INSERT INTO phishing_sim_targets
			 (campaign_id, recipient_email, user_id, token, message_id, delivered, delivery_error, sent_at, clicked_at, submitted_at, reported_at, created_at)
			 VALUES (?, ?, ?, ?, '', 0, '', 0, 0, 0, 0, ?)`,
			campaignID, strings.ToLower(strings.TrimSpace(t.RecipientEmail)), t.UserID, t.Token, now,
		)
		if err != nil {
			return nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, err
		}
		t.ID = id
		out = append(out, t)
	}
	return out, nil
}

// MarkPhishingSimTargetDelivery updates target delivery result and appends a sent/failed event.
func (d *SQLDirectory) MarkPhishingSimTargetDelivery(targetID int64, messageID string, delivered bool, errText string, nowUnix int64) error {
	var sentAt int64
	evType := PhishingSimEventDeliveryFailed
	if delivered {
		sentAt = nowUnix
		evType = PhishingSimEventSent
	}
	if _, err := d.db.Exec(
		`UPDATE phishing_sim_targets
		    SET message_id=?, delivered=?, delivery_error=?, sent_at=?
		  WHERE id=?`,
		capString(messageID, 255), boolToInt(delivered), capString(errText, 512), sentAt, targetID,
	); err != nil {
		return err
	}
	var campID int64
	if err := d.db.QueryRow(`SELECT campaign_id FROM phishing_sim_targets WHERE id = ?`, targetID).Scan(&campID); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO phishing_sim_events (campaign_id, target_id, event_type, client_ip, user_agent, detail, created_at)
		 VALUES (?, ?, ?, '', '', ?, ?)`,
		campID, targetID, evType, capString(errText, 255), nowUnix,
	)
	return err
}

// ListPhishingSimTargets returns target rows for a campaign without exposing tracking tokens.
func (d *SQLDirectory) ListPhishingSimTargets(campaignID int64, limit int) (out []PhishingSimTarget, err error) {
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT id, campaign_id, recipient_email, user_id, message_id, delivered,
		        delivery_error, sent_at, clicked_at, submitted_at, reported_at, created_at
		   FROM phishing_sim_targets
		  WHERE campaign_id = ?
		  ORDER BY id ASC
		  LIMIT ?`, campaignID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]PhishingSimTarget, 0)
	for rows.Next() {
		var t PhishingSimTarget
		var deliv int
		if sErr := rows.Scan(
			&t.ID, &t.CampaignID, &t.RecipientEmail, &t.UserID, &t.MessageID, &deliv,
			&t.DeliveryError, &t.SentAt, &t.ClickedAt, &t.SubmittedAt, &t.ReportedAt, &t.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		t.Delivered = deliv != 0
		out = append(out, t)
	}
	return out, rows.Err()
}

const simTargetLookupSQL = `
	SELECT t.id, c.id, c.name, c.status, c.expires_at, t.recipient_email,
	       tpl.mode, c.lang, t.token, tpl.training_title, tpl.training_body,
	       tpl.red_flags_json, t.clicked_at, t.submitted_at, t.reported_at
	  FROM phishing_sim_targets t
	  JOIN phishing_sim_campaigns c ON c.id = t.campaign_id
	  JOIN phishing_sim_templates tpl ON tpl.id = c.template_id
`

// LookupPhishingSimTargetByToken resolves a landing page token to campaign and training data.
func (d *SQLDirectory) LookupPhishingSimTargetByToken(token string) (PhishingSimTargetLookup, bool, error) {
	row := d.db.QueryRow(simTargetLookupSQL+` WHERE t.token = ?`, token)
	return scanSimTargetLookup(row)
}

// LookupPhishingSimTargetByMessageID resolves a reported message ID and recipient back to its target.
func (d *SQLDirectory) LookupPhishingSimTargetByMessageID(messageID, recipient string) (PhishingSimTargetLookup, bool, error) {
	mid := strings.TrimSpace(messageID)
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	if mid == "" || rcpt == "" {
		return PhishingSimTargetLookup{}, false, nil
	}
	row := d.db.QueryRow(simTargetLookupSQL+` WHERE t.message_id = ? AND t.recipient_email = ? LIMIT 1`, mid, rcpt)
	return scanSimTargetLookup(row)
}

func scanSimTargetLookup(row rowScanner) (PhishingSimTargetLookup, bool, error) {
	var out PhishingSimTargetLookup
	var flagsJSON string
	err := row.Scan(
		&out.TargetID, &out.CampaignID, &out.CampaignName, &out.CampaignStatus, &out.ExpiresAt,
		&out.RecipientEmail, &out.Mode, &out.Lang, &out.Token, &out.TrainingTitle,
		&out.TrainingBody, &flagsJSON, &out.ClickedAt, &out.SubmittedAt, &out.ReportedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PhishingSimTargetLookup{}, false, nil
	}
	if err != nil {
		return PhishingSimTargetLookup{}, false, err
	}
	if flagsJSON != "" {
		if uErr := json.Unmarshal([]byte(flagsJSON), &out.RedFlags); uErr != nil {
			return PhishingSimTargetLookup{}, false, uErr
		}
	}
	if out.RedFlags == nil {
		out.RedFlags = []string{}
	}
	return out, true, nil
}

// RecordPhishingSimEvent sets the first-seen timestamp for an interaction and logs an event row.
func (d *SQLDirectory) RecordPhishingSimEvent(targetID int64, eventType, clientIP, userAgent, detail string, nowUnix int64) (bool, error) {
	col := simEventColumn(eventType)
	if col == "" {
		return false, fmt.Errorf("directory: unsupported simulation event %q", eventType)
	}
	var campID int64
	if err := d.db.QueryRow(`SELECT campaign_id FROM phishing_sim_targets WHERE id = ?`, targetID).Scan(&campID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	// col is restricted to the fixed whitelist in simEventColumn.
	// #nosec G202 -- col comes from simEventColumn fixed whitelist
	if _, err := d.db.Exec(
		`UPDATE phishing_sim_targets SET `+col+` = CASE WHEN `+col+` = 0 THEN ? ELSE `+col+` END WHERE id = ?`,
		nowUnix, targetID,
	); err != nil {
		return false, err
	}
	_, err := d.db.Exec(
		`INSERT INTO phishing_sim_events (campaign_id, target_id, event_type, client_ip, user_agent, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		campID, targetID, eventType, capString(clientIP, 64), capString(userAgent, 255), capString(detail, 255), nowUnix,
	)
	return err == nil, err
}

func simEventColumn(eventType string) string {
	switch eventType {
	case PhishingSimEventClicked:
		return "clicked_at"
	case PhishingSimEventSubmitted:
		return "submitted_at"
	case PhishingSimEventReported:
		return "reported_at"
	default:
		return ""
	}
}

// CorrelatePhishingSimReport matches a Webmail phishing report to a simulated campaign and records reported.
func (d *SQLDirectory) CorrelatePhishingSimReport(token, messageID, recipient string, nowUnix int64) (PhishingSimTargetLookup, bool, error) {
	tok := strings.TrimSpace(token)
	var lookup PhishingSimTargetLookup
	var found bool
	var err error
	if tok != "" {
		lookup, found, err = d.LookupPhishingSimTargetByToken(tok)
		if err != nil {
			return PhishingSimTargetLookup{}, false, err
		}
		if found && !strings.EqualFold(lookup.RecipientEmail, strings.TrimSpace(recipient)) {
			found = false
		}
	}
	if !found {
		lookup, found, err = d.LookupPhishingSimTargetByMessageID(messageID, recipient)
		if err != nil || !found {
			return PhishingSimTargetLookup{}, false, err
		}
	}
	if _, rErr := d.RecordPhishingSimEvent(lookup.TargetID, PhishingSimEventReported, "", "webmail", "report_phishing", nowUnix); rErr != nil {
		return PhishingSimTargetLookup{}, false, rErr
	}
	return lookup, true, nil
}

// GetPhishingSimMetrics aggregates delivery and interaction rates for one campaign.
func (d *SQLDirectory) GetPhishingSimMetrics(campaignID int64) (PhishingSimMetrics, bool, error) {
	var m PhishingSimMetrics
	err := d.db.QueryRow(
		`SELECT c.id, c.name, c.status,
		        COUNT(t.id),
		        COALESCE(SUM(CASE WHEN t.delivered = 1 THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN t.delivered = 0 AND t.delivery_error <> '' THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN t.clicked_at > 0 THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN t.submitted_at > 0 THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN t.reported_at > 0 THEN 1 ELSE 0 END), 0)
		   FROM phishing_sim_campaigns c
		   LEFT JOIN phishing_sim_targets t ON t.campaign_id = c.id
		  WHERE c.id = ?
		  GROUP BY c.id, c.name, c.status`, campaignID,
	).Scan(
		&m.CampaignID, &m.CampaignName, &m.Status,
		&m.TotalTargets, &m.DeliveredCount, &m.FailedCount,
		&m.ClickedCount, &m.SubmittedCount, &m.ReportedCount,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PhishingSimMetrics{}, false, nil
	}
	if err != nil {
		return PhishingSimMetrics{}, false, err
	}
	if m.DeliveredCount > 0 {
		base := float64(m.DeliveredCount)
		m.ClickRatePct = round1Pct(float64(m.ClickedCount) * 100 / base)
		m.SubmitRatePct = round1Pct(float64(m.SubmittedCount) * 100 / base)
		m.ReportRatePct = round1Pct(float64(m.ReportedCount) * 100 / base)
	}
	return m, true, nil
}

func round1Pct(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

// ListPhishingSimEvents returns recent simulation events for one campaign.
func (d *SQLDirectory) ListPhishingSimEvents(campaignID int64, limit int) (out []PhishingSimEvent, err error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT e.id, e.campaign_id, e.target_id, t.recipient_email,
		        e.event_type, e.client_ip, e.user_agent, e.detail, e.created_at
		   FROM phishing_sim_events e
		   JOIN phishing_sim_targets t ON t.id = e.target_id
		  WHERE e.campaign_id = ?
		  ORDER BY e.id DESC
		  LIMIT ?`, campaignID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]PhishingSimEvent, 0)
	for rows.Next() {
		var ev PhishingSimEvent
		if sErr := rows.Scan(
			&ev.ID, &ev.CampaignID, &ev.TargetID, &ev.RecipientEmail,
			&ev.EventType, &ev.ClientIP, &ev.UserAgent, &ev.Detail, &ev.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListDuePhishingSimCampaigns returns scheduled campaigns whose launch time has passed.
func (d *SQLDirectory) ListDuePhishingSimCampaigns(nowUnix int64) (out []PhishingSimCampaign, err error) {
	rows, err := d.db.Query(
		`SELECT id, name, template_id, scope_type, scope_id, target_type, target_value,
		        target_users_json, base_url, lang, status, scheduled_at, started_at,
		        expires_at, completed_at, total_targets, sent_count, failed_count,
		        created_by, created_at, updated_at
		   FROM phishing_sim_campaigns
		  WHERE status = ? AND scheduled_at > 0 AND scheduled_at <= ?
		  ORDER BY scheduled_at ASC, id ASC`,
		PhishingSimStatusScheduled, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]PhishingSimCampaign, 0)
	for rows.Next() {
		c, sErr := scanPhishingSimCampaign(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CompleteExpiredPhishingSimCampaigns transitions running campaigns past expires_at to completed.
func (d *SQLDirectory) CompleteExpiredPhishingSimCampaigns(nowUnix int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE phishing_sim_campaigns
		    SET status = ?, completed_at = ?, updated_at = ?
		  WHERE status = ? AND expires_at > 0 AND expires_at <= ?`,
		PhishingSimStatusCompleted, nowUnix, nowUnix,
		PhishingSimStatusRunning, nowUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListActiveDomainUsersForSim returns active mailbox user addresses belonging to domainID.
func (d *SQLDirectory) ListActiveDomainUsersForSim(domainID int64) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT username FROM users
		  WHERE domain_id = ? AND display_type = ? AND address_status = 0
		  ORDER BY username ASC
		  LIMIT ?`,
		domainID, dtMailuser, MaxPhishingSimTargets,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanStringColumn(rows)
}

// ListActiveOrgUsersForSim returns active mailbox user addresses in all domains attached to orgID.
func (d *SQLDirectory) ListActiveOrgUsersForSim(orgID int64) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT u.username
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE d.org_id = ? AND u.display_type = ? AND u.address_status = 0
		  ORDER BY u.username ASC
		  LIMIT ?`,
		orgID, dtMailuser, MaxPhishingSimTargets,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanStringColumn(rows)
}
