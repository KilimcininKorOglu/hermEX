// Package inboundroute parses inbound RFC 5322 messages, matches recipient/sender/subject
// routing rules, renders structured API payloads (generic, GitHub, Jira, Linear, ERP),
// prepares attachment payloads or signed download URLs, and dispatches signed webhooks.
package inboundroute

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
	"hermex/internal/webhooks"
)

// Attachment extraction safety limits.
const (
	MaxSingleAttachmentBytes = 10 << 20
	MaxTotalAttachmentBytes  = 25 << 20
	MaxParsedAttachments     = 25
	MaxBodyTextChars         = 65536
	MaxHeaderValuesPerKey    = 10
)

// TemplateConfig holds optional template-specific destination parameters parsed from JSON.
type TemplateConfig struct {
	ProjectKey   string   `json:"project_key,omitempty"`
	IssueType    string   `json:"issue_type,omitempty"`
	TeamID       string   `json:"team_id,omitempty"`
	Labels       []string `json:"labels,omitempty"`
	LabelIDs     []string `json:"label_ids,omitempty"`
	Assignees    []string `json:"assignees,omitempty"`
	Priority     int      `json:"priority,omitempty"`
	CurrencyHint string   `json:"currency_hint,omitempty"`
	BaseURL      string   `json:"base_url,omitempty"`
}

// ParseTemplateConfig decodes and trims route.TemplateConfig JSON.
func ParseTemplateConfig(raw string) (TemplateConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return TemplateConfig{}, nil
	}
	var cfg TemplateConfig
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return TemplateConfig{}, fmt.Errorf("inboundroute: invalid template_config JSON: %w", err)
	}
	cfg.ProjectKey = strings.TrimSpace(cfg.ProjectKey)
	cfg.IssueType = strings.TrimSpace(cfg.IssueType)
	cfg.TeamID = strings.TrimSpace(cfg.TeamID)
	cfg.CurrencyHint = strings.TrimSpace(cfg.CurrencyHint)
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	return cfg, nil
}

// ValidateRouteConfig verifies URL/SSRF constraints, patterns, headers, mode, and template parameters.
func ValidateRouteConfig(r directory.InboundRoute) error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("inboundroute: route name is required")
	}
	if strings.TrimSpace(r.RecipientPattern) == "" {
		return errors.New("inboundroute: recipient_pattern is required")
	}
	if err := validateOptionalPattern(r.SenderPattern); err != nil {
		return fmt.Errorf("inboundroute: invalid sender_pattern: %w", err)
	}
	if err := validateOptionalPattern(r.SubjectPattern); err != nil {
		return fmt.Errorf("inboundroute: invalid subject_pattern: %w", err)
	}
	if err := validateRouteModesAndURL(r); err != nil {
		return err
	}
	if err := validateRouteHeaders(r.AuthHeader, r.CustomHeaders); err != nil {
		return err
	}
	return validateTemplateRequirements(r.Template, r.TemplateConfig)
}

func validateRouteModesAndURL(r directory.InboundRoute) error {
	if !directory.ValidInboundDeliveryMode(r.DeliveryMode) {
		return fmt.Errorf("inboundroute: invalid delivery_mode %q", r.DeliveryMode)
	}
	if !directory.ValidInboundTemplate(r.Template) {
		return fmt.Errorf("inboundroute: invalid template %q", r.Template)
	}
	if !directory.ValidInboundAttachmentMode(r.AttachmentMode) {
		return fmt.Errorf("inboundroute: invalid attachment_mode %q", r.AttachmentMode)
	}
	if err := ssrfguard.ValidateURL(r.TargetURL, r.AllowInternal); err != nil {
		return err
	}
	if r.InlineMaxBytes < 0 || r.InlineMaxBytes > directory.MaxInboundInlineMaxBytes {
		return fmt.Errorf("inboundroute: inline_max_bytes must be between 0 and %d", directory.MaxInboundInlineMaxBytes)
	}
	return nil
}

func validateRouteHeaders(authHeader, customHeaders string) error {
	if strings.TrimSpace(authHeader) != "" {
		hdrs, err := webhooks.ParseCustomHeaders(authHeader)
		if err != nil {
			return fmt.Errorf("inboundroute: invalid auth_header: %w", err)
		}
		if len(hdrs) == 0 {
			return errors.New("inboundroute: auth_header must use 'Header-Name: value' format")
		}
	}
	if strings.TrimSpace(customHeaders) != "" {
		if _, err := webhooks.ParseCustomHeaders(customHeaders); err != nil {
			return fmt.Errorf("inboundroute: invalid custom_headers: %w", err)
		}
	}
	return nil
}

func validateOptionalPattern(pat string) error {
	trimmed := strings.TrimSpace(pat)
	if trimmed == "" {
		return nil
	}
	if expr, isRe := strings.CutPrefix(trimmed, "re:"); isRe {
		if _, err := regexp.Compile(expr); err != nil {
			return err
		}
	}
	return nil
}

func validateTemplateRequirements(tpl, rawCfg string) error {
	cfg, err := ParseTemplateConfig(rawCfg)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(tpl)) {
	case directory.InboundTemplateJiraIssue:
		if cfg.ProjectKey == "" {
			return errors.New("inboundroute: jira_issue template requires template_config.project_key")
		}
	case directory.InboundTemplateLinearIssue:
		if cfg.TeamID == "" {
			return errors.New("inboundroute: linear_issue template requires template_config.team_id")
		}
	}
	return nil
}
