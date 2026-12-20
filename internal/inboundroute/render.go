package inboundroute

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"hermex/internal/directory"
)

var reInvoiceRef = regexp.MustCompile(`(?i)\b(?:INV|FAT|FTR|PO|REF)[-# ]?[A-Z0-9]{2,20}\b`)

// RenderPayload formats a matched inbound message according to route.Template.
func RenderPayload(
	route directory.InboundRoute,
	deliveryUID string,
	parsed ParsedMessage,
	atts []RenderedAttachment,
	spamScore int,
	isSpam bool,
	now int64,
) ([]byte, error) {
	cfg, err := ParseTemplateConfig(route.TemplateConfig)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(route.Template)) {
	case directory.InboundTemplateGitHubIssue:
		return renderGitHubIssue(cfg, parsed, atts)
	case directory.InboundTemplateJiraIssue:
		return renderJiraIssue(cfg, parsed, atts)
	case directory.InboundTemplateLinearIssue:
		return renderLinearIssue(cfg, parsed, atts)
	case directory.InboundTemplateERPInvoice:
		return renderERPInvoice(route, deliveryUID, cfg, parsed, atts, now)
	default:
		return renderGenericPayload(route, deliveryUID, parsed, atts, spamScore, isSpam, now)
	}
}

func renderGenericPayload(
	route directory.InboundRoute,
	deliveryUID string,
	parsed ParsedMessage,
	atts []RenderedAttachment,
	spamScore int,
	isSpam bool,
	now int64,
) ([]byte, error) {
	payload := map[string]any{
		"id":            deliveryUID,
		"event":         "mail.inbound.routed",
		"occurred_at":   now,
		"route_id":      route.ID,
		"route_name":    route.Name,
		"domain":        route.DomainName,
		"delivery_mode": route.DeliveryMode,
		"envelope": map[string]any{
			"from": parsed.EnvelopeFrom,
			"to":   parsed.Recipient,
		},
		"headers": parsed.Headers,
		"message": map[string]any{
			"subject":        parsed.Subject,
			"message_id":     parsed.MessageID,
			"in_reply_to":    parsed.InReplyTo,
			"references":     parsed.References,
			"from":           parsed.From,
			"to":             parsed.To,
			"cc":             parsed.Cc,
			"reply_to":       parsed.ReplyTo,
			"date":           parsed.Date,
			"subaddress_tag": parsed.SubaddressTag,
			"clean_text":     parsed.CleanText,
			"text":           parsed.TextBody,
			"html":           parsed.HTMLBody,
			"attachments":    nonNilAttachments(atts),
		},
		"spam": map[string]any{
			"score":   spamScore,
			"is_spam": isSpam,
		},
	}
	return json.Marshal(payload)
}

func renderGitHubIssue(cfg TemplateConfig, parsed ParsedMessage, atts []RenderedAttachment) ([]byte, error) {
	body := formatMarkdownBody(parsed, atts)
	payload := map[string]any{
		"title": issueTitle(parsed.Subject),
		"body":  body,
	}
	if len(cfg.Labels) > 0 {
		payload["labels"] = cfg.Labels
	}
	if len(cfg.Assignees) > 0 {
		payload["assignees"] = cfg.Assignees
	}
	return json.Marshal(payload)
}

func renderJiraIssue(cfg TemplateConfig, parsed ParsedMessage, atts []RenderedAttachment) ([]byte, error) {
	issueType := cfg.IssueType
	if issueType == "" {
		issueType = "Task"
	}
	text := formatPlainTicketBody(parsed, atts)
	fields := map[string]any{
		"project":   map[string]string{"key": cfg.ProjectKey},
		"summary":   issueTitle(parsed.Subject),
		"issuetype": map[string]string{"name": issueType},
		"description": map[string]any{
			"type":    "doc",
			"version": 1,
			"content": []map[string]any{
				{
					"type": "paragraph",
					"content": []map[string]any{
						{"type": "text", "text": text},
					},
				},
			},
		},
	}
	if len(cfg.Labels) > 0 {
		fields["labels"] = cfg.Labels
	}
	return json.Marshal(map[string]any{"fields": fields})
}

func renderLinearIssue(cfg TemplateConfig, parsed ParsedMessage, atts []RenderedAttachment) ([]byte, error) {
	input := map[string]any{
		"teamId":      cfg.TeamID,
		"title":       issueTitle(parsed.Subject),
		"description": formatMarkdownBody(parsed, atts),
	}
	if len(cfg.LabelIDs) > 0 {
		input["labelIds"] = cfg.LabelIDs
	}
	if cfg.Priority > 0 && cfg.Priority <= 4 {
		input["priority"] = cfg.Priority
	}
	payload := map[string]any{
		"query":     `mutation IssueCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }`,
		"variables": map[string]any{"input": input},
	}
	return json.Marshal(payload)
}

func renderERPInvoice(
	route directory.InboundRoute,
	deliveryUID string,
	cfg TemplateConfig,
	parsed ParsedMessage,
	atts []RenderedAttachment,
	now int64,
) ([]byte, error) {
	hints := reInvoiceRef.FindAllString(parsed.Subject+"\n"+parsed.CleanText, 10)
	if hints == nil {
		hints = []string{}
	}
	payload := map[string]any{
		"id":              deliveryUID,
		"event":           "erp.invoice.received",
		"received_at":     now,
		"route_id":        route.ID,
		"recipient":       parsed.Recipient,
		"vendor_email":    parsed.EnvelopeFrom,
		"vendor_header":   parsed.From,
		"subject":         parsed.Subject,
		"message_id":      parsed.MessageID,
		"currency_hint":   cfg.CurrencyHint,
		"reference_hints": hints,
		"clean_text":      parsed.CleanText,
		"headers":         parsed.Headers,
		"attachments":     nonNilAttachments(atts),
	}
	return json.Marshal(payload)
}

func issueTitle(subject string) string {
	s := strings.TrimSpace(subject)
	if s == "" {
		return "(no subject)"
	}
	runes := []rune(s)
	if len(runes) > 200 {
		return string(runes[:200])
	}
	return s
}

func formatMarkdownBody(parsed ParsedMessage, atts []RenderedAttachment) string {
	parts := []string{parsed.CleanText}
	if len(atts) > 0 {
		lines := []string{"", "---", "### Attachments"}
		for i := range atts {
			a := atts[i]
			if a.DownloadURL != "" {
				lines = append(lines, fmt.Sprintf("- [%s](%s) (%s, %d bytes, sha256: `%s`)", a.Filename, a.DownloadURL, a.ContentType, a.SizeBytes, a.SHA256))
			} else {
				lines = append(lines, fmt.Sprintf("- %s (%s, %d bytes, sha256: `%s`)", a.Filename, a.ContentType, a.SizeBytes, a.SHA256))
			}
		}
		parts = append(parts, strings.Join(lines, "\n"))
	}
	parts = append(parts, fmt.Sprintf("\n---\nFrom: %s\nTo: %s\nMessage-ID: %s", parsed.From, parsed.Recipient, parsed.MessageID))
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func formatPlainTicketBody(parsed ParsedMessage, atts []RenderedAttachment) string {
	parts := []string{parsed.CleanText}
	if len(atts) > 0 {
		lines := []string{"", "Attachments:"}
		for i := range atts {
			a := atts[i]
			line := fmt.Sprintf("- %s (%s, %d bytes, sha256: %s)", a.Filename, a.ContentType, a.SizeBytes, a.SHA256)
			if a.DownloadURL != "" {
				line += " " + a.DownloadURL
			}
			lines = append(lines, line)
		}
		parts = append(parts, strings.Join(lines, "\n"))
	}
	parts = append(parts, fmt.Sprintf("\nFrom: %s\nTo: %s\nMessage-ID: %s", parsed.From, parsed.Recipient, parsed.MessageID))
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func nonNilAttachments(atts []RenderedAttachment) []RenderedAttachment {
	if atts == nil {
		return []RenderedAttachment{}
	}
	return atts
}
