package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpWebhookRotateIn struct {
	ID         int64 `json:"id"`
	GraceHours *int  `json:"grace_hours,omitempty"`
}

type mcpWebhookPauseIn struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason,omitempty"`
}

type mcpWebhookDeliveriesIn struct {
	SubscriptionID int64  `json:"subscription_id,omitempty"`
	Status         string `json:"status,omitempty"`
	EventType      string `json:"event_type,omitempty"`
	Limit          int    `json:"limit,omitempty"`
}

type mcpWebhookDispatchIn struct {
	Limit int `json:"limit,omitempty"`
}

type mcpWebhookUpdateIn struct {
	ID                 int64     `json:"id"`
	Name               *string   `json:"name,omitempty"`
	URL                *string   `json:"url,omitempty"`
	Events             *[]string `json:"events,omitempty"`
	CustomHeaders      *string   `json:"custom_headers,omitempty"`
	ClearCustomHeaders bool      `json:"clear_custom_headers,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
	AllowInternal      *bool     `json:"allow_internal,omitempty"`
	IncludeSubject     *bool     `json:"include_subject,omitempty"`
	MaxAttempts        *int      `json:"max_attempts,omitempty"`
}

func (s *Server) registerWebhookMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerWebhookSubMCPTools(srv, sess)
	s.registerWebhookDeliveryMCPTools(srv, sess)
}

func (s *Server) registerWebhookSubMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_webhook_events",
		"List supported event types and wildcard subscription patterns",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/webhooks/events", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_webhooks",
		"List webhook subscriptions visible to the caller's admin scope",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/webhooks/subscriptions", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_webhook",
		"Show one webhook subscription with secrets redacted",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/webhooks/subscriptions/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_webhook",
		"Create a signed Standard Webhooks subscription and return its whsec_ signing secret once",
		func(in webhookCreateInput) (string, string, any, error) {
			return http.MethodPost, "/admin/webhooks/subscriptions", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_webhook",
		"Update an existing webhook subscription",
		func(in mcpWebhookUpdateIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/webhooks/subscriptions/%d", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_webhook",
		"Delete a webhook subscription and its queued deliveries",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/webhooks/subscriptions/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "rotate_webhook_secret",
		"Rotate a webhook signing secret with configurable grace hours (default 24h)",
		func(in mcpWebhookRotateIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/subscriptions/%d/rotate-secret", in.ID), in, validateMCPPositiveID(in.ID)
		})
}

func (s *Server) registerWebhookDeliveryMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "pause_webhook",
		"Pause event delivery for a webhook subscription",
		func(in mcpWebhookPauseIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/subscriptions/%d/pause", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "resume_webhook",
		"Resume delivery for a paused webhook subscription and reset consecutive failure counter",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/subscriptions/%d/resume", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "test_webhook",
		"Send an immediate synthetic webhook.test event to verify connectivity and signature",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/subscriptions/%d/test", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_webhook_deliveries",
		"List webhook outbox and dead-letter deliveries",
		func(in mcpWebhookDeliveriesIn) (string, string, any, error) {
			return http.MethodGet, buildWebhookDeliveriesQuery(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "replay_webhook_delivery",
		"Re-queue one webhook delivery for immediate dispatch",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/deliveries/%d/replay", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "replay_webhook_dead_letters",
		"Re-queue all dead-letter deliveries for a webhook subscription",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/webhooks/subscriptions/%d/replay-dead-letters", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "dispatch_webhooks",
		"Run an immediate webhook outbox dispatch sweep (SystemAdmin only)",
		func(in mcpWebhookDispatchIn) (string, string, any, error) {
			return http.MethodPost, "/admin/webhooks/dispatch", in, nil
		})
}

func validateMCPPositiveID(id int64) error {
	if id <= 0 {
		return fmt.Errorf("positive id is required")
	}
	return nil
}

func buildWebhookDeliveriesQuery(in mcpWebhookDeliveriesIn) string {
	vals := url.Values{}
	if in.SubscriptionID > 0 {
		vals.Set("subscription_id", strconv.FormatInt(in.SubscriptionID, 10))
	}
	if s := strings.TrimSpace(in.Status); s != "" {
		vals.Set("status", s)
	}
	if e := strings.TrimSpace(in.EventType); e != "" {
		vals.Set("event_type", e)
	}
	if in.Limit > 0 {
		vals.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := vals.Encode(); enc != "" {
		return "/admin/webhooks/deliveries?" + enc
	}
	return "/admin/webhooks/deliveries"
}
