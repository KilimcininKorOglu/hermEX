package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpInboundRouteUpdateIn struct {
	ID                int64   `json:"id"`
	Name              *string `json:"name,omitempty"`
	RecipientPattern  *string `json:"recipient_pattern,omitempty"`
	SenderPattern     *string `json:"sender_pattern,omitempty"`
	SubjectPattern    *string `json:"subject_pattern,omitempty"`
	RequireAttachment *bool   `json:"require_attachment,omitempty"`
	DeliveryMode      *string `json:"delivery_mode,omitempty"`
	SkipSpam          *bool   `json:"skip_spam,omitempty"`
	Priority          *int    `json:"priority,omitempty"`
	StopProcessing    *bool   `json:"stop_processing,omitempty"`
	TargetURL         *string `json:"target_url,omitempty"`
	Template          *string `json:"template,omitempty"`
	TemplateConfig    *string `json:"template_config,omitempty"`
	AttachmentMode    *string `json:"attachment_mode,omitempty"`
	InlineMaxBytes    *int    `json:"inline_max_bytes,omitempty"`
	SignedURLTTLSec   *int    `json:"signed_url_ttl_sec,omitempty"`
	AuthHeader        *string `json:"auth_header,omitempty"`
	CustomHeaders     *string `json:"custom_headers,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
	AllowInternal     *bool   `json:"allow_internal,omitempty"`
	MaxAttempts       *int    `json:"max_attempts,omitempty"`
}

type mcpInboundRouteSimulateIn struct {
	ID        int64  `json:"id"`
	RawEML    string `json:"raw_eml"`
	From      string `json:"from,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	IsSpam    bool   `json:"is_spam,omitempty"`
}

type mcpInboundRouteDeliveriesIn struct {
	RouteID int64  `json:"route_id,omitempty"`
	Status  string `json:"status,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

func (s *Server) registerInboundRouteMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerInboundRouteCRUDMCPTools(srv, sess)
	s.registerInboundRouteOpsMCPTools(srv, sess)
}

func (s *Server) registerInboundRouteCRUDMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_inbound_routes",
		"List inbound mail-to-API routing rules visible to the caller's admin scope",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/inbound-routes", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_inbound_route",
		"Show one inbound mail-to-API routing rule with secrets redacted",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/inbound-routes/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_inbound_route",
		"Create an inbound mail-to-API routing rule (copy/consume, template, attachment mode) and return its signing secret once",
		func(in inboundRouteCreateInput) (string, string, any, error) {
			return http.MethodPost, "/admin/inbound-routes", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_inbound_route",
		"Update an existing inbound mail-to-API routing rule",
		func(in mcpInboundRouteUpdateIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/inbound-routes/%d", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_inbound_route",
		"Delete an inbound mail-to-API routing rule and its deliveries/attachments",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/inbound-routes/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "rotate_inbound_route_secret",
		"Rotate an inbound route signing secret with grace hours",
		func(in mcpWebhookRotateIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/rotate-secret", in.ID), in, validateMCPPositiveID(in.ID)
		})
}

func (s *Server) registerInboundRouteOpsMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "pause_inbound_route",
		"Pause outbound webhook delivery for an inbound route",
		func(in mcpWebhookPauseIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/pause", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "resume_inbound_route",
		"Resume delivery for a paused inbound route",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/resume", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "test_inbound_route",
		"Send a synthetic signed webhook test payload for an inbound route",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/test", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "simulate_inbound_route",
		"Dry-run an inbound route against a sample raw EML and inspect the rendered JSON and redacted headers",
		func(in mcpInboundRouteSimulateIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/simulate", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_inbound_route_deliveries",
		"List inbound route outbox and dead-letter deliveries",
		func(in mcpInboundRouteDeliveriesIn) (string, string, any, error) {
			return http.MethodGet, buildInboundRouteDeliveriesQuery(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "replay_inbound_route_delivery",
		"Re-queue one inbound route delivery for immediate dispatch",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/deliveries/%d/replay", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "replay_inbound_route_dead_letters",
		"Re-queue all dead-letter deliveries for an inbound route",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/inbound-routes/%d/replay-dead-letters", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "dispatch_inbound_routes",
		"Run an immediate inbound route outbox dispatch sweep",
		func(in mcpWebhookDispatchIn) (string, string, any, error) {
			return http.MethodPost, "/admin/inbound-routes/dispatch", in, nil
		})
}

func buildInboundRouteDeliveriesQuery(in mcpInboundRouteDeliveriesIn) string {
	q := url.Values{}
	if in.RouteID > 0 {
		q.Set("route_id", strconv.FormatInt(in.RouteID, 10))
	}
	if st := strings.TrimSpace(in.Status); st != "" {
		q.Set("status", st)
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := q.Encode(); enc != "" {
		return "/admin/inbound-routes/deliveries?" + enc
	}
	return "/admin/inbound-routes/deliveries"
}
