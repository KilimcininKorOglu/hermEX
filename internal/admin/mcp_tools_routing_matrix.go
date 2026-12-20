package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpRoutingRuleIDIn struct {
	ID int64 `json:"id" jsonschema:"routing rule ID"`
}

type mcpListRoutingRulesIn struct {
	DomainID int64 `json:"domain_id,omitempty" jsonschema:"optional domain ID filter"`
}

type mcpCreateRoutingRuleIn struct {
	DomainID             int64  `json:"domain_id" jsonschema:"hosted domain ID"`
	Name                 string `json:"name" jsonschema:"rule name"`
	Priority             int    `json:"priority,omitempty"`
	Enabled              *bool  `json:"enabled,omitempty"`
	DomainMatchMode      string `json:"domain_match_mode,omitempty" jsonschema:"exact, wildcard_single, wildcard_multi, or regex"`
	DomainPattern        string `json:"domain_pattern,omitempty"`
	LocalMatchMode       string `json:"local_match_mode,omitempty" jsonschema:"any, exact, glob, or regex"`
	LocalPattern         string `json:"local_pattern,omitempty"`
	SenderPattern        string `json:"sender_pattern,omitempty"`
	ApplyToExisting      bool   `json:"apply_to_existing,omitempty"`
	DeliveryMode         string `json:"delivery_mode,omitempty" jsonschema:"override, copy, or consume"`
	TargetType           string `json:"target_type" jsonschema:"mailbox, mlist, inbound_webhook, relay, reject, or drop"`
	TargetValue          string `json:"target_value,omitempty"`
	TargetFolder         string `json:"target_folder,omitempty"`
	TargetInboundRouteID *int64 `json:"target_inbound_route_id,omitempty"`
	RelayPriority        *int   `json:"relay_priority,omitempty"`
	RejectReason         string `json:"reject_reason,omitempty"`
	AddHeadersJSON       string `json:"add_headers_json,omitempty"`
	StopProcessing       *bool  `json:"stop_processing,omitempty"`
	Note                 string `json:"note,omitempty"`
}

type mcpUpdateRoutingRuleIn struct {
	ID                   int64   `json:"id" jsonschema:"routing rule ID"`
	Name                 *string `json:"name,omitempty"`
	Priority             *int    `json:"priority,omitempty"`
	Enabled              *bool   `json:"enabled,omitempty"`
	DomainMatchMode      *string `json:"domain_match_mode,omitempty"`
	DomainPattern        *string `json:"domain_pattern,omitempty"`
	LocalMatchMode       *string `json:"local_match_mode,omitempty"`
	LocalPattern         *string `json:"local_pattern,omitempty"`
	SenderPattern        *string `json:"sender_pattern,omitempty"`
	ApplyToExisting      *bool   `json:"apply_to_existing,omitempty"`
	DeliveryMode         *string `json:"delivery_mode,omitempty"`
	TargetType           *string `json:"target_type,omitempty"`
	TargetValue          *string `json:"target_value,omitempty"`
	TargetFolder         *string `json:"target_folder,omitempty"`
	TargetInboundRouteID *int64  `json:"target_inbound_route_id,omitempty"`
	RelayPriority        *int    `json:"relay_priority,omitempty"`
	RejectReason         *string `json:"reject_reason,omitempty"`
	AddHeadersJSON       *string `json:"add_headers_json,omitempty"`
	StopProcessing       *bool   `json:"stop_processing,omitempty"`
	Note                 *string `json:"note,omitempty"`
}

type mcpSimulateRoutingRuleIn struct {
	Recipient  string `json:"recipient" jsonschema:"recipient email address to test"`
	Sender     string `json:"sender,omitempty"`
	IsExisting bool   `json:"is_existing,omitempty"`
}

type mcpListRoutingHitsIn struct {
	RuleID    int64  `json:"rule_id,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type mcpRoutingStatsIn struct {
	Hours int `json:"hours,omitempty"`
}

func (s *Server) registerRoutingMatrixTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"list_routing_rules", "List wildcard subdomain and regex recipient routing rules.",
		func(in mcpListRoutingRulesIn) (string, string, any, error) {
			path := "/admin/routing-matrix"
			if in.DomainID > 0 {
				path += "?domain_id=" + strconv.FormatInt(in.DomainID, 10)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"create_routing_rule", "Create a wildcard subdomain or regex recipient routing matrix rule.",
		func(in mcpCreateRoutingRuleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/routing-matrix", buildCreateRoutingBody(in), nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"update_routing_rule", "Update an existing recipient routing matrix rule.",
		func(in mcpUpdateRoutingRuleIn) (string, string, any, error) {
			if err := requirePositiveID("routing rule", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPut, fmt.Sprintf("/admin/routing-matrix/%d", in.ID), buildUpdateRoutingBody(in), nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"delete_routing_rule", "Delete a recipient routing matrix rule.",
		func(in mcpRoutingRuleIDIn) (string, string, any, error) {
			if err := requirePositiveID("routing rule", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, fmt.Sprintf("/admin/routing-matrix/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"simulate_routing_rule", "Dry-run evaluate recipient routing matrix rules.",
		func(in mcpSimulateRoutingRuleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/routing-matrix/simulate", routingRuleSimulateInput(in), nil
		})
	s.registerRoutingMatrixOpsTools(srv, sess)
}

func (s *Server) registerRoutingMatrixOpsTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"list_routing_hits", "List recent recipient routing matrix match events.",
		func(in mcpListRoutingHitsIn) (string, string, any, error) {
			q := url.Values{}
			if in.RuleID > 0 {
				q.Set("rule_id", strconv.FormatInt(in.RuleID, 10))
			}
			if strings.TrimSpace(in.Recipient) != "" {
				q.Set("recipient", in.Recipient)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/routing-matrix/hits"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"routing_matrix_stats", "Show aggregated recipient routing matrix statistics.",
		func(in mcpRoutingStatsIn) (string, string, any, error) {
			path := "/admin/routing-matrix/stats"
			if in.Hours > 0 {
				path += "?hours=" + strconv.Itoa(in.Hours)
			}
			return http.MethodGet, path, nil, nil
		})
}

func buildCreateRoutingBody(in mcpCreateRoutingRuleIn) map[string]any {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	stop := true
	if in.StopProcessing != nil {
		stop = *in.StopProcessing
	}
	body := map[string]any{
		"domain_id":         in.DomainID,
		"name":              in.Name,
		"priority":          in.Priority,
		"enabled":           enabled,
		"domain_match_mode": in.DomainMatchMode,
		"domain_pattern":    in.DomainPattern,
		"local_match_mode":  in.LocalMatchMode,
		"local_pattern":     in.LocalPattern,
		"sender_pattern":    in.SenderPattern,
		"apply_to_existing": in.ApplyToExisting,
		"delivery_mode":     in.DeliveryMode,
		"target_type":       in.TargetType,
		"target_value":      in.TargetValue,
		"target_folder":     in.TargetFolder,
		"reject_reason":     in.RejectReason,
		"add_headers_json":  in.AddHeadersJSON,
		"stop_processing":   stop,
		"note":              in.Note,
	}
	if in.TargetInboundRouteID != nil {
		body["target_inbound_route_id"] = *in.TargetInboundRouteID
	}
	if in.RelayPriority != nil {
		body["relay_priority"] = *in.RelayPriority
	}
	return body
}

func buildUpdateRoutingBody(in mcpUpdateRoutingRuleIn) map[string]any {
	body := map[string]any{}
	setOpt(body, "name", in.Name)
	setOpt(body, "priority", in.Priority)
	setOpt(body, "enabled", in.Enabled)
	setOpt(body, "domain_match_mode", in.DomainMatchMode)
	setOpt(body, "domain_pattern", in.DomainPattern)
	setOpt(body, "local_match_mode", in.LocalMatchMode)
	setOpt(body, "local_pattern", in.LocalPattern)
	setOpt(body, "sender_pattern", in.SenderPattern)
	setOpt(body, "apply_to_existing", in.ApplyToExisting)
	setOpt(body, "delivery_mode", in.DeliveryMode)
	setOpt(body, "target_type", in.TargetType)
	setOpt(body, "target_value", in.TargetValue)
	setOpt(body, "target_folder", in.TargetFolder)
	setOpt(body, "target_inbound_route_id", in.TargetInboundRouteID)
	setOpt(body, "relay_priority", in.RelayPriority)
	setOpt(body, "reject_reason", in.RejectReason)
	setOpt(body, "add_headers_json", in.AddHeadersJSON)
	setOpt(body, "stop_processing", in.StopProcessing)
	setOpt(body, "note", in.Note)
	return body
}

func setOpt[T any](dst map[string]any, key string, val *T) {
	if val != nil {
		dst[key] = *val
	}
}
