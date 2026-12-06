package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpObservabilitySettingsIn struct {
	MetricsEnabled            *bool    `json:"metrics_enabled,omitempty"`
	MetricsDomainLabels       *bool    `json:"metrics_domain_labels,omitempty"`
	OTELEnabled               *bool    `json:"otel_enabled,omitempty"`
	OTELEndpoint              *string  `json:"otel_endpoint,omitempty"`
	OTELHeaders               string   `json:"otel_headers,omitempty"`
	ClearOTELHeaders          bool     `json:"clear_otel_headers,omitempty"`
	OTELSampleRate            *float64 `json:"otel_sample_rate,omitempty"`
	OTELServicePrefix         *string  `json:"otel_service_prefix,omitempty"`
	OTELInsecure              *bool    `json:"otel_insecure,omitempty"`
	OTELAllowInternal         *bool    `json:"otel_allow_internal,omitempty"`
	AlertEvalIntervalSec      *int     `json:"alert_eval_interval_sec,omitempty"`
	AlertHistoryRetentionDays *int     `json:"alert_history_retention_days,omitempty"`
}

type mcpAlertTargetIn struct {
	ID                 int64  `json:"id,omitempty"`
	Name               string `json:"name,omitempty"`
	Kind               string `json:"kind,omitempty"`
	Enabled            *bool  `json:"enabled,omitempty"`
	URL                string `json:"url,omitempty"`
	Secret             string `json:"secret,omitempty"`
	ClearSecret        bool   `json:"clear_secret,omitempty"`
	EmailTo            string `json:"email_to,omitempty"`
	AllowInternal      *bool  `json:"allow_internal,omitempty"`
	CustomHeaders      string `json:"custom_headers,omitempty"`
	ClearCustomHeaders bool   `json:"clear_custom_headers,omitempty"`
}

type mcpAlertRuleIn struct {
	ID              int64    `json:"id,omitempty"`
	Name            string   `json:"name,omitempty"`
	Metric          string   `json:"metric,omitempty"`
	Operator        string   `json:"operator,omitempty"`
	Threshold       *float64 `json:"threshold,omitempty"`
	WindowSeconds   *int     `json:"window_seconds,omitempty"`
	CooldownSeconds *int     `json:"cooldown_seconds,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	Enabled         *bool    `json:"enabled,omitempty"`
	NotifyResolved  *bool    `json:"notify_resolved,omitempty"`
	TargetIDs       []int64  `json:"target_ids,omitempty"`
}

type mcpListAlertEventsIn struct {
	Status string `json:"status,omitempty"`
	RuleID int64  `json:"rule_id,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func (s *Server) registerObservabilityMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerObsConfigMCPTools(srv, sess)
	s.registerAlertTargetMCPTools(srv, sess)
	s.registerAlertRuleMCPTools(srv, sess)
}

func (s *Server) registerObsConfigMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_observability_settings",
		"Show redacted Prometheus metrics, OpenTelemetry OTLP tracing, and alert evaluation settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/observability/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_observability_settings",
		"Update Prometheus metrics, OpenTelemetry OTLP tracing, and alert evaluation settings",
		func(in mcpObservabilitySettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/observability/settings", obsSettingsMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "rotate_metrics_token",
		"Generate a new bearer token for scraping GET /admin/metrics (returned once)",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/observability/metrics-token/rotate", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_metrics_token",
		"Revoke the active GET /admin/metrics bearer token",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/observability/metrics-token/revoke", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "test_otlp",
		"Send a test OpenTelemetry trace span to the configured OTLP/HTTP collector",
		func(in mcpObservabilitySettingsIn) (string, string, any, error) {
			body := obsSettingsMCPBody(in)
			if len(body) == 0 {
				return http.MethodPost, "/admin/observability/otel/test", nil, nil
			}
			return http.MethodPost, "/admin/observability/otel/test", body, nil
		})
}

func (s *Server) registerAlertTargetMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_alert_targets",
		"List configured alert notification targets with redacted secrets",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/alerts/targets", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_alert_target",
		"Create an alert notification target (webhook, alertmanager, slack, discord, or email)",
		func(in mcpAlertTargetIn) (string, string, any, error) {
			return http.MethodPost, "/admin/alerts/targets", alertTargetMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_alert_target",
		"Update an alert notification target by id",
		func(in mcpAlertTargetIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/alerts/targets/%d", in.ID), alertTargetMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_alert_target",
		"Delete an alert notification target by id",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/alerts/targets/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "test_alert_target",
		"Dispatch a test alert notification to a configured target",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/alerts/targets/%d/test", in.ID), nil, nil
		})
}

func (s *Server) registerAlertRuleMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_alert_rules",
		"List configured threshold alert rules and current firing states",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/alerts/rules", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_alert_rule",
		"Create a threshold alert rule over cluster health, queue, TLS, auth lockouts, log spills, or AV errors",
		func(in mcpAlertRuleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/alerts/rules", alertRuleMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_alert_rule",
		"Update a threshold alert rule by id",
		func(in mcpAlertRuleIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/alerts/rules/%d", in.ID), alertRuleMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_alert_rule",
		"Delete a threshold alert rule by id",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/alerts/rules/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "evaluate_alerts",
		"Evaluate all enabled threshold alert rules immediately and dispatch notifications",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/alerts/evaluate", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_alert_events",
		"List recent firing, resolved, and test alert notification events",
		func(in mcpListAlertEventsIn) (string, string, any, error) {
			return http.MethodGet, buildAlertEventsPath(in), nil, nil
		})
}

func obsSettingsMCPBody(in mcpObservabilitySettingsIn) map[string]any {
	body := map[string]any{}
	setOptionalBool(body, "metrics_enabled", in.MetricsEnabled)
	setOptionalBool(body, "metrics_domain_labels", in.MetricsDomainLabels)
	setOptionalBool(body, "otel_enabled", in.OTELEnabled)
	setOptionalStrPtr(body, "otel_endpoint", in.OTELEndpoint)
	setOptionalNonEmptyStr(body, "otel_headers", in.OTELHeaders)
	if in.ClearOTELHeaders {
		body["clear_otel_headers"] = true
	}
	if in.OTELSampleRate != nil {
		body["otel_sample_rate"] = *in.OTELSampleRate
	}
	setOptionalStrPtr(body, "otel_service_prefix", in.OTELServicePrefix)
	setOptionalBool(body, "otel_insecure", in.OTELInsecure)
	setOptionalBool(body, "otel_allow_internal", in.OTELAllowInternal)
	if in.AlertEvalIntervalSec != nil {
		body["alert_eval_interval_sec"] = *in.AlertEvalIntervalSec
	}
	if in.AlertHistoryRetentionDays != nil {
		body["alert_history_retention_days"] = *in.AlertHistoryRetentionDays
	}
	return body
}

func alertTargetMCPBody(in mcpAlertTargetIn) map[string]any {
	body := map[string]any{}
	setOptionalNonEmptyStr(body, "name", in.Name)
	setOptionalNonEmptyStr(body, "kind", in.Kind)
	setOptionalBool(body, "enabled", in.Enabled)
	setOptionalNonEmptyStr(body, "url", in.URL)
	setOptionalNonEmptyStr(body, "secret", in.Secret)
	if in.ClearSecret {
		body["clear_secret"] = true
	}
	setOptionalNonEmptyStr(body, "email_to", in.EmailTo)
	setOptionalBool(body, "allow_internal", in.AllowInternal)
	setOptionalNonEmptyStr(body, "custom_headers", in.CustomHeaders)
	if in.ClearCustomHeaders {
		body["clear_custom_headers"] = true
	}
	return body
}

func alertRuleMCPBody(in mcpAlertRuleIn) map[string]any {
	body := map[string]any{}
	setOptionalNonEmptyStr(body, "name", in.Name)
	setOptionalNonEmptyStr(body, "metric", in.Metric)
	setOptionalNonEmptyStr(body, "operator", in.Operator)
	if in.Threshold != nil {
		body["threshold"] = *in.Threshold
	}
	if in.WindowSeconds != nil {
		body["window_seconds"] = *in.WindowSeconds
	}
	if in.CooldownSeconds != nil {
		body["cooldown_seconds"] = *in.CooldownSeconds
	}
	setOptionalNonEmptyStr(body, "severity", in.Severity)
	setOptionalBool(body, "enabled", in.Enabled)
	setOptionalBool(body, "notify_resolved", in.NotifyResolved)
	if in.TargetIDs != nil {
		body["target_ids"] = in.TargetIDs
	}
	return body
}

func buildAlertEventsPath(in mcpListAlertEventsIn) string {
	v := url.Values{}
	if st := strings.TrimSpace(in.Status); st != "" {
		v.Set("status", st)
	}
	if in.RuleID > 0 {
		v.Set("rule_id", strconv.FormatInt(in.RuleID, 10))
	}
	if in.Limit > 0 {
		v.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := v.Encode(); enc != "" {
		return "/admin/alerts/events?" + enc
	}
	return "/admin/alerts/events"
}

func setOptionalBool(dst map[string]any, k string, p *bool) {
	if p != nil {
		dst[k] = *p
	}
}

func setOptionalStrPtr(dst map[string]any, k string, p *string) {
	if p != nil {
		dst[k] = *p
	}
}

func setOptionalNonEmptyStr(dst map[string]any, k, v string) {
	if strings.TrimSpace(v) != "" {
		dst[k] = v
	}
}
