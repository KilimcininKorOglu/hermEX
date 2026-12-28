package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSearchMessageTracesIn struct {
	OTelTraceID string `json:"otel_trace_id,omitempty"`
	Traceparent string `json:"traceparent,omitempty"`
	Sender      string `json:"sender,omitempty"`
	Recipient   string `json:"recipient,omitempty"`
	MessageID   string `json:"message_id,omitempty"`
	Status      string `json:"status,omitempty"`
	Direction   string `json:"direction,omitempty"`
	Source      string `json:"source,omitempty"`
	Since       string `json:"since,omitempty" jsonschema:"YYYY-MM-DD, RFC3339, or Unix seconds"`
	Until       string `json:"until,omitempty" jsonschema:"YYYY-MM-DD, RFC3339, or Unix seconds"`
	Query       string `json:"q,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Offset      int    `json:"offset,omitempty"`
}

type mcpShowMessageTraceIn struct {
	TraceID string `json:"trace_id"`
}

type mcpSetMessageTraceSettingsIn struct {
	Enabled       bool `json:"enabled"`
	RetentionDays int  `json:"retention_days" jsonschema:"days between 1 and 3650"`
}

func (s *Server) registerMessageTraceMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierMessageTraceRead, false, "search_message_traces",
		"Search end-to-end message traces within your RBAC scope",
		func(in mcpSearchMessageTracesIn) (string, string, any, error) {
			return http.MethodGet, "/admin/message-trace" + buildMessageTraceMCPQuery(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierMessageTraceRead, false, "show_message_trace",
		"Show a single message trace summary and ordered delivery timeline events",
		func(in mcpShowMessageTraceIn) (string, string, any, error) {
			tid := strings.TrimSpace(in.TraceID)
			if tid == "" {
				return "", "", nil, fmt.Errorf("trace_id is required")
			}
			return http.MethodGet, "/admin/message-trace/" + pathEscape(tid), nil, nil
		})
	apiCallTool(s, srv, sess, tierMessageTraceSystemRead, false, "show_message_trace_settings",
		"Show global message trace capture and retention settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/message-trace/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_message_trace_settings",
		"Update global message trace capture toggle and retention window in days",
		func(in mcpSetMessageTraceSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/message-trace/settings", map[string]any{
				"enabled":        in.Enabled,
				"retention_days": in.RetentionDays,
			}, nil
		})
}

func buildMessageTraceMCPQuery(in mcpSearchMessageTracesIn) string {
	vals := url.Values{}
	addAuditQueryStr(vals, "otel_trace_id", in.OTelTraceID)
	addAuditQueryStr(vals, "traceparent", in.Traceparent)
	addAuditQueryStr(vals, "sender", in.Sender)
	addAuditQueryStr(vals, "recipient", in.Recipient)
	addAuditQueryStr(vals, "message_id", in.MessageID)
	addAuditQueryStr(vals, "status", in.Status)
	addAuditQueryStr(vals, "direction", in.Direction)
	addAuditQueryStr(vals, "source", in.Source)
	addAuditQueryStr(vals, "since", in.Since)
	addAuditQueryStr(vals, "until", in.Until)
	addAuditQueryStr(vals, "q", in.Query)
	if in.Limit > 0 {
		vals.Set("limit", strconv.Itoa(in.Limit))
	}
	if in.Offset > 0 {
		vals.Set("offset", strconv.Itoa(in.Offset))
	}
	enc := vals.Encode()
	if enc == "" {
		return ""
	}
	return "?" + enc
}
