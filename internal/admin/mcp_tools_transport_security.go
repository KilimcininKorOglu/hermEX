package admin

import (
	"context"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpTransportSecurityIn struct {
	HTTP3Enabled        *bool    `json:"http3_enabled,omitempty"`
	ECHEnabled          *bool    `json:"ech_enabled,omitempty"`
	ECHPublicName       *string  `json:"ech_public_name,omitempty"`
	CSPReportEnabled    *bool    `json:"csp_report_enabled,omitempty"`
	NELEnabled          *bool    `json:"nel_enabled,omitempty"`
	NELMaxAge           *int     `json:"nel_max_age,omitempty"`
	NELSuccessFraction  *float64 `json:"nel_success_fraction,omitempty"`
	NELFailureFraction  *float64 `json:"nel_failure_fraction,omitempty"`
	ReportRetentionDays *int     `json:"report_retention_days,omitempty"`
}

type mcpRotateECHIn struct {
	PublicName string `json:"public_name,omitempty"`
}

type mcpBrowserReportsFilterIn struct {
	Kind  string `json:"kind,omitempty"`
	Host  string `json:"host,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

type mcpBrowserReportsSummaryIn struct {
	Hours int `json:"hours,omitempty"`
}

type mcpBrowserReportsPruneIn struct {
	Days int `json:"days"`
}

func (s *Server) registerTransportSecurityMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_transport_security", "Show HTTP/3, TLS ECH, CSP/NEL reporting settings and active HTTPS DNS record",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			return s.mcpShowTransportSecurity()
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_transport_security", "Update dynamic HTTP/3, TLS ECH, and CSP/NEL reporting settings",
		func(_ context.Context, in mcpTransportSecurityIn) (*mcp.CallToolResult, error) {
			return s.mcpSetTransportSecurity(in)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_ech_keys", "List stored RFC 9849 ECH keys (private keys omitted)",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			keys, err := s.dir.ListECHKeys()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(keys)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "rotate_ech_key", "Generate and activate a new RFC 9849 ECH keypair",
		func(_ context.Context, in mcpRotateECHIn) (*mcp.CallToolResult, error) {
			key, err := s.generateAndRotateECHKey(in.PublicName)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(key)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_ech_key", "Delete a stored ECH key by ID",
		func(_ context.Context, in mcpIDIn) (*mcp.CallToolResult, error) {
			deleted, err := s.dir.DeleteECHKey(in.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !deleted {
				return errResult("ECH key not found"), nil
			}
			return jsonResult(map[string]any{"deleted": true, "id": in.ID})
		})
	s.registerBrowserReportsMCPTools(srv, sess)
}

func (s *Server) registerBrowserReportsMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "list_browser_reports", "List privacy-scrubbed CSP and NEL browser security reports",
		func(_ context.Context, in mcpBrowserReportsFilterIn) (*mcp.CallToolResult, error) {
			rows, err := s.dir.ListBrowserSecurityReports(directory.BrowserSecurityReportFilter{
				Kind:  strings.TrimSpace(in.Kind),
				Host:  strings.TrimSpace(in.Host),
				Limit: in.Limit,
			})
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(rows)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "summarize_browser_reports", "Summarize CSP and NEL report counts over the last N hours",
		func(_ context.Context, in mcpBrowserReportsSummaryIn) (*mcp.CallToolResult, error) {
			hours := in.Hours
			if hours <= 0 {
				hours = 24
			}
			sum, err := s.dir.SummarizeBrowserSecurityReports(time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli())
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(sum)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "prune_browser_reports", "Delete CSP/NEL browser reports older than N days",
		func(_ context.Context, in mcpBrowserReportsPruneIn) (*mcp.CallToolResult, error) {
			if in.Days < 1 || in.Days > 365 {
				return errResult("days must be between 1 and 365"), nil
			}
			deleted, err := s.dir.PruneBrowserSecurityReports(time.Now().Add(-time.Duration(in.Days) * 24 * time.Hour).UnixMilli())
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"deleted": deleted, "days": in.Days})
		})
}

func (s *Server) mcpShowTransportSecurity() (*mcp.CallToolResult, error) {
	st, _, err := s.dir.GetTransportSecuritySettings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	rec, hasRec := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	return jsonResult(map[string]any{
		"settings":     st,
		"https_record": rec,
		"has_record":   hasRec,
	})
}

func (s *Server) mcpSetTransportSecurity(in mcpTransportSecurityIn) (*mcp.CallToolResult, error) {
	cur, _, err := s.dir.GetTransportSecuritySettings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	applyMCPTransportFields(&cur, in)
	if err := s.dir.SetTransportSecuritySettings(cur); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(cur)
}

func applyMCPTransportFields(cur *directory.TransportSecuritySettings, in mcpTransportSecurityIn) {
	if in.HTTP3Enabled != nil {
		cur.HTTP3Enabled = *in.HTTP3Enabled
	}
	if in.ECHEnabled != nil {
		cur.ECHEnabled = *in.ECHEnabled
	}
	if in.ECHPublicName != nil {
		cur.ECHPublicName = strings.TrimSpace(*in.ECHPublicName)
	}
	if in.CSPReportEnabled != nil {
		cur.CSPReportEnabled = *in.CSPReportEnabled
	}
	if in.NELEnabled != nil {
		cur.NELEnabled = *in.NELEnabled
	}
	if in.NELMaxAge != nil {
		cur.NELMaxAge = *in.NELMaxAge
	}
	if in.NELSuccessFraction != nil {
		cur.NELSuccessFraction = *in.NELSuccessFraction
	}
	if in.NELFailureFraction != nil {
		cur.NELFailureFraction = *in.NELFailureFraction
	}
	if in.ReportRetentionDays != nil {
		cur.ReportRetentionDays = *in.ReportRetentionDays
	}
}
