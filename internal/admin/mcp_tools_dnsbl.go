package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDNSBLProviderIDIn struct {
	ID int64 `json:"id" jsonschema:"DNSBL provider ID"`
}

type mcpDNSBLRunIDIn struct {
	ID int64 `json:"id" jsonschema:"DNSBL check run ID"`
}

type mcpDNSBLSettingsIn struct {
	Enabled              *bool    `json:"enabled,omitempty"`
	IntervalMinutes      *int     `json:"interval_minutes,omitempty"`
	DNSTimeoutSec        *int     `json:"dns_timeout_sec,omitempty"`
	VerifyRFC5782        *bool    `json:"verify_rfc5782,omitempty"`
	IncludeServerIPs     *bool    `json:"include_server_ips,omitempty"`
	ExtraIPs             []string `json:"extra_ips,omitempty"`
	AutoPauseEnabled     *bool    `json:"auto_pause_enabled,omitempty"`
	AutoPauseMinHits     *int     `json:"auto_pause_min_hits,omitempty"`
	PreventPauseLastIP   *bool    `json:"prevent_pause_last_ip,omitempty"`
	AutoResumeOnDelist   *bool    `json:"auto_resume_on_delist,omitempty"`
	NotifyOnDelist       *bool    `json:"notify_on_delist,omitempty"`
	AlertTargetIDs       []int64  `json:"alert_target_ids,omitempty"`
	HistoryRetentionDays *int     `json:"history_retention_days,omitempty"`
}

type mcpCreateDNSBLProviderIn struct {
	Zone          string   `json:"zone" jsonschema:"DNSBL zone FQDN (e.g. zen.spamhaus.org)"`
	Name          string   `json:"name" jsonschema:"display name"`
	InfoURL       string   `json:"info_url,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
	Weight        *int     `json:"weight,omitempty"`
	IPv6Supported *bool    `json:"ipv6_supported,omitempty"`
	ExpectedCodes []string `json:"expected_codes,omitempty"`
	QueryKey      string   `json:"query_key,omitempty" jsonschema:"optional write-only DQS or commercial DNSBL query key"`
}

type mcpUpdateDNSBLProviderIn struct {
	ID            int64    `json:"id" jsonschema:"DNSBL provider ID"`
	Zone          *string  `json:"zone,omitempty"`
	Name          *string  `json:"name,omitempty"`
	InfoURL       *string  `json:"info_url,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
	Weight        *int     `json:"weight,omitempty"`
	IPv6Supported *bool    `json:"ipv6_supported,omitempty"`
	ExpectedCodes []string `json:"expected_codes,omitempty"`
	QueryKey      *string  `json:"query_key,omitempty" jsonschema:"optional write-only replacement query key"`
	ClearQueryKey *bool    `json:"clear_query_key,omitempty" jsonschema:"set true to clear the stored query key"`
}

type mcpRunDNSBLSweepIn struct {
	TargetIP  string `json:"target_ip,omitempty" jsonschema:"optional single IP address to scan"`
	AutoPause *bool  `json:"auto_pause,omitempty" jsonschema:"allow auto-pause when thresholds are met"`
}

type mcpListDNSBLRunsIn struct {
	Limit int `json:"limit,omitempty" jsonschema:"max runs to return (1-200)"`
}

func (s *Server) registerDNSBLTools(srv *mcp.Server, sess mcpSession) {
	s.registerDNSBLConfigTools(srv, sess)
	s.registerDNSBLProviderTools(srv, sess)
	s.registerDNSBLOpsTools(srv, sess)
}

func (s *Server) registerDNSBLConfigTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"show_dnsbl_settings", "Show DNSBL/RBL reputation monitoring settings.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dnsbl/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"set_dnsbl_settings", "Update DNSBL/RBL reputation monitoring and auto-pause settings.",
		func(in mcpDNSBLSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/dnsbl/settings", dnsblSettingsInput(in), nil
		})
}

func (s *Server) registerDNSBLProviderTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"list_dnsbl_providers", "List configured DNSBL/RBL provider zones and RFC 5782 health status.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dnsbl/providers", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"create_dnsbl_provider", "Add a DNSBL/RBL provider zone to reputation monitoring.",
		func(in mcpCreateDNSBLProviderIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dnsbl/providers", dnsblProviderInput(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"update_dnsbl_provider", "Update a DNSBL/RBL provider zone configuration.",
		func(in mcpUpdateDNSBLProviderIn) (string, string, any, error) {
			if err := requirePositiveID("dnsbl provider", in.ID); err != nil {
				return "", "", nil, err
			}
			body := dnsblProviderUpdateInput{
				Zone:          in.Zone,
				Name:          in.Name,
				InfoURL:       in.InfoURL,
				Enabled:       in.Enabled,
				Weight:        in.Weight,
				IPv6Supported: in.IPv6Supported,
				ExpectedCodes: in.ExpectedCodes,
				QueryKey:      in.QueryKey,
				ClearQueryKey: in.ClearQueryKey,
			}
			return http.MethodPut, fmt.Sprintf("/admin/dnsbl/providers/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"delete_dnsbl_provider", "Delete a DNSBL/RBL provider zone.",
		func(in mcpDNSBLProviderIDIn) (string, string, any, error) {
			if err := requirePositiveID("dnsbl provider", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, fmt.Sprintf("/admin/dnsbl/providers/%d", in.ID), nil, nil
		})
}

func (s *Server) registerDNSBLOpsTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"list_dnsbl_status", "List current DNSBL listing status and stats for all monitored IPs.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dnsbl/status", nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true,
		"run_dnsbl_sweep", "Run an immediate DNSBL reputation scan across monitored IPs or a single target IP.",
		func(in mcpRunDNSBLSweepIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dnsbl/sweep", dnsblSweepInput(in), nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true,
		"check_egress_dnsbl", "Check DNSBL reputation status for one egress IP ID.",
		func(in mcpEgressIPIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, fmt.Sprintf("/admin/egress-ips/%d/check-dnsbl", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"list_dnsbl_runs", "List recent DNSBL reputation scan run summaries.",
		func(in mcpListDNSBLRunsIn) (string, string, any, error) {
			path := "/admin/dnsbl/runs"
			if in.Limit > 0 {
				path = fmt.Sprintf("%s?limit=%d", path, in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"show_dnsbl_run", "Show full results for one DNSBL reputation scan run.",
		func(in mcpDNSBLRunIDIn) (string, string, any, error) {
			if err := requirePositiveID("dnsbl run", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, fmt.Sprintf("/admin/dnsbl/runs/%d", in.ID), nil, nil
		})
}
