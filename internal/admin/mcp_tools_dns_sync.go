package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDNSSyncSettingsIn struct {
	Enabled              *bool `json:"enabled,omitempty"`
	CheckIntervalMinutes *int  `json:"check_interval_minutes,omitempty"`
	DefaultTTLSeconds    *int  `json:"default_ttl_seconds,omitempty"`
	RunRetentionDays     *int  `json:"run_retention_days,omitempty"`
}

type mcpDomainDNSSyncRefIn struct {
	Domain string `json:"domain"`
}

type mcpSetDomainDNSSyncIn struct {
	Domain               string   `json:"domain"`
	Mode                 string   `json:"mode,omitempty"`
	ProviderID           *int64   `json:"provider_id,omitempty"`
	ClearProvider        bool     `json:"clear_provider,omitempty"`
	ZoneName             *string  `json:"zone_name,omitempty"`
	RecordGroups         []string `json:"record_groups,omitempty"`
	TTLSeconds           *int     `json:"ttl_seconds,omitempty"`
	CheckIntervalMinutes *int     `json:"check_interval_minutes,omitempty"`
}

type mcpListDNSSyncRunsIn struct {
	Domain string `json:"domain,omitempty"`
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type mcpDNSSyncRunIDIn struct {
	ID int64 `json:"id"`
}

func (s *Server) registerDNSSyncMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerDNSSyncSettingsMCPTools(srv, sess)
	s.registerDNSSyncDomainMCPTools(srv, sess)
	s.registerDNSSyncRunMCPTools(srv, sess)
}

func (s *Server) registerDNSSyncSettingsMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_dns_sync_settings",
		"Show global managed DNS synchronization scheduler settings.",
		func(struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/dns-sync/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_dns_sync_settings",
		"Update global managed DNS synchronization scheduler settings.",
		func(in mcpDNSSyncSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/dns-sync/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_dns_sync_policies",
		"List managed DNS sync policies and drift states for all domains.",
		func(struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/dns-sync/policies", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_dns_sync_sweep",
		"Trigger an immediate drift check/repair sweep across enabled domains.",
		func(struct{}) (string, string, any, error) {
			return http.MethodPost, "/admin/dns-sync/sweep", map[string]any{}, nil
		})
}

func (s *Server) registerDNSSyncDomainMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_domain_dns_sync",
		"Show one domain's managed DNS sync policy and recent runs.",
		func(in mcpDomainDNSSyncRefIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, "/admin/dns-sync/domains/" + id, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_dns_sync",
		"Configure managed DNS sync mode, provider, zone override, and record groups for a domain.",
		func(in mcpSetDomainDNSSyncIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			body := domainDNSSyncInput{
				Mode: in.Mode, ProviderID: in.ProviderID, ClearProvider: in.ClearProvider,
				ZoneName: in.ZoneName, RecordGroups: in.RecordGroups,
				TTLSeconds: in.TTLSeconds, CheckIntervalMinutes: in.CheckIntervalMinutes,
			}
			return http.MethodPut, "/admin/dns-sync/domains/" + id, body, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "plan_domain_dns_sync",
		"Run a dry-run DNS drift diff plan for one domain without mutating provider records.",
		func(in mcpDomainDNSSyncRefIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, "/admin/dns-sync/domains/" + id + "/plan", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "apply_domain_dns_sync",
		"Synchronize drifted prescribed DNS records for one domain to the configured provider.",
		func(in mcpDomainDNSSyncRefIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, "/admin/dns-sync/domains/" + id + "/apply", map[string]any{}, nil
		})
}

func (s *Server) registerDNSSyncRunMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_dns_sync_runs",
		"List recent managed DNS sync run history rows.",
		func(in mcpListDNSSyncRunsIn) (string, string, any, error) {
			q := url.Values{}
			if strings.TrimSpace(in.Domain) != "" {
				id, err := s.resolveDomainID(in.Domain)
				if err != nil {
					return "", "", nil, err
				}
				q.Set("domain_id", id)
			}
			if st := strings.TrimSpace(in.Status); st != "" {
				q.Set("status", st)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/dns-sync/runs"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_dns_sync_run",
		"Inspect one managed DNS sync run including record-level diffs.",
		func(in mcpDNSSyncRunIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/dns-sync/runs/%d", in.ID), nil, nil
		})
}
