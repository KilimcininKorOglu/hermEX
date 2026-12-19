package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpAntiBECScopeIn struct {
	ScopeType string `json:"scope_type,omitempty" jsonschema:"global, org, or domain"`
	ScopeID   int64  `json:"scope_id,omitempty"`
	Effective bool   `json:"effective,omitempty"`
}

type mcpSetAntiBECPolicyIn struct {
	ScopeType             string   `json:"scope_type" jsonschema:"global, org, or domain"`
	ScopeID               int64    `json:"scope_id,omitempty"`
	ExternalTagEnabled    bool     `json:"external_tag_enabled"`
	ExternalBannerEnabled bool     `json:"external_banner_enabled"`
	ExternalBannerHTML    string   `json:"external_banner_html,omitempty"`
	ExternalBannerText    string   `json:"external_banner_text,omitempty"`
	ExternalSubjectPrefix string   `json:"external_subject_prefix,omitempty"`
	Allowlist             []string `json:"allowlist,omitempty"`
	BECEnabled            bool     `json:"bec_enabled"`
	AutoProtectDirectory  bool     `json:"auto_protect_directory"`
	ProtectOwnDomains     bool     `json:"protect_own_domains"`
	ProtectedDomains      []string `json:"protected_domains,omitempty"`
	LookalikeMaxDistance  int      `json:"lookalike_max_distance" jsonschema:"1 or 2"`
	VIPAction             string   `json:"vip_action" jsonschema:"tag, junk, quarantine, or reject"`
	LookalikeAction       string   `json:"lookalike_action" jsonschema:"tag, junk, quarantine, or reject"`
}

type mcpListAntiBECVIPsIn struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
}

type mcpCreateAntiBECVIPIn struct {
	ScopeType   string   `json:"scope_type,omitempty" jsonschema:"global, org, or domain"`
	ScopeID     int64    `json:"scope_id,omitempty"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

type mcpListAntiBECEventsIn struct {
	MatchType string `json:"match_type,omitempty"`
	Action    string `json:"action,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

type mcpTestAntiBECIn struct {
	DomainID      int64  `json:"domain_id,omitempty"`
	EnvelopeFrom  string `json:"envelope_from,omitempty"`
	FromHeader    string `json:"from_header,omitempty"`
	ReplyToHeader string `json:"reply_to_header,omitempty"`
	Subject       string `json:"subject,omitempty"`
	RawMessage    string `json:"raw_message,omitempty"`
}

func (s *Server) registerAntiBECMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAntiBECRead, false, "show_antibec_policy",
		"Show explicit or effective External Sender & Anti-BEC policy for a scope",
		func(in mcpAntiBECScopeIn) (string, string, any, error) {
			return http.MethodGet, "/admin/antibec/policy" + buildAntiBECScopeQuery(in.ScopeType, in.ScopeID, in.Effective), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true, "set_antibec_policy",
		"Create or update an External Sender & Anti-BEC policy for global, org, or domain scope",
		func(in mcpSetAntiBECPolicyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antibec/policy", in, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true, "delete_antibec_policy",
		"Delete a domain or organization Anti-BEC policy override",
		func(in mcpAntiBECScopeIn) (string, string, any, error) {
			if strings.TrimSpace(in.ScopeType) == "" || in.ScopeType == "global" || in.ScopeID <= 0 {
				return "", "", nil, fmt.Errorf("scope_type (org or domain) and positive scope_id required")
			}
			return http.MethodDelete, "/admin/antibec/policy" + buildAntiBECScopeQuery(in.ScopeType, in.ScopeID, false), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false, "list_antibec_vips",
		"List protected VIP display-name entries visible in your RBAC scope",
		func(in mcpListAntiBECVIPsIn) (string, string, any, error) {
			return http.MethodGet, "/admin/antibec/vips" + buildAntiBECScopeQuery(in.ScopeType, in.ScopeID, false), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true, "create_antibec_vip",
		"Add a protected VIP display-name entry to guard against executive impersonation",
		func(in mcpCreateAntiBECVIPIn) (string, string, any, error) {
			return http.MethodPost, "/admin/antibec/vips", in, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true, "delete_antibec_vip",
		"Delete a protected VIP display-name entry by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/antibec/vips/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false, "list_antibec_events",
		"List recorded Anti-BEC impersonation and lookalike detection events in scope",
		func(in mcpListAntiBECEventsIn) (string, string, any, error) {
			return http.MethodGet, "/admin/antibec/events" + buildAntiBECEventsQuery(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false, "test_antibec",
		"Simulate External Sender and Anti-BEC evaluation for sample headers",
		func(in mcpTestAntiBECIn) (string, string, any, error) {
			return http.MethodPost, "/admin/antibec/test", in, nil
		})
}

func buildAntiBECScopeQuery(scopeType string, scopeID int64, effective bool) string {
	vals := url.Values{}
	if st := strings.TrimSpace(scopeType); st != "" {
		vals.Set("scope_type", st)
	}
	if scopeID > 0 {
		vals.Set("scope_id", strconv.FormatInt(scopeID, 10))
	}
	if effective {
		vals.Set("effective", "1")
	}
	if enc := vals.Encode(); enc != "" {
		return "?" + enc
	}
	return ""
}

func buildAntiBECEventsQuery(in mcpListAntiBECEventsIn) string {
	vals := url.Values{}
	if mt := strings.TrimSpace(in.MatchType); mt != "" {
		vals.Set("match_type", mt)
	}
	if act := strings.TrimSpace(in.Action); act != "" {
		vals.Set("action", act)
	}
	if in.Limit > 0 {
		vals.Set("limit", strconv.Itoa(in.Limit))
	}
	if in.Offset > 0 {
		vals.Set("offset", strconv.Itoa(in.Offset))
	}
	if enc := vals.Encode(); enc != "" {
		return "?" + enc
	}
	return ""
}
