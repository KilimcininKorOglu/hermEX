package admin

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpCreateSCIMTokenIn struct {
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id,omitempty"`
	Domain          string `json:"domain,omitempty"`
	DefaultDomainID int64  `json:"default_domain_id,omitempty"`
	DefaultDomain   string `json:"default_domain,omitempty"`
	DeleteMode      string `json:"delete_mode,omitempty"`
	ExpiresDays     int    `json:"expires_days,omitempty"`
}

type mcpSetSCIMTokenStatusIn struct {
	ID      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
}

func (s *Server) registerSCIMMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_scim_tokens", "List SCIM 2.0 provisioning Bearer tokens within caller scope",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/scim/tokens", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_scim_token", "Create a scoped SCIM 2.0 Bearer token (raw secret returned once)",
		func(in mcpCreateSCIMTokenIn) (string, string, any, error) {
			return s.buildCreateSCIMTokenMCP(in)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_scim_token_status", "Enable or disable a SCIM 2.0 Bearer token by ID",
		func(in mcpSetSCIMTokenStatusIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			body := map[string]any{"enabled": in.Enabled}
			return http.MethodPut, fmt.Sprintf("/admin/scim/tokens/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "revoke_scim_token", "Permanently revoke a SCIM 2.0 Bearer token by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/scim/tokens/%d", in.ID), nil, nil
		})
}

func (s *Server) buildCreateSCIMTokenMCP(in mcpCreateSCIMTokenIn) (string, string, any, error) {
	scopeID := in.ScopeID
	if strings.EqualFold(strings.TrimSpace(in.ScopeType), "domain") && scopeID == 0 && strings.TrimSpace(in.Domain) != "" {
		domID, err := s.resolveMCPDomainID(0, in.Domain)
		if err != nil {
			return "", "", nil, err
		}
		scopeID = domID
	}
	defDomID := in.DefaultDomainID
	if defDomID == 0 && strings.TrimSpace(in.DefaultDomain) != "" {
		domID, err := s.resolveMCPDomainID(0, in.DefaultDomain)
		if err != nil {
			return "", "", nil, err
		}
		defDomID = domID
	}
	body := map[string]any{
		"name":              in.Name,
		"scope_type":        in.ScopeType,
		"scope_id":          scopeID,
		"default_domain_id": defDomID,
		"delete_mode":       in.DeleteMode,
		"expires_days":      in.ExpiresDays,
	}
	return http.MethodPost, "/admin/scim/tokens", body, nil
}
