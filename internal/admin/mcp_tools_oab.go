package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpOABStatusIn struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
}

type mcpOABSettingsIn struct {
	Enabled        bool `json:"enabled"`
	RefreshMinutes int  `json:"refresh_minutes"`
	DiffRetention  *int `json:"diff_retention,omitempty"`
}

type mcpOABRebuildIn struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
	Force     bool   `json:"force,omitempty"`
}

func (s *Server) registerOABMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "oab_status",
		"Show Offline Address Book generation settings, tenant container GUIDs, URLs, and OAL sequence status",
		func(in mcpOABStatusIn) (string, string, any, error) {
			return http.MethodGet, buildOABStatusQueryPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_oab_settings",
		"Configure Offline Address Book generation settings (enabled, refresh_minutes 5-1440, diff_retention 0-30)",
		func(in mcpOABSettingsIn) (string, string, any, error) {
			diffRet := directory.DefaultOABDiffRetention
			if in.DiffRetention != nil {
				diffRet = *in.DiffRetention
			}
			body := directory.OABSettings{
				Enabled:        in.Enabled,
				RefreshMinutes: in.RefreshMinutes,
				DiffRetention:  diffRet,
			}
			return http.MethodPut, "/admin/oab/settings", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "rebuild_oab",
		"Trigger immediate Offline Address Book rebuild for all active tenants or one scope",
		func(in mcpOABRebuildIn) (string, string, any, error) {
			if st := strings.TrimSpace(in.ScopeType); st != "" && in.ScopeID <= 0 {
				return "", "", nil, fmt.Errorf("scope_id is required when scope_type is set")
			}
			return http.MethodPost, "/admin/oab/rebuild", in, nil
		})
}

func buildOABStatusQueryPath(in mcpOABStatusIn) string {
	q := url.Values{}
	if st := strings.ToLower(strings.TrimSpace(in.ScopeType)); st != "" {
		q.Set("scope_type", st)
	}
	if in.ScopeID > 0 {
		q.Set("scope_id", fmt.Sprintf("%d", in.ScopeID))
	}
	enc := q.Encode()
	if enc == "" {
		return "/admin/oab/status"
	}
	return "/admin/oab/status?" + enc
}
