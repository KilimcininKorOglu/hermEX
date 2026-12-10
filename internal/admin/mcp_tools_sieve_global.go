package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpListSieveGlobalIn struct {
	DomainID *int64 `json:"domain_id,omitempty"`
}

type mcpSetSieveGlobalIn struct {
	DomainID int64  `json:"domain_id"`
	Name     string `json:"name"`
	Script   string `json:"script"`
}

type mcpDeleteSieveGlobalIn struct {
	DomainID int64  `json:"domain_id"`
	Name     string `json:"name"`
}

func (s *Server) registerSieveGlobalTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_sieve_global_scripts",
		"List system-wide or domain-scoped global Sieve scripts",
		func(in mcpListSieveGlobalIn) (string, string, any, error) {
			path := "/admin/sieve-global-scripts"
			if in.DomainID != nil {
				path += "?domain_id=" + url.QueryEscape(strconv.FormatInt(*in.DomainID, 10))
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sieve_global_script",
		"Create or update a system-wide (domain_id=0) or per-domain global Sieve script",
		func(in mcpSetSieveGlobalIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sieve-global-scripts", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_sieve_global_script",
		"Delete a system-wide or per-domain global Sieve script",
		func(in mcpDeleteSieveGlobalIn) (string, string, any, error) {
			q := url.Values{"name": {strings.TrimSpace(in.Name)}}
			q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
			return http.MethodDelete, "/admin/sieve-global-scripts?" + q.Encode(), nil, nil
		})
}
