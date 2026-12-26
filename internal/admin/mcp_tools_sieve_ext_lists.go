package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSieveExtListScopeIn struct {
	DomainID int64  `json:"domain_id"`
	Name     string `json:"name"`
}

type mcpSetSieveExtListIn struct {
	DomainID    int64    `json:"domain_id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Members     []string `json:"members,omitempty"`
}

type mcpSetSieveExtListMembersIn struct {
	DomainID int64    `json:"domain_id"`
	Name     string   `json:"name"`
	Members  []string `json:"members"`
}

func (s *Server) registerSieveExtListTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_sieve_ext_lists",
		"List system-wide or domain-scoped RFC 6134 Sieve external lists",
		func(in mcpListSieveGlobalIn) (string, string, any, error) {
			path := "/admin/sieve-ext-lists"
			if in.DomainID != nil {
				path += "?domain_id=" + url.QueryEscape(strconv.FormatInt(*in.DomainID, 10))
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "get_sieve_ext_list",
		"Fetch one RFC 6134 Sieve external list and its member values",
		func(in mcpSieveExtListScopeIn) (string, string, any, error) {
			q := url.Values{"domain_id": {strconv.FormatInt(in.DomainID, 10)}, "name": {strings.TrimSpace(in.Name)}}
			return http.MethodGet, "/admin/sieve-ext-lists/detail?" + q.Encode(), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sieve_ext_list",
		"Create or update a system-wide (domain_id=0) or per-domain RFC 6134 Sieve external list",
		func(in mcpSetSieveExtListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sieve-ext-lists", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sieve_ext_list_members",
		"Replace all members of an RFC 6134 Sieve external list atomically",
		func(in mcpSetSieveExtListMembersIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sieve-ext-lists/members", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_sieve_ext_list",
		"Delete a system-wide or per-domain RFC 6134 Sieve external list",
		func(in mcpSieveExtListScopeIn) (string, string, any, error) {
			q := url.Values{"domain_id": {strconv.FormatInt(in.DomainID, 10)}, "name": {strings.TrimSpace(in.Name)}}
			return http.MethodDelete, "/admin/sieve-ext-lists?" + q.Encode(), nil, nil
		})
}
