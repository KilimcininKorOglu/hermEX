package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"hermex/internal/directory"
)

type mcpListLDAPServiceBindsIn struct {
	OrgID    *int64 `json:"org_id,omitempty"`
	DomainID *int64 `json:"domain_id,omitempty"`
}

type mcpRotateLDAPServiceBindIn struct {
	ID       int64  `json:"id"`
	Password string `json:"password,omitempty"`
}

type mcpCreateLDAPServiceBindIn struct {
	Name            string `json:"name"`
	OrgID           int64  `json:"org_id,omitempty"`
	DomainID        int64  `json:"domain_id,omitempty"`
	Description     string `json:"description,omitempty"`
	Password        string `json:"password,omitempty"`
	Enabled         bool   `json:"enabled,omitempty"`
	IncludeContacts bool   `json:"include_contacts,omitempty"`
	IncludeRooms    bool   `json:"include_rooms,omitempty"`
	IncludeGroups   bool   `json:"include_groups,omitempty"`
}

type mcpUpdateLDAPServiceBindIn struct {
	ID              int64  `json:"id"`
	Description     string `json:"description,omitempty"`
	Enabled         bool   `json:"enabled"`
	IncludeContacts bool   `json:"include_contacts"`
	IncludeRooms    bool   `json:"include_rooms"`
	IncludeGroups   bool   `json:"include_groups"`
}

func (s *Server) registerLDAPServerTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_ldap_server_settings",
		"Show read-only LDAP/LDAPS GAL export server policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ldap-server/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_ldap_server_settings",
		"Update read-only LDAP/LDAPS GAL export server policy settings",
		func(in directory.LDAPServerSettings) (string, string, any, error) {
			return http.MethodPut, "/admin/ldap-server/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_ldap_server_binds",
		"List scoped read-only LDAP service bind accounts",
		func(in mcpListLDAPServiceBindsIn) (string, string, any, error) {
			q := url.Values{}
			if in.OrgID != nil {
				q.Set("org_id", strconv.FormatInt(*in.OrgID, 10))
			}
			if in.DomainID != nil {
				q.Set("domain_id", strconv.FormatInt(*in.DomainID, 10))
			}
			path := "/admin/ldap-server/binds"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_ldap_server_bind",
		"Create a scoped read-only LDAP service bind account and return its password once",
		func(in mcpCreateLDAPServiceBindIn) (string, string, any, error) {
			body := directory.LDAPServiceBindInput{
				Name:            in.Name,
				OrgID:           in.OrgID,
				DomainID:        in.DomainID,
				Description:     in.Description,
				Password:        in.Password,
				Enabled:         in.Enabled,
				IncludeContacts: in.IncludeContacts,
				IncludeRooms:    in.IncludeRooms,
				IncludeGroups:   in.IncludeGroups,
			}
			return http.MethodPost, "/admin/ldap-server/binds", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_ldap_server_bind",
		"Update flags or description of a scoped LDAP service bind account",
		func(in mcpUpdateLDAPServiceBindIn) (string, string, any, error) {
			body := directory.LDAPServiceBindInput{
				Description:     in.Description,
				Enabled:         in.Enabled,
				IncludeContacts: in.IncludeContacts,
				IncludeRooms:    in.IncludeRooms,
				IncludeGroups:   in.IncludeGroups,
			}
			return http.MethodPut, fmt.Sprintf("/admin/ldap-server/binds/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "rotate_ldap_server_bind",
		"Rotate the password of a scoped LDAP service bind account and return the new secret once",
		func(in mcpRotateLDAPServiceBindIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap-server/binds/%d/rotate", in.ID), map[string]string{"password": in.Password}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_ldap_server_bind",
		"Delete a scoped LDAP service bind account",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/ldap-server/binds/%d", in.ID), nil, nil
		})
}
