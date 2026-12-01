package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpCreateAliasIn struct {
	Alias string `json:"alias"`
	Main  string `json:"main"`
}

type mcpDeleteAliasIn struct {
	Alias string `json:"alias"`
}

type mcpMListIn struct {
	Listname string `json:"listname"`
}

type mcpCreateMListIn struct {
	Listname  string `json:"listname"`
	Type      int    `json:"type,omitempty" jsonschema:"list type (0 normal, 2 domain)"`
	Privilege int    `json:"privilege,omitempty" jsonschema:"posting privilege (0 anyone, 1 members, 2 domain, 3 specified, 4 announce)"`
}

type mcpSetMListMembersIn struct {
	Listname string   `json:"listname"`
	Members  []string `json:"members"`
}

type mcpSetMListSendersIn struct {
	Listname string   `json:"listname"`
	Senders  []string `json:"senders"`
}

type mcpSetMListOwnerIn struct {
	Listname string `json:"listname"`
	Owner    string `json:"owner"`
}

type mcpContactIn struct {
	Email       string `json:"email"`
	Domain      string `json:"domain,omitempty"`
	DisplayName string `json:"displayname,omitempty"`
}

type mcpCreateRoomIn struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayname,omitempty"`
	Capacity    int    `json:"capacity,omitempty"`
	Equipment   bool   `json:"equipment,omitempty"`
}

type mcpPublicFolderIn struct {
	Domain   string `json:"domain"`
	Name     string `json:"name,omitempty"`
	FolderID int64  `json:"folder_id,omitempty"`
}

type mcpPublicFolderGrantIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
	Grantee  string `json:"grantee"`
	Rights   string `json:"rights,omitempty"`
}

type mcpOrgIn struct {
	ID          int64  `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	DomainID    int64  `json:"domain_id,omitempty"`
}

type mcpRoleIn struct {
	ID          int64            `json:"id,omitempty"`
	Name        string           `json:"name,omitempty"`
	Description string           `json:"description,omitempty"`
	Permissions []map[string]any `json:"permissions,omitempty"`
	UserIDs     []int64          `json:"user_ids,omitempty"`
}

type mcpLDAPConnIn struct {
	ID           int64  `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	URI          string `json:"uri,omitempty"`
	StartTLS     bool   `json:"starttls,omitempty"`
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	BaseDN       string `json:"base_dn,omitempty"`
	UsernameAttr string `json:"username_attr,omitempty"`
}

type mcpLDAPBindIn struct {
	ID           int64          `json:"id,omitempty"`
	ConnectionID int64          `json:"connection_id,omitempty"`
	DomainID     int64          `json:"domain_id,omitempty"`
	Preset       string         `json:"preset,omitempty"`
	Mapping      map[string]any `json:"mapping,omitempty"`
}

func (s *Server) registerDirectoryMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerAliasAndMListTools(srv, sess)
	s.registerContactRoomPFTools(srv, sess)
	s.registerOrgRoleTools(srv, sess)
	s.registerLDAPTools(srv, sess)
}

func (s *Server) registerAliasAndMListTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_aliases", "List aliases visible to the admin",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/aliases", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_alias", "Create an email alias",
		func(in mcpCreateAliasIn) (string, string, any, error) {
			return http.MethodPost, "/admin/aliases", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_alias", "Delete an email alias",
		func(in mcpDeleteAliasIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/aliases/" + pathEscape(in.Alias), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_mlists", "List mailing lists",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mlists", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_mlist", "Create a mailing list",
		func(in mcpCreateMListIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mlists", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_mlist", "Show mailing list details and members",
		func(in mcpMListIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mlists/" + pathEscape(in.Listname), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_mlist_members", "Set mailing list members",
		func(in mcpSetMListMembersIn) (string, string, any, error) {
			return http.MethodPut, "/admin/mlists/" + pathEscape(in.Listname) + "/members", map[string]any{"members": in.Members}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_mlist_senders", "Set allowed specified senders for a mailing list",
		func(in mcpSetMListSendersIn) (string, string, any, error) {
			return http.MethodPut, "/admin/mlists/" + pathEscape(in.Listname) + "/specifieds", map[string]any{"specifieds": in.Senders}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_mlist_owner", "Set mailing list owner",
		func(in mcpSetMListOwnerIn) (string, string, any, error) {
			return http.MethodPut, "/admin/mlists/" + pathEscape(in.Listname) + "/owner", map[string]string{"owner": in.Owner}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_mlist", "Delete a mailing list",
		func(in mcpMListIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/mlists/" + pathEscape(in.Listname), nil, nil
		})
}

func (s *Server) registerContactRoomPFTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_contacts", "List org mail contacts",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/contacts", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_contact", "Create a GAL mail contact",
		func(in mcpContactIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contacts", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_contact", "Update a GAL mail contact display name",
		func(in mcpContactIn) (string, string, any, error) {
			return http.MethodPut, "/admin/contacts/" + pathEscape(in.Email), map[string]string{"displayname": in.DisplayName}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_contact", "Delete a GAL mail contact",
		func(in mcpContactIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/contacts/" + pathEscape(in.Email), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_rooms", "List room and equipment mailboxes",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/rooms", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_room", "Create a room or equipment mailbox",
		func(in mcpCreateRoomIn) (string, string, any, error) {
			return http.MethodPost, "/admin/rooms", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_room", "Delete a room or equipment mailbox",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/rooms/" + pathEscape(in.Email), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_public_folders", "List public folders for a domain",
		func(in mcpPublicFolderIn) (string, string, any, error) {
			return http.MethodGet, "/admin/public-folders?domain=" + pathEscape(in.Domain), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_public_folder", "Create a public folder in a domain",
		func(in mcpPublicFolderIn) (string, string, any, error) {
			return http.MethodPost, "/admin/public-folders", map[string]string{"domain": in.Domain, "name": in.Name}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_public_folder", "Delete a public folder",
		func(in mcpPublicFolderIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/public-folders/%d?domain=%s", in.FolderID, pathEscape(in.Domain)), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "grant_public_folder", "Grant access on a public folder",
		func(in mcpPublicFolderGrantIn) (string, string, any, error) {
			path := fmt.Sprintf("/admin/public-folders/%d/permissions?domain=%s", in.FolderID, pathEscape(in.Domain))
			return http.MethodPut, path, map[string]string{"grantee": in.Grantee, "rights": in.Rights}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "revoke_public_folder", "Revoke access on a public folder",
		func(in mcpPublicFolderGrantIn) (string, string, any, error) {
			path := fmt.Sprintf("/admin/public-folders/%d/permissions?domain=%s&grantee=%s", in.FolderID, pathEscape(in.Domain), pathEscape(in.Grantee))
			return http.MethodDelete, path, nil, nil
		})
}

func (s *Server) registerOrgRoleTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_orgs", "List organizations",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/orgs", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_org", "Create an organization",
		func(in mcpOrgIn) (string, string, any, error) {
			return http.MethodPost, "/admin/orgs", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_org", "Update an organization",
		func(in mcpOrgIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_org", "Delete an organization",
		func(in mcpOrgIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/orgs/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "attach_org_domain", "Attach a domain to an organization",
		func(in mcpOrgIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/orgs/%d/domains", in.ID), map[string]int64{"domain_id": in.DomainID}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "detach_org_domain", "Detach a domain from an organization",
		func(in mcpOrgIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/orgs/%d/domains/%d", in.ID, in.DomainID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_roles", "List RBAC roles",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/roles", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_role_permissions", "List available RBAC permission definitions",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/roles/permissions", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_role", "Show details for an RBAC role",
		func(in mcpRoleIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/roles/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_role", "Create an RBAC role",
		func(in mcpRoleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/roles", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_role", "Update an RBAC role",
		func(in mcpRoleIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/roles/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_role", "Delete an RBAC role",
		func(in mcpRoleIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/roles/%d", in.ID), nil, nil
		})
}

func (s *Server) registerLDAPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_ldap_connections", "List LDAP/AD connections",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ldap/connections", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_ldap_connection", "Create an LDAP/AD connection",
		func(in mcpLDAPConnIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ldap/connections", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_ldap_connection", "Update an LDAP/AD connection",
		func(in mcpLDAPConnIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/ldap/connections/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_ldap_connection", "Delete an LDAP/AD connection",
		func(in mcpLDAPConnIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/ldap/connections/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_ldap_bindings", "List LDAP domain bindings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ldap/bindings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "bind_ldap_domain", "Bind a domain to an LDAP connection",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap/connections/%d/bindings", in.ConnectionID), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_ldap_binding", "Update LDAP attribute mapping for a binding",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/ldap/bindings/%d", in.ID), in.Mapping, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "reset_ldap_binding", "Reset LDAP mapping to preset defaults",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap/bindings/%d/reset", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_ldap_binding", "Unbind a domain from LDAP",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/ldap/bindings/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "ldap_sync", "Trigger LDAP sync for a binding",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap/bindings/%d/sync", in.ID), nil, nil
		})
}
