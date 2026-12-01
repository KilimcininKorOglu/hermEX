package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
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
	s.registerAliasTools(srv, sess)
	s.registerMListTools(srv, sess)
	s.registerContactRoomTools(srv, sess)
	s.registerPublicFolderTools(srv, sess)
	s.registerOrgRoleTools(srv, sess)
	s.registerLDAPTools(srv, sess)
}

func (s *Server) registerAliasTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_aliases", "List aliases visible to the admin",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/aliases", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_alias", "Create an email alias",
		func(in mcpCreateAliasIn) (string, string, any, error) {
			return http.MethodPost, "/admin/aliases", in, nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_alias", "Delete an email alias",
		func(_ context.Context, in mcpDeleteAliasIn) (*mcp.CallToolResult, error) {
			if _, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Alias), true); err != nil {
				return errResult(err.Error()), nil
			}
			del, ok := s.dir.(aliasDeleter)
			if !ok {
				return errResult("delete_alias unsupported by directory"), nil
			}
			removed, err := del.DeleteAlias(strings.TrimSpace(in.Alias))
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !removed {
				return errResult(fmt.Sprintf("alias %q not found", in.Alias)), nil
			}
			return textResult("alias deleted"), nil
		})
}

func (s *Server) registerMListTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_mlists", "List mailing lists",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			lists, err := s.dir.ListMLists()
			if err != nil {
				return errResult(err.Error()), nil
			}
			var visible []directory.MListInfo
			for _, ml := range lists {
				if _, derr := s.requireDomainAccess(sess, directory.AddressDomain(ml.Listname), false); derr == nil {
					visible = append(visible, ml)
				}
			}
			return jsonResult(visible)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_mlist", "Create a mailing list",
		func(_ context.Context, in mcpCreateMListIn) (*mcp.CallToolResult, error) {
			if _, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Listname), true); err != nil {
				return errResult(err.Error()), nil
			}
			id, err := s.dir.CreateMList(strings.TrimSpace(in.Listname), in.Type, in.Privilege)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": id, "listname": in.Listname})
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_mlist", "Show mailing list details and members",
		func(_ context.Context, in mcpMListIn) (*mcp.CallToolResult, error) {
			if _, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Listname), false); err != nil {
				return errResult(err.Error()), nil
			}
			members, err := s.dir.ListMembers(in.Listname)
			if err != nil {
				return errResult(err.Error()), nil
			}
			senders, err := s.dir.ListSpecifieds(in.Listname)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"listname": in.Listname, "members": members, "specifieds": senders})
		})
	s.registerMListWriteTools(srv, sess)
}

func (s *Server) registerMListWriteTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_members", "Set mailing list members",
		func(_ context.Context, in mcpSetMListMembersIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "members updated", func() (bool, error) {
				return s.dir.SetMembers(in.Listname, in.Members)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_senders", "Set allowed specified senders for a mailing list",
		func(_ context.Context, in mcpSetMListSendersIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "senders updated", func() (bool, error) {
				return s.dir.SetSpecifieds(in.Listname, in.Senders)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_owner", "Set mailing list owner",
		func(_ context.Context, in mcpSetMListOwnerIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "owner updated", func() (bool, error) {
				return s.dir.SetMListOwner(in.Listname, in.Owner)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_mlist", "Delete a mailing list",
		func(_ context.Context, in mcpMListIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "mailing list deleted", func() (bool, error) {
				return s.dir.DeleteMList(in.Listname)
			})
		})
}

func (s *Server) runMListWrite(sess mcpSession, listname, okMsg string, fn func() (bool, error)) (*mcp.CallToolResult, error) {
	if _, err := s.requireDomainAccess(sess, directory.AddressDomain(listname), true); err != nil {
		return errResult(err.Error()), nil
	}
	ok, err := fn()
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !ok {
		return errResult("mailing list not found"), nil
	}
	return textResult(okMsg), nil
}

func (s *Server) registerContactRoomTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_contacts", "List org mail contacts",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			contacts, err := s.dir.ListContacts()
			if err != nil {
				return errResult(err.Error()), nil
			}
			var visible []directory.ContactInfo
			for _, c := range contacts {
				if _, derr := s.requireDomainAccess(sess, c.Domain, false); derr == nil {
					visible = append(visible, c)
				}
			}
			return jsonResult(visible)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_contact", "Create a GAL mail contact",
		func(_ context.Context, in mcpContactIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateContact(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "update_contact", "Update a GAL mail contact display name",
		func(_ context.Context, in mcpContactIn) (*mcp.CallToolResult, error) {
			return s.mcpContactMutate(sess, in.Email, "contact updated", func() (bool, error) {
				return s.dir.UpdateContact(strings.TrimSpace(in.Email), in.DisplayName)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_contact", "Delete a GAL mail contact",
		func(_ context.Context, in mcpContactIn) (*mcp.CallToolResult, error) {
			return s.mcpContactMutate(sess, in.Email, "contact deleted", func() (bool, error) {
				return s.dir.DeleteContact(strings.TrimSpace(in.Email))
			})
		})
	s.registerRoomTools(srv, sess)
}

func (s *Server) mcpCreateContact(sess mcpSession, in mcpContactIn) (*mcp.CallToolResult, error) {
	dom := strings.TrimSpace(in.Domain)
	if dom == "" {
		dom = directory.AddressDomain(in.Email)
	}
	dd, err := s.requireDomainAccess(sess, dom, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	id, err := s.dir.CreateContact(strings.TrimSpace(in.Email), in.DisplayName, dd.Name)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{"id": id, "email": in.Email})
}

func (s *Server) mcpContactMutate(sess mcpSession, email, okMsg string, fn func() (bool, error)) (*mcp.CallToolResult, error) {
	if _, err := s.requireDomainAccess(sess, directory.AddressDomain(email), true); err != nil {
		return errResult(err.Error()), nil
	}
	ok, err := fn()
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !ok {
		return errResult("contact not found"), nil
	}
	return textResult(okMsg), nil
}

func (s *Server) registerRoomTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_rooms", "List room and equipment mailboxes",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			rooms, err := s.dir.ListAllRooms()
			if err != nil {
				return errResult(err.Error()), nil
			}
			var visible []directory.GALEntry
			for _, r := range rooms {
				if _, err := s.requireDomainAccess(sess, directory.AddressDomain(r.Address), false); err == nil {
					visible = append(visible, r)
				}
			}
			return jsonResult(visible)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_room", "Create a room or equipment mailbox",
		func(_ context.Context, in mcpCreateRoomIn) (*mcp.CallToolResult, error) {
			if _, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Email), true); err != nil {
				return errResult(err.Error()), nil
			}
			email := strings.TrimSpace(in.Email)
			id, err := s.dir.CreateRoom(email, in.DisplayName, s.paths.MaildirFor(email), in.Capacity, in.Equipment)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": id, "email": email})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_room", "Delete a room or equipment mailbox",
		func(_ context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			if _, err := s.requireUserAccess(sess, in.Email, true); err != nil {
				return errResult(err.Error()), nil
			}
			ok, err := s.dir.DeleteUser(strings.TrimSpace(in.Email), false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("room not found"), nil
			}
			return textResult("room deleted"), nil
		})
}

func (s *Server) registerPublicFolderTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_public_folders", "List public folders for a domain",
		func(in mcpPublicFolderIn) (string, string, any, error) {
			return http.MethodGet, "/admin/public-folders?domain=" + pathEscape(in.Domain), nil, nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_public_folder", "Create a public folder in a domain",
		func(_ context.Context, in mcpPublicFolderIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			fid, err := s.pub.CreateFolder(dd.Name, strings.TrimSpace(in.Name))
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": fid, "domain": dd.Name, "name": in.Name})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_public_folder", "Delete a public folder",
		func(_ context.Context, in mcpPublicFolderIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.pub.DeleteFolder(dd.Name, in.FolderID); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("public folder deleted"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "grant_public_folder", "Grant access on a public folder",
		func(_ context.Context, in mcpPublicFolderGrantIn) (*mcp.CallToolResult, error) {
			return s.mcpPublicFolderPerm(sess, in, false)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "revoke_public_folder", "Revoke access on a public folder",
		func(_ context.Context, in mcpPublicFolderGrantIn) (*mcp.CallToolResult, error) {
			return s.mcpPublicFolderPerm(sess, in, true)
		})
}

func (s *Server) mcpPublicFolderPerm(sess mcpSession, in mcpPublicFolderGrantIn, revoke bool) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	var rights uint32
	if !revoke {
		var ok bool
		rights, ok = parseFolderRights(in.Rights)
		if !ok {
			return errResult("invalid rights value"), nil
		}
	}
	change, msg := s.publicGrantChange(dd.Name, in.Grantee, rights)
	if msg != "" {
		return errResult(msg), nil
	}
	if revoke {
		change.Op = objectstore.PermRemove
	}
	if err := s.pub.Grant(dd.Name, in.FolderID, change); err != nil {
		return errResult(err.Error()), nil
	}
	if revoke {
		return textResult("public folder permission revoked"), nil
	}
	return textResult("public folder permission granted"), nil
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
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d/domains/%d", in.ID, in.DomainID), nil, nil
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
			body := map[string]any{
				"name":        in.Name,
				"description": in.Description,
				"permissions": in.Permissions,
				"userIDs":     in.UserIDs,
			}
			return http.MethodPost, "/admin/roles", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_role", "Update an RBAC role",
		func(in mcpRoleIn) (string, string, any, error) {
			body := map[string]any{
				"name":        in.Name,
				"description": in.Description,
				"permissions": in.Permissions,
				"userIDs":     in.UserIDs,
			}
			return http.MethodPut, fmt.Sprintf("/admin/roles/%d", in.ID), body, nil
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
			return http.MethodPost, "/admin/ldap/connections", ldapConnPayload(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_ldap_connection", "Update an LDAP/AD connection",
		func(in mcpLDAPConnIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/ldap/connections/%d", in.ID), ldapConnPayload(in), nil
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
			body := map[string]any{
				"ConnectionID": in.ConnectionID,
				"DomainID":     in.DomainID,
				"Preset":       in.Preset,
				"Mapping":      in.Mapping,
			}
			return http.MethodPost, "/admin/ldap/bindings", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_ldap_binding", "Update LDAP attribute mapping for a binding",
		func(in mcpLDAPBindIn) (string, string, any, error) {
			body := map[string]any{
				"ConnectionID": in.ConnectionID,
				"Mapping":      in.Mapping,
			}
			return http.MethodPut, fmt.Sprintf("/admin/ldap/bindings/%d", in.ID), body, nil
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

func ldapConnPayload(in mcpLDAPConnIn) map[string]any {
	return map[string]any{
		"Name":         in.Name,
		"URI":          in.URI,
		"StartTLS":     in.StartTLS,
		"BindDN":       in.BindDN,
		"BindPassword": in.BindPassword,
		"BaseDN":       in.BaseDN,
		"UsernameAttr": in.UsernameAttr,
	}
}
