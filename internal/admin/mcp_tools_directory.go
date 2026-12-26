package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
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
	Listname  string                        `json:"listname"`
	Type      int                           `json:"type,omitempty" jsonschema:"list type (0 normal, 2 domain, 3 dynamic)"`
	Privilege int                           `json:"privilege,omitempty" jsonschema:"posting privilege (0 anyone, 1 members, 2 domain, 3 specified, 4 announce)"`
	Filter    *directory.DynamicGroupFilter `json:"filter,omitempty" jsonschema:"dynamic group filter when type=3"`
}

type mcpSetMListFilterIn struct {
	Listname string                       `json:"listname"`
	Filter   directory.DynamicGroupFilter `json:"filter"`
}

type mcpPreviewMListFilterIn struct {
	Domain string                       `json:"domain"`
	Filter directory.DynamicGroupFilter `json:"filter"`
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

type mcpSetMListMailTipIn struct {
	Listname      string `json:"listname"`
	CustomMailTip string `json:"custom_mail_tip"`
}

type mcpSetMListModerationIn struct {
	Listname   string   `json:"listname"`
	Enabled    bool     `json:"enabled"`
	Moderators []string `json:"moderators,omitempty"`
}

type mcpCreateContactIn struct {
	Email       string `json:"email"`
	Domain      string `json:"domain,omitempty"`
	DisplayName string `json:"displayname,omitempty"`
}

type mcpUpdateContactIn struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayname,omitempty"`
}

type mcpDeleteContactIn struct {
	Email string `json:"email"`
}

type mcpCreateRoomIn struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayname,omitempty"`
	Capacity    int    `json:"capacity,omitempty"`
	Equipment   bool   `json:"equipment,omitempty"`
}

type mcpCreatePublicFolderIn struct {
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	ParentID *int64 `json:"parent_id,omitempty"`
}

type mcpRenamePublicFolderIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
	Name     string `json:"name"`
}

type mcpDeletePublicFolderIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
}

type mcpPublicFolderGrantIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
	Grantee  string `json:"grantee"`
	Rights   string `json:"rights,omitempty"`
}

type mcpRevokePublicFolderIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
	Grantee  string `json:"grantee"`
}

type mcpPublicFolderMailKeyIn struct {
	Domain   string `json:"domain"`
	FolderID int64  `json:"folder_id"`
}

type mcpSetPublicFolderMailIn struct {
	Domain           string   `json:"domain"`
	FolderID         int64    `json:"folder_id"`
	PrimaryEmail     string   `json:"primary_email"`
	DisplayName      string   `json:"display_name,omitempty"`
	Aliases          []string `json:"aliases,omitempty"`
	Enabled          *bool    `json:"enabled,omitempty"`
	RequireAuth      *bool    `json:"require_auth,omitempty"`
	HiddenFromGAL    *bool    `json:"hidden_from_gal,omitempty"`
	CopySentToFolder *bool    `json:"copy_sent_to_folder,omitempty"`
	SendAsUsers      []string `json:"send_as_users,omitempty"`
}

type mcpCreateOrgIn struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type mcpUpdateOrgIn struct {
	ID          int64  `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

type mcpSetOrgQuotasIn struct {
	ID                 int64  `json:"id"`
	MaxUsers           *int64 `json:"max_users,omitempty"`
	MaxDomains         *int64 `json:"max_domains,omitempty"`
	MaxSharedMailboxes *int64 `json:"max_shared_mailboxes,omitempty"`
	MaxMLists          *int64 `json:"max_mlists,omitempty"`
	MaxStorageMB       *int64 `json:"max_storage_mb,omitempty"`
	MaxDailySends      *int64 `json:"max_daily_sends,omitempty"`
}

type mcpOrgDomainIn struct {
	ID       int64 `json:"id"`
	DomainID int64 `json:"domain_id"`
}

type mcpCreateRoleIn struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Permissions []map[string]any `json:"permissions,omitempty"`
	UserIDs     []int64          `json:"user_ids,omitempty"`
}

type mcpUpdateRoleIn struct {
	ID          int64            `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Permissions []map[string]any `json:"permissions,omitempty"`
	UserIDs     []int64          `json:"user_ids,omitempty"`
}

type mcpCreateLDAPConnIn struct {
	Name         string `json:"name"`
	URI          string `json:"uri"`
	StartTLS     bool   `json:"starttls,omitempty"`
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	BaseDN       string `json:"base_dn,omitempty"`
	UsernameAttr string `json:"username_attr,omitempty"`
}

type mcpUpdateLDAPConnIn struct {
	ID           int64  `json:"id"`
	Name         string `json:"name,omitempty"`
	URI          string `json:"uri,omitempty"`
	StartTLS     bool   `json:"starttls,omitempty"`
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	BaseDN       string `json:"base_dn,omitempty"`
	UsernameAttr string `json:"username_attr,omitempty"`
}

type mcpBindLDAPIn struct {
	ConnectionID        int64          `json:"connection_id"`
	DomainID            int64          `json:"domain_id"`
	Preset              string         `json:"preset,omitempty"`
	Mapping             map[string]any `json:"mapping,omitempty"`
	SyncIntervalMinutes int            `json:"sync_interval_minutes,omitempty"`
}

type mcpUpdateLDAPBindIn struct {
	ID                  int64          `json:"id"`
	ConnectionID        int64          `json:"connection_id,omitempty"`
	Mapping             map[string]any `json:"mapping"`
	SyncIntervalMinutes int            `json:"sync_interval_minutes,omitempty"`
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
	addMCPTool(srv, sess, tierDomainRead, false, "list_aliases", "List aliases visible to the admin",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			return s.mcpListAliases(sess)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_alias", "Create an email alias",
		func(_ context.Context, in mcpCreateAliasIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateAlias(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_alias", "Delete an email alias",
		func(_ context.Context, in mcpDeleteAliasIn) (*mcp.CallToolResult, error) {
			if dd, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Alias), true); err != nil || dd.ID == 0 {
				if err != nil {
					return errResult(err.Error()), nil
				}
				return errResult("domain not found"), nil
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

func (s *Server) mcpListAliases(sess mcpSession) (*mcp.CallToolResult, error) {
	aliases, err := s.dir.ListAliases()
	if err != nil {
		return errResult(err.Error()), nil
	}
	visible := []directory.AliasInfo{}
	for i := range aliases {
		if dd, derr := s.requireDomainAccess(sess, directory.AddressDomain(aliases[i].Alias), false); derr == nil && dd.ID > 0 {
			visible = append(visible, aliases[i])
		}
	}
	return jsonResult(visible)
}

func (s *Server) mcpCreateAlias(sess mcpSession, in mcpCreateAliasIn) (*mcp.CallToolResult, error) {
	alias := strings.TrimSpace(in.Alias)
	mainAddr := strings.TrimSpace(in.Main)
	if alias == "" || mainAddr == "" {
		return errResult("alias and main are required"), nil
	}
	if dd, err := s.requireDomainAccess(sess, directory.AddressDomain(alias), true); err != nil || dd.ID == 0 {
		return errResult(errMsgOr(err, "domain not found")), nil
	}
	if dd, err := s.requireDomainAccess(sess, directory.AddressDomain(mainAddr), true); err != nil || dd.ID == 0 {
		return errResult(errMsgOr(err, "domain not found")), nil
	}
	if err := s.dir.CreateAlias(alias, mainAddr); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{"alias": alias, "main": mainAddr})
}

func errMsgOr(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func (s *Server) registerMListTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_mlists", "List mailing lists",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			lists, err := s.dir.ListMLists()
			if err != nil {
				return errResult(err.Error()), nil
			}
			visible := []directory.MListInfo{}
			for i := range lists {
				if dd, derr := s.requireDomainAccess(sess, directory.AddressDomain(lists[i].Listname), false); derr == nil && dd.ID > 0 {
					visible = append(visible, lists[i])
				}
			}
			return jsonResult(visible)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_mlist", "Create a mailing list or dynamic group",
		func(_ context.Context, in mcpCreateMListIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateMList(sess, in)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_mlist", "Show mailing list details and members",
		func(_ context.Context, in mcpMListIn) (*mcp.CallToolResult, error) {
			return s.mcpShowMList(sess, in.Listname)
		})
	s.registerMListWriteTools(srv, sess)
}

func (s *Server) findMList(listname string) (directory.MListInfo, bool, error) {
	lists, err := s.dir.ListMLists()
	if err != nil {
		return directory.MListInfo{}, false, err
	}
	for i := range lists {
		if strings.EqualFold(lists[i].Listname, listname) {
			return lists[i], true, nil
		}
	}
	return directory.MListInfo{}, false, nil
}

func nonNilStrings(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

func (s *Server) mcpShowMList(sess mcpSession, rawListname string) (*mcp.CallToolResult, error) {
	listname := strings.TrimSpace(rawListname)
	if listname == "" {
		return errResult("listname is required"), nil
	}
	dd, err := s.requireDomainAccess(sess, directory.AddressDomain(listname), false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if dd.ID == 0 {
		return errResult("domain not found"), nil
	}
	info, found, err := s.findMList(listname)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		return errResult("mailing list not found"), nil
	}
	members, err := s.mcpMListMembers(info)
	if err != nil {
		return errResult(err.Error()), nil
	}
	senders, err := s.dir.ListSpecifieds(info.Listname)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{
		"id":                 info.ID,
		"listname":           info.Listname,
		"type":               info.ListType,
		"privilege":          info.ListPriv,
		"owner":              info.Owner,
		"ldap_mastered":      info.LDAPMastered,
		"custom_mail_tip":    info.CustomMailTip,
		"moderation_enabled": info.ModerationEnabled,
		"moderators":         nonNilStrings(info.Moderators),
		"dynamic_filter":     info.DynamicFilter,
		"members":            nonNilStrings(members),
		"specifieds":         nonNilStrings(senders),
	})
}

func (s *Server) mcpCreateMList(sess mcpSession, in mcpCreateMListIn) (*mcp.CallToolResult, error) {
	if _, err := s.requireDomainAccess(sess, directory.AddressDomain(in.Listname), true); err != nil {
		return errResult(err.Error()), nil
	}
	listname := strings.TrimSpace(in.Listname)
	if in.Type == directory.MListTypeDynamic {
		ds, ok := s.dynamicGroupStore()
		if !ok {
			return errResult("dynamic groups unavailable"), nil
		}
		if in.Filter == nil {
			return errResult("filter is required for dynamic groups"), nil
		}
		id, err := ds.CreateDynamicMList(listname, in.Privilege, *in.Filter)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(map[string]any{"id": id, "listname": listname, "type": in.Type})
	}
	id, err := s.dir.CreateMList(listname, in.Type, in.Privilege)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{"id": id, "listname": listname})
}

func (s *Server) mcpMListMembers(info directory.MListInfo) ([]string, error) {
	if info.ListType != directory.MListTypeNormal {
		if ds, ok := s.dynamicGroupStore(); ok {
			members, found, err := ds.BrowseMListMembers(info.Listname)
			if err != nil {
				return nil, err
			}
			if found {
				return members, nil
			}
		}
	}
	return s.dir.ListMembers(info.Listname)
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
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_mailtip", "Set or clear custom MailTip on a mailing list",
		func(_ context.Context, in mcpSetMListMailTipIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "mail tip updated", func() (bool, error) {
				return s.dir.SetMListMailTip(in.Listname, in.CustomMailTip)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_moderation", "Enable or disable moderation on a mailing list",
		func(_ context.Context, in mcpSetMListModerationIn) (*mcp.CallToolResult, error) {
			return s.runMListWrite(sess, in.Listname, "moderation updated", func() (bool, error) {
				return s.dir.SetMListModeration(in.Listname, in.Enabled, in.Moderators)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_mlist_filter", "Set filter on a dynamic distribution group",
		func(_ context.Context, in mcpSetMListFilterIn) (*mcp.CallToolResult, error) {
			ds, ok := s.dynamicGroupStore()
			if !ok {
				return errResult("dynamic groups unavailable"), nil
			}
			return s.runMListWrite(sess, in.Listname, "dynamic filter updated", func() (bool, error) {
				return ds.SetDynamicMListFilter(in.Listname, in.Filter)
			})
		})
	addMCPTool(srv, sess, tierDomainRead, false, "preview_mlist_filter", "Preview matching members for a dynamic group filter",
		func(_ context.Context, in mcpPreviewMListFilterIn) (*mcp.CallToolResult, error) {
			ds, ok := s.dynamicGroupStore()
			if !ok {
				return errResult("dynamic groups unavailable"), nil
			}
			dd, err := s.requireDomainAccess(sess, in.Domain, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			members, err := ds.PreviewDynamicMListFilter(dd.Name, in.Filter)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"domain": dd.Name, "count": len(members), "members": nonNilStrings(members)})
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
			visible := []directory.ContactInfo{}
			for i := range contacts {
				if dd, derr := s.requireDomainAccess(sess, contacts[i].Domain, false); derr == nil && dd.ID > 0 {
					visible = append(visible, contacts[i])
				}
			}
			return jsonResult(visible)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_contact", "Create a GAL mail contact",
		func(_ context.Context, in mcpCreateContactIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateContact(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "update_contact", "Update a GAL mail contact display name",
		func(_ context.Context, in mcpUpdateContactIn) (*mcp.CallToolResult, error) {
			return s.mcpContactMutate(sess, in.Email, "contact updated", func() (bool, error) {
				return s.dir.UpdateContact(strings.TrimSpace(in.Email), in.DisplayName)
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_contact", "Delete a GAL mail contact",
		func(_ context.Context, in mcpDeleteContactIn) (*mcp.CallToolResult, error) {
			return s.mcpContactMutate(sess, in.Email, "contact deleted", func() (bool, error) {
				return s.dir.DeleteContact(strings.TrimSpace(in.Email))
			})
		})
	s.registerRoomTools(srv, sess)
}

func (s *Server) mcpCreateContact(sess mcpSession, in mcpCreateContactIn) (*mcp.CallToolResult, error) {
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

func (s *Server) contactFilingDomain(email string) (string, bool, error) {
	addr := strings.TrimSpace(email)
	contacts, err := s.dir.ListContacts()
	if err != nil {
		return "", false, err
	}
	for i := range contacts {
		if strings.EqualFold(contacts[i].Address, addr) {
			return contacts[i].Domain, true, nil
		}
	}
	return "", false, nil
}

func (s *Server) mcpContactMutate(sess mcpSession, email, okMsg string, fn func() (bool, error)) (*mcp.CallToolResult, error) {
	domain, found, err := s.contactFilingDomain(email)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		return errResult("contact not found"), nil
	}
	dd, err := s.requireDomainAccess(sess, domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if dd.ID == 0 {
		return errResult("domain not found"), nil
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
			visible := []directory.GALEntry{}
			for i := range rooms {
				if dd, err := s.requireDomainAccess(sess, directory.AddressDomain(rooms[i].Address), false); err == nil && dd.ID > 0 {
					visible = append(visible, rooms[i])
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
	addMCPTool(srv, sess, tierDomainRead, false, "list_public_folders", "List public folders for a domain",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			folders, err := s.pub.Folders(dd.Name)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(publicFoldersJSON(folders))
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_public_folder", "Create a public folder or subfolder in a domain",
		func(_ context.Context, in mcpCreatePublicFolderIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			fid, err := s.pub.CreateSubfolder(dd.Name, in.ParentID, strings.TrimSpace(in.Name))
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": fid, "domain": dd.Name, "parent_id": in.ParentID, "name": in.Name})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "rename_public_folder", "Rename a public folder in a domain",
		func(_ context.Context, in mcpRenamePublicFolderIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.pub.RenameFolder(dd.Name, in.FolderID, strings.TrimSpace(in.Name)); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("public folder renamed"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_public_folder", "Delete a public folder",
		func(_ context.Context, in mcpDeletePublicFolderIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.pub.DeleteFolder(dd.Name, in.FolderID); err != nil {
				return errResult(err.Error()), nil
			}
			s.deletePublicFolderMailBestEffort(dd.Name, in.FolderID)
			return textResult("public folder deleted"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "grant_public_folder", "Grant access on a public folder",
		func(_ context.Context, in mcpPublicFolderGrantIn) (*mcp.CallToolResult, error) {
			return s.mcpPublicFolderPerm(sess, in, false)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "revoke_public_folder", "Revoke access on a public folder",
		func(_ context.Context, in mcpRevokePublicFolderIn) (*mcp.CallToolResult, error) {
			grantIn := mcpPublicFolderGrantIn{Domain: in.Domain, FolderID: in.FolderID, Grantee: in.Grantee}
			return s.mcpPublicFolderPerm(sess, grantIn, true)
		})
	s.registerPublicFolderMailTools(srv, sess)
}

func (s *Server) registerPublicFolderMailTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "show_public_folder_mail", "Show mail-enabled SMTP settings for a public folder",
		func(_ context.Context, in mcpPublicFolderMailKeyIn) (*mcp.CallToolResult, error) {
			return s.mcpShowPublicFolderMail(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_public_folder_mail", "Enable or update SMTP delivery and Send As settings for a public folder",
		func(_ context.Context, in mcpSetPublicFolderMailIn) (*mcp.CallToolResult, error) {
			return s.mcpSetPublicFolderMail(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "disable_public_folder_mail", "Disable and delete mail-enabled settings for a public folder",
		func(_ context.Context, in mcpPublicFolderMailKeyIn) (*mcp.CallToolResult, error) {
			return s.mcpDisablePublicFolderMail(sess, in)
		})
}

func (s *Server) mcpShowPublicFolderMail(sess mcpSession, in mcpPublicFolderMailKeyIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	st, ok := s.publicFolderMailStore()
	if !ok {
		return errResult("mail-enabled public folders unavailable"), nil
	}
	cfg, found, err := st.GetPublicFolderMailConfig(dd.Name, in.FolderID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		return errResult("mail config not found"), nil
	}
	return jsonResult(cfg)
}

func (s *Server) mcpDisablePublicFolderMail(sess mcpSession, in mcpPublicFolderMailKeyIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	st, ok := s.publicFolderMailStore()
	if !ok {
		return errResult("mail-enabled public folders unavailable"), nil
	}
	deleted, err := st.DeletePublicFolderMailConfig(dd.Name, in.FolderID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !deleted {
		return errResult("mail config not found"), nil
	}
	return jsonResult(map[string]bool{"deleted": true})
}

func (s *Server) mcpSetPublicFolderMail(sess mcpSession, in mcpSetPublicFolderMailIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	st, ok := s.publicFolderMailStore()
	if !ok {
		return errResult("mail-enabled public folders unavailable"), nil
	}
	if !s.publicFolderExistsInDomain(dd.Name, in.FolderID) {
		return errResult("public folder not found"), nil
	}
	rest := publicFolderMailRESTIn{
		Domain:           dd.Name,
		PrimaryEmail:     in.PrimaryEmail,
		DisplayName:      in.DisplayName,
		Aliases:          in.Aliases,
		Enabled:          in.Enabled,
		RequireAuth:      in.RequireAuth,
		HiddenFromGAL:    in.HiddenFromGAL,
		CopySentToFolder: in.CopySentToFolder,
		SendAsUsers:      in.SendAsUsers,
	}
	saved, err := st.SetPublicFolderMailConfig(buildPFMailConfigFromREST(dd.Name, in.FolderID, rest))
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(saved)
}

func (s *Server) mcpPublicFolderPerm(sess mcpSession, in mcpPublicFolderGrantIn, revoke bool) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if revoke {
		return s.mcpRevokePublicFolderPerm(dd.Name, in.FolderID, in.Grantee)
	}
	rights, ok := parseFolderRights(in.Rights)
	if !ok {
		return errResult("invalid rights value"), nil
	}
	change, msg := s.publicGrantChange(dd.Name, in.Grantee, rights)
	if msg != "" {
		return errResult(msg), nil
	}
	if err := s.pub.Grant(dd.Name, in.FolderID, change); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("public folder permission granted"), nil
}

func (s *Server) mcpRevokePublicFolderPerm(domain string, fid int64, rawGrantee string) (*mcp.CallToolResult, error) {
	grantee := strings.ToLower(strings.TrimSpace(rawGrantee))
	if grantee == "" {
		return errResult("grantee is required"), nil
	}
	folders, err := s.pub.Folders(domain)
	if err != nil {
		return errResult(err.Error()), nil
	}
	memberID, found := resolvePublicMemberID(folders, fid, grantee)
	if !found {
		return errResult("grantee not found on public folder"), nil
	}
	change := objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: memberID}
	if err := s.pub.Grant(domain, fid, change); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("public folder permission revoked"), nil
}

func resolvePublicMemberID(folders []publicfolder.FolderWithGrants, fid int64, grantee string) (int64, bool) {
	if grantee == anyoneGrantee || grantee == "default" {
		return mapi.MemberIDDefault, true
	}
	for _, f := range folders {
		if f.ID != fid {
			continue
		}
		for _, g := range f.Grants {
			if g.MemberID > 0 && strings.EqualFold(g.Name, grantee) {
				return g.MemberID, true
			}
		}
	}
	return 0, false
}

func (s *Server) registerOrgRoleTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_orgs", "List organizations",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/orgs", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_org", "Create an organization",
		func(in mcpCreateOrgIn) (string, string, any, error) {
			return http.MethodPost, "/admin/orgs", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_org", "Update an organization",
		func(in mcpUpdateOrgIn) (string, string, any, error) {
			body := map[string]string{"name": in.Name, "description": in.Description}
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_org_quotas", "Show configured quotas and live usage for an organization",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/orgs/%d/quotas", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_org_quotas", "Set seat, domain, distribution list, storage, and daily send quotas for an organization (0 = unlimited)",
		func(in mcpSetOrgQuotasIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d/quotas", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_org", "Delete an organization",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/orgs/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "attach_org_domain", "Attach a domain to an organization",
		func(in mcpOrgDomainIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d/domains/%d", in.ID, in.DomainID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "detach_org_domain", "Detach a domain from an organization",
		func(in mcpOrgDomainIn) (string, string, any, error) {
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
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/roles/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_role", "Create an RBAC role",
		func(in mcpCreateRoleIn) (string, string, any, error) {
			body := map[string]any{
				"name":        in.Name,
				"description": in.Description,
				"permissions": in.Permissions,
				"userIDs":     in.UserIDs,
			}
			return http.MethodPost, "/admin/roles", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_role", "Update an RBAC role",
		func(in mcpUpdateRoleIn) (string, string, any, error) {
			body := map[string]any{
				"name":        in.Name,
				"description": in.Description,
				"permissions": in.Permissions,
				"userIDs":     in.UserIDs,
			}
			return http.MethodPut, fmt.Sprintf("/admin/roles/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_role", "Delete an RBAC role",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/roles/%d", in.ID), nil, nil
		})
}

func (s *Server) registerLDAPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_ldap_connections", "List LDAP/AD connections",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ldap/connections", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_ldap_connection", "Create an LDAP/AD connection",
		func(in mcpCreateLDAPConnIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ldap/connections", ldapConnPayload(in.Name, in.URI, in.StartTLS, in.BindDN, in.BindPassword, in.BaseDN, in.UsernameAttr), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_ldap_connection", "Update an LDAP/AD connection",
		func(in mcpUpdateLDAPConnIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/ldap/connections/%d", in.ID), ldapConnPayload(in.Name, in.URI, in.StartTLS, in.BindDN, in.BindPassword, in.BaseDN, in.UsernameAttr), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_ldap_connection", "Delete an LDAP/AD connection",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/ldap/connections/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_ldap_bindings", "List LDAP domain bindings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ldap/bindings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "bind_ldap_domain", "Bind a domain to an LDAP connection",
		func(in mcpBindLDAPIn) (string, string, any, error) {
			body := map[string]any{
				"ConnectionID":        in.ConnectionID,
				"DomainID":            in.DomainID,
				"Preset":              in.Preset,
				"Mapping":             in.Mapping,
				"SyncIntervalMinutes": in.SyncIntervalMinutes,
			}
			return http.MethodPost, "/admin/ldap/bindings", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_ldap_binding", "Update LDAP attribute mapping for a binding",
		func(in mcpUpdateLDAPBindIn) (string, string, any, error) {
			body := map[string]any{
				"ConnectionID":        in.ConnectionID,
				"Mapping":             in.Mapping,
				"SyncIntervalMinutes": in.SyncIntervalMinutes,
			}
			return http.MethodPut, fmt.Sprintf("/admin/ldap/bindings/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "reset_ldap_binding", "Reset LDAP mapping to preset defaults",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap/bindings/%d/reset", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_ldap_binding", "Unbind a domain from LDAP",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/ldap/bindings/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "ldap_sync", "Trigger LDAP sync for a binding",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/ldap/bindings/%d/sync", in.ID), nil, nil
		})
	s.registerLDAPServerTools(srv, sess)
}

func ldapConnPayload(name, uri string, startTLS bool, bindDN, bindPassword, baseDN, usernameAttr string) map[string]any {
	return map[string]any{
		"Name":         name,
		"URI":          uri,
		"StartTLS":     startTLS,
		"BindDN":       bindDN,
		"BindPassword": bindPassword,
		"BaseDN":       baseDN,
		"UsernameAttr": usernameAttr,
	}
}
