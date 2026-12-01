package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpUserIn struct {
	Email string `json:"email" jsonschema:"user email address"`
}

type mcpListUsersIn struct {
	Domain string `json:"domain,omitempty" jsonschema:"optional domain filter"`
}

type mcpCreateUserIn struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"displayname,omitempty"`
	Status      int    `json:"status,omitempty" jsonschema:"account status (0 active, 1 suspended, 4 shared)"`
	Lang        string `json:"lang,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
}

type mcpUpdateUserIn struct {
	Email       string  `json:"email"`
	DisplayName *string `json:"displayname,omitempty"`
	Status      *int    `json:"status,omitempty"`
	Lang        *string `json:"lang,omitempty"`
	Timezone    *string `json:"timezone,omitempty"`
	POP3IMAP    *bool   `json:"pop3_imap,omitempty"`
	SMTP        *bool   `json:"smtp,omitempty"`
	Web         *bool   `json:"web,omitempty"`
	EAS         *bool   `json:"eas,omitempty"`
	DAV         *bool   `json:"dav,omitempty"`
	ChgPasswd   *bool   `json:"chgpasswd,omitempty"`
}

type mcpDeleteUserIn struct {
	Email       string `json:"email"`
	DeleteFiles bool   `json:"delete_files,omitempty"`
}

type mcpSetPasswordIn struct {
	Email         string `json:"email"`
	Password      string `json:"password"`
	NoForceChange bool   `json:"no_force_change,omitempty"`
	KeepSessions  bool   `json:"keep_sessions,omitempty"`
}

type mcpStringListIn struct {
	Email  string   `json:"email"`
	Values []string `json:"values" jsonschema:"list of addresses/names"`
}

type mcpSetQuotaIn struct {
	Email     string `json:"email"`
	StorageMB *int64 `json:"storage_mb,omitempty"`
	SendMB    *int64 `json:"send_mb,omitempty"`
	ReceiveMB *int64 `json:"receive_mb,omitempty"`
}

type mcpSetForwardIn struct {
	Email       string `json:"email"`
	Destination string `json:"destination,omitempty"`
	ForwardType int    `json:"forward_type,omitempty" jsonschema:"forward mode (0 off, 1 cc/keep copy, 2 redirect)"`
}

type mcpSetOOFIn struct {
	Email           string `json:"email"`
	Enabled         bool   `json:"enabled"`
	InternalSubject string `json:"internal_subject,omitempty"`
	InternalReply   string `json:"internal_reply,omitempty"`
	ExternalEnabled bool   `json:"external_enabled,omitempty"`
	ExternalSubject string `json:"external_subject,omitempty"`
	ExternalReply   string `json:"external_reply,omitempty"`
	KnownOnly       bool   `json:"known_only,omitempty"`
	Start           string `json:"start,omitempty"`
	End             string `json:"end,omitempty"`
}

type mcpUserSpamIn struct {
	Email     string `json:"email"`
	Threshold *int   `json:"threshold,omitempty"`
}

type mcpUserSyncPolicyIn struct {
	Email  string         `json:"email"`
	Policy map[string]any `json:"policy"`
}

type mcpUserHideIn struct {
	Email    string `json:"email"`
	GAL      bool   `json:"gal,omitempty"`
	AL       bool   `json:"al,omitempty"`
	Delegate bool   `json:"delegate,omitempty"`
	ANR      bool   `json:"anr,omitempty"`
}

type mcpWipeDeviceIn struct {
	Email    string `json:"email"`
	DeviceID string `json:"device_id"`
	Action   string `json:"action" jsonschema:"wipe, account_wipe, cancel, delete, or resync"`
}

type mcpUserQuarantineIn struct {
	Email  string `json:"email"`
	Action string `json:"action,omitempty" jsonschema:"list (default), release, or delete"`
	UID    uint32 `json:"uid,omitempty"`
}

type mcpAdminRoleIn struct {
	Email   string `json:"email"`
	Role    string `json:"role" jsonschema:"system, org, or domain"`
	ScopeID int64  `json:"scope_id,omitempty"`
}

type mcpFolderPermsIn struct {
	Email    string `json:"email"`
	FolderID int64  `json:"folder_id"`
}

type mcpSetFolderPermIn struct {
	Email    string `json:"email"`
	FolderID int64  `json:"folder_id"`
	Grantee  string `json:"grantee"`
	Rights   string `json:"rights" jsonschema:"owner, editor, author, reviewer, contributor, none, or hex/int"`
}

type mcpRemoveFolderPermIn struct {
	Email    string `json:"email"`
	FolderID int64  `json:"folder_id"`
	Grantee  string `json:"grantee"`
}

type mcpDelegateAccessIn struct {
	Email   string `json:"email"`
	Grantee string `json:"grantee"`
	Access  string `json:"access" jsonschema:"none, read, or write"`
}

type mcpSentCopyIn struct {
	Email           string `json:"email"`
	ForSendAs       bool   `json:"for_send_as"`
	ForSendOnBehalf bool   `json:"for_send_on_behalf"`
	Exclusive       bool   `json:"exclusive"`
}

type mcpMeetingConfigIn struct {
	Email                    string `json:"email"`
	AutoAccept               bool   `json:"auto_accept"`
	DeclineRecurring         bool   `json:"decline_recurring"`
	DeclineConflict          bool   `json:"decline_conflict"`
	RemoveRequestOnResponse  bool   `json:"remove_request_on_response"`
	LeaveCancellationsUnproc bool   `json:"leave_cancellations_unprocessed"`
}

type mcpUserContactIn struct {
	Email  string            `json:"email"`
	Fields map[string]string `json:"fields"`
}

type mcpAddFetchmailIn struct {
	Email     string `json:"email"`
	SrcServer string `json:"src_server"`
	SrcPort   int    `json:"src_port,omitempty"`
	SrcUser   string `json:"src_user"`
	SrcPass   string `json:"src_password"`
	Protocol  string `json:"protocol" jsonschema:"imap or pop3"`
	SrcFolder string `json:"src_folder,omitempty"`
	FetchAll  bool   `json:"fetch_all,omitempty"`
	Keep      bool   `json:"keep,omitempty"`
	UseSSL    bool   `json:"use_ssl,omitempty"`
	SSLVerify bool   `json:"ssl_verify,omitempty"`
	Active    bool   `json:"active,omitempty"`
}

type mcpDeleteFetchmailIn struct {
	Email string `json:"email"`
	ID    int64  `json:"id"`
}

func (s *Server) registerUserMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerUserCoreTools(srv, sess)
	s.registerUserMailPolicyTools(srv, sess)
	s.registerUserDelegationTools(srv, sess)
	s.registerUserSecurityAndFetchTools(srv, sess)
}

func (s *Server) registerUserCoreTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_users", "List users visible to the admin",
		func(in mcpListUsersIn) (string, string, any, error) {
			path := "/admin/users"
			if in.Domain != "" {
				path += "?domain=" + pathEscape(in.Domain)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_user", "Show user details, quotas, and permissions",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_user", "Create a user or shared mailbox",
		func(in mcpCreateUserIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_user", "Update user settings and protocol flags",
		func(in mcpUpdateUserIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_status", "Set user status (0=active, 1=suspended, 4=shared)",
		func(in mcpUpdateUserIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email), map[string]any{"status": in.Status}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_user", "Delete a user account",
		func(in mcpDeleteUserIn) (string, string, any, error) {
			path := "/admin/users/" + pathEscape(in.Email)
			if in.DeleteFiles {
				path += "?deleteFiles=true"
			}
			return http.MethodDelete, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierResetPasswd, true, "set_password", "Reset a user's password",
		func(in mcpSetPasswordIn) (string, string, any, error) {
			body := map[string]any{
				"password":        in.Password,
				"no_force_change": in.NoForceChange,
				"keep_sessions":   in.KeepSessions,
			}
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/password", body, nil
		})
}

func (s *Server) registerUserMailPolicyTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_aliases", "Replace email aliases for a user",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/aliases", map[string]any{"aliases": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_altnames", "Set alternative login names for a user",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/altnames", map[string]any{"altnames": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_quota", "Set mailbox storage, send, and receive quotas",
		func(in mcpSetQuotaIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/quota", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_forward", "Configure or disable mail forwarding for a user",
		func(in mcpSetForwardIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/forward", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_oof", "Configure or disable out-of-office auto-reply",
		func(in mcpSetOOFIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/oof", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_spam_threshold", "Set per-user spam kill threshold",
		func(in mcpUserSpamIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/spam-threshold", map[string]any{"threshold": in.Threshold}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_syncpolicy", "Set per-user ActiveSync policy override",
		func(in mcpUserSyncPolicyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/syncpolicy", in.Policy, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_hide", "Set address-book visibility flags for a user",
		func(in mcpUserHideIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/hide", in, nil
		})
}

func (s *Server) registerUserDelegationTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_send_as", "Grant or clear Send-As rights",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sendas", map[string]any{"delegates": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_send_on_behalf", "Grant or clear Send-On-Behalf rights",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sendonbehalf", map[string]any{"delegates": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_store_owners", "Grant or clear full mailbox access (store owners)",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/storeowners", map[string]any{"owners": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_delegates", "List mailbox delegates and access levels",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/delegates", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_delegates", "Set mailbox public delegates",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/delegates", map[string]any{"delegates": in.Values}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_delegate_access", "Set delegate folder access level (none, read, write)",
		func(in mcpDelegateAccessIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/delegate-access", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sent_copy", "Configure sent-items copy for Send-As/Send-On-Behalf",
		func(in mcpSentCopyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sentcopy", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_meeting_config", "Configure automatic meeting response behavior",
		func(in mcpMeetingConfigIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/meeting", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_user_contact", "Show GAL contact attributes for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/contact", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_contact", "Update GAL contact attributes for a user",
		func(in mcpUserContactIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/contact", in.Fields, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_user_folders", "List all folders in a user's mailbox",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/folders", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_folder_perms", "List permissions on a user's mailbox folder",
		func(in mcpFolderPermsIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/users/%s/folders/%d/permissions", pathEscape(in.Email), in.FolderID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_folder_perm", "Set folder permission for a grantee",
		func(in mcpSetFolderPermIn) (string, string, any, error) {
			body := map[string]string{"grantee": in.Grantee, "rights": in.Rights}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/folders/%d/permissions", pathEscape(in.Email), in.FolderID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "remove_folder_perm", "Remove folder permission for a grantee",
		func(in mcpRemoveFolderPermIn) (string, string, any, error) {
			path := fmt.Sprintf("/admin/users/%s/folders/%d/permissions?grantee=%s", pathEscape(in.Email), in.FolderID, pathEscape(in.Grantee))
			return http.MethodDelete, path, nil, nil
		})
}

func (s *Server) registerUserSecurityAndFetchTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_devices", "List ActiveSync mobile devices for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/devices", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "wipe_device", "Wipe, cancel wipe, resync, or delete a mobile device",
		func(in mcpWipeDeviceIn) (string, string, any, error) {
			body := map[string]string{"action": in.Action}
			return http.MethodPost, fmt.Sprintf("/admin/users/%s/devices/%s", pathEscape(in.Email), pathEscape(in.DeviceID)), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_user_quarantine", "List spam quarantine items for a user",
		func(in mcpUserQuarantineIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/quarantine", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "user_quarantine_action", "Release or delete a quarantined message for a user",
		func(in mcpUserQuarantineIn) (string, string, any, error) {
			if in.Action == "delete" {
				return http.MethodDelete, fmt.Sprintf("/admin/users/%s/quarantine/%d", pathEscape(in.Email), in.UID), nil, nil
			}
			return http.MethodPost, fmt.Sprintf("/admin/users/%s/quarantine/%d/release", pathEscape(in.Email), in.UID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_sessions", "List live webmail and admin sessions for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/sessions", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_sessions", "Revoke all live sessions for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/users/" + pathEscape(in.Email) + "/sessions", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "grant_admin", "Grant an admin role (system, org, or domain) to a user",
		func(in mcpAdminRoleIn) (string, string, any, error) {
			body := map[string]any{"role": in.Role, "scope_id": in.ScopeID}
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/roles", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_admin", "Revoke an admin role from a user",
		func(in mcpAdminRoleIn) (string, string, any, error) {
			path := fmt.Sprintf("/admin/users/%s/roles?role=%s&scope_id=%d", pathEscape(in.Email), pathEscape(in.Role), in.ScopeID)
			return http.MethodDelete, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_fetchmail", "List external fetchmail accounts for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/fetchmail", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "add_fetchmail", "Add an external fetchmail poll configuration",
		func(in mcpAddFetchmailIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/fetchmail", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_fetchmail", "Delete a fetchmail configuration by ID",
		func(in mcpDeleteFetchmailIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/fetchmail/%d", pathEscape(in.Email), in.ID), nil, nil
		})
}
