package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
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
	DisplayName string `json:"displayname,omitempty" jsonschema:"display name (required unless givenname and surname are both set)"`
	GivenName   string `json:"givenname,omitempty"`
	Surname     string `json:"surname,omitempty"`
	Status      int    `json:"status,omitempty" jsonschema:"account status (0 active, 1 suspended, 4 shared)"`
	Lang        string `json:"lang,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
}

type mcpUpdateUserIn struct {
	Email         string  `json:"email"`
	DisplayName   *string `json:"displayname,omitempty"`
	Status        *int    `json:"status,omitempty"`
	Lang          *string `json:"lang,omitempty"`
	Timezone      *string `json:"timezone,omitempty"`
	CustomMailTip *string `json:"custom_mail_tip,omitempty"`
	POP3IMAP      *bool   `json:"pop3_imap,omitempty"`
	SMTP          *bool   `json:"smtp,omitempty"`
	Web           *bool   `json:"web,omitempty"`
	EAS           *bool   `json:"eas,omitempty"`
	DAV           *bool   `json:"dav,omitempty"`
	Sieve         *bool   `json:"sieve,omitempty"`
	JMAP          *bool   `json:"jmap,omitempty"`
	ChgPasswd     *bool   `json:"chgpasswd,omitempty"`
	Homeserver    *int    `json:"homeserver,omitempty" jsonschema:"assigned backend server node ID (0-255)"`
}

type mcpSetUserStatusIn struct {
	Email  string `json:"email"`
	Status int    `json:"status" jsonschema:"account status (0 active, 1 suspended, 4 shared)"`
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
	ExpiresAt   int64  `json:"expires_at,omitempty" jsonschema:"optional Unix timestamp expiry in seconds"`
	Note        string `json:"note,omitempty" jsonschema:"optional reason or note"`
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
	Action   string `json:"action" jsonschema:"wipe, wipe-account, cancel, delete, or resync"`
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
	Grantee  string `json:"grantee" jsonschema:"member numeric ID or email"`
}

type mcpDelegateAccessIn struct {
	Email   string `json:"email"`
	Grantee string `json:"grantee"`
	Access  string `json:"access" jsonschema:"none, read, or write"`
}

type mcpDelegateSettingsIn struct {
	Email                          string `json:"email"`
	DeliverMeetingRequests         string `json:"deliver_meeting_requests,omitempty" jsonschema:"DelegatesAndMe, DelegatesAndSendInformationToMe, DelegatesOnly, or NoForward"`
	Grantee                        string `json:"grantee,omitempty"`
	ReceiveCopiesOfMeetingMessages *bool  `json:"receive_copies_of_meeting_messages,omitempty"`
	ViewPrivateItems               *bool  `json:"view_private_items,omitempty"`
	AutoMap                        *bool  `json:"auto_map,omitempty"`
}

type mcpUserPhotoIn struct {
	Email         string `json:"email"`
	ContentBase64 string `json:"content_base64"`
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
	AllowPartialSeriesAccept bool   `json:"allow_partial_series_accept,omitempty"`
	MaxConflictInstances     int32  `json:"max_conflict_instances,omitempty"`
	MaxConflictPercent       int32  `json:"max_conflict_percent,omitempty"`
	ConflictHorizonDays      int32  `json:"conflict_horizon_days,omitempty"`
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

type mcpDeleteWebAuthnIn struct {
	Email string `json:"email"`
	ID    int64  `json:"id"`
}

func (s *Server) registerUserMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerUserCoreTools(srv, sess)
	s.registerUserMailPolicyTools(srv, sess)
	s.registerUserDelegationTools(srv, sess)
	s.registerUserFolderPermTools(srv, sess)
	s.registerUserSecurityAndFetchTools(srv, sess)
}

type mcpUserView struct {
	directory.UserDetail
	DisplayName   string                      `json:"display_name,omitempty"`
	Aliases       []string                    `json:"aliases,omitempty"`
	Altnames      []string                    `json:"altnames,omitempty"`
	Forward       *directory.ForwardInfo      `json:"forward,omitempty"`
	SpamThreshold *int                        `json:"spam_threshold,omitempty"`
	HideMask      uint32                      `json:"hide_mask,omitempty"`
	Roles         []directory.AdminRole       `json:"roles,omitempty"`
	Quota         *mcpUserQuotaView           `json:"quota,omitempty"`
	OOF           *objectstore.OOFSettings    `json:"oof,omitempty"`
	SendAs        []string                    `json:"send_as,omitempty"`
	SendOnBehalf  []string                    `json:"send_on_behalf,omitempty"`
	StoreOwners   []string                    `json:"store_owners,omitempty"`
	Delegates     []string                    `json:"delegates,omitempty"`
	SentCopy      *objectstore.SentCopyConfig `json:"sent_copy,omitempty"`
	MeetingConfig *objectstore.MeetingConfig  `json:"meeting_config,omitempty"`
	SyncPolicy    easpolicy.Policy            `json:"sync_policy,omitempty"`
}

type mcpUserQuotaView struct {
	SendKB    uint32 `json:"sendKB"`
	ReceiveKB uint32 `json:"receiveKB"`
	StorageKB uint32 `json:"storageKB"`
	UsedBytes int64  `json:"usedBytes"`
}

func (s *Server) registerUserCoreTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_users", "List users visible to the admin",
		func(_ context.Context, in mcpListUsersIn) (*mcp.CallToolResult, error) {
			return s.mcpListUsers(sess, in.Domain)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_user", "Show user details, quotas, and permissions",
		func(_ context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			return s.mcpShowUser(sess, in.Email)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_user", "Create a user or shared mailbox",
		func(_ context.Context, in mcpCreateUserIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateUser(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "update_user", "Update user settings and protocol flags",
		func(_ context.Context, in mcpUpdateUserIn) (*mcp.CallToolResult, error) {
			return s.mcpUpdateUser(sess, in)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_status", "Set user status (0=active, 1=suspended, 4=shared)",
		func(in mcpSetUserStatusIn) (string, string, any, error) {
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
	addMCPTool(srv, sess, tierResetPasswd, true, "set_password", "Reset a user's password",
		func(_ context.Context, in mcpSetPasswordIn) (*mcp.CallToolResult, error) {
			return s.mcpSetPassword(sess, in)
		})
}

func (s *Server) mcpListUsers(sess mcpSession, domain string) (*mcp.CallToolResult, error) {
	if dom := strings.TrimSpace(domain); dom != "" {
		dd, err := s.requireDomainAccess(sess, dom, false)
		if err != nil {
			return errResult(err.Error()), nil
		}
		users, err := s.dir.ListUsersInDomain(dd.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if users == nil {
			users = []directory.UserInfo{}
		}
		return jsonResult(users)
	}
	users, err := s.dir.ListUsers()
	if err != nil {
		return errResult(err.Error()), nil
	}
	out := filterScopedUsers(users, s.scopedReadDomains, sess.auth.UserID)
	return jsonResult(out)
}

func filterScopedUsers(users []directory.UserInfo, scopeFn func(int64) (bool, map[int64]bool), uid int64) []directory.UserInfo {
	all, ids := scopeFn(uid)
	if all {
		if users == nil {
			return []directory.UserInfo{}
		}
		return users
	}
	scoped := []directory.UserInfo{}
	for i := range users {
		if ids[users[i].DomainID] {
			scoped = append(scoped, users[i])
		}
	}
	return scoped
}

func (s *Server) mcpShowUser(sess mcpSession, email string) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, email, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	view := mcpUserView{UserDetail: u}
	if err := s.fillUserDirExtras(&view, u); err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.fillUserPropsAndRoles(&view, u); err != nil {
		return errResult(err.Error()), nil
	}
	if u.Maildir != "" {
		if err := s.fillUserStoreGrants(&view, u.Maildir); err != nil {
			return errResult(err.Error()), nil
		}
		if err := s.fillUserStoreBehavior(&view, u.Maildir); err != nil {
			return errResult(err.Error()), nil
		}
	}
	return jsonResult(view)
}

func (s *Server) fillUserDirExtras(view *mcpUserView, u directory.UserDetail) error {
	aliases, err := s.dir.ListAliasesFor(u.Username)
	if err != nil {
		return err
	}
	view.Aliases = aliases
	altnames, err := s.dir.ListAltnames(u.Username)
	if err != nil {
		return err
	}
	view.Altnames = altnames
	if fwd, found, err := s.dir.GetForward(u.Username); err != nil {
		return err
	} else if found {
		view.Forward = &fwd
	}
	th, err := s.dir.GetUserSpamThreshold(u.Username)
	if err != nil {
		return err
	}
	view.SpamThreshold = th
	return nil
}

func (s *Server) fillUserPropsAndRoles(view *mcpUserView, u directory.UserDetail) error {
	props, err := s.dir.GetUserProperties(u.Username)
	if err != nil {
		return err
	}
	view.DisplayName = props[uint32(mapi.PrDisplayName)]
	view.HideMask = directory.HideMask(props)
	roles, err := s.dir.AdminRoles(u.ID)
	if err != nil {
		return err
	}
	view.Roles = roles
	return nil
}

func (s *Server) fillUserStoreGrants(view *mcpUserView, maildir string) error {
	q, used, err := s.store.GetQuota(maildir)
	if err != nil {
		return err
	}
	view.Quota = &mcpUserQuotaView{SendKB: q.SendKB, ReceiveKB: q.ReceiveKB, StorageKB: q.StorageKB, UsedBytes: used}
	sendAs, err := s.store.GetSendAs(maildir)
	if err != nil {
		return err
	}
	view.SendAs = sendAs
	sob, err := s.store.GetSendOnBehalf(maildir)
	if err != nil {
		return err
	}
	view.SendOnBehalf = sob
	owners, err := s.store.GetStoreOwners(maildir)
	if err != nil {
		return err
	}
	view.StoreOwners = owners
	delegates, err := s.store.GetDelegates(maildir)
	if err != nil {
		return err
	}
	view.Delegates = delegates
	return nil
}

func (s *Server) fillUserStoreBehavior(view *mcpUserView, maildir string) error {
	oof, err := s.store.GetOOFSettings(maildir)
	if err != nil {
		return err
	}
	view.OOF = &oof
	sc, err := s.store.GetSentCopyConfig(maildir)
	if err != nil {
		return err
	}
	view.SentCopy = &sc
	mc, err := s.store.GetMeetingConfig(maildir)
	if err != nil {
		return err
	}
	view.MeetingConfig = &mc
	pol, err := s.store.GetSyncPolicy(maildir)
	if err != nil {
		return err
	}
	if len(pol) > 0 {
		view.SyncPolicy = pol
	}
	return nil
}

func (s *Server) mcpCreateUser(sess mcpSession, in mcpCreateUserIn) (*mcp.CallToolResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email == "" || in.Password == "" {
		return errResult("email and password are required"), nil
	}
	dd, err := s.requireDomainAccess(sess, directory.AddressDomain(email), true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if dd.ID == 0 {
		return errResult("domain not found"), nil
	}
	props, propErr := directory.InitialContactProps(in.DisplayName, in.GivenName, in.Surname, dd.Title)
	if propErr != nil {
		return errResult(propErr.Error()), nil
	}
	id, err := s.dir.CreateUser(email, in.Password, s.paths.MaildirFor(email))
	if err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.applyCreatedUserOptions(email, in, props); err != nil {
		return errResult(err.Error()), nil
	}
	s.SendWelcomeEmail(email, props[directory.PropDisplayName])
	return jsonResult(map[string]any{
		"id":          id,
		"email":       email,
		"displayname": props[directory.PropDisplayName],
	})
}

func (s *Server) applyCreatedUserOptions(email string, in mcpCreateUserIn, props map[uint32]string) error {
	if err := s.applyCreatedDirectoryFields(email, in); err != nil {
		return err
	}
	updated, pErr := s.dir.SetUserProperties(email, props)
	if pErr != nil || !updated {
		return fmt.Errorf("set profile: updated=%v err=%v", updated, pErr)
	}
	return nil
}

func (s *Server) applyCreatedDirectoryFields(email string, in mcpCreateUserIn) error {
	lang := strings.TrimSpace(in.Lang)
	tz := strings.TrimSpace(in.Timezone)
	if in.Status == 0 && lang == "" && tz == "" {
		return nil
	}
	u, found, err := s.dir.GetUser(email)
	if err != nil || !found {
		return fmt.Errorf("reload created user: found=%v err=%v", found, err)
	}
	upd := mergeCreatedUserUpdate(u, in.Status, lang, tz)
	updated, uErr := s.dir.UpdateUser(email, upd)
	if uErr != nil || !updated {
		return fmt.Errorf("apply user options: updated=%v err=%v", updated, uErr)
	}
	return nil
}

func mergeCreatedUserUpdate(u directory.UserDetail, status int, lang, tz string) directory.UserUpdate {
	upd := userUpdateFromDetail(u)
	if status != 0 {
		upd.Status = status
	}
	if lang != "" {
		upd.Lang = lang
	}
	if tz != "" {
		upd.Timezone = tz
	}
	return upd
}

func userUpdateFromDetail(u directory.UserDetail) directory.UserUpdate {
	return directory.UserUpdate{
		Status: u.Status, Lang: u.Lang, Timezone: u.Timezone, CustomMailTip: u.CustomMailTip,
		DisplayType: u.DisplayType, Homeserver: u.Homeserver,
		POP3IMAP: u.POP3IMAP, SMTP: u.SMTP, ChgPasswd: u.ChgPasswd,
		Web: u.Web, EAS: u.EAS, DAV: u.DAV, Sieve: u.Sieve, JMAP: u.JMAP,
	}
}

func (s *Server) mcpUpdateUser(sess mcpSession, in mcpUpdateUserIn) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	upd := userUpdateFromDetail(u)
	setIf(&upd.Status, in.Status)
	setIf(&upd.Lang, in.Lang)
	setIf(&upd.Timezone, in.Timezone)
	setIf(&upd.CustomMailTip, in.CustomMailTip)
	setIf(&upd.POP3IMAP, in.POP3IMAP)
	setIf(&upd.SMTP, in.SMTP)
	setIf(&upd.ChgPasswd, in.ChgPasswd)
	setIf(&upd.Web, in.Web)
	setIf(&upd.EAS, in.EAS)
	setIf(&upd.DAV, in.DAV)
	setIf(&upd.Sieve, in.Sieve)
	setIf(&upd.JMAP, in.JMAP)
	setIf(&upd.ChgPasswd, in.ChgPasswd)
	setIf(&upd.Homeserver, in.Homeserver)
	updated, err := s.dir.UpdateUser(u.Username, upd)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !updated {
		return errResult("user not found"), nil
	}
	if in.DisplayName != nil {
		dn := strings.TrimSpace(*in.DisplayName)
		if propOK, pErr := s.dir.SetUserProperties(u.Username, map[uint32]string{uint32(mapi.PrDisplayName): dn}); pErr != nil || !propOK {
			return errResult(fmt.Sprintf("update displayname failed: ok=%v err=%v", propOK, pErr)), nil
		}
	}
	return textResult("user updated"), nil
}

func (s *Server) authorizePasswordReset(sess mcpSession, email string) (directory.UserDetail, string) {
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		return directory.UserDetail{}, err.Error()
	}
	if !found {
		return directory.UserDetail{}, fmt.Sprintf("user %q not found", email)
	}
	if !hasPerm(sess.perms, directory.PermResetPasswd, "") && !domainWriteAllowed(sess.perms, u.DomainID) {
		return directory.UserDetail{}, "forbidden: requires password-reset authority"
	}
	return u, ""
}

func (s *Server) mcpSetPassword(sess mcpSession, in mcpSetPasswordIn) (*mcp.CallToolResult, error) {
	email := strings.TrimSpace(in.Email)
	if email == "" || in.Password == "" {
		return errResult("email and password are required"), nil
	}
	u, errMsg := s.authorizePasswordReset(sess, email)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	setOK, err := s.dir.SetPassword(u.Username, in.Password)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !setOK {
		return errResult("user not found"), nil
	}
	forceChange := !in.NoForceChange
	if flagOK, fErr := s.dir.RequirePasswordChange(u.Username, forceChange); fErr != nil || !flagOK {
		return errResult(fmt.Sprintf("require password change failed: ok=%v err=%v", flagOK, fErr)), nil
	}
	if !in.KeepSessions {
		s.revokeAllSessions(u.Username)
	}
	return jsonResult(map[string]any{
		"email":                u.Username,
		"must_change_password": forceChange,
		"sessions_revoked":     !in.KeepSessions,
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
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/quota", quotaPayloadKB(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_forward", "Configure or disable mail forwarding for a user",
		func(in mcpSetForwardIn) (string, string, any, error) {
			body := map[string]any{"forwardType": in.ForwardType, "destination": in.Destination, "expiresAt": in.ExpiresAt, "note": in.Note}
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/forward", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_oof", "Configure or disable out-of-office auto-reply",
		func(in mcpSetOOFIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/oof", oofPayload(in), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_user_spam_threshold", "Set per-user spam kill threshold",
		func(_ context.Context, in mcpUserSpamIn) (*mcp.CallToolResult, error) {
			u, err := s.requireUserAccess(sess, in.Email, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetUserSpamThreshold(u.Username, in.Threshold); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("user spam threshold updated"), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_syncpolicy", "Set per-user ActiveSync policy override",
		func(in mcpUserSyncPolicyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/syncpolicy", in.Policy, nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_user_hide", "Set address-book visibility flags for a user",
		func(_ context.Context, in mcpUserHideIn) (*mcp.CallToolResult, error) {
			u, err := s.requireUserAccess(sess, in.Email, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			mask := buildHideMask(in)
			val := ""
			if mask != 0 {
				val = strconv.FormatUint(uint64(mask), 10)
			}
			if _, err := s.dir.SetUserProperties(u.Username, map[uint32]string{uint32(mapi.PrAttrHiddenMask): val}); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("user visibility updated"), nil
		})
}

func buildHideMask(in mcpUserHideIn) uint32 {
	var mask uint32
	if in.GAL {
		mask |= hideGAL
	}
	if in.AL {
		mask |= hideAL
	}
	if in.Delegate {
		mask |= hideDelegate
	}
	if in.ANR {
		mask |= hideANR
	}
	return mask
}

func (s *Server) registerUserDelegationTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_send_as", "Grant or clear Send-As rights",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sendas", in.Values, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_send_on_behalf", "Grant or clear Send-On-Behalf rights",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sendonbehalf", in.Values, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_store_owners", "Grant or clear full mailbox access (store owners)",
		func(in mcpStringListIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/storeowners", in.Values, nil
		})
	addMCPTool(srv, sess, tierDomainRead, false, "list_delegates", "List mailbox delegates, store owners, folder access levels, and delegate meeting/private/auto-mapping settings",
		func(ctx context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			if ctx.Err() != nil {
				return errResult(ctx.Err().Error()), nil
			}
			u, err := s.requireUserAccess(sess, in.Email, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			list, err := s.store.GetDelegates(u.Maildir)
			if err != nil {
				return errResult(err.Error()), nil
			}
			owners, err := s.store.GetStoreOwners(u.Maildir)
			if err != nil {
				return errResult(err.Error()), nil
			}
			ds, err := s.store.GetDelegateSettings(u.Maildir)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"delegates":                list,
				"store_owners":             owners,
				"deliver_meeting_requests": ds.DeliverMeetingRequests,
				"flags":                    ds.Flags,
			})
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_delegates", "Set mailbox public delegates",
		func(_ context.Context, in mcpStringListIn) (*mcp.CallToolResult, error) {
			return s.mcpSetDelegates(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_delegate_access", "Set delegate folder access level (none, read, write)",
		func(_ context.Context, in mcpDelegateAccessIn) (*mcp.CallToolResult, error) {
			return s.mcpSetDelegateAccess(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_delegate_settings", "Set DeliverMeetingRequests and per-delegate or store-owner ReceiveCopiesOfMeetingMessages/ViewPrivateItems/AutoMap flags",
		func(ctx context.Context, in mcpDelegateSettingsIn) (*mcp.CallToolResult, error) {
			if ctx.Err() != nil {
				return errResult(ctx.Err().Error()), nil
			}
			return s.mcpSetDelegateSettings(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_user_photo", "Set a user portrait photo from base64 JPEG/PNG/GIF/WebP (max 5 MiB)",
		func(ctx context.Context, in mcpUserPhotoIn) (*mcp.CallToolResult, error) {
			if ctx.Err() != nil {
				return errResult(ctx.Err().Error()), nil
			}
			return s.mcpSetUserPhoto(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_user_photo", "Delete a user's stored portrait photo",
		func(ctx context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			if ctx.Err() != nil {
				return errResult(ctx.Err().Error()), nil
			}
			return s.mcpSetUserPhoto(sess, mcpUserPhotoIn{Email: in.Email})
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sent_copy", "Configure sent-items copy for Send-As/Send-On-Behalf",
		func(in mcpSentCopyIn) (string, string, any, error) {
			body := map[string]any{
				"forSendAs":       in.ForSendAs,
				"forSendOnBehalf": in.ForSendOnBehalf,
				"exclusive":       in.Exclusive,
			}
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/sentcopy", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_meeting_config", "Configure automatic meeting response behavior",
		func(in mcpMeetingConfigIn) (string, string, any, error) {
			body := map[string]any{
				"autoAccept":                    in.AutoAccept,
				"declineRecurring":              in.DeclineRecurring,
				"declineConflict":               in.DeclineConflict,
				"removeRequestOnResponse":       in.RemoveRequestOnResponse,
				"leaveCancellationsUnprocessed": in.LeaveCancellationsUnproc,
				"allowPartialSeriesAccept":      in.AllowPartialSeriesAccept,
				"maxConflictInstances":          in.MaxConflictInstances,
				"maxConflictPercent":            in.MaxConflictPercent,
				"conflictHorizonDays":           in.ConflictHorizonDays,
			}
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/meeting", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_user_contact", "Show GAL contact attributes (including office and phonetic_display_name) for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/contact", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_contact", "Update GAL contact attributes (including office and phonetic_display_name) for a user",
		func(in mcpUserContactIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/contact", in.Fields, nil
		})
}

func parseDelegateAccess(raw string) (objectstore.DelegateAccess, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none":
		return objectstore.DelegateNoAccess, true
	case "read":
		return objectstore.DelegateRead, true
	case "write":
		return objectstore.DelegateWrite, true
	default:
		return "", false
	}
}

func (s *Server) registerUserFolderPermTools(srv *mcp.Server, sess mcpSession) {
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
			rights, ok := parseFolderRights(in.Rights)
			if !ok {
				return "", "", nil, fmt.Errorf("invalid rights %q", in.Rights)
			}
			body := map[string]any{"username": in.Grantee, "rights": rights}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/folders/%d/permissions", pathEscape(in.Email), in.FolderID), body, nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "remove_folder_perm", "Remove folder permission for a grantee",
		func(_ context.Context, in mcpRemoveFolderPermIn) (*mcp.CallToolResult, error) {
			u, err := s.requireUserAccess(sess, in.Email, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			mid, err := s.resolveFolderMemberID(u.Maildir, in.FolderID, in.Grantee)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.store.RemoveFolderPermission(u.Maildir, in.FolderID, mid); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("folder permission removed"), nil
		})
}

func (s *Server) resolveFolderMemberID(maildir string, fid int64, grantee string) (int64, error) {
	trimmed := strings.TrimSpace(grantee)
	if id, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return id, nil
	}
	perms, err := s.store.ListFolderPermissions(maildir, fid)
	if err != nil {
		return 0, err
	}
	for _, p := range perms {
		if strings.EqualFold(p.Name, trimmed) {
			return p.MemberID, nil
		}
	}
	return 0, fmt.Errorf("grantee %q not found on folder %d", grantee, fid)
}

func (s *Server) registerUserSecurityAndFetchTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_devices", "List ActiveSync mobile devices for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/devices", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "wipe_device", "Wipe, cancel wipe, resync, or delete a mobile device",
		func(in mcpWipeDeviceIn) (string, string, any, error) {
			body := map[string]string{"deviceId": in.DeviceID, "action": in.Action}
			return http.MethodPost, fmt.Sprintf("/admin/users/%s/devices/action", pathEscape(in.Email)), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_user_openpgp", "Read-only OpenPGP key status and WKD URL for a user (never returns private keys)",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/openpgp", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "clear_user_openpgp", "Clear stored OpenPGP identity for a user (recovery operation)",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/users/" + pathEscape(in.Email) + "/openpgp", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_user_webauthn", "List a user's TOTP state, recovery count, and registered WebAuthn passkeys",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/webauthn", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_user_webauthn", "Delete one registered WebAuthn passkey or security key for a user",
		func(in mcpDeleteWebAuthnIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/webauthn/%d", pathEscape(in.Email), in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "clear_user_2fa", "Clear TOTP, all WebAuthn passkeys, and recovery codes for a user (recovery operation)",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/users/" + pathEscape(in.Email) + "/2fa", nil, nil
		})
	addMCPTool(srv, sess, tierQuarantineRead, false, "list_user_quarantine", "List spam quarantine items for a user",
		func(ctx context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			u, err := s.requireQuarantineUserAccess(sess, in.Email, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			items, _, err := s.listQuarantineItems(ctx, u.Username, u.Maildir)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(items)
		})
	addMCPTool(srv, sess, tierQuarantineWrite, true, "user_quarantine_action", "List, release, or delete a quarantined message for a user",
		func(ctx context.Context, in mcpUserQuarantineIn) (*mcp.CallToolResult, error) {
			return s.runUserQuarantineOp(ctx, sess, in)
		})
	s.registerUserSessionsRolesFetchTools(srv, sess)
}

func (s *Server) runUserQuarantineOp(ctx context.Context, sess mcpSession, in mcpUserQuarantineIn) (*mcp.CallToolResult, error) {
	act := strings.ToLower(strings.TrimSpace(in.Action))
	if act == "" || act == "list" {
		return s.listUserQuarantineTool(ctx, sess, in.Email)
	}
	if act != "release" && act != "delete" {
		return errResult(fmt.Sprintf("unsupported quarantine action %q (want list, release, or delete)", in.Action)), nil
	}
	u, err := s.requireQuarantineUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	path := fmt.Sprintf("/admin/users/%s/quarantine/%d/%s", pathEscape(u.Username), in.UID, act)
	code, body, err := s.callAPI(ctx, sess, http.MethodPost, path, nil)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if code >= 400 {
		return errResult(strings.TrimSpace(string(body))), nil
	}
	if act == "delete" {
		return textResult("quarantined message deleted"), nil
	}
	return textResult("quarantined message released to inbox"), nil
}

func (s *Server) listUserQuarantineTool(ctx context.Context, sess mcpSession, email string) (*mcp.CallToolResult, error) {
	u, err := s.requireQuarantineUserAccess(sess, email, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	items, _, err := s.listQuarantineItems(ctx, u.Username, u.Maildir)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(items)
}

func (s *Server) registerUserSessionsRolesFetchTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "list_sessions", "List live webmail sessions for a user",
		func(_ context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			u, err := s.requireUserAccess(sess, in.Email, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			ss, ok := s.dir.(mcpWebmailSessionStore)
			if !ok {
				return errResult("sessions unsupported by directory"), nil
			}
			rows, err := ss.ListWebmailSessions(u.Username, time.Now().Unix())
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(rows)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "revoke_sessions", "Revoke all live webmail sessions for a user",
		func(_ context.Context, in mcpUserIn) (*mcp.CallToolResult, error) {
			u, err := s.requireUserAccess(sess, in.Email, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			ss, ok := s.dir.(mcpWebmailSessionStore)
			if !ok {
				return errResult("sessions unsupported by directory"), nil
			}
			n, err := ss.DeleteWebmailSessionsFor(u.Username)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"revoked": n})
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "grant_admin", "Grant an admin role (system, org, or domain) to a user",
		func(in mcpAdminRoleIn) (string, string, any, error) {
			body := map[string]any{"role": in.Role, "scopeID": in.ScopeID}
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/roles", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_admin", "Revoke an admin role from a user",
		func(in mcpAdminRoleIn) (string, string, any, error) {
			body := map[string]any{"role": in.Role, "scopeID": in.ScopeID}
			return http.MethodDelete, "/admin/users/" + pathEscape(in.Email) + "/roles", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_fetchmail", "List external fetchmail accounts for a user",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/fetchmail", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "add_fetchmail", "Add an external fetchmail poll configuration",
		func(in mcpAddFetchmailIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/fetchmail", fetchmailPayload(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_fetchmail", "Delete a fetchmail configuration by ID",
		func(in mcpDeleteFetchmailIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/fetchmail/%d", pathEscape(in.Email), in.ID), nil, nil
		})
}

func quotaPayloadKB(in mcpSetQuotaIn) map[string]any {
	body := map[string]any{}
	if in.StorageMB != nil {
		body["storageKB"] = *in.StorageMB * 1024
	}
	if in.SendMB != nil {
		body["sendKB"] = *in.SendMB * 1024
	}
	if in.ReceiveMB != nil {
		body["receiveKB"] = *in.ReceiveMB * 1024
	}
	return body
}

func oofPayload(in mcpSetOOFIn) map[string]any {
	audience := objectstore.OOFExternalAll
	if in.KnownOnly {
		audience = objectstore.OOFExternalKnown
	}
	return map[string]any{
		"enabled":          in.Enabled,
		"internalSubject":  in.InternalSubject,
		"internalReply":    in.InternalReply,
		"externalEnabled":  in.ExternalEnabled,
		"externalSubject":  in.ExternalSubject,
		"externalReply":    in.ExternalReply,
		"externalAudience": audience,
		"start":            parseOOFTimeUnix(in.Start),
		"end":              parseOOFTimeUnix(in.End),
	}
}

func parseOOFTimeUnix(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return n
	}
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t.Unix()
	}
	return 0
}

func fetchmailPayload(in mcpAddFetchmailIn) map[string]any {
	return map[string]any{
		"srcServer":   in.SrcServer,
		"srcPort":     in.SrcPort,
		"srcUser":     in.SrcUser,
		"srcPassword": in.SrcPass,
		"protocol":    in.Protocol,
		"srcFolder":   in.SrcFolder,
		"fetchall":    in.FetchAll,
		"keep":        in.Keep,
		"useSSL":      in.UseSSL,
		"sslVerify":   in.SSLVerify,
		"active":      in.Active,
	}
}

func (s *Server) mcpSetDelegates(sess mcpSession, in mcpStringListIn) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	foreign, scopeErr := s.outsideOwnerOrg(u.Username, in.Values)
	if scopeErr != nil {
		return errResult(scopeErr.Error()), nil
	}
	if foreign != "" {
		return errResult("not another account of the owner's organization: " + foreign), nil
	}
	if err := s.store.SetDelegates(u.Maildir, in.Values); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("delegates updated"), nil
}

func (s *Server) mcpSetDelegateAccess(sess mcpSession, in mcpDelegateAccessIn) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	lvl, ok := parseDelegateAccess(in.Access)
	if !ok {
		return errResult("access must be none, read, or write"), nil
	}
	list, err := s.store.GetDelegates(u.Maildir)
	if err != nil {
		return errResult(err.Error()), nil
	}
	grantee := strings.TrimSpace(in.Grantee)
	if !slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		return errResult("grantee is not on the user's delegate list"), nil
	}
	if err := s.store.SetDelegateAccess(u.Maildir, grantee, lvl); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("delegate access updated"), nil
}

func (s *Server) mcpSetDelegateSettings(sess mcpSession, in mcpDelegateSettingsIn) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	scope, grantee, errMsg := validateMCPDelegateSettings(in)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	ds, err := s.store.GetDelegateSettings(u.Maildir)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if scope != "" {
		ds.DeliverMeetingRequests = scope
	}
	if grantee != "" {
		if fErr := s.applyMCPDelegateFlags(u.Maildir, grantee, in, &ds); fErr != "" {
			return errResult(fErr), nil
		}
	}
	if err := s.store.SetDelegateSettings(u.Maildir, ds); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(ds)
}

func validateMCPDelegateSettings(in mcpDelegateSettingsIn) (string, string, string) {
	scope := strings.TrimSpace(in.DeliverMeetingRequests)
	if scope != "" && !objectstore.ValidDeliverMeetingRequests(scope) {
		return "", "", "invalid deliver_meeting_requests mode"
	}
	grantee := strings.TrimSpace(in.Grantee)
	if scope == "" && grantee == "" {
		return "", "", "deliver_meeting_requests or grantee is required"
	}
	return scope, grantee, ""
}

func (s *Server) applyMCPDelegateFlags(maildir, grantee string, in mcpDelegateSettingsIn, ds *objectstore.DelegateSettings) string {
	allowed, err := s.isDelegateOrOwner(maildir, grantee)
	if err != nil {
		return err.Error()
	}
	if !allowed {
		return "grantee is not on the user's delegate or store-owner list"
	}
	if ds.Flags == nil {
		ds.Flags = map[string]objectstore.DelegateFlags{}
	}
	key := strings.ToLower(grantee)
	cur := ds.Flags[key]
	if in.ReceiveCopiesOfMeetingMessages != nil {
		cur.ReceiveCopiesOfMeetingMessages = *in.ReceiveCopiesOfMeetingMessages
	}
	if in.ViewPrivateItems != nil {
		cur.ViewPrivateItems = *in.ViewPrivateItems
	}
	if in.AutoMap != nil {
		v := *in.AutoMap
		cur.AutoMap = &v
	}
	ds.Flags[key] = cur
	return ""
}

func (s *Server) mcpSetUserPhoto(sess mcpSession, in mcpUserPhotoIn) (*mcp.CallToolResult, error) {
	u, err := s.requireUserAccess(sess, in.Email, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	raw, err := validateAdminPhotoBase64(in.ContentBase64)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.store.SetUserPhoto(u.Maildir, raw); err != nil {
		return errResult(err.Error()), nil
	}
	if len(raw) == 0 {
		return textResult("user photo cleared"), nil
	}
	return textResult("user photo updated"), nil
}
