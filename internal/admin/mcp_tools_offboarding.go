package admin

import (
	"net/http"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpOffboardUserIn struct {
	Email             string `json:"email"`
	Manager           string `json:"manager,omitempty"`
	DryRun            bool   `json:"dry_run,omitempty"`
	EASAction         string `json:"eas_action,omitempty"`
	RevokeSessions    *bool  `json:"revoke_sessions,omitempty"`
	RevokeAdmin       *bool  `json:"revoke_admin,omitempty"`
	Clear2FAPush      *bool  `json:"clear_2fa_push,omitempty"`
	ResetPassword     *bool  `json:"reset_password,omitempty"`
	DisableProtocols  *bool  `json:"disable_protocols,omitempty"`
	ConvertShared     *bool  `json:"convert_shared,omitempty"`
	HideGAL           *bool  `json:"hide_gal,omitempty"`
	GrantStoreOwner   *bool  `json:"grant_store_owner,omitempty"`
	GrantDelegate     *bool  `json:"grant_delegate,omitempty"`
	GrantSendAs       *bool  `json:"grant_send_as,omitempty"`
	GrantSendOnBehalf *bool  `json:"grant_send_on_behalf,omitempty"`
	RemoveMLists      *bool  `json:"remove_mlists,omitempty"`
	RemoveWorkspaces  *bool  `json:"remove_workspaces,omitempty"`
	TransferOwnership *bool  `json:"transfer_ownership,omitempty"`
	OOFEnabled        bool   `json:"oof_enabled,omitempty"`
	OOFInternal       string `json:"oof_internal,omitempty"`
	OOFExternal       string `json:"oof_external,omitempty"`
	ForwardTo         string `json:"forward_to,omitempty"`
	ForwardType       string `json:"forward_type,omitempty"`
	LitigationHold    *bool  `json:"litigation_hold,omitempty"`
	HoldReason        string `json:"hold_reason,omitempty"`
	EnableArchive     bool   `json:"enable_archive,omitempty"`
	ArchiveQuotaMB    int64  `json:"archive_quota_mb,omitempty"`
}

func (s *Server) registerOffboardingMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "offboard_user",
		"Run the employee offboarding wizard (dry_run preview or idempotent execution) for a departing user",
		func(in mcpOffboardUserIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + url.PathEscape(in.Email) + "/offboard", in, nil
		})
}
