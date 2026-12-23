package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpVERPSettingsIn struct {
	Enabled             *bool   `json:"enabled,omitempty"`
	HardBounceThreshold *int    `json:"hard_bounce_threshold,omitempty"`
	WindowDays          *int    `json:"window_days,omitempty"`
	TokenTTLDays        *int    `json:"token_ttl_days,omitempty"`
	DefaultAction       *string `json:"default_action,omitempty"`
	NotifyListOwner     *bool   `json:"notify_list_owner,omitempty"`
	SuppressMailMerge   *bool   `json:"suppress_mail_merge,omitempty"`
	EventRetentionDays  *int    `json:"event_retention_days,omitempty"`
}

type mcpListVERPEventsIn struct {
	SourceType string `json:"source_type,omitempty"`
	SourceAddr string `json:"source_addr,omitempty"`
	Recipient  string `json:"recipient,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type mcpListVERPMembersIn struct {
	SourceType string `json:"source_type,omitempty"`
	SourceAddr string `json:"source_addr,omitempty"`
	MutedOnly  bool   `json:"muted_only,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type mcpMuteVERPMemberIn struct {
	SourceType string `json:"source_type"`
	SourceAddr string `json:"source_addr"`
	Recipient  string `json:"recipient"`
	Muted      *bool  `json:"muted,omitempty"`
}

type mcpResetVERPMemberIn struct {
	SourceType string `json:"source_type"`
	SourceAddr string `json:"source_addr"`
	Recipient  string `json:"recipient"`
}

func (s *Server) registerVERPMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_verp_settings",
		"Show global VERP bounce hygiene settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/verp-bounce/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_verp_settings",
		"Update global VERP bounce hygiene settings",
		func(in mcpVERPSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/verp-bounce/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_verp_events",
		"List recorded VERP bounce events",
		func(in mcpListVERPEventsIn) (string, string, any, error) {
			q := url.Values{}
			setQueryIf(q, "source_type", in.SourceType)
			setQueryIf(q, "source_addr", in.SourceAddr)
			setQueryIf(q, "recipient", in.Recipient)
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			return http.MethodGet, appendQuery("/admin/verp-bounce/events", q), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_verp_members",
		"List tracked VERP member bounce states",
		func(in mcpListVERPMembersIn) (string, string, any, error) {
			q := url.Values{}
			setQueryIf(q, "source_type", in.SourceType)
			setQueryIf(q, "source_addr", in.SourceAddr)
			if in.MutedOnly {
				q.Set("muted_only", "true")
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			return http.MethodGet, appendQuery("/admin/verp-bounce/members", q), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "mute_verp_member",
		"Mute or unmute a recipient for a distribution list or mail-merge source",
		func(in mcpMuteVERPMemberIn) (string, string, any, error) {
			return http.MethodPost, "/admin/verp-bounce/members/mute", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reset_verp_member",
		"Reset rolling hard-bounce state for a VERP member while preserving event history",
		func(in mcpResetVERPMemberIn) (string, string, any, error) {
			return http.MethodPost, "/admin/verp-bounce/members/reset", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "prune_verp",
		"Prune expired VERP tokens and old bounce events",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/verp-bounce/prune", nil, nil
		})
}

func setQueryIf(q url.Values, key, val string) {
	if val != "" {
		q.Set(key, val)
	}
}

func appendQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}
