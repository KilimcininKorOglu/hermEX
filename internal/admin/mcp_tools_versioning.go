package admin

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpItemVersionSettingsIn struct {
	Enabled             *bool `json:"enabled,omitempty"`
	IncludePersonal     *bool `json:"include_personal,omitempty"`
	RequireLock         *bool `json:"require_lock,omitempty"`
	MaxRevisionsPerItem *int  `json:"max_revisions_per_item,omitempty"`
	RetentionDays       *int  `json:"retention_days,omitempty"`
}

type mcpPruneItemRevisionsIn struct {
	MaxRevisionsPerItem int `json:"max_revisions_per_item,omitempty"`
	RetentionDays       int `json:"retention_days,omitempty"`
}

type mcpListItemRevisionsIn struct {
	Mailbox   string `json:"mailbox,omitempty"`
	Domain    string `json:"domain,omitempty"`
	MessageID int64  `json:"message_id"`
	Limit     int    `json:"limit,omitempty"`
}

func (s *Server) registerItemVersioningTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_item_version_settings", "Show global optimistic locking and item revision history settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/item-version-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_item_version_settings", "Configure optimistic locking, personal mailbox coverage, revision limit, and retention days for shared items",
		func(in mcpItemVersionSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/item-version-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_item_revisions", "List recorded edit revisions for a mailbox or domain public-folder item",
		func(in mcpListItemRevisionsIn) (string, string, any, error) {
			q := url.Values{}
			if in.Mailbox != "" {
				q.Set("mailbox", in.Mailbox)
			}
			if in.Domain != "" {
				q.Set("domain", in.Domain)
			}
			q.Set("message_id", fmt.Sprintf("%d", in.MessageID))
			if in.Limit > 0 {
				q.Set("limit", fmt.Sprintf("%d", in.Limit))
			}
			return http.MethodGet, "/admin/item-versions/revisions?" + q.Encode(), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "prune_item_revisions", "Prune expired and excess item revision history rows while keeping the latest revision of each item",
		func(in mcpPruneItemRevisionsIn) (string, string, any, error) {
			return http.MethodPost, "/admin/item-versions/prune", in, nil
		})
}
