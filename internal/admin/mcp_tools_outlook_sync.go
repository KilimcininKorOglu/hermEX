package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

type mcpSearchFolderCreateIn struct {
	Email string                        `json:"email" jsonschema:"User email address"`
	Input objectstore.SearchFolderInput `json:"input" jsonschema:"Search folder definition"`
}

type mcpSearchFolderUpdateIn struct {
	Email string                        `json:"email" jsonschema:"User email address"`
	ID    int64                         `json:"id" jsonschema:"Search folder ID"`
	Input objectstore.SearchFolderInput `json:"input" jsonschema:"Updated search folder definition"`
}

type mcpUserItemIDIn struct {
	Email string `json:"email" jsonschema:"User email address"`
	ID    int64  `json:"id" jsonschema:"Item ID"`
}

type mcpQuickStepBody struct {
	Name     string                  `json:"name" jsonschema:"Quick Step display name"`
	Tooltip  string                  `json:"tooltip,omitempty" jsonschema:"Optional tooltip"`
	Icon     string                  `json:"icon,omitempty" jsonschema:"Optional icon identifier"`
	Ordinal  int                     `json:"ordinal,omitempty" jsonschema:"Sort order"`
	Shortcut int                     `json:"shortcut,omitempty" jsonschema:"Keyboard shortcut (0-11)"`
	Version  string                  `json:"version,omitempty" jsonschema:"Optional schema version"`
	Actions  []oxcfg.QuickStepAction `json:"actions" jsonschema:"Ordered list of Quick Step actions"`
}

type mcpQuickStepCreateIn struct {
	Email     string           `json:"email" jsonschema:"User email address"`
	QuickStep mcpQuickStepBody `json:"quick_step" jsonschema:"Quick Step definition"`
}

type mcpQuickStepUpdateIn struct {
	Email     string           `json:"email" jsonschema:"User email address"`
	ID        int64            `json:"id" jsonschema:"Quick Step ID"`
	QuickStep mcpQuickStepBody `json:"quick_step" jsonschema:"Updated Quick Step definition"`
}

type mcpSetUserCategoriesIn struct {
	Email      string              `json:"email" jsonschema:"User email address"`
	Categories []adminCategoryJSON `json:"categories" jsonschema:"Master category list"`
}

func (s *Server) registerOutlookSyncMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerSearchFolderMCPTools(srv, sess)
	s.registerQuickStepMCPTools(srv, sess)
	s.registerCategoryMCPTools(srv, sess)
}

func (s *Server) registerSearchFolderMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierUserSupportRead, false, "list_user_search_folders", "List persistent search folders for a user mailbox",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/search-folders", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_user_search_folder", "Create a search folder in a user mailbox",
		func(in mcpSearchFolderCreateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/search-folders", in.Input, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_user_search_folder", "Update a search folder in a user mailbox",
		func(in mcpSearchFolderUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/search-folders/%d", pathEscape(in.Email), in.ID), in.Input, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_user_search_folder", "Delete a search folder from a user mailbox",
		func(in mcpUserItemIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/search-folders/%d", pathEscape(in.Email), in.ID), nil, nil
		})
}

func (s *Server) registerQuickStepMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierUserSupportRead, false, "list_user_quick_steps", "List MAPI QuickSteps for a user mailbox",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/quick-steps", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_user_quick_step", "Create a MAPI QuickStep in a user mailbox",
		func(in mcpQuickStepCreateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/quick-steps", in.QuickStep, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_user_quick_step", "Update a MAPI QuickStep in a user mailbox",
		func(in mcpQuickStepUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/quick-steps/%d", pathEscape(in.Email), in.ID), in.QuickStep, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_user_quick_step", "Delete a MAPI QuickStep from a user mailbox",
		func(in mcpUserItemIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/quick-steps/%d", pathEscape(in.Email), in.ID), nil, nil
		})
}

func (s *Server) registerCategoryMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierUserSupportRead, false, "list_user_categories", "List master categories for a user mailbox",
		func(in mcpUserIn) (string, string, any, error) {
			return http.MethodGet, "/admin/users/" + pathEscape(in.Email) + "/categories", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_categories", "Replace the master category list for a user mailbox",
		func(in mcpSetUserCategoriesIn) (string, string, any, error) {
			return http.MethodPut, "/admin/users/" + pathEscape(in.Email) + "/categories", map[string]any{"categories": in.Categories}, nil
		})
}
