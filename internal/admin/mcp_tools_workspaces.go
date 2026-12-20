package admin

import (
	"net/http"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpListWorkspacesIn struct {
	Status   string `json:"status,omitempty" jsonschema:"filter by status: active or archived"`
	Category string `json:"category,omitempty" jsonschema:"filter by category: project, client, or team"`
	Query    string `json:"query,omitempty" jsonschema:"search name, address, or client"`
}

type mcpWorkspaceIDIn struct {
	ID string `json:"id" jsonschema:"workspace ID or email address"`
}

type mcpCreateWorkspaceIn struct {
	Name          string                          `json:"name"`
	Slug          string                          `json:"slug"`
	Domain        string                          `json:"domain"`
	Category      string                          `json:"category,omitempty" jsonschema:"project, client, or team"`
	ClientName    string                          `json:"client_name,omitempty"`
	Description   string                          `json:"description,omitempty"`
	CopyToMembers bool                            `json:"copy_to_members,omitempty"`
	MemberSendAs  *bool                           `json:"member_send_as,omitempty"`
	AutoSentCopy  *bool                           `json:"auto_sent_copy,omitempty"`
	Members       []directory.TeamWorkspaceMember `json:"members,omitempty"`
}

type mcpUpdateWorkspaceIn struct {
	ID            string  `json:"id"`
	Name          *string `json:"name,omitempty"`
	Category      *string `json:"category,omitempty"`
	ClientName    *string `json:"client_name,omitempty"`
	Description   *string `json:"description,omitempty"`
	CopyToMembers *bool   `json:"copy_to_members,omitempty"`
	MemberSendAs  *bool   `json:"member_send_as,omitempty"`
	AutoSentCopy  *bool   `json:"auto_sent_copy,omitempty"`
}

type mcpSetWorkspaceMembersIn struct {
	ID      string                          `json:"id"`
	Members []directory.TeamWorkspaceMember `json:"members"`
}

type mcpDeleteWorkspaceIn struct {
	ID            string `json:"id"`
	DeleteMailbox bool   `json:"delete_mailbox,omitempty"`
}

func (s *Server) registerWorkspaceMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerWorkspaceReadMCPTools(srv, sess)
	s.registerWorkspaceWriteMCPTools(srv, sess)
}

func (s *Server) registerWorkspaceReadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_workspaces",
		"List team workspace bundles (shared mailbox, calendar, contacts, and tasks)",
		func(in mcpListWorkspacesIn) (string, string, any, error) {
			q := makeQuery(map[string]string{"status": in.Status, "category": in.Category, "query": in.Query})
			return http.MethodGet, "/admin/workspaces" + q, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_workspace",
		"Show one team workspace bundle by ID or email address",
		func(in mcpWorkspaceIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/workspaces/" + url.PathEscape(in.ID), nil, nil
		})
}

func (s *Server) registerWorkspaceWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_workspace",
		"Create a team workspace bundle and synchronize mailbox folder ACLs and grants",
		func(in mcpCreateWorkspaceIn) (string, string, any, error) {
			return http.MethodPost, "/admin/workspaces", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_workspace",
		"Update metadata and mail policy settings of a team workspace bundle",
		func(in mcpUpdateWorkspaceIn) (string, string, any, error) {
			return http.MethodPut, "/admin/workspaces/" + url.PathEscape(in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_workspace_members",
		"Replace team workspace members and roles (owner, member, viewer) and resync ACLs",
		func(in mcpSetWorkspaceMembersIn) (string, string, any, error) {
			body := map[string]any{"members": in.Members}
			return http.MethodPut, "/admin/workspaces/" + url.PathEscape(in.ID) + "/members", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "archive_workspace",
		"Archive a team workspace bundle into read-only mode",
		func(in mcpWorkspaceIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/workspaces/" + url.PathEscape(in.ID) + "/archive", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "unarchive_workspace",
		"Restore an archived team workspace bundle to active read-write mode",
		func(in mcpWorkspaceIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/workspaces/" + url.PathEscape(in.ID) + "/unarchive", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "resync_workspace",
		"Re-apply team workspace role grants and folder ACLs onto the shared mailbox store",
		func(in mcpWorkspaceIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/workspaces/" + url.PathEscape(in.ID) + "/resync", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_workspace",
		"Delete a team workspace bundle (preserves mailbox unless delete_mailbox=true)",
		func(in mcpDeleteWorkspaceIn) (string, string, any, error) {
			path := "/admin/workspaces/" + url.PathEscape(in.ID)
			if in.DeleteMailbox {
				path += "?delete_mailbox=true"
			}
			return http.MethodDelete, path, nil, nil
		})
}
