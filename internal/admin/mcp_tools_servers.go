package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpServerIDIn struct {
	ID int `json:"id" jsonschema:"backend server node ID (0-255)"`
}

type mcpCreateServerIn struct {
	ID                int    `json:"id" jsonschema:"backend server node ID (0-255)"`
	Name              string `json:"name" jsonschema:"unique server node label"`
	Hostname          string `json:"hostname,omitempty"`
	InternalHTTPURL   string `json:"internal_http_url,omitempty"`
	InternalIMAPAddr  string `json:"internal_imap_addr,omitempty"`
	InternalPOP3Addr  string `json:"internal_pop3_addr,omitempty"`
	InternalSieveAddr string `json:"internal_sieve_addr,omitempty"`
	InternalSMTPAddr  string `json:"internal_smtp_addr,omitempty"`
	InternalLMTPAddr  string `json:"internal_lmtp_addr,omitempty"`
	Enabled           *bool  `json:"enabled,omitempty"`
	IsDefault         *bool  `json:"is_default,omitempty"`
	Weight            *int   `json:"weight,omitempty"`
	Notes             string `json:"notes,omitempty"`
}

type mcpUpdateServerIn struct {
	ID                int     `json:"id" jsonschema:"backend server node ID (0-255)"`
	Name              *string `json:"name,omitempty"`
	Hostname          *string `json:"hostname,omitempty"`
	InternalHTTPURL   *string `json:"internal_http_url,omitempty"`
	InternalIMAPAddr  *string `json:"internal_imap_addr,omitempty"`
	InternalPOP3Addr  *string `json:"internal_pop3_addr,omitempty"`
	InternalSieveAddr *string `json:"internal_sieve_addr,omitempty"`
	InternalSMTPAddr  *string `json:"internal_smtp_addr,omitempty"`
	InternalLMTPAddr  *string `json:"internal_lmtp_addr,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
	IsDefault         *bool   `json:"is_default,omitempty"`
	Weight            *int    `json:"weight,omitempty"`
	Notes             *string `json:"notes,omitempty"`
}

func (s *Server) registerServerTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_servers", "List registered cluster backend servers",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/servers", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_server", "Show one registered backend server node by ID",
		func(in mcpServerIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/servers/" + strconv.Itoa(in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_server", "Register a new backend mailbox server node",
		func(in mcpCreateServerIn) (string, string, any, error) {
			return http.MethodPost, "/admin/servers", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_server", "Update an existing backend server node",
		func(in mcpUpdateServerIn) (string, string, any, error) {
			return http.MethodPut, "/admin/servers/" + strconv.Itoa(in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_server", "Delete a registered backend server node (refuses node 0 or referenced nodes)",
		func(in mcpServerIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/servers/" + strconv.Itoa(in.ID), nil, nil
		})
}
