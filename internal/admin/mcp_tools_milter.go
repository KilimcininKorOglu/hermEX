package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpMilterFilterIDIn struct {
	ID int64 `json:"id"`
}

type mcpMilterFilterBodyIn struct {
	Name            string   `json:"name"`
	Network         string   `json:"network"`
	Address         string   `json:"address"`
	Priority        int      `json:"priority,omitempty"`
	TimeoutMS       int      `json:"timeout_ms,omitempty"`
	FailMode        string   `json:"fail_mode,omitempty"`
	ApplyInbound    bool     `json:"apply_inbound,omitempty"`
	ApplySubmission bool     `json:"apply_submission,omitempty"`
	Enabled         bool     `json:"enabled,omitempty"`
	AllowedActions  []string `json:"allowed_actions,omitempty"`
	Notes           string   `json:"notes,omitempty"`
}

type mcpUpdateMilterFilterIn struct {
	ID int64 `json:"id"`
	mcpMilterFilterBodyIn
}

func (b mcpMilterFilterBodyIn) toDir() directory.MilterFilterInput {
	return directory.NormalizeMilterFilterInput(directory.MilterFilterInput{
		Name:            b.Name,
		Network:         b.Network,
		Address:         b.Address,
		Priority:        b.Priority,
		TimeoutMS:       b.TimeoutMS,
		FailMode:        b.FailMode,
		ApplyInbound:    b.ApplyInbound,
		ApplySubmission: b.ApplySubmission,
		Enabled:         b.Enabled,
		AllowedActions:  b.AllowedActions,
		Notes:           b.Notes,
	})
}

func (s *Server) registerMilterMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_milter_settings",
		"Show Sendmail/Postfix Milter v6 server policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/milter/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_milter_settings",
		"Update Sendmail/Postfix Milter v6 server policy settings",
		func(in directory.MilterServerSettings) (string, string, any, error) {
			return http.MethodPut, "/admin/milter/settings", directory.NormalizeMilterServerSettings(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_milter_filters",
		"List external Milter v6 client filters",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/milter/filters", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_milter_filter",
		"Create an external Milter v6 client filter",
		func(in mcpMilterFilterBodyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/milter/filters", in.toDir(), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_milter_filter",
		"Update an external Milter v6 client filter",
		func(in mcpUpdateMilterFilterIn) (string, string, any, error) {
			return http.MethodPut, "/admin/milter/filters/" + strconv.FormatInt(in.ID, 10), in.toDir(), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_milter_filter",
		"Delete an external Milter v6 client filter",
		func(in mcpMilterFilterIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/milter/filters/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
}
