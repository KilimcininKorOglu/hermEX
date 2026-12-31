package admin

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpBumpConfigEpochIn struct {
	Reason string `json:"reason,omitempty" jsonschema:"Optional operator reason recorded with the epoch increment"`
}

type mcpReloadConfigIn struct {
	NodeID *int   `json:"node_id,omitempty" jsonschema:"Optional target pod node ID; omit to reload all pods"`
	NoBump bool   `json:"no_bump,omitempty" jsonschema:"Set true to reload config.json without incrementing settings_epoch"`
	Reason string `json:"reason,omitempty" jsonschema:"Optional operator reason for audit and logs"`
}

func (s *Server) registerConfigReloadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_config_epoch",
		"Show the cluster settings_epoch, per-daemon applied epochs, restart-required drift, and read-replica status",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/config/epoch", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "bump_config_epoch",
		"Increment the cluster-wide settings_epoch so all daemons across all pods immediately refresh DB-backed settings",
		func(in mcpBumpConfigEpochIn) (string, string, any, error) {
			return http.MethodPost, "/admin/config/epoch/bump", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reload_config",
		"Trigger safe config.json hot-reload across local or remote pods and optionally bump settings_epoch",
		func(in mcpReloadConfigIn) (string, string, any, error) {
			return http.MethodPost, "/admin/config/reload", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_read_replica",
		"Show sanitized MariaDB read-replica connection health, query counts, and primary fallback counts",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/config/read-replica", nil, nil
		})
}
