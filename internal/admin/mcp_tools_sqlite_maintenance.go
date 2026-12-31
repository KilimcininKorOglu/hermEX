package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSQLiteMaintSettingsIn struct {
	Enabled           bool   `json:"enabled" jsonschema:"Enable scheduled SQLite integrity and WAL maintenance"`
	IntervalMinutes   int    `json:"interval_minutes,omitempty" jsonschema:"Check interval in minutes (15..10080)"`
	WALCheckpointMode string `json:"wal_checkpoint_mode,omitempty" jsonschema:"off, passive, or truncate"`
	AutoRepair        bool   `json:"auto_repair,omitempty" jsonschema:"Automatically reconcile orphan or missing index rows"`
	AutoRebuildFTS    bool   `json:"auto_rebuild_fts,omitempty" jsonschema:"Automatically rebuild corrupt FTS5 indexes"`
	FTSOptimize       bool   `json:"fts_optimize,omitempty" jsonschema:"Run FTS5 optimize after healthy checks"`
	CheckContentFiles bool   `json:"check_content_files,omitempty" jsonschema:"Verify referenced cid content files exist"`
	RetentionDays     int    `json:"retention_days,omitempty" jsonschema:"Run history retention in days (1..365)"`
}

type mcpSQLiteMaintRunIn struct {
	TargetEmail       string `json:"target_email,omitempty" jsonschema:"Optional mailbox address; omit to check all cluster pods"`
	WALCheckpointMode string `json:"wal_checkpoint_mode,omitempty" jsonschema:"Optional override: off, passive, or truncate"`
	AutoRepair        *bool  `json:"auto_repair,omitempty" jsonschema:"Optional override to reconcile orphan/missing index rows"`
	AutoRebuildFTS    *bool  `json:"auto_rebuild_fts,omitempty" jsonschema:"Optional override to rebuild corrupt FTS5 indexes"`
	FTSOptimize       *bool  `json:"fts_optimize,omitempty" jsonschema:"Optional override to optimize FTS5"`
	CheckContentFiles *bool  `json:"check_content_files,omitempty" jsonschema:"Optional override to check cid files"`
}

type mcpSQLiteMaintListRunsIn struct {
	NodeID *int   `json:"node_id,omitempty" jsonschema:"Filter by pod node ID"`
	Status string `json:"status,omitempty" jsonschema:"Filter by status: ok, findings, or error"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum rows to return (1..500)"`
}

type mcpSQLiteMaintRunIDIn struct {
	ID int64 `json:"id" jsonschema:"SQLite maintenance run ID"`
}

func (s *Server) registerSQLiteMaintenanceMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_sqlite_maintenance_settings",
		"Show scheduled objectstore SQLite integrity_check and WAL maintenance settings",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sqlite-maintenance/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_sqlite_maintenance_settings",
		"Update scheduled objectstore SQLite integrity_check and WAL maintenance settings",
		func(in mcpSQLiteMaintSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sqlite-maintenance/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_sqlite_maintenance",
		"Run objectstore SQLite integrity_check, FTS5 verification, and WAL checkpoint across pods or one mailbox",
		func(in mcpSQLiteMaintRunIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sqlite-maintenance/run", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_sqlite_maintenance_runs",
		"List objectstore SQLite maintenance run reports",
		func(in mcpSQLiteMaintListRunsIn) (string, string, any, error) {
			q := url.Values{}
			if in.NodeID != nil {
				q.Set("node_id", strconv.Itoa(*in.NodeID))
			}
			if st := strings.TrimSpace(in.Status); st != "" {
				q.Set("status", st)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/sqlite-maintenance/runs"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_sqlite_maintenance_run",
		"Show one objectstore SQLite maintenance run report by ID",
		func(in mcpSQLiteMaintRunIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/sqlite-maintenance/runs/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_sqlite_maintenance_run",
		"Delete one objectstore SQLite maintenance run report by ID",
		func(in mcpSQLiteMaintRunIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/sqlite-maintenance/runs/%d", in.ID), nil, nil
		})
}
