package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpRunBenchIn struct {
	Profile       string   `json:"profile,omitempty" jsonschema:"Load profile: smoke, small, medium, large, or custom"`
	Protocols     []string `json:"protocols,omitempty" jsonschema:"Subset of smtp, imap, jmap, eas, ews, webmail"`
	Workers       int      `json:"workers,omitempty" jsonschema:"Workers per protocol (1-16 in MCP)"`
	DurationSec   int      `json:"duration_sec,omitempty" jsonschema:"Duration in seconds (1-60 in MCP)"`
	RPS           int      `json:"rps,omitempty" jsonschema:"Optional global RPS cap"`
	HTTPURL       string   `json:"http_url,omitempty" jsonschema:"Base HTTP/HTTPS URL for jmap, eas, ews, webmail"`
	SMTPAddr      string   `json:"smtp_addr,omitempty" jsonschema:"host:port (or smtp://, smtps://) for SMTP"`
	IMAPAddr      string   `json:"imap_addr,omitempty" jsonschema:"host:port (or imap://, imaps://) for IMAP"`
	User          string   `json:"user,omitempty" jsonschema:"Test account username/email (password is never stored)"`
	Password      string   `json:"password,omitempty" jsonschema:"Test account password (used in memory only, never persisted)"`
	From          string   `json:"from,omitempty" jsonschema:"Sender address when allow_write is true"`
	To            string   `json:"to,omitempty" jsonschema:"Recipient address when allow_write is true"`
	Insecure      bool     `json:"insecure,omitempty" jsonschema:"Skip TLS verification for self-signed test targets"`
	ConfirmTarget bool     `json:"confirm_target,omitempty" jsonschema:"Required for non-loopback targets"`
	AllowWrite    bool     `json:"allow_write,omitempty" jsonschema:"Enable mutating SMTP DATA probes"`
	AllowLocalIO  bool     `json:"allow_local_io,omitempty" jsonschema:"Enable isolated temp SQLite contention probe"`
}

type mcpBenchListIn struct {
	Limit int `json:"limit,omitempty" jsonschema:"Maximum runs to return (1-200)"`
}

type mcpBenchIDIn struct {
	ID int64 `json:"id" jsonschema:"Numeric bench_runs ID"`
}

func (s *Server) registerBenchMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_bench_runs",
		"List recent persisted hermex-bench capacity benchmark runs",
		func(in mcpBenchListIn) (string, string, any, error) {
			path := "/admin/bench/runs"
			if in.Limit > 0 {
				path = fmt.Sprintf("/admin/bench/runs?limit=%d", in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_bench_run",
		"Show one persisted hermex-bench run report by ID",
		func(in mcpBenchIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/bench/runs/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_bench",
		"Execute a bounded hermex-bench load test (max 16 workers, 60s) and store the sanitized report",
		func(in mcpRunBenchIn) (string, string, any, error) {
			return http.MethodPost, "/admin/bench/run", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_bench_run",
		"Delete one persisted hermex-bench run by ID",
		func(in mcpBenchIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/bench/runs/%d", in.ID), nil, nil
		})
}
