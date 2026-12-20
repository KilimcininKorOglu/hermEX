package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDeclExportIn struct {
	Format   string `json:"format,omitempty" jsonschema:"yaml or json (default yaml)"`
	Sections string `json:"sections,omitempty" jsonschema:"optional comma-separated sections"`
}

type mcpDeclContentIn struct {
	Content string `json:"content" jsonschema:"YAML or JSON declarative configuration manifest"`
	Format  string `json:"format,omitempty" jsonschema:"optional format hint: yaml or json"`
}

type mcpDeclDiffIn struct {
	Content string `json:"content" jsonschema:"YAML or JSON declarative configuration manifest"`
	Format  string `json:"format,omitempty" jsonschema:"optional format hint: yaml or json"`
	Prune   bool   `json:"prune,omitempty" jsonschema:"include delete actions for non-domain resources absent from manifest"`
}

type mcpDeclApplyIn struct {
	Content string `json:"content" jsonschema:"YAML or JSON declarative configuration manifest"`
	Format  string `json:"format,omitempty" jsonschema:"optional format hint: yaml or json"`
	Prune   bool   `json:"prune,omitempty" jsonschema:"delete non-domain resources absent from manifest"`
	DryRun  bool   `json:"dry_run,omitempty" jsonschema:"preview mutations without writing to directory"`
}

type mcpDeclBaselineIn struct {
	Content      string `json:"content" jsonschema:"YAML or JSON baseline manifest"`
	Format       string `json:"format,omitempty" jsonschema:"optional format hint: yaml or json"`
	PruneDefault bool   `json:"prune_default,omitempty"`
}

type mcpDeclRunsIn struct {
	Limit int `json:"limit,omitempty" jsonschema:"max runs to return (1-200)"`
}

type mcpDeclRunIDIn struct {
	ID int64 `json:"id" jsonschema:"declarative config run ID"`
}

func (s *Server) registerDeclarativeConfigTools(srv *mcp.Server, sess mcpSession) {
	s.registerDeclReadTools(srv, sess)
	s.registerDeclWriteTools(srv, sess)
}

func (s *Server) registerDeclReadTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"export_declarative_config", "Export live domains, rules, MRM, RBAC, webhooks, egress pools, and antispam settings as deterministic YAML or JSON.",
		func(in mcpDeclExportIn) (string, string, any, error) {
			path := "/admin/declarative-config/export"
			sep := "?"
			if in.Format != "" {
				path += sep + "format=" + in.Format
				sep = "&"
			}
			if in.Sections != "" {
				path += sep + "sections=" + in.Sections
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"show_declarative_baseline", "Show the stored declarative GitOps baseline manifest and drift metadata.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/declarative-config/baseline", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"list_declarative_config_runs", "List recent declarative config plan, apply, and drift check runs.",
		func(in mcpDeclRunsIn) (string, string, any, error) {
			path := "/admin/declarative-config/runs"
			if in.Limit > 0 {
				path = fmt.Sprintf("%s?limit=%d", path, in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"show_declarative_config_run", "Show full diff details for one declarative config run.",
		func(in mcpDeclRunIDIn) (string, string, any, error) {
			if err := requirePositiveID("declarative config run", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, fmt.Sprintf("/admin/declarative-config/runs/%d", in.ID), nil, nil
		})
}

func (s *Server) registerDeclWriteTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, false,
		"validate_declarative_config", "Validate a YAML or JSON declarative config manifest strictly.",
		func(in mcpDeclContentIn) (string, string, any, error) {
			return http.MethodPost, "/admin/declarative-config/validate", declManifestReq{Content: in.Content, Format: in.Format}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, false,
		"diff_declarative_config", "Compute drift diff between live state and a declarative config manifest.",
		func(in mcpDeclDiffIn) (string, string, any, error) {
			return http.MethodPost, "/admin/declarative-config/diff", declManifestReq{Content: in.Content, Format: in.Format, Prune: in.Prune}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"apply_declarative_config", "Idempotently apply a YAML or JSON declarative config manifest.",
		func(in mcpDeclApplyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/declarative-config/apply", declManifestReq(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"set_declarative_baseline", "Save a declarative config manifest as the stored drift baseline.",
		func(in mcpDeclBaselineIn) (string, string, any, error) {
			return http.MethodPut, "/admin/declarative-config/baseline", declBaselineReq(in), nil
		})
}
