package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpListSieveGlobalIn struct {
	DomainID *int64 `json:"domain_id,omitempty"`
}

type mcpSetSieveGlobalIn struct {
	DomainID int64  `json:"domain_id"`
	Name     string `json:"name"`
	Script   string `json:"script"`
}

type mcpDeleteSieveGlobalIn struct {
	DomainID int64  `json:"domain_id"`
	Name     string `json:"name"`
}

func (s *Server) registerSieveGlobalTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_sieve_global_scripts",
		"List system-wide or domain-scoped global Sieve scripts",
		func(in mcpListSieveGlobalIn) (string, string, any, error) {
			path := "/admin/sieve-global-scripts"
			if in.DomainID != nil {
				path += "?domain_id=" + url.QueryEscape(strconv.FormatInt(*in.DomainID, 10))
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_sieve_global_script",
		"Create or update a system-wide (domain_id=0) or per-domain global Sieve script",
		func(in mcpSetSieveGlobalIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sieve-global-scripts", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_sieve_global_script",
		"Delete a system-wide or per-domain global Sieve script",
		func(in mcpDeleteSieveGlobalIn) (string, string, any, error) {
			q := url.Values{"name": {strings.TrimSpace(in.Name)}}
			q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
			return http.MethodDelete, "/admin/sieve-global-scripts?" + q.Encode(), nil, nil
		})
	s.registerSieveConverterTools(srv, sess)
	s.registerSieveExtListTools(srv, sess)
}

type mcpConvertRulesToSieveIn struct {
	Email           string   `json:"email"`
	ScriptName      string   `json:"script_name,omitempty"`
	DryRun          bool     `json:"dry_run"`
	Activate        bool     `json:"activate,omitempty"`
	IncludeDisabled bool     `json:"include_disabled,omitempty"`
	Strict          bool     `json:"strict,omitempty"`
	OwnerAddrs      []string `json:"owner_addrs,omitempty"`
}

type mcpConvertSieveToRulesIn struct {
	Email                string `json:"email"`
	Script               string `json:"script,omitempty"`
	ScriptName           string `json:"script_name,omitempty"`
	Mode                 string `json:"mode,omitempty"`
	DryRun               bool   `json:"dry_run"`
	Strict               bool   `json:"strict,omitempty"`
	CreateMissingFolders bool   `json:"create_missing_folders,omitempty"`
	SyncWebmailFilters   *bool  `json:"sync_webmail_filters,omitempty"`
	RuleNamePrefix       string `json:"rule_name_prefix,omitempty"`
}

func (s *Server) registerSieveConverterTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "convert_rules_to_sieve",
		"Convert a mailbox's Exchange Inbox Rules to a Sieve script (preview or save/activate)",
		func(in mcpConvertRulesToSieveIn) (string, string, any, error) {
			body := map[string]any{
				"scriptName":      strings.TrimSpace(in.ScriptName),
				"dryRun":          in.DryRun,
				"activate":        in.Activate,
				"includeDisabled": in.IncludeDisabled,
				"strict":          in.Strict,
				"ownerAddrs":      in.OwnerAddrs,
			}
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/rules/to-sieve", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "convert_sieve_to_rules",
		"Convert a Sieve script (inline or stored) to Exchange Inbox Rules (preview or replace/append)",
		func(in mcpConvertSieveToRulesIn) (string, string, any, error) {
			body := map[string]any{
				"script":               in.Script,
				"scriptName":           strings.TrimSpace(in.ScriptName),
				"mode":                 strings.TrimSpace(in.Mode),
				"dryRun":               in.DryRun,
				"strict":               in.Strict,
				"createMissingFolders": in.CreateMissingFolders,
				"ruleNamePrefix":       strings.TrimSpace(in.RuleNamePrefix),
			}
			if in.SyncWebmailFilters != nil {
				body["syncWebmailFilters"] = *in.SyncWebmailFilters
			}
			return http.MethodPost, "/admin/users/" + pathEscape(in.Email) + "/sieve/to-rules", body, nil
		})
}
