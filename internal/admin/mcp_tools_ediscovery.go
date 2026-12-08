package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpEDiscoveryCaseCreateIn struct {
	Name        string `json:"name"`
	CaseNumber  string `json:"case_number,omitempty"`
	Description string `json:"description,omitempty"`
}

type mcpEDiscoveryCaseUpdateIn struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	CaseNumber  string `json:"case_number,omitempty"`
	Description string `json:"description,omitempty"`
}

type mcpEDiscoveryCaseStatusIn struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

type mcpEDiscoveryCustodianAddIn struct {
	CaseID      int64  `json:"case_id"`
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id,omitempty"`
	TargetLabel string `json:"target_label,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

type mcpEDiscoveryCustodianRemoveIn struct {
	CaseID      int64 `json:"case_id"`
	CustodianID int64 `json:"custodian_id"`
}

type mcpEDiscoveryCaseScopeIn struct {
	CaseID int64 `json:"case_id,omitempty"`
}

type mcpHoldTargetIn struct {
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id,omitempty"`
	TargetLabel string `json:"target_label,omitempty"`
}

type mcpEDiscoveryHoldCreateIn struct {
	CaseID               int64             `json:"case_id"`
	Name                 string            `json:"name"`
	Query                string            `json:"query,omitempty"`
	ItemHoldPeriodDays   int               `json:"item_hold_period_days,omitempty"`
	Enabled              *bool             `json:"enabled,omitempty"`
	ExpiresAt            int64             `json:"expires_at,omitempty"`
	IncludePublicFolders bool              `json:"include_public_folders,omitempty"`
	Comment              string            `json:"comment,omitempty"`
	Targets              []mcpHoldTargetIn `json:"targets"`
}

type mcpEDiscoveryHoldUpdateIn struct {
	ID                   int64             `json:"id"`
	Name                 string            `json:"name"`
	Query                string            `json:"query,omitempty"`
	ItemHoldPeriodDays   int               `json:"item_hold_period_days,omitempty"`
	Enabled              bool              `json:"enabled"`
	ExpiresAt            int64             `json:"expires_at,omitempty"`
	IncludePublicFolders bool              `json:"include_public_folders,omitempty"`
	Comment              string            `json:"comment,omitempty"`
	Targets              []mcpHoldTargetIn `json:"targets,omitempty"`
}

type mcpEDiscoverySettingsIn struct {
	ExportTTLHours     int   `json:"export_ttl_hours"`
	MaxConcurrentJobs  int   `json:"max_concurrent_jobs"`
	MaxExportSizeMB    int64 `json:"max_export_size_mb"`
	DefaultPSTSplitMB  int   `json:"default_pst_split_mb"`
	MaxSearchMailboxes int   `json:"max_search_mailboxes"`
}

type mcpValidateKQLIn struct {
	Query string `json:"query"`
}

type mcpEDiscoverySearchCreateIn struct {
	CaseID               int64    `json:"case_id"`
	Name                 string   `json:"name"`
	Query                string   `json:"query,omitempty"`
	ScopeType            string   `json:"scope_type"`
	ScopeTargets         []string `json:"scope_targets,omitempty"`
	IncludePrimary       *bool    `json:"include_primary,omitempty"`
	IncludeArchive       bool     `json:"include_archive,omitempty"`
	IncludePublicFolders bool     `json:"include_public_folders,omitempty"`
	IncludeRecoverable   bool     `json:"include_recoverable,omitempty"`
	IncludeVersions      bool     `json:"include_versions,omitempty"`
	EstimateOnly         bool     `json:"estimate_only,omitempty"`
	Deduplicate          bool     `json:"deduplicate,omitempty"`
}

type mcpEDiscoveryExportCreateIn struct {
	CaseID           int64  `json:"case_id"`
	SearchID         int64  `json:"search_id"`
	Name             string `json:"name"`
	Format           string `json:"format" jsonschema:"zip_eml, pst_per_mailbox, or pst_merged"`
	Deduplicate      bool   `json:"deduplicate,omitempty"`
	IncludeUnindexed bool   `json:"include_unindexed,omitempty"`
	PSTSplitMB       int    `json:"pst_split_mb,omitempty"`
}

type mcpEDiscoveryPreviewIn struct {
	SearchID  int64  `json:"search_id"`
	Mailbox   string `json:"mailbox"`
	MessageID int64  `json:"message_id"`
}

func (s *Server) registerMultiMailboxEDiscoveryMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerEDiscoveryCaseMCPTools(srv, sess)
	s.registerEDiscoveryHoldMCPTools(srv, sess)
	s.registerEDiscoverySearchExportMCPTools(srv, sess)
}

func (s *Server) registerEDiscoveryCaseMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_ediscovery_cases",
		"List all eDiscovery legal cases",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ediscovery/cases", nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "show_ediscovery_case",
		"Show one eDiscovery case by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/cases/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "create_ediscovery_case",
		"Create a new eDiscovery legal case",
		func(in mcpEDiscoveryCaseCreateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ediscovery/cases", in, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "update_ediscovery_case",
		"Update an eDiscovery case name, number, or description",
		func(in mcpEDiscoveryCaseUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/ediscovery/cases/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "set_ediscovery_case_status",
		"Set an eDiscovery case status to active or closed",
		func(in mcpEDiscoveryCaseStatusIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/cases/%d/status", in.ID), map[string]string{"status": in.Status}, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "delete_ediscovery_case",
		"Delete an eDiscovery case and all case-owned holds, searches, and exports",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/ediscovery/cases/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_ediscovery_custodians",
		"List custodians attached to an eDiscovery case",
		func(in mcpEDiscoveryCaseScopeIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/cases/%d/custodians", in.CaseID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "add_ediscovery_custodian",
		"Attach a user, domain, organization, public folder, or all-mailboxes custodian to a case",
		func(in mcpEDiscoveryCustodianAddIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/cases/%d/custodians", in.CaseID), in, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "remove_ediscovery_custodian",
		"Remove one custodian from an eDiscovery case",
		func(in mcpEDiscoveryCustodianRemoveIn) (string, string, any, error) {
			if in.CaseID <= 0 || in.CustodianID <= 0 {
				return "", "", nil, fmt.Errorf("case_id and custodian_id are required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/ediscovery/cases/%d/custodians/%d", in.CaseID, in.CustodianID), nil, nil
		})
}

func (s *Server) registerEDiscoveryHoldMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_ediscovery_holds",
		"List query-based In-Place Holds, optionally filtered by case_id",
		func(in mcpEDiscoveryCaseScopeIn) (string, string, any, error) {
			if in.CaseID > 0 {
				return http.MethodGet, fmt.Sprintf("/admin/ediscovery/cases/%d/holds", in.CaseID), nil, nil
			}
			return http.MethodGet, "/admin/ediscovery/holds", nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "create_ediscovery_hold",
		"Create a query-based In-Place Hold inside an eDiscovery case",
		func(in mcpEDiscoveryHoldCreateIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/cases/%d/holds", in.CaseID), directory.EDiscoveryHold{
				Name:                 in.Name,
				Query:                in.Query,
				ItemHoldPeriodDays:   in.ItemHoldPeriodDays,
				Enabled:              enabled,
				ExpiresAt:            in.ExpiresAt,
				IncludePublicFolders: in.IncludePublicFolders,
				Comment:              in.Comment,
				Targets:              toHoldTargets(in.Targets),
			}, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "update_ediscovery_hold",
		"Update an existing query-based In-Place Hold by ID",
		func(in mcpEDiscoveryHoldUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/ediscovery/holds/%d", in.ID), directory.EDiscoveryHold{
				Name:                 in.Name,
				Query:                in.Query,
				ItemHoldPeriodDays:   in.ItemHoldPeriodDays,
				Enabled:              in.Enabled,
				ExpiresAt:            in.ExpiresAt,
				IncludePublicFolders: in.IncludePublicFolders,
				Comment:              in.Comment,
				Targets:              toHoldTargets(in.Targets),
			}, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "delete_ediscovery_hold",
		"Delete a query-based In-Place Hold by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/ediscovery/holds/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "validate_kql",
		"Validate an MS-KQL query expression and extract its search keywords",
		func(in mcpValidateKQLIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ediscovery/validate-kql", in, nil
		})
}

func (s *Server) registerEDiscoverySearchExportMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerEDiscoverySearchMCPTools(srv, sess)
	s.registerEDiscoveryExportAndSettingsMCPTools(srv, sess)
}

func (s *Server) registerEDiscoverySearchMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_ediscovery_searches",
		"List multi-mailbox KQL compliance searches for a case",
		func(in mcpEDiscoveryCaseScopeIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/cases/%d/searches", in.CaseID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "create_ediscovery_search",
		"Queue a multi-mailbox KQL compliance search across primary, archive, public folders, and Recoverable Items",
		func(in mcpEDiscoverySearchCreateIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			incPrimary := true
			if in.IncludePrimary != nil {
				incPrimary = *in.IncludePrimary
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/cases/%d/searches", in.CaseID), directory.EDiscoverySearch{
				Name:                 in.Name,
				Query:                in.Query,
				ScopeType:            in.ScopeType,
				ScopeTargets:         in.ScopeTargets,
				IncludePrimary:       incPrimary,
				IncludeArchive:       in.IncludeArchive,
				IncludePublicFolders: in.IncludePublicFolders,
				IncludeRecoverable:   in.IncludeRecoverable,
				IncludeVersions:      in.IncludeVersions,
				EstimateOnly:         in.EstimateOnly,
				Deduplicate:          in.Deduplicate,
			}, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "show_ediscovery_search",
		"Show compliance search status, statistics, and matched preview items",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/searches/%d", in.ID), nil, nil
		})
	s.registerEDiscoverySearchActionMCPTools(srv, sess)
}

func (s *Server) registerEDiscoverySearchActionMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDiscovery, true, "run_ediscovery_search",
		"Requeue a completed, failed, or cancelled eDiscovery search",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/searches/%d/run", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "cancel_ediscovery_search",
		"Cancel a pending or running eDiscovery search",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/searches/%d/cancel", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "delete_ediscovery_search",
		"Delete an eDiscovery search record by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/ediscovery/searches/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "preview_ediscovery_item",
		"Fetch raw RFC 5322 preview bytes for one matched item from an eDiscovery search",
		func(in mcpEDiscoveryPreviewIn) (string, string, any, error) {
			mb := strings.TrimSpace(in.Mailbox)
			if in.SearchID <= 0 || mb == "" || in.MessageID <= 0 {
				return "", "", nil, fmt.Errorf("search_id, mailbox, and message_id are required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/searches/%d/preview/%s/%d", in.SearchID, url.PathEscape(mb), in.MessageID), nil, nil
		})
}

func (s *Server) registerEDiscoveryExportAndSettingsMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_ediscovery_exports",
		"List async legal export jobs for an eDiscovery case",
		func(in mcpEDiscoveryCaseScopeIn) (string, string, any, error) {
			if in.CaseID <= 0 {
				return "", "", nil, fmt.Errorf("case_id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/cases/%d/exports", in.CaseID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "create_ediscovery_export",
		"Queue an async PST/ZIP legal export package with SHA-256 chain-of-custody manifest",
		func(in mcpEDiscoveryExportCreateIn) (string, string, any, error) {
			if in.CaseID <= 0 || in.SearchID <= 0 {
				return "", "", nil, fmt.Errorf("case_id and search_id are required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/ediscovery/cases/%d/exports", in.CaseID), directory.EDiscoveryExport{
				SearchID:         in.SearchID,
				Name:             in.Name,
				Format:           in.Format,
				Deduplicate:      in.Deduplicate,
				IncludeUnindexed: in.IncludeUnindexed,
				PSTSplitMB:       in.PSTSplitMB,
			}, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "show_ediscovery_export",
		"Show async export job progress, ZIP SHA-256, and artifact metadata",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/exports/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "show_ediscovery_export_manifest",
		"Fetch chain-of-custody manifest JSON for a completed legal export",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/ediscovery/exports/%d/manifest", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "delete_ediscovery_export",
		"Delete a legal export record by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/ediscovery/exports/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "show_ediscovery_settings",
		"Show global eDiscovery export TTL, concurrency, PST split, and search mailbox limits",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ediscovery/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, true, "set_ediscovery_settings",
		"Update global eDiscovery limits (export TTL, concurrency, PST split MiB, max mailboxes)",
		func(in mcpEDiscoverySettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/ediscovery/settings", directory.EDiscoverySettings{
				ExportTTLHours:     in.ExportTTLHours,
				MaxConcurrentJobs:  in.MaxConcurrentJobs,
				MaxExportSizeMB:    in.MaxExportSizeMB,
				DefaultPSTSplitMB:  in.DefaultPSTSplitMB,
				MaxSearchMailboxes: in.MaxSearchMailboxes,
			}, nil
		})
}

func toHoldTargets(in []mcpHoldTargetIn) []directory.EDiscoveryHoldTarget {
	if in == nil {
		return nil
	}
	out := make([]directory.EDiscoveryHoldTarget, 0, len(in))
	for _, t := range in {
		out = append(out, directory.EDiscoveryHoldTarget{
			TargetType:  t.TargetType,
			TargetID:    t.TargetID,
			TargetLabel: t.TargetLabel,
		})
	}
	return out
}
