package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpCreateMigrationEndpointIn struct {
	Name                string `json:"name"`
	Provider            string `json:"provider" jsonschema:"imap_xoauth2, m365_graph, exchange_ews, or google_workspace"`
	DomainID            int64  `json:"domain_id,omitempty" jsonschema:"0 for global scope or specific domain ID"`
	Host                string `json:"host,omitempty"`
	Port                int    `json:"port,omitempty"`
	TLSMode             string `json:"tls_mode,omitempty"`
	VerifyTLS           *bool  `json:"verify_tls,omitempty"`
	EndpointURL         string `json:"endpoint_url,omitempty"`
	TenantID            string `json:"tenant_id,omitempty"`
	ClientID            string `json:"client_id,omitempty"`
	ClientSecret        string `json:"client_secret,omitempty"`
	TokenURL            string `json:"token_url,omitempty"`
	Scopes              string `json:"scopes,omitempty"`
	AuthMode            string `json:"auth_mode,omitempty"`
	ServiceAccountJSON  string `json:"service_account_json,omitempty"`
	ServiceAccountEmail string `json:"service_account_email,omitempty"`
	Username            string `json:"username,omitempty"`
	Password            string `json:"password,omitempty"`
	OptionsJSON         string `json:"options_json,omitempty"`
	Enabled             *bool  `json:"enabled,omitempty"`
}

type mcpUpdateMigrationEndpointIn struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name,omitempty"`
	Provider            string `json:"provider,omitempty"`
	DomainID            int64  `json:"domain_id,omitempty"`
	Host                string `json:"host,omitempty"`
	Port                int    `json:"port,omitempty"`
	TLSMode             string `json:"tls_mode,omitempty"`
	VerifyTLS           *bool  `json:"verify_tls,omitempty"`
	EndpointURL         string `json:"endpoint_url,omitempty"`
	TenantID            string `json:"tenant_id,omitempty"`
	ClientID            string `json:"client_id,omitempty"`
	ClientSecret        string `json:"client_secret,omitempty"`
	TokenURL            string `json:"token_url,omitempty"`
	Scopes              string `json:"scopes,omitempty"`
	AuthMode            string `json:"auth_mode,omitempty"`
	ServiceAccountJSON  string `json:"service_account_json,omitempty"`
	ServiceAccountEmail string `json:"service_account_email,omitempty"`
	Username            string `json:"username,omitempty"`
	Password            string `json:"password,omitempty"`
	OptionsJSON         string `json:"options_json,omitempty"`
	Enabled             *bool  `json:"enabled,omitempty"`
}

type mcpBatchMappingIn struct {
	SourceUser  string `json:"source_user"`
	TargetEmail string `json:"target_email"`
}

type mcpCreateMigrationBatchIn struct {
	Name                string              `json:"name"`
	EndpointID          int64               `json:"endpoint_id"`
	DomainID            int64               `json:"domain_id,omitempty"`
	SyncIntervalMinutes int                 `json:"sync_interval_minutes,omitempty"`
	CutoverAt           int64               `json:"cutover_at,omitempty"`
	AutoCutover         bool                `json:"auto_cutover,omitempty"`
	SyncMail            *bool               `json:"sync_mail,omitempty"`
	SyncCalendar        *bool               `json:"sync_calendar,omitempty"`
	SyncContacts        *bool               `json:"sync_contacts,omitempty"`
	SyncTasks           *bool               `json:"sync_tasks,omitempty"`
	SyncRules           *bool               `json:"sync_rules,omitempty"`
	SyncPermissions     *bool               `json:"sync_permissions,omitempty"`
	SyncPublicFolders   *bool               `json:"sync_public_folders,omitempty"`
	MirrorDeletes       bool                `json:"mirror_deletes,omitempty"`
	UpdateExisting      *bool               `json:"update_existing,omitempty"`
	DryRun              bool                `json:"dry_run,omitempty"`
	Mappings            []mcpBatchMappingIn `json:"mappings"`
}

type mcpStartCloudMigrationIn struct {
	EndpointID          int64    `json:"endpoint_id"`
	SourceUser          string   `json:"source_user"`
	TargetEmail         string   `json:"target_email"`
	SyncIntervalMinutes int      `json:"sync_interval_minutes,omitempty"`
	CutoverAt           int64    `json:"cutover_at,omitempty"`
	SharedMailboxes     []string `json:"shared_mailboxes,omitempty"`
	SyncMail            *bool    `json:"sync_mail,omitempty"`
	SyncCalendar        *bool    `json:"sync_calendar,omitempty"`
	SyncContacts        *bool    `json:"sync_contacts,omitempty"`
	SyncTasks           *bool    `json:"sync_tasks,omitempty"`
	SyncRules           *bool    `json:"sync_rules,omitempty"`
	SyncPermissions     *bool    `json:"sync_permissions,omitempty"`
	SyncPublicFolders   *bool    `json:"sync_public_folders,omitempty"`
	MirrorDeletes       bool     `json:"mirror_deletes,omitempty"`
	UpdateExisting      *bool    `json:"update_existing,omitempty"`
	DryRun              bool     `json:"dry_run,omitempty"`
}

type mcpCutoverIn struct {
	ID        int64 `json:"id"`
	CutoverAt int64 `json:"cutover_at,omitempty"`
}

func (s *Server) registerCloudMigrationMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerMigrationEndpointMCPTools(srv, sess)
	s.registerMigrationBatchMCPTools(srv, sess)
	s.registerCloudJobMCPTools(srv, sess)
}

func (s *Server) registerMigrationEndpointMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_migration_endpoints",
		"List migration connector endpoints visible to the caller's domain scope",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/migration-endpoints", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_migration_endpoint",
		"Show one migration endpoint metadata record with secrets redacted",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/migration-endpoints/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_migration_endpoint",
		"Create a migration connector endpoint (M365 Graph, Exchange EWS, Google Workspace, or IMAP XOAUTH2)",
		func(in mcpCreateMigrationEndpointIn) (string, string, any, error) {
			return http.MethodPost, "/admin/migration-endpoints", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_migration_endpoint",
		"Update a migration connector endpoint while preserving omitted secrets",
		func(in mcpUpdateMigrationEndpointIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/migration-endpoints/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_migration_endpoint",
		"Delete an unused migration connector endpoint",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/migration-endpoints/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "test_migration_endpoint",
		"Verify OAuth authentication and API/IMAP connectivity for a migration endpoint",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-endpoints/%d/test", in.ID), map[string]any{}, nil
		})
}

func (s *Server) registerMigrationBatchMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_migration_batches",
		"List multi-user cloud and delta-sync migration batches",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/migration-batches", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_migration_batch",
		"Show a migration batch and all member mailbox jobs",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/migration-batches/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_migration_batch",
		"Create and start a multi-user migration batch with optional scheduled delta sync and cutover",
		func(in mcpCreateMigrationBatchIn) (string, string, any, error) {
			return http.MethodPost, "/admin/migration-batches", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "trigger_migration_batch_delta",
		"Trigger an immediate delta sync pass across synced jobs in a batch",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-batches/%d/delta", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "trigger_migration_batch_cutover",
		"Schedule or immediately execute final cutover across a migration batch",
		func(in mcpCutoverIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-batches/%d/cutover", in.ID), map[string]any{"cutover_at": in.CutoverAt}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "pause_migration_batch",
		"Pause non-terminal jobs in a migration batch",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-batches/%d/pause", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "resume_migration_batch",
		"Resume paused or failed jobs in a migration batch",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-batches/%d/resume", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "cancel_migration_batch",
		"Cancel all non-terminal jobs in a migration batch",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migration-batches/%d/cancel", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_migration_batch",
		"Delete a migration batch record",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/migration-batches/%d", in.ID), nil, nil
		})
}

func (s *Server) registerCloudJobMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "start_cloud_migration",
		"Start a single-mailbox cloud migration job using a configured M365 Graph, EWS, or Google Workspace endpoint",
		func(in mcpStartCloudMigrationIn) (string, string, any, error) {
			return http.MethodPost, "/admin/migrations/cloud", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "trigger_migration_delta",
		"Trigger an immediate delta sync cycle on one scheduled migration job",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migrations/%d/delta", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "trigger_migration_cutover",
		"Trigger immediate or scheduled final cutover on one migration job",
		func(in mcpCutoverIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migrations/%d/cutover", in.ID), map[string]any{"cutover_at": in.CutoverAt}, nil
		})
}
