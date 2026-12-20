package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpBackupTargetIn struct {
	ID                     int64  `json:"id,omitempty"`
	Name                   string `json:"name,omitempty"`
	Kind                   string `json:"kind,omitempty"`
	Enabled                *bool  `json:"enabled,omitempty"`
	S3Endpoint             string `json:"s3_endpoint,omitempty"`
	S3Region               string `json:"s3_region,omitempty"`
	S3Bucket               string `json:"s3_bucket,omitempty"`
	S3Prefix               string `json:"s3_prefix,omitempty"`
	S3AccessKey            string `json:"s3_access_key,omitempty"`
	S3SecretKey            string `json:"s3_secret_key,omitempty"`
	S3PathStyle            *bool  `json:"s3_path_style,omitempty"`
	S3SSE                  string `json:"s3_sse,omitempty"`
	S3KMSKeyID             string `json:"s3_kms_key_id,omitempty"`
	SFTPHost               string `json:"sftp_host,omitempty"`
	SFTPPort               *int   `json:"sftp_port,omitempty"`
	SFTPUser               string `json:"sftp_user,omitempty"`
	SFTPPath               string `json:"sftp_path,omitempty"`
	SFTPHostKey            string `json:"sftp_host_key,omitempty"`
	SFTPPrivateKey         string `json:"sftp_private_key,omitempty"`
	SFTPPassword           string `json:"sftp_password,omitempty"`
	LocalPath              string `json:"local_path,omitempty"`
	AllowInternal          *bool  `json:"allow_internal,omitempty"`
	EncryptEnabled         *bool  `json:"encrypt_enabled,omitempty"`
	EncryptPassphrase      string `json:"encrypt_passphrase,omitempty"`
	ClearEncryptPassphrase bool   `json:"clear_encrypt_passphrase,omitempty"`
}

type mcpBackupPolicyIn struct {
	ID             int64  `json:"id,omitempty"`
	Name           string `json:"name,omitempty"`
	TargetID       *int64 `json:"target_id,omitempty"`
	Scope          string `json:"scope,omitempty"`
	IncludeLogs    *bool  `json:"include_logs,omitempty"`
	Compression    string `json:"compression,omitempty"`
	SchedulePreset string `json:"schedule_preset,omitempty"`
	CronExpr       string `json:"cron_expr,omitempty"`
	Timezone       string `json:"timezone,omitempty"`
	RetentionMode  string `json:"retention_mode,omitempty"`
	RetainCount    *int   `json:"retain_count,omitempty"`
	RetainDays     *int   `json:"retain_days,omitempty"`
	GFSDaily       *int   `json:"gfs_daily,omitempty"`
	GFSWeekly      *int   `json:"gfs_weekly,omitempty"`
	GFSMonthly     *int   `json:"gfs_monthly,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
	DrillMode      string `json:"drill_mode,omitempty"`
}

type mcpListBackupObjectsIn struct {
	ID     int64  `json:"id"`
	Prefix string `json:"prefix,omitempty"`
}

type mcpDeleteBackupObjectIn struct {
	ID  int64  `json:"id"`
	Key string `json:"key"`
}

type mcpListBackupRunsIn struct {
	PolicyID int64  `json:"policy_id,omitempty"`
	Status   string `json:"status,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type mcpListBackupDrillsIn struct {
	PolicyID int64  `json:"policy_id,omitempty"`
	RunID    int64  `json:"run_id,omitempty"`
	Status   string `json:"status,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type mcpBrowseBackupRunIn struct {
	RunID    int64  `json:"run_id"`
	Mailbox  string `json:"mailbox"`
	FolderID int64  `json:"folder_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Query    string `json:"q,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type mcpRestoreBackupItemsIn struct {
	RunID             int64   `json:"run_id"`
	SourceMailbox     string  `json:"source_mailbox"`
	TargetMailbox     string  `json:"target_mailbox,omitempty"`
	Mode              string  `json:"mode"`
	FolderID          int64   `json:"folder_id,omitempty"`
	IncludeSubfolders bool    `json:"include_subfolders,omitempty"`
	MessageIDs        []int64 `json:"message_ids,omitempty"`
	DestinationMode   string  `json:"destination_mode,omitempty"`
	DestinationFolder string  `json:"destination_folder,omitempty"`
	SkipDuplicates    *bool   `json:"skip_duplicates,omitempty"`
}

type mcpListBackupRestoresIn struct {
	RunID         int64  `json:"run_id,omitempty"`
	TargetMailbox string `json:"target_mailbox,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

func (s *Server) registerBackupMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerBackupTargetMCPTools(srv, sess)
	s.registerBackupPolicyMCPTools(srv, sess)
	s.registerBackupRunMCPTools(srv, sess)
	s.registerBackupDrillAndRestoreMCPTools(srv, sess)
}

func (s *Server) registerBackupTargetMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_targets",
		"List configured S3, SFTP, and local backup storage targets with redacted secrets",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/backups/targets", nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "create_backup_target",
		"Create an S3, SFTP, or local backup storage target with encrypted credentials at rest",
		func(in mcpBackupTargetIn) (string, string, any, error) {
			return http.MethodPost, "/admin/backups/targets", in, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "update_backup_target",
		"Update an existing backup storage target while keeping empty secret fields unchanged",
		func(in mcpBackupTargetIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/backups/targets/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "delete_backup_target",
		"Delete a backup storage target not referenced by any policy",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/backups/targets/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "test_backup_target",
		"Test connectivity and write permissions against a configured backup storage target",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/targets/%d/test", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_objects",
		"List stored backup archive objects and manifests on a target",
		func(in mcpListBackupObjectsIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			q := url.Values{}
			if strings.TrimSpace(in.Prefix) != "" {
				q.Set("prefix", strings.TrimSpace(in.Prefix))
			}
			path := fmt.Sprintf("/admin/backups/targets/%d/objects", in.ID)
			if q.Encode() != "" {
				path += "?" + q.Encode()
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "delete_backup_object",
		"Delete one remote backup object key from a target",
		func(in mcpDeleteBackupObjectIn) (string, string, any, error) {
			if in.ID <= 0 || strings.TrimSpace(in.Key) == "" {
				return "", "", nil, fmt.Errorf("id and key are required")
			}
			q := url.Values{"key": {strings.TrimSpace(in.Key)}}
			return http.MethodDelete, fmt.Sprintf("/admin/backups/targets/%d/objects?%s", in.ID, q.Encode()), nil, nil
		})
}

func (s *Server) registerBackupPolicyMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_policies",
		"List scheduled backup policies with cron/timezone and retention settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/backups/policies", nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "create_backup_policy",
		"Create a scheduled database, mailbox, or full backup policy",
		func(in mcpBackupPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/backups/policies", in, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "update_backup_policy",
		"Update an existing scheduled backup policy",
		func(in mcpBackupPolicyIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/backups/policies/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "delete_backup_policy",
		"Delete a scheduled backup policy",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/backups/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "run_backup_policy",
		"Execute a backup policy immediately and upload the archive to its target",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/policies/%d/run", in.ID), nil, nil
		})
}

func (s *Server) registerBackupRunMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_runs",
		"List backup execution history and remote verification statuses",
		func(in mcpListBackupRunsIn) (string, string, any, error) {
			q := url.Values{}
			if in.PolicyID > 0 {
				q.Set("policy_id", strconv.FormatInt(in.PolicyID, 10))
			}
			if strings.TrimSpace(in.Status) != "" {
				q.Set("status", strings.TrimSpace(in.Status))
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/backups/runs"
			if q.Encode() != "" {
				path += "?" + q.Encode()
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "verify_backup_run",
		"Download a remote backup run artifact and verify its SHA-256 and stream/AEAD integrity",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/runs/%d/verify", in.ID), nil, nil
		})
}

func (s *Server) registerBackupDrillAndRestoreMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_drills",
		"List automated and manual isolated backup restore drills",
		func(in mcpListBackupDrillsIn) (string, string, any, error) {
			q := url.Values{}
			if in.PolicyID > 0 {
				q.Set("policy_id", strconv.FormatInt(in.PolicyID, 10))
			}
			if in.RunID > 0 {
				q.Set("run_id", strconv.FormatInt(in.RunID, 10))
			}
			if strings.TrimSpace(in.Status) != "" {
				q.Set("status", strings.TrimSpace(in.Status))
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			return http.MethodGet, appendOptionalQuery("/admin/backups/drills", q), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupRead, false, "show_backup_drill",
		"Inspect detailed counters and summary for one restore drill",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/backups/drills/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "run_backup_drill",
		"Run an isolated restore drill validating SQL dump and mailbox snapshots from a backup run",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/runs/%d/drill", in.ID), nil, nil
		})
	s.registerBackupItemRestoreMCPTools(srv, sess)
}

func (s *Server) registerBackupItemRestoreMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_run_mailboxes",
		"List mailbox snapshots contained in a backup run archive",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/backups/runs/%d/mailboxes", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupRead, false, "browse_backup_run",
		"Browse folders and mail, calendar, contact, task, or note items inside a backup run mailbox",
		func(in mcpBrowseBackupRunIn) (string, string, any, error) {
			if in.RunID <= 0 || strings.TrimSpace(in.Mailbox) == "" {
				return "", "", nil, fmt.Errorf("run_id and mailbox are required")
			}
			q := buildBrowseBackupQuery(in)
			return http.MethodGet, appendOptionalQuery(fmt.Sprintf("/admin/backups/runs/%d/browse", in.RunID), q), nil, nil
		})
	apiCallTool(s, srv, sess, tierBackupWrite, true, "restore_backup_items",
		"Restore selected folder, mail, or calendar items from a backup run into a recovery or original folder",
		func(in mcpRestoreBackupItemsIn) (string, string, any, error) {
			if in.RunID <= 0 || strings.TrimSpace(in.SourceMailbox) == "" {
				return "", "", nil, fmt.Errorf("run_id and source_mailbox are required")
			}
			body := BackupItemRestoreRequest{
				SourceMailbox: in.SourceMailbox, TargetMailbox: in.TargetMailbox, Mode: in.Mode,
				FolderID: in.FolderID, IncludeSubfolders: in.IncludeSubfolders, MessageIDs: in.MessageIDs,
				DestinationMode: in.DestinationMode, DestinationFolder: in.DestinationFolder, SkipDuplicates: in.SkipDuplicates,
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/runs/%d/restore-items", in.RunID), body, nil
		})
	apiCallTool(s, srv, sess, tierBackupRead, false, "list_backup_item_restores",
		"List audit history of granular item-level and folder restores",
		func(in mcpListBackupRestoresIn) (string, string, any, error) {
			q := url.Values{}
			if in.RunID > 0 {
				q.Set("run_id", strconv.FormatInt(in.RunID, 10))
			}
			if strings.TrimSpace(in.TargetMailbox) != "" {
				q.Set("target_mailbox", strings.TrimSpace(in.TargetMailbox))
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			return http.MethodGet, appendOptionalQuery("/admin/backups/restores", q), nil, nil
		})
}

func buildBrowseBackupQuery(in mcpBrowseBackupRunIn) url.Values {
	q := url.Values{"mailbox": {strings.TrimSpace(in.Mailbox)}}
	if in.FolderID > 0 {
		q.Set("folder_id", strconv.FormatInt(in.FolderID, 10))
	}
	if strings.TrimSpace(in.Kind) != "" {
		q.Set("kind", strings.TrimSpace(in.Kind))
	}
	if strings.TrimSpace(in.Query) != "" {
		q.Set("q", strings.TrimSpace(in.Query))
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	return q
}

func appendOptionalQuery(path string, q url.Values) string {
	if enc := q.Encode(); enc != "" {
		return path + "?" + enc
	}
	return path
}
