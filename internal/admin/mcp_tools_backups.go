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

func (s *Server) registerBackupMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerBackupTargetMCPTools(srv, sess)
	s.registerBackupPolicyMCPTools(srv, sess)
	s.registerBackupRunMCPTools(srv, sess)
}

func (s *Server) registerBackupTargetMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_backup_targets",
		"List configured S3, SFTP, and local backup storage targets with redacted secrets",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/backups/targets", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_backup_target",
		"Create an S3, SFTP, or local backup storage target with encrypted credentials at rest",
		func(in mcpBackupTargetIn) (string, string, any, error) {
			return http.MethodPost, "/admin/backups/targets", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_backup_target",
		"Update an existing backup storage target while keeping empty secret fields unchanged",
		func(in mcpBackupTargetIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/backups/targets/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_backup_target",
		"Delete a backup storage target not referenced by any policy",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/backups/targets/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "test_backup_target",
		"Test connectivity and write permissions against a configured backup storage target",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/targets/%d/test", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_backup_objects",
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
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_backup_object",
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
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_backup_policies",
		"List scheduled backup policies with cron/timezone and retention settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/backups/policies", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_backup_policy",
		"Create a scheduled database, mailbox, or full backup policy",
		func(in mcpBackupPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/backups/policies", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_backup_policy",
		"Update an existing scheduled backup policy",
		func(in mcpBackupPolicyIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/backups/policies/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_backup_policy",
		"Delete a scheduled backup policy",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/backups/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_backup_policy",
		"Execute a backup policy immediately and upload the archive to its target",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/policies/%d/run", in.ID), nil, nil
		})
}

func (s *Server) registerBackupRunMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_backup_runs",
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
	apiCallTool(s, srv, sess, tierSystemWrite, true, "verify_backup_run",
		"Download a remote backup run artifact and verify its SHA-256 and stream/AEAD integrity",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/backups/runs/%d/verify", in.ID), nil, nil
		})
}
