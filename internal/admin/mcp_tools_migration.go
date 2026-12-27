package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpListMigrationsIn struct {
	Limit int `json:"limit,omitempty"`
}

type mcpStartIMAPMigrationIn struct {
	Email               string   `json:"email"`
	EndpointID          int64    `json:"endpoint_id,omitempty"`
	Host                string   `json:"host,omitempty"`
	Port                int      `json:"port,omitempty"`
	TLS                 string   `json:"tls,omitempty" jsonschema:"ssl, starttls, or none"`
	Verify              *bool    `json:"verify,omitempty"`
	Username            string   `json:"username,omitempty"`
	Password            string   `json:"password,omitempty"`
	AuthMode            string   `json:"auth_mode,omitempty" jsonschema:"password, xoauth2, or oauthbearer"`
	AccessToken         string   `json:"access_token,omitempty"`
	RefreshToken        string   `json:"refresh_token,omitempty"`
	TokenURL            string   `json:"token_url,omitempty"`
	ClientID            string   `json:"client_id,omitempty"`
	ClientSecret        string   `json:"client_secret,omitempty"`
	Scopes              string   `json:"scopes,omitempty"`
	SyncIntervalMinutes int      `json:"sync_interval_minutes,omitempty"`
	CutoverAt           int64    `json:"cutover_at,omitempty"`
	FolderPrefix        string   `json:"folder_prefix,omitempty"`
	DryRun              bool     `json:"dry_run,omitempty"`
	SkipDedup           bool     `json:"skip_dedup,omitempty"`
	Exclude             []string `json:"exclude,omitempty"`
}

type mcpResumeMigrationIn struct {
	ID       int64  `json:"id"`
	Password string `json:"password,omitempty"`
}

type mcpMoveMailboxIn struct {
	Email      string `json:"email"`
	TargetNode int    `json:"target_node"`
	KeepSource bool   `json:"keep_source,omitempty"`
}

type mcpExportMBOXIn struct {
	Email  string `json:"email"`
	Folder string `json:"folder,omitempty"`
}

type mcpExportPSTIn struct {
	Email string `json:"email"`
}

type mcpExportMSGIn struct {
	Email  string `json:"email"`
	Folder string `json:"folder,omitempty"`
	UID    uint32 `json:"uid"`
}

type mcpExportContactsIn struct {
	Email   string `json:"email"`
	Format  string `json:"format,omitempty" jsonschema:"vcf (default) or csv"`
	Version string `json:"version,omitempty" jsonschema:"4.0 (default) or 3.0 for vcf"`
}

type mcpImportContactsIn struct {
	Email           string `json:"email"`
	DataBase64      string `json:"data_base64" jsonschema:"base64-encoded vCard (.vcf) or CSV (.csv) bytes"`
	Format          string `json:"format,omitempty" jsonschema:"vcf or csv (auto-detected if omitted)"`
	Filename        string `json:"filename,omitempty" jsonschema:"optional filename hint such as contacts.vcf or contacts.csv"`
	DuplicatePolicy string `json:"duplicate_policy,omitempty" jsonschema:"skip (default), update, or create"`
	DryRun          bool   `json:"dry_run,omitempty"`
}

type mcpImportArchiveIn struct {
	Email         string `json:"email"`
	DataBase64    string `json:"data_base64" jsonschema:"base64-encoded MBOX, PST, or MSG bytes"`
	DefaultFolder string `json:"default_folder,omitempty"`
	DryRun        bool   `json:"dry_run,omitempty"`
	SkipDedup     bool   `json:"skip_dedup,omitempty"`
}

type mcpBulkCSVIn struct {
	CSV    string `json:"csv" jsonschema:"RFC 4180 CSV content including header row"`
	DryRun bool   `json:"dry_run,omitempty"`
}

func (s *Server) registerMigrationMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerIMAPMigrationMCPTools(srv, sess)
	s.registerCloudMigrationMCPTools(srv, sess)
	s.registerArchiveAndBulkMCPTools(srv, sess)
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_migration_settings",
		"Configure global migration upload limit, concurrency, and IMAP batch size",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/migration-settings", in.Settings, nil
		})
}

func (s *Server) registerIMAPMigrationMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_migrations",
		"List migration jobs visible to the caller's domain scope",
		func(in mcpListMigrationsIn) (string, string, any, error) {
			path := "/admin/migrations"
			if in.Limit > 0 {
				path = fmt.Sprintf("/admin/migrations?limit=%d", in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "start_imap_migration",
		"Queue a one-shot imapsync-style IMAP mailbox migration job",
		func(in mcpStartIMAPMigrationIn) (string, string, any, error) {
			return http.MethodPost, "/admin/migrations/imap", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_migration",
		"Inspect one migration job and its live counters",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/migrations/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "cancel_migration",
		"Cancel a pending or running migration job",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/migrations/%d/cancel", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "resume_migration",
		"Resume a paused, failed, or cancelled migration job",
		func(in mcpResumeMigrationIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("positive id is required")
			}
			body := map[string]any{}
			if in.Password != "" {
				body["password"] = in.Password
			}
			return http.MethodPost, fmt.Sprintf("/admin/migrations/%d/resume", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "move_mailbox",
		"Queue a live populated mailbox move from its current pod to another enabled pod",
		func(in mcpMoveMailboxIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" || in.TargetNode < 0 {
				return "", "", nil, fmt.Errorf("email and non-negative target_node are required")
			}
			return http.MethodPost, "/admin/migrations/pod-move", in, nil
		})
}

func (s *Server) registerArchiveAndBulkMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "export_mbox",
		"Export a user mailbox (or folder) in RFC 4155 MBOXRD format as base64",
		func(ctx context.Context, in mcpExportMBOXIn) (*mcp.CallToolResult, error) {
			email := strings.TrimSpace(in.Email)
			if email == "" {
				return errResult("email is required"), nil
			}
			path := "/admin/users/" + pathEscape(email) + "/export-mbox"
			if strings.TrimSpace(in.Folder) != "" {
				path += "?folder=" + url.QueryEscape(strings.TrimSpace(in.Folder))
			}
			return s.mcpExportArchiveResult(ctx, sess, email, "mbox", path)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "export_pst",
		"Export a user mailbox in Unicode MS-PST format as base64",
		func(ctx context.Context, in mcpExportPSTIn) (*mcp.CallToolResult, error) {
			email := strings.TrimSpace(in.Email)
			if email == "" {
				return errResult("email is required"), nil
			}
			path := "/admin/users/" + pathEscape(email) + "/export-pst"
			return s.mcpExportArchiveResult(ctx, sess, email, "pst", path)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "export_msg",
		"Export a single mailbox message in Outlook MS-OXMSG (.msg) format as base64",
		func(ctx context.Context, in mcpExportMSGIn) (*mcp.CallToolResult, error) {
			return s.mcpExportMSGCall(ctx, sess, in)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "export_contacts",
		"Export a user's personal Contacts folder in vCard (.vcf) or Outlook-compatible CSV (.csv) format as base64",
		func(ctx context.Context, in mcpExportContactsIn) (*mcp.CallToolResult, error) {
			return s.mcpExportContactsCall(ctx, sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "import_mbox",
		"Import base64-encoded MBOX messages into a user mailbox",
		func(ctx context.Context, in mcpImportArchiveIn) (*mcp.CallToolResult, error) {
			return s.mcpImportArchiveCall(ctx, sess, "/admin/migrations/import-mbox", "archive.mbox", in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "import_pst",
		"Import a base64-encoded PST archive (mail and PIM items) into a user mailbox",
		func(ctx context.Context, in mcpImportArchiveIn) (*mcp.CallToolResult, error) {
			return s.mcpImportArchiveCall(ctx, sess, "/admin/migrations/import-pst", "archive.pst", in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "import_msg",
		"Import a base64-encoded Outlook .msg (MS-OXMSG) message into a user mailbox",
		func(ctx context.Context, in mcpImportArchiveIn) (*mcp.CallToolResult, error) {
			return s.mcpImportArchiveCall(ctx, sess, "/admin/migrations/import-msg", "message.msg", in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "import_contacts",
		"Import base64-encoded vCard (.vcf) or CSV contacts into a user's Contacts folder",
		func(ctx context.Context, in mcpImportContactsIn) (*mcp.CallToolResult, error) {
			return s.mcpImportContactsCall(ctx, sess, in)
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "bulk_create_users",
		"Create users and provision mailboxes in bulk from RFC 4180 CSV",
		func(in mcpBulkCSVIn) (string, string, any, error) {
			return http.MethodPost, "/admin/bulk/users", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "bulk_create_aliases",
		"Create domain-scoped email aliases in bulk from RFC 4180 CSV",
		func(in mcpBulkCSVIn) (string, string, any, error) {
			return http.MethodPost, "/admin/bulk/aliases", in, nil
		})
}

func (s *Server) mcpExportArchiveResult(ctx context.Context, sess mcpSession, email, format, path string) (*mcp.CallToolResult, error) {
	status, raw, err := s.callAPI(ctx, sess, http.MethodGet, path, nil)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if status >= 400 {
		return errResult(fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(raw)))), nil
	}
	return jsonResult(map[string]any{
		"email":       email,
		"format":      format,
		"filename":    sanitizeDownloadName(email, format),
		"bytes":       len(raw),
		"data_base64": base64.StdEncoding.EncodeToString(raw),
	})
}

func (s *Server) mcpImportArchiveCall(ctx context.Context, sess mcpSession, path, filename string, in mcpImportArchiveIn) (*mcp.CallToolResult, error) {
	if strings.TrimSpace(in.Email) == "" || strings.TrimSpace(in.DataBase64) == "" {
		return errResult("email and data_base64 are required"), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.DataBase64))
	if err != nil {
		return errResult("invalid base64 data: " + err.Error()), nil
	}
	fields := map[string]string{
		"email": strings.TrimSpace(in.Email),
	}
	if in.DefaultFolder != "" {
		fields["default_folder"] = in.DefaultFolder
	}
	if in.DryRun {
		fields["dry_run"] = "1"
	}
	if in.SkipDedup {
		fields["skip_dedup"] = "1"
	}
	status, resp, err := s.callAPIMultipart(ctx, sess, path, "file", filename, raw, fields)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if status >= 400 {
		return errResult(fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(resp)))), nil
	}
	return textResult(strings.TrimSpace(string(resp))), nil
}

func (s *Server) mcpImportContactsCall(ctx context.Context, sess mcpSession, in mcpImportContactsIn) (*mcp.CallToolResult, error) {
	if strings.TrimSpace(in.Email) == "" || strings.TrimSpace(in.DataBase64) == "" {
		return errResult("email and data_base64 are required"), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.DataBase64))
	if err != nil {
		return errResult("invalid base64 data: " + err.Error()), nil
	}
	filename, fields := buildContactsImportMultipart(in)
	status, resp, err := s.callAPIMultipart(ctx, sess, "/admin/migrations/import-contacts", "file", filename, raw, fields)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if status >= 400 {
		return errResult(fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(resp)))), nil
	}
	return textResult(strings.TrimSpace(string(resp))), nil
}

func buildContactsImportMultipart(in mcpImportContactsIn) (string, map[string]string) {
	filename := strings.TrimSpace(in.Filename)
	if filename == "" {
		filename = "bulk-contacts.vcf"
		if strings.EqualFold(strings.TrimSpace(in.Format), "csv") {
			filename = "bulk-contacts.csv"
		}
	}
	fields := map[string]string{"email": strings.TrimSpace(in.Email)}
	if fmtVal := strings.TrimSpace(in.Format); fmtVal != "" {
		fields["format"] = fmtVal
	}
	if polVal := strings.TrimSpace(in.DuplicatePolicy); polVal != "" {
		fields["duplicate_policy"] = polVal
	}
	if in.DryRun {
		fields["dry_run"] = "1"
	}
	return filename, fields
}

func (s *Server) callAPIMultipart(ctx context.Context, sess mcpSession, path, field, filename string, fileBytes []byte, fields map[string]string) (int, []byte, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			return 0, nil, err
		}
	}
	part, err := mw.CreateFormFile(field, filename)
	if err != nil {
		return 0, nil, err
	}
	if _, err := part.Write(fileBytes); err != nil {
		return 0, nil, err
	}
	if err := mw.Close(); err != nil {
		return 0, nil, err
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	ic := mcpInternalCall{
		claims:   claims{Login: sess.auth.Username, UserID: sess.auth.UserID},
		readOnly: sess.readOnly,
	}
	req = req.WithContext(context.WithValue(ctx, mcpInternalKey{}, ic))
	rec := httptest.NewRecorder()
	s.apiMux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), nil
}

func (s *Server) mcpExportMSGCall(ctx context.Context, sess mcpSession, in mcpExportMSGIn) (*mcp.CallToolResult, error) {
	email := strings.TrimSpace(in.Email)
	if email == "" || in.UID == 0 {
		return errResult("email and positive uid are required"), nil
	}
	q := url.Values{}
	q.Set("uid", fmt.Sprintf("%d", in.UID))
	if strings.TrimSpace(in.Folder) != "" {
		q.Set("folder", strings.TrimSpace(in.Folder))
	}
	path := "/admin/users/" + pathEscape(email) + "/export-msg?" + q.Encode()
	return s.mcpExportArchiveResult(ctx, sess, email, "msg", path)
}

func (s *Server) mcpExportContactsCall(ctx context.Context, sess mcpSession, in mcpExportContactsIn) (*mcp.CallToolResult, error) {
	email := strings.TrimSpace(in.Email)
	if email == "" {
		return errResult("email is required"), nil
	}
	ext := "vcf"
	if strings.EqualFold(strings.TrimSpace(in.Format), "csv") {
		ext = "csv"
	}
	q := url.Values{}
	if strings.TrimSpace(in.Format) != "" {
		q.Set("format", strings.TrimSpace(in.Format))
	}
	if strings.TrimSpace(in.Version) != "" {
		q.Set("version", strings.TrimSpace(in.Version))
	}
	path := "/admin/users/" + pathEscape(email) + "/export-contacts"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return s.mcpExportArchiveResult(ctx, sess, email, ext, path)
}
