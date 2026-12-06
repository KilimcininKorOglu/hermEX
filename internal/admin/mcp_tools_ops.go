package admin

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpCheckMailboxIn struct {
	Target  string `json:"target" jsonschema:"user email or 'all'"`
	Repair  bool   `json:"repair,omitempty"`
	Recover bool   `json:"recover,omitempty"`
}

type mcpEmailTargetIn struct {
	Target string `json:"target" jsonschema:"user email or 'all'"`
}

type mcpBackfillSearchIn struct {
	Target  string `json:"target" jsonschema:"user email or 'all'"`
	Rebuild bool   `json:"rebuild,omitempty" jsonschema:"rebuild the FTS5 index from scratch before indexing"`
}

type mcpPruneEMLIn struct {
	Target string `json:"target" jsonschema:"user email or 'all'"`
	Days   int    `json:"days,omitempty" jsonschema:"age in days (default 30)"`
}

type mcpMoveMailIn struct {
	Email     string   `json:"email"`
	SrcFolder string   `json:"src_folder"`
	DstFolder string   `json:"dst_folder"`
	UIDs      []uint32 `json:"uids"`
	CopyOnly  bool     `json:"copy,omitempty"`
}

type mcpBackupMailIn struct {
	Target  string `json:"target" jsonschema:"user email or 'all'"`
	DestDir string `json:"dest_dir" jsonschema:"destination directory path on server"`
}

type mcpBackupDBIn struct {
	IncludeLogs bool   `json:"include_logs,omitempty" jsonschema:"include system_logs table rows in the SQL dump"`
	Output      string `json:"output,omitempty" jsonschema:"optional absolute destination path on server (.sql.gz)"`
}

func (s *Server) registerOperatorMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "ensure_schema", "Apply pending directory database migrations",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			if s.ops.EnsureSchema == nil {
				return errResult("ensure_schema hook unavailable"), nil
			}
			if err := s.ops.EnsureSchema(); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("schema ensured"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "provision_mailboxes", "Create missing on-disk mailboxes for all accounts",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			if s.ops.ProvisionMailboxes == nil {
				return errResult("provision_mailboxes hook unavailable"), nil
			}
			n, err := s.ops.ProvisionMailboxes()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("provisioned %d mailboxes", n)), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "export_dkim", "Export a domain's DKIM private key PEM",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			if s.ops.ExportDKIM == nil {
				return errResult("export_dkim hook unavailable"), nil
			}
			pem, err := s.ops.ExportDKIM(in.Domain)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(pem), nil
		})
	s.registerOperatorStoreTools(srv, sess)
}

func (s *Server) registerOperatorStoreTools(srv *mcp.Server, sess mcpSession) {
	s.registerMailboxRepairTools(srv, sess)
	s.registerMailboxDataTools(srv, sess)
}

func (s *Server) registerMailboxRepairTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "check_mailbox", "Check (and optionally repair/recover) mailbox store",
		func(_ context.Context, in mcpCheckMailboxIn) (*mcp.CallToolResult, error) {
			if s.ops.CheckMailbox == nil {
				return errResult("check_mailbox hook unavailable"), nil
			}
			out, err := s.ops.CheckMailbox(in.Target, in.Repair, in.Recover)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "sweep_content", "Reclaim orphan content files for a mailbox",
		func(_ context.Context, in mcpEmailTargetIn) (*mcp.CallToolResult, error) {
			if s.ops.SweepContent == nil {
				return errResult("sweep_content hook unavailable"), nil
			}
			out, err := s.ops.SweepContent(in.Target)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "prune_eml", "Reclaim cached wire copies older than N days",
		func(_ context.Context, in mcpPruneEMLIn) (*mcp.CallToolResult, error) {
			if s.ops.PruneEML == nil {
				return errResult("prune_eml hook unavailable"), nil
			}
			out, err := s.ops.PruneEML(in.Target, in.Days)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
}

func (s *Server) registerMailboxDataTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "backfill_previews", "Backfill message snippet and attachment flags",
		func(_ context.Context, in mcpEmailTargetIn) (*mcp.CallToolResult, error) {
			if s.ops.BackfillPreviews == nil {
				return errResult("backfill_previews hook unavailable"), nil
			}
			out, err := s.ops.BackfillPreviews(in.Target)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
	s.registerBackfillSearchMCPTool(srv, sess)
	addMCPTool(srv, sess, tierSystemWrite, true, "move_mail", "Move or copy messages between folders in a mailbox",
		func(_ context.Context, in mcpMoveMailIn) (*mcp.CallToolResult, error) {
			if s.ops.MoveMail == nil {
				return errResult("move_mail hook unavailable"), nil
			}
			out, err := s.ops.MoveMail(in.Email, in.SrcFolder, in.DstFolder, in.UIDs, in.CopyOnly)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "backup_mail", "Create a consistent mailbox content backup",
		func(_ context.Context, in mcpBackupMailIn) (*mcp.CallToolResult, error) {
			if s.ops.BackupMail == nil {
				return errResult("backup_mail hook unavailable"), nil
			}
			out, err := s.ops.BackupMail(in.Target, in.DestDir)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "backup_db", "Create a compressed MariaDB directory database backup",
		func(_ context.Context, in mcpBackupDBIn) (*mcp.CallToolResult, error) {
			if s.ops.BackupDB == nil {
				return errResult("backup_db hook unavailable"), nil
			}
			out, err := s.ops.BackupDB(in.IncludeLogs, in.Output)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
}

func (s *Server) registerBackfillSearchMCPTool(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "backfill_search", "Index unindexed messages into the FTS5 search index (optionally rebuild)",
		func(_ context.Context, in mcpBackfillSearchIn) (*mcp.CallToolResult, error) {
			if s.ops.BackfillSearch == nil {
				return errResult("backfill_search hook unavailable"), nil
			}
			out, err := s.ops.BackfillSearch(in.Target, in.Rebuild)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(out), nil
		})
}
