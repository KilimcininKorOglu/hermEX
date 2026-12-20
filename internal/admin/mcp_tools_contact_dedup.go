package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/contactdedup"
)

type mcpContactDedupSettingsIn struct {
	Enabled                 *bool    `json:"enabled,omitempty"`
	AllowGALEnrichment      *bool    `json:"allow_gal_enrichment,omitempty"`
	AllowMailEnrichment     *bool    `json:"allow_mail_enrichment,omitempty"`
	AllowCrossFolder        *bool    `json:"allow_cross_folder,omitempty"`
	NameSimilarityThreshold *float64 `json:"name_similarity_threshold,omitempty"`
	MaxMailScanMessages     *int     `json:"max_mail_scan_messages,omitempty"`
	UndoRetentionDays       *int     `json:"undo_retention_days,omitempty"`
}

type mcpScanContactDupIn struct {
	Email       string  `json:"email"`
	CrossFolder bool    `json:"cross_folder,omitempty"`
	Threshold   float64 `json:"threshold,omitempty"`
}

type mcpMergeContactDupIn struct {
	Email        string            `json:"email"`
	PrimaryID    int64             `json:"primary_id"`
	SecondaryIDs []int64           `json:"secondary_ids"`
	Overrides    map[string]string `json:"overrides,omitempty"`
	DryRun       bool              `json:"dry_run,omitempty"`
}

type mcpBatchMergeContactDupIn struct {
	Email         string   `json:"email"`
	CrossFolder   bool     `json:"cross_folder,omitempty"`
	Threshold     float64  `json:"threshold,omitempty"`
	MinConfidence float64  `json:"min_confidence,omitempty"`
	ClusterIDs    []string `json:"cluster_ids,omitempty"`
	DryRun        bool     `json:"dry_run,omitempty"`
}

type mcpListMergeHistoryIn struct {
	Email string `json:"email"`
	Limit int    `json:"limit,omitempty"`
}

type mcpUndoMergeIn struct {
	Email     string `json:"email"`
	HistoryID int64  `json:"history_id"`
}

type mcpScanEnrichIn struct {
	Email       string `json:"email"`
	AllowGAL    *bool  `json:"allow_gal,omitempty"`
	AllowMail   *bool  `json:"allow_mail,omitempty"`
	MaxMessages int    `json:"max_messages,omitempty"`
}

type mcpApplyEnrichIn struct {
	Email string                         `json:"email"`
	Items []contactdedup.EnrichApplyItem `json:"items"`
}

func (s *Server) registerContactDedupMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerContactDedupSettingsMCP(srv, sess)
	s.registerContactDedupUserMCP(srv, sess)
}

func (s *Server) registerContactDedupSettingsMCP(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_contact_dedup_settings",
		"Show global operator settings for contact deduplication and enrichment",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/contact-dedup-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_contact_dedup_settings",
		"Update global operator settings for contact deduplication and enrichment",
		func(in mcpContactDedupSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/contact-dedup-settings", in, nil
		})
}

func (s *Server) registerContactDedupUserMCP(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "scan_contact_duplicates",
		"Scan a mailbox's Contacts folders for duplicate contacts",
		func(in mcpScanContactDupIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/scan", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "merge_contact_duplicates",
		"Losslessly merge primary and secondary contacts in a mailbox with an undo snapshot",
		func(in mcpMergeContactDupIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/merge", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "batch_merge_contact_duplicates",
		"Batch merge duplicate contact clusters above min_confidence in a mailbox",
		func(in mcpBatchMergeContactDupIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/batch-merge", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_contact_merge_history",
		"List contact merge history records available for undo in a mailbox",
		func(in mcpListMergeHistoryIn) (string, string, any, error) {
			lim := ""
			if in.Limit > 0 {
				lim = strconv.Itoa(in.Limit)
			}
			return http.MethodGet, "/admin/contact-dedup/history" + makeQuery(map[string]string{"email": in.Email, "limit": lim}), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "undo_contact_merge",
		"Undo a recorded contact merge operation and recover soft-deleted secondary contacts",
		func(in mcpUndoMergeIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/undo", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "scan_contact_enrichment",
		"Scan local GAL and recent mail headers/signatures for missing contact fields",
		func(in mcpScanEnrichIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/enrich/scan", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "apply_contact_enrichment",
		"Apply approved contact enrichment suggestions to missing fields only",
		func(in mcpApplyEnrichIn) (string, string, any, error) {
			return http.MethodPost, "/admin/contact-dedup/enrich/apply", in, nil
		})
}
