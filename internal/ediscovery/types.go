// Package ediscovery implements multi-mailbox KQL compliance search, deduplication,
// Exchange eDiscovery manifest generation, split PST/EML ZIP export, and async workers.
package ediscovery

import (
	"context"
	"encoding/xml"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

const (
	defaultSearchTimeout   = 10 * time.Minute
	maxStoredResultItems   = 2000
	defaultWorkerPollWait  = 15 * time.Second
	defaultCleanupInterval = 30 * time.Minute
)

// Directory defines the subset of directory operations used by the eDiscovery engine and workers.
type Directory interface {
	ListSearchableMailboxes(filter string, includeGroups bool) ([]directory.SearchableMailbox, error)
	ListMembers(listname string) ([]string, error)
	ListDomains() ([]directory.DomainInfo, error)
	OrgDomainIDs(orgID int64) ([]int64, error)
	ListOrgs() ([]directory.OrgInfo, error)
	ListEDiscoveryCustodians(caseID int64) ([]directory.EDiscoveryCustodian, error)
	GetEDiscoveryCase(id int64) (directory.EDiscoveryCase, bool, error)
	GetEDiscoverySearch(id int64) (directory.EDiscoverySearch, bool, error)
	SaveEDiscoverySearchResults(s directory.EDiscoverySearch) error
	ClaimNextEDiscoverySearch(nodeID int) (directory.EDiscoverySearch, bool, error)
	ClaimNextEDiscoveryExport(nodeID int) (directory.EDiscoveryExport, bool, error)
	UpdateEDiscoveryExportProgress(id, total, exported, bytesWritten int64) error
	SaveEDiscoveryExportResult(e directory.EDiscoveryExport) error
	ListExpiredEDiscoveryExports(nodeID int, now time.Time) ([]directory.EDiscoveryExport, error)
	MarkEDiscoveryExportExpired(id int64) error
	ResetStaleRunningEDiscoveryJobs(nodeID int) (int64, error)
	GetEDiscoverySettings() (directory.EDiscoverySettings, error)
	TryLock(ctx context.Context, name string) (func(), bool, error)
}

// Paths provides filesystem roots needed for domain public folders and export bundles.
type Paths interface {
	HomedirFor(domain string) string
	EDiscoveryDir() string
}

// SearchTarget identifies one concrete store (primary, archive, or domain public folder)
// to scan during a multi-mailbox eDiscovery search.
type SearchTarget struct {
	Mailbox   string `json:"mailbox"`
	StoreKind string `json:"store_kind"` // "primary", "archive", "public"
	StorePath string `json:"store_path"`
	NodeID    int    `json:"node_id"`
	Domain    string `json:"domain"`
}

// SearchRequest parameterizes either a live EWS search or an async admin search job.
type SearchRequest struct {
	Query                string
	ScopeType            string
	ScopeTargets         []string
	CaseID               *int64
	IncludePrimary       bool
	IncludeArchive       bool
	IncludePublicFolders bool
	IncludeRecoverable   bool
	IncludeVersions      bool
	Deduplicate          bool
	PreviewLimit         int
	MaxMailboxes         int
	MaxWorkers           int
}

// MatchedItem represents a matched email or PIM object enriched with source store metadata.
type MatchedItem struct {
	objectstore.EDiscoveryItem
	Mailbox        string `json:"mailbox"`
	StoreKind      string `json:"store_kind"`
	StorePath      string `json:"store_path"`
	NodeID         int    `json:"node_id"`
	DedupKey       string `json:"dedup_key"`
	DuplicateCount int    `json:"duplicate_count,omitempty"`
}

// MailboxStat summarizes search hits, byte totals, and errors for one target store.
type MailboxStat struct {
	Mailbox   string `json:"mailbox"`
	StoreKind string `json:"store_kind"`
	NodeID    int    `json:"node_id"`
	Matched   int64  `json:"matched"`
	Bytes     int64  `json:"bytes"`
	Unindexed int64  `json:"unindexed"`
	Error     string `json:"error,omitempty"`
}

// UnindexedEntry records an item with failed or partial FTS extraction in a source store.
type UnindexedEntry struct {
	objectstore.EDiscoveryUnindexedItem
	Mailbox   string `json:"mailbox"`
	StoreKind string `json:"store_kind"`
	StorePath string `json:"store_path"`
	NodeID    int    `json:"node_id"`
}

// SearchResultsPayload is stored JSON-encoded on completed searches and returned by RunSearchNow.
type SearchResultsPayload struct {
	Query         string                             `json:"query"`
	Items         []MatchedItem                      `json:"items"`
	Unindexed     []UnindexedEntry                   `json:"unindexed"`
	KeywordStats  []objectstore.EDiscoveryKeywordHit `json:"keyword_stats"`
	MailboxStats  []MailboxStat                      `json:"mailbox_stats"`
	TotalMatched  int64                              `json:"total_matched"`
	UniqueMatched int64                              `json:"unique_matched"`
	TotalBytes    int64                              `json:"total_bytes"`
	Truncated     bool                               `json:"truncated,omitempty"`
}

// ManifestFileEntry records one artifact inside package.zip and its SHA-256 digest.
type ManifestFileEntry struct {
	RelPath   string `json:"rel_path" xml:"RelPath"`
	Mailbox   string `json:"mailbox,omitempty" xml:"Mailbox,omitempty"`
	StoreKind string `json:"store_kind,omitempty" xml:"StoreKind,omitempty"`
	Format    string `json:"format" xml:"Format"`
	MessageID int64  `json:"message_id,omitempty" xml:"MessageId,omitempty"`
	SizeBytes int64  `json:"size_bytes" xml:"SizeBytes"`
	SHA256    string `json:"sha256" xml:"SHA256"`
}

// ManifestTotals summarizes item, duplicate, unindexed, and file totals in an export package.
type ManifestTotals struct {
	ItemsTotal     int64 `json:"items_total" xml:"ItemsTotal"`
	ItemsExported  int64 `json:"items_exported" xml:"ItemsExported"`
	BytesExported  int64 `json:"bytes_exported" xml:"BytesExported"`
	UnindexedCount int64 `json:"unindexed_count" xml:"UnindexedCount"`
	FileCount      int   `json:"file_count" xml:"FileCount"`
}

// ExportManifest describes chain-of-custody metadata emitted inside manifest.json and Manifest.xml.
type ExportManifest struct {
	XMLName       xml.Name            `json:"-" xml:"ComplianceExportManifest"`
	SchemaVersion string              `json:"schema_version" xml:"SchemaVersion"`
	ExportGUID    string              `json:"export_guid" xml:"ExportGuid"`
	ExportName    string              `json:"export_name" xml:"ExportName"`
	CaseID        int64               `json:"case_id,omitempty" xml:"CaseId,omitempty"`
	CaseName      string              `json:"case_name,omitempty" xml:"CaseName,omitempty"`
	CaseNumber    string              `json:"case_number,omitempty" xml:"CaseNumber,omitempty"`
	SearchID      int64               `json:"search_id" xml:"SearchId"`
	SearchName    string              `json:"search_name" xml:"SearchName"`
	Query         string              `json:"query" xml:"Query"`
	Format        string              `json:"format" xml:"Format"`
	Deduplicated  bool                `json:"deduplicated" xml:"Deduplicated"`
	GeneratedBy   string              `json:"generated_by" xml:"GeneratedBy"`
	GeneratedAt   string              `json:"generated_at" xml:"GeneratedAt"`
	WorkerNodeID  int                 `json:"worker_node_id" xml:"WorkerNodeId"`
	Totals        ManifestTotals      `json:"totals" xml:"Totals"`
	Files         []ManifestFileEntry `json:"files" xml:"Files>File"`
}

// Manager executes live and background multi-mailbox searches, async exports, and TTL cleanup.
type Manager struct {
	dir     Directory
	paths   Paths
	bridge  *podbridge.Client
	nodeID  int
	logger  *logging.Logger
	wakeCh  chan struct{}
	cancels *cancelRegistry
}

// NewManager constructs an eDiscovery engine and background worker manager.
func NewManager(dir Directory, paths Paths, bridge *podbridge.Client, nodeID int, logger *logging.Logger) *Manager {
	return &Manager{
		dir:     dir,
		paths:   paths,
		bridge:  bridge,
		nodeID:  nodeID,
		logger:  logger,
		wakeCh:  make(chan struct{}, 1),
		cancels: newCancelRegistry(),
	}
}

type itemKey struct {
	storePath string
	messageID int64
}
