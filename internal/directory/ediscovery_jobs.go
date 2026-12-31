package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/kql"
)

// eDiscovery search scopes, export formats, and job lifecycle states.
const (
	EDiscoveryScopeCustodians = "custodians"
	EDiscoveryScopeMailboxes  = "mailboxes"
	EDiscoveryScopeDomain     = "domain"
	EDiscoveryScopeOrg        = "org"
	EDiscoveryScopeAll        = "all"

	EDiscoveryFormatZipEML        = "zip_eml"
	EDiscoveryFormatPSTPerMailbox = "pst_per_mailbox"
	EDiscoveryFormatPSTMerged     = "pst_merged"

	EDiscoveryJobPending   = "pending"
	EDiscoveryJobRunning   = "running"
	EDiscoveryJobDone      = "done"
	EDiscoveryJobFailed    = "failed"
	EDiscoveryJobCancelled = "cancelled"
	EDiscoveryJobExpired   = "expired"
)

// EDiscoverySearch defines a saved or async multi-mailbox KQL compliance search.
type EDiscoverySearch struct {
	ID                   int64    `json:"id"`
	SearchGUID           string   `json:"search_guid"`
	CaseID               *int64   `json:"case_id,omitempty"`
	Name                 string   `json:"name"`
	Query                string   `json:"query"`
	ScopeType            string   `json:"scope_type"`
	ScopeTargets         []string `json:"scope_targets"`
	ScopeTargetsJSON     string   `json:"-"`
	IncludePrimary       bool     `json:"include_primary"`
	IncludeArchive       bool     `json:"include_archive"`
	IncludePublicFolders bool     `json:"include_public_folders"`
	IncludeRecoverable   bool     `json:"include_recoverable"`
	IncludeVersions      bool     `json:"include_versions"`
	EstimateOnly         bool     `json:"estimate_only"`
	Deduplicate          bool     `json:"deduplicate"`
	Status               string   `json:"status"`
	MailboxesTotal       int      `json:"mailboxes_total"`
	MailboxesDone        int      `json:"mailboxes_done"`
	ItemCount            int64    `json:"item_count"`
	UniqueItemCount      int64    `json:"unique_item_count"`
	TotalBytes           int64    `json:"total_bytes"`
	UnindexedCount       int64    `json:"unindexed_count"`
	ResultsJSON          string   `json:"results_json,omitempty"`
	ErrorSummary         string   `json:"error_summary,omitempty"`
	WorkerNodeID         int      `json:"worker_node_id"`
	CreatedBy            string   `json:"created_by"`
	CreatedAt            int64    `json:"created_at"`
	UpdatedAt            int64    `json:"updated_at"`
	StartedAt            int64    `json:"started_at"`
	FinishedAt           int64    `json:"finished_at"`
}

// EDiscoveryExport defines an async legal export job producing PST/ZIP + SHA-256 chain of custody.
type EDiscoveryExport struct {
	ID               int64  `json:"id"`
	ExportGUID       string `json:"export_guid"`
	CaseID           *int64 `json:"case_id,omitempty"`
	SearchID         int64  `json:"search_id"`
	Name             string `json:"name"`
	Format           string `json:"format"`
	Deduplicate      bool   `json:"deduplicate"`
	IncludeUnindexed bool   `json:"include_unindexed"`
	PSTSplitMB       int    `json:"pst_split_mb"`
	Status           string `json:"status"`
	ItemsTotal       int64  `json:"items_total"`
	ItemsExported    int64  `json:"items_exported"`
	BytesExported    int64  `json:"bytes_exported"`
	ArtifactPath     string `json:"artifact_path,omitempty"`
	PackageSHA256    string `json:"package_sha256,omitempty"`
	PackageSize      int64  `json:"package_size"`
	ManifestJSON     string `json:"manifest_json,omitempty"`
	WorkerNodeID     int    `json:"worker_node_id"`
	ErrorSummary     string `json:"error_summary,omitempty"`
	CreatedBy        string `json:"created_by"`
	ExpiresAt        int64  `json:"expires_at"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
	StartedAt        int64  `json:"started_at"`
	FinishedAt       int64  `json:"finished_at"`
}

// ValidEDiscoveryExportFormat reports whether fmtName is a supported legal export format.
func ValidEDiscoveryExportFormat(fmtName string) bool {
	switch strings.ToLower(strings.TrimSpace(fmtName)) {
	case EDiscoveryFormatZipEML, EDiscoveryFormatPSTPerMailbox, EDiscoveryFormatPSTMerged:
		return true
	default:
		return false
	}
}

// CreateEDiscoverySearch validates KQL/scope and persists a pending compliance search.
func (d *SQLDirectory) CreateEDiscoverySearch(s EDiscoverySearch) (int64, error) {
	s, err := prepareEDiscoverySearch(s)
	if err != nil {
		return 0, err
	}
	guid, gErr := newOABUUID()
	if gErr != nil {
		return 0, gErr
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO ediscovery_searches
		   (search_guid, case_id, name, query, scope_type, scope_targets_json,
		    include_primary, include_archive, include_public_folders, include_recoverable,
		    include_versions, estimate_only, deduplicate, status, results_json,
		    created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)`,
		strings.ToUpper(guid), s.CaseID, s.Name, s.Query, s.ScopeType, s.ScopeTargetsJSON,
		boolToInt(s.IncludePrimary), boolToInt(s.IncludeArchive), boolToInt(s.IncludePublicFolders),
		boolToInt(s.IncludeRecoverable), boolToInt(s.IncludeVersions), boolToInt(s.EstimateOnly),
		boolToInt(s.Deduplicate), EDiscoveryJobPending, s.CreatedBy, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func prepareEDiscoverySearch(s EDiscoverySearch) (EDiscoverySearch, error) {
	s.Name = strings.TrimSpace(s.Name)
	s.Query = strings.TrimSpace(s.Query)
	s.ScopeType = strings.ToLower(strings.TrimSpace(s.ScopeType))
	s.CreatedBy = strings.ToLower(strings.TrimSpace(s.CreatedBy))
	if s.Name == "" || len([]rune(s.Name)) > MaxEDiscoveryCaseNameLen {
		return EDiscoverySearch{}, fmt.Errorf("directory: search name must be 1..%d characters", MaxEDiscoveryCaseNameLen)
	}
	if !validSearchScope(s.ScopeType) {
		return EDiscoverySearch{}, fmt.Errorf("directory: invalid scope_type %q", s.ScopeType)
	}
	if err := kql.Validate(s.Query); err != nil {
		return EDiscoverySearch{}, fmt.Errorf("directory: invalid KQL search query: %w", err)
	}
	if b, err := json.Marshal(s.ScopeTargets); err != nil {
		return EDiscoverySearch{}, err
	} else {
		s.ScopeTargetsJSON = string(b)
	}
	if !s.IncludePrimary && !s.IncludeArchive && !s.IncludePublicFolders {
		s.IncludePrimary = true
	}
	return s, nil
}

func validSearchScope(st string) bool {
	switch st {
	case EDiscoveryScopeCustodians, EDiscoveryScopeMailboxes, EDiscoveryScopeDomain, EDiscoveryScopeOrg, EDiscoveryScopeAll:
		return true
	default:
		return false
	}
}

// GetEDiscoverySearch fetches a search by ID.
func (d *SQLDirectory) GetEDiscoverySearch(id int64) (EDiscoverySearch, bool, error) {
	var s EDiscoverySearch
	err := d.readQueryRowScan(ediscoverySearchSelect+` WHERE id = ?`, []any{id}, func(row *sql.Row) error {
		var sErr error
		s, sErr = scanEDiscoverySearch(row)
		return sErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoverySearch{}, false, nil
	}
	return s, err == nil, err
}

// ListEDiscoverySearches lists compliance searches, filtered to caseID when caseID > 0.
func (d *SQLDirectory) ListEDiscoverySearches(caseID int64) (out []EDiscoverySearch, err error) {
	q := ediscoverySearchSelect
	var args []any
	if caseID > 0 {
		q += ` WHERE case_id = ?`
		args = append(args, caseID)
	}
	q += ` ORDER BY id DESC`
	rows, err := d.readQuery(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		s, sErr := scanEDiscoverySearch(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RequeueEDiscoverySearch resets a completed/failed/cancelled search to pending to run again.
func (d *SQLDirectory) RequeueEDiscoverySearch(id int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE ediscovery_searches
		    SET status = ?, error_summary = '', mailboxes_done = 0, updated_at = ?
		  WHERE id = ? AND status <> ?`,
		EDiscoveryJobPending, time.Now().Unix(), id, EDiscoveryJobRunning)
	if err != nil {
		return false, err
	}
	return confirmRowUpdated(d.db, "ediscovery_searches", res, id)
}

// SaveEDiscoverySearchResults persists completion metrics and JSON result payload for a search.
func (d *SQLDirectory) SaveEDiscoverySearchResults(s EDiscoverySearch) error {
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`UPDATE ediscovery_searches
		    SET status = ?, mailboxes_total = ?, mailboxes_done = ?, item_count = ?,
		        unique_item_count = ?, total_bytes = ?, unindexed_count = ?,
		        results_json = ?, error_summary = ?, worker_node_id = ?,
		        updated_at = ?, finished_at = ?
		  WHERE id = ?`,
		s.Status, s.MailboxesTotal, s.MailboxesDone, s.ItemCount, s.UniqueItemCount,
		s.TotalBytes, s.UnindexedCount, s.ResultsJSON, truncateErr(s.ErrorSummary, 512),
		s.WorkerNodeID, now, now, s.ID)
	return err
}

// CancelEDiscoverySearch marks a pending or running search cancelled.
func (d *SQLDirectory) CancelEDiscoverySearch(id int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE ediscovery_searches SET status = ?, updated_at = ?, finished_at = ?
		  WHERE id = ? AND status IN (?, ?)`,
		EDiscoveryJobCancelled, time.Now().Unix(), time.Now().Unix(), id,
		EDiscoveryJobPending, EDiscoveryJobRunning)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteEDiscoverySearch deletes a search and any exports derived from it.
func (d *SQLDirectory) DeleteEDiscoverySearch(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ediscovery_searches WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CreateEDiscoveryExport inserts an async legal export job tied to searchID.
func (d *SQLDirectory) CreateEDiscoveryExport(e EDiscoveryExport) (int64, error) {
	e.Name = strings.TrimSpace(e.Name)
	e.Format = strings.ToLower(strings.TrimSpace(e.Format))
	e.CreatedBy = strings.ToLower(strings.TrimSpace(e.CreatedBy))
	if e.Name == "" || len([]rune(e.Name)) > MaxEDiscoveryCaseNameLen {
		return 0, fmt.Errorf("directory: export name must be 1..%d characters", MaxEDiscoveryCaseNameLen)
	}
	if !ValidEDiscoveryExportFormat(e.Format) {
		return 0, fmt.Errorf("directory: unsupported export format %q", e.Format)
	}
	if e.SearchID <= 0 {
		return 0, errors.New("directory: search_id must be positive")
	}
	guid, gErr := newOABUUID()
	if gErr != nil {
		return 0, gErr
	}
	if e.PSTSplitMB <= 0 {
		e.PSTSplitMB = DefaultEDiscoveryPSTSplit
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO ediscovery_exports
		   (export_guid, case_id, search_id, name, format, deduplicate, include_unindexed,
		    pst_split_mb, status, manifest_json, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)`,
		strings.ToUpper(guid), e.CaseID, e.SearchID, e.Name, e.Format,
		boolToInt(e.Deduplicate), boolToInt(e.IncludeUnindexed), e.PSTSplitMB,
		EDiscoveryJobPending, e.CreatedBy, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetEDiscoveryExport fetches one legal export record by ID.
func (d *SQLDirectory) GetEDiscoveryExport(id int64) (EDiscoveryExport, bool, error) {
	var e EDiscoveryExport
	err := d.readQueryRowScan(ediscoveryExportSelect+` WHERE id = ?`, []any{id}, func(row *sql.Row) error {
		var sErr error
		e, sErr = scanEDiscoveryExport(row)
		return sErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoveryExport{}, false, nil
	}
	return e, err == nil, err
}

// ListEDiscoveryExports lists export jobs filtered by caseID when > 0.
func (d *SQLDirectory) ListEDiscoveryExports(caseID int64) (out []EDiscoveryExport, err error) {
	q := ediscoveryExportSelect
	var args []any
	if caseID > 0 {
		q += ` WHERE case_id = ?`
		args = append(args, caseID)
	}
	q += ` ORDER BY id DESC`
	rows, err := d.readQuery(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		e, sErr := scanEDiscoveryExport(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveEDiscoveryExportResult persists final status, package checksum, artifact path, and manifest JSON.
func (d *SQLDirectory) SaveEDiscoveryExportResult(e EDiscoveryExport) error {
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`UPDATE ediscovery_exports
		    SET status = ?, items_total = ?, items_exported = ?, bytes_exported = ?,
		        artifact_path = ?, package_sha256 = ?, package_size = ?, manifest_json = ?,
		        worker_node_id = ?, error_summary = ?, expires_at = ?, updated_at = ?, finished_at = ?
		  WHERE id = ?`,
		e.Status, e.ItemsTotal, e.ItemsExported, e.BytesExported, e.ArtifactPath,
		e.PackageSHA256, e.PackageSize, e.ManifestJSON, e.WorkerNodeID,
		truncateErr(e.ErrorSummary, 512), e.ExpiresAt, now, now, e.ID)
	return err
}

// UpdateEDiscoveryExportProgress updates item/byte progress during an active export.
func (d *SQLDirectory) UpdateEDiscoveryExportProgress(id, total, exported, bytesWritten int64) error {
	_, err := d.db.Exec(
		`UPDATE ediscovery_exports SET items_total = ?, items_exported = ?, bytes_exported = ?, updated_at = ? WHERE id = ?`,
		total, exported, bytesWritten, time.Now().Unix(), id)
	return err
}

// DeleteEDiscoveryExport removes an export metadata row.
func (d *SQLDirectory) DeleteEDiscoveryExport(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ediscovery_exports WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ClaimNextEDiscoverySearch atomically claims the oldest pending search for nodeID.
func (d *SQLDirectory) ClaimNextEDiscoverySearch(nodeID int) (s EDiscoverySearch, claimed bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return EDiscoverySearch{}, false, err
	}
	defer rollbackTx(tx, &err)
	row := tx.QueryRow(ediscoverySearchSelect+` WHERE status = ? ORDER BY id ASC LIMIT 1 FOR UPDATE`, EDiscoveryJobPending)
	s, err = scanEDiscoverySearch(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoverySearch{}, false, nil
	}
	if err != nil {
		return EDiscoverySearch{}, false, err
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(
		`UPDATE ediscovery_searches SET status = ?, worker_node_id = ?, started_at = ?, updated_at = ? WHERE id = ?`,
		EDiscoveryJobRunning, nodeID, now, now, s.ID); err != nil {
		return EDiscoverySearch{}, false, err
	}
	s.Status = EDiscoveryJobRunning
	s.WorkerNodeID = nodeID
	s.StartedAt = now
	return s, true, tx.Commit()
}

// ClaimNextEDiscoveryExport atomically claims the oldest pending export for nodeID.
func (d *SQLDirectory) ClaimNextEDiscoveryExport(nodeID int) (e EDiscoveryExport, claimed bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return EDiscoveryExport{}, false, err
	}
	defer rollbackTx(tx, &err)
	row := tx.QueryRow(ediscoveryExportSelect+` WHERE status = ? ORDER BY id ASC LIMIT 1 FOR UPDATE`, EDiscoveryJobPending)
	e, err = scanEDiscoveryExport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoveryExport{}, false, nil
	}
	if err != nil {
		return EDiscoveryExport{}, false, err
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(
		`UPDATE ediscovery_exports SET status = ?, worker_node_id = ?, started_at = ?, updated_at = ? WHERE id = ?`,
		EDiscoveryJobRunning, nodeID, now, now, e.ID); err != nil {
		return EDiscoveryExport{}, false, err
	}
	e.Status = EDiscoveryJobRunning
	e.WorkerNodeID = nodeID
	e.StartedAt = now
	return e, true, tx.Commit()
}

// ResetStaleRunningEDiscoveryJobs re-queues searches/exports interrupted on nodeID restart.
func (d *SQLDirectory) ResetStaleRunningEDiscoveryJobs(nodeID int) (int64, error) {
	now := time.Now().Unix()
	r1, err := d.db.Exec(
		`UPDATE ediscovery_searches SET status = ?, error_summary = 'interrupted on restart', updated_at = ?
		  WHERE status = ? AND worker_node_id = ?`,
		EDiscoveryJobPending, now, EDiscoveryJobRunning, nodeID)
	if err != nil {
		return 0, err
	}
	n1, err := r1.RowsAffected()
	if err != nil {
		return 0, err
	}
	r2, err := d.db.Exec(
		`UPDATE ediscovery_exports SET status = ?, error_summary = 'interrupted on restart', updated_at = ?
		  WHERE status = ? AND worker_node_id = ?`,
		EDiscoveryJobPending, now, EDiscoveryJobRunning, nodeID)
	if err != nil {
		return n1, err
	}
	n2, err := r2.RowsAffected()
	return n1 + n2, err
}

// ListExpiredEDiscoveryExports returns completed exports for nodeID whose expires_at <= now.
func (d *SQLDirectory) ListExpiredEDiscoveryExports(nodeID int, now time.Time) (out []EDiscoveryExport, err error) {
	rows, err := d.db.Query(
		ediscoveryExportSelect+` WHERE status = ? AND worker_node_id = ? AND expires_at > 0 AND expires_at <= ?`,
		EDiscoveryJobDone, nodeID, now.Unix())
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		e, sErr := scanEDiscoveryExport(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkEDiscoveryExportExpired transitions an expired export and clears its disk artifact path.
func (d *SQLDirectory) MarkEDiscoveryExportExpired(id int64) error {
	_, err := d.db.Exec(
		`UPDATE ediscovery_exports SET status = ?, artifact_path = '', updated_at = ? WHERE id = ?`,
		EDiscoveryJobExpired, time.Now().Unix(), id)
	return err
}

const ediscoverySearchSelect = `SELECT id, search_guid, case_id, name, query, scope_type, scope_targets_json,
       include_primary, include_archive, include_public_folders, include_recoverable,
       include_versions, estimate_only, deduplicate, status, mailboxes_total, mailboxes_done,
       item_count, unique_item_count, total_bytes, unindexed_count, results_json,
       error_summary, worker_node_id, created_by, created_at, updated_at, started_at, finished_at
  FROM ediscovery_searches`

const ediscoveryExportSelect = `SELECT id, export_guid, case_id, search_id, name, format, deduplicate,
       include_unindexed, pst_split_mb, status, items_total, items_exported, bytes_exported,
       artifact_path, package_sha256, package_size, manifest_json, worker_node_id,
       error_summary, created_by, expires_at, created_at, updated_at, started_at, finished_at
  FROM ediscovery_exports`

func scanEDiscoverySearch(s rowScanner) (EDiscoverySearch, error) {
	var out EDiscoverySearch
	var caseID sql.NullInt64
	var ip, ia, ipf, ir, iv, eo, ded int
	err := s.Scan(
		&out.ID, &out.SearchGUID, &caseID, &out.Name, &out.Query, &out.ScopeType, &out.ScopeTargetsJSON,
		&ip, &ia, &ipf, &ir, &iv, &eo, &ded, &out.Status, &out.MailboxesTotal, &out.MailboxesDone,
		&out.ItemCount, &out.UniqueItemCount, &out.TotalBytes, &out.UnindexedCount, &out.ResultsJSON,
		&out.ErrorSummary, &out.WorkerNodeID, &out.CreatedBy, &out.CreatedAt, &out.UpdatedAt, &out.StartedAt, &out.FinishedAt,
	)
	if err != nil {
		return EDiscoverySearch{}, err
	}
	if caseID.Valid {
		v := caseID.Int64
		out.CaseID = &v
	}
	out.IncludePrimary = ip != 0
	out.IncludeArchive = ia != 0
	out.IncludePublicFolders = ipf != 0
	out.IncludeRecoverable = ir != 0
	out.IncludeVersions = iv != 0
	out.EstimateOnly = eo != 0
	out.Deduplicate = ded != 0
	if out.ScopeTargetsJSON != "" {
		if jErr := json.Unmarshal([]byte(out.ScopeTargetsJSON), &out.ScopeTargets); jErr != nil {
			out.ScopeTargets = nil
		}
	}
	return out, nil
}

func scanEDiscoveryExport(s rowScanner) (EDiscoveryExport, error) {
	var out EDiscoveryExport
	var caseID sql.NullInt64
	var ded, incU int
	err := s.Scan(
		&out.ID, &out.ExportGUID, &caseID, &out.SearchID, &out.Name, &out.Format,
		&ded, &incU, &out.PSTSplitMB, &out.Status, &out.ItemsTotal, &out.ItemsExported,
		&out.BytesExported, &out.ArtifactPath, &out.PackageSHA256, &out.PackageSize,
		&out.ManifestJSON, &out.WorkerNodeID, &out.ErrorSummary, &out.CreatedBy,
		&out.ExpiresAt, &out.CreatedAt, &out.UpdatedAt, &out.StartedAt, &out.FinishedAt,
	)
	if err != nil {
		return EDiscoveryExport{}, err
	}
	if caseID.Valid {
		v := caseID.Int64
		out.CaseID = &v
	}
	out.Deduplicate = ded != 0
	out.IncludeUnindexed = incU != 0
	return out, nil
}
