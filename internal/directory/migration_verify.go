package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Migration verification source kind and outcome status constants.
const (
	MigrationVerifySourceIMAP   = "imap"
	MigrationVerifySourceGraph  = "m365_graph"
	MigrationVerifySourceGoogle = "google_workspace"
	MigrationVerifySourcePST    = "pst"

	MigrationVerifyStatusPass  = "pass"
	MigrationVerifyStatusDrift = "drift"
	MigrationVerifyStatusError = "error"
)

// ValidMigrationVerifySource reports whether kind is one of the supported verification sources.
func ValidMigrationVerifySource(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case MigrationVerifySourceIMAP, MigrationVerifySourceGraph, MigrationVerifySourceGoogle, MigrationVerifySourcePST:
		return true
	default:
		return false
	}
}

// ValidMigrationVerifyStatus reports whether status is a valid verification outcome.
func ValidMigrationVerifyStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case MigrationVerifyStatusPass, MigrationVerifyStatusDrift, MigrationVerifyStatusError:
		return true
	default:
		return false
	}
}

// MigrationVerification stores one Shadow Parity verification run and its JSON diff report.
type MigrationVerification struct {
	ID                 int64   `json:"id"`
	DomainID           int64   `json:"domain_id"`
	JobID              int64   `json:"job_id,omitempty"`
	EndpointID         int64   `json:"endpoint_id,omitempty"`
	SourceKind         string  `json:"source_kind"`
	SourceRef          string  `json:"source_ref"`
	TargetEmail        string  `json:"target_email"`
	Status             string  `json:"status"`
	Passed             bool    `json:"passed"`
	DeepMode           bool    `json:"deep_mode"`
	SizeToleranceBytes int64   `json:"size_tolerance_bytes"`
	SizeTolerancePct   float64 `json:"size_tolerance_pct"`
	FoldersMatched     int     `json:"folders_matched"`
	FoldersMissing     int     `json:"folders_missing"`
	FoldersExtra       int     `json:"folders_extra"`
	MessagesMatched    int     `json:"messages_matched"`
	MessagesMissing    int     `json:"messages_missing"`
	MessagesExtra      int     `json:"messages_extra"`
	HashMismatches     int     `json:"hash_mismatches"`
	SizeMismatches     int     `json:"size_mismatches"`
	SourceBytes        int64   `json:"source_bytes"`
	TargetBytes        int64   `json:"target_bytes"`
	ReportJSON         string  `json:"report_json"`
	ErrorMessage       string  `json:"error_message,omitempty"`
	Actor              string  `json:"actor,omitempty"`
	StartedAt          int64   `json:"started_at"`
	FinishedAt         int64   `json:"finished_at"`
}

// MigrationVerificationFilter narrows ListMigrationVerifications queries.
type MigrationVerificationFilter struct {
	DomainIDs   []int64
	AllDomains  bool
	TargetEmail string
	JobID       int64
	Limit       int
}

const migrationVerifyCols = `id, domain_id, job_id, endpoint_id, source_kind, source_ref, target_email,
	status, passed, deep_mode, size_tolerance_bytes, size_tolerance_pct,
	folders_matched, folders_missing, folders_extra,
	messages_matched, messages_missing, messages_extra, hash_mismatches, size_mismatches,
	source_bytes, target_bytes, report_json, error_message, actor, started_at, finished_at`

func scanMigrationVerification(sc interface{ Scan(...any) error }) (MigrationVerification, error) {
	var v MigrationVerification
	var passed, deep int
	err := sc.Scan(
		&v.ID, &v.DomainID, &v.JobID, &v.EndpointID, &v.SourceKind, &v.SourceRef, &v.TargetEmail,
		&v.Status, &passed, &deep, &v.SizeToleranceBytes, &v.SizeTolerancePct,
		&v.FoldersMatched, &v.FoldersMissing, &v.FoldersExtra,
		&v.MessagesMatched, &v.MessagesMissing, &v.MessagesExtra, &v.HashMismatches, &v.SizeMismatches,
		&v.SourceBytes, &v.TargetBytes, &v.ReportJSON, &v.ErrorMessage, &v.Actor, &v.StartedAt, &v.FinishedAt,
	)
	if err != nil {
		return MigrationVerification{}, err
	}
	v.Passed = passed != 0
	v.DeepMode = deep != 0
	return v, nil
}

func validateMigrationVerification(v MigrationVerification) (MigrationVerification, error) {
	v.SourceKind = strings.ToLower(strings.TrimSpace(v.SourceKind))
	v.Status = strings.ToLower(strings.TrimSpace(v.Status))
	v.TargetEmail = strings.ToLower(strings.TrimSpace(v.TargetEmail))
	if !ValidMigrationVerifySource(v.SourceKind) {
		return MigrationVerification{}, fmt.Errorf("directory: invalid verification source_kind %q", v.SourceKind)
	}
	if !ValidMigrationVerifyStatus(v.Status) {
		return MigrationVerification{}, fmt.Errorf("directory: invalid verification status %q", v.Status)
	}
	if v.TargetEmail == "" {
		return MigrationVerification{}, errors.New("directory: target_email is required")
	}
	if v.SizeToleranceBytes < 0 || v.SizeTolerancePct < 0 || v.SizeTolerancePct > 100 {
		return MigrationVerification{}, errors.New("directory: invalid size tolerance bounds")
	}
	if strings.TrimSpace(v.ReportJSON) == "" {
		v.ReportJSON = "{}"
	}
	v.SourceRef = capString(strings.TrimSpace(v.SourceRef), 512)
	v.ErrorMessage = capString(strings.TrimSpace(v.ErrorMessage), 1024)
	v.Actor = capString(strings.TrimSpace(v.Actor), 320)
	return v, nil
}

// CreateMigrationVerification persists one completed Shadow Parity verification report.
func (d *SQLDirectory) CreateMigrationVerification(v MigrationVerification) (int64, error) {
	clean, err := validateMigrationVerification(v)
	if err != nil {
		return 0, err
	}
	res, err := d.db.Exec(
		`INSERT INTO migration_verifications
		  (domain_id, job_id, endpoint_id, source_kind, source_ref, target_email,
		   status, passed, deep_mode, size_tolerance_bytes, size_tolerance_pct,
		   folders_matched, folders_missing, folders_extra,
		   messages_matched, messages_missing, messages_extra, hash_mismatches, size_mismatches,
		   source_bytes, target_bytes, report_json, error_message, actor, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.DomainID, clean.JobID, clean.EndpointID, clean.SourceKind, clean.SourceRef, clean.TargetEmail,
		clean.Status, boolToInt(clean.Passed), boolToInt(clean.DeepMode), clean.SizeToleranceBytes, clean.SizeTolerancePct,
		clean.FoldersMatched, clean.FoldersMissing, clean.FoldersExtra,
		clean.MessagesMatched, clean.MessagesMissing, clean.MessagesExtra, clean.HashMismatches, clean.SizeMismatches,
		clean.SourceBytes, clean.TargetBytes, clean.ReportJSON, clean.ErrorMessage, clean.Actor, clean.StartedAt, clean.FinishedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetMigrationVerification retrieves one verification record by ID.
func (d *SQLDirectory) GetMigrationVerification(id int64) (MigrationVerification, bool, error) {
	if id <= 0 {
		return MigrationVerification{}, false, nil
	}
	row := d.db.QueryRow(`SELECT `+migrationVerifyCols+` FROM migration_verifications WHERE id = ?`, id)
	v, err := scanMigrationVerification(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationVerification{}, false, nil
	}
	return v, err == nil, err
}

// ListMigrationVerifications lists verification reports matching flt, returning a non-nil empty slice when none match.
func (d *SQLDirectory) ListMigrationVerifications(flt MigrationVerificationFilter) (out []MigrationVerification, err error) {
	out = []MigrationVerification{}
	if !flt.AllDomains && len(flt.DomainIDs) == 0 {
		return out, nil
	}
	query, args := buildMigrationVerifyListQuery(flt)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		v, sErr := scanMigrationVerification(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func buildMigrationVerifyListQuery(flt MigrationVerificationFilter) (string, []any) {
	var where []string
	var args []any
	if !flt.AllDomains {
		ph := make([]string, len(flt.DomainIDs))
		for i, id := range flt.DomainIDs {
			ph[i] = "?"
			args = append(args, id)
		}
		where = append(where, "domain_id IN ("+strings.Join(ph, ",")+")")
	}
	if email := strings.ToLower(strings.TrimSpace(flt.TargetEmail)); email != "" {
		where = append(where, "target_email = ?")
		args = append(args, email)
	}
	if flt.JobID > 0 {
		where = append(where, "job_id = ?")
		args = append(args, flt.JobID)
	}
	lim := flt.Limit
	if lim <= 0 || lim > 500 {
		lim = 100
	}
	q := `SELECT ` + migrationVerifyCols + ` FROM migration_verifications`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, lim)
	return q + ` ORDER BY id DESC LIMIT ?`, args
}

// DeleteMigrationVerification removes a verification report by ID.
func (d *SQLDirectory) DeleteMigrationVerification(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM migration_verifications WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
