package directory

import (
	"database/sql"
	"errors"
	"strings"
)

// OABFile represents one generated OAB artifact or snapshot stored in MariaDB.
type OABFile struct {
	OABGUID   string
	IsSnap    bool
	Filename  string
	Body      []byte
	SHA256    string
	SizeBytes int64
	UpdatedAt int64
}

func validOABFileKey(oabGUID, filename string) bool {
	return strings.TrimSpace(oabGUID) != "" && len(oabGUID) <= 36 &&
		strings.TrimSpace(filename) != "" && len(filename) <= 128 &&
		!strings.ContainsAny(filename, "/\\")
}

// GetOABFile fetches an OAB manifest, LZX bundle, or snapshot file from MariaDB.
func (d *SQLDirectory) GetOABFile(oabGUID string, isSnap bool, filename string) (OABFile, bool, error) {
	if !validOABFileKey(oabGUID, filename) {
		return OABFile{}, false, nil
	}
	var out OABFile
	out.OABGUID = strings.ToLower(oabGUID)
	out.IsSnap = isSnap
	out.Filename = filename
	err := d.db.QueryRow(
		`SELECT body, sha256, size_bytes, updated_at
		   FROM oab_files
		  WHERE oab_guid = ? AND is_snap = ? AND filename = ?`,
		out.OABGUID, boolToTiny(isSnap), filename,
	).Scan(&out.Body, &out.SHA256, &out.SizeBytes, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OABFile{}, false, nil
	}
	if err != nil {
		return OABFile{}, false, err
	}
	return out, true, nil
}

// HasOABFile reports whether the named artifact row exists without loading Body.
func (d *SQLDirectory) HasOABFile(oabGUID string, isSnap bool, filename string) (bool, error) {
	if !validOABFileKey(oabGUID, filename) {
		return false, nil
	}
	var dummy int
	err := d.db.QueryRow(
		`SELECT 1 FROM oab_files WHERE oab_guid = ? AND is_snap = ? AND filename = ? LIMIT 1`,
		strings.ToLower(oabGUID), boolToTiny(isSnap), filename,
	).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// PutOABFile upserts an OAB manifest, LZX bundle, or snapshot file into MariaDB.
func (d *SQLDirectory) PutOABFile(f OABFile) error {
	if !validOABFileKey(f.OABGUID, f.Filename) {
		return errors.New("directory: invalid oab file key")
	}
	guid := strings.ToLower(f.OABGUID)
	digest := f.SHA256
	if digest == "" {
		digest = sha256HexBytes(f.Body)
	}
	sz := f.SizeBytes
	if sz == 0 {
		sz = int64(len(f.Body))
	}
	res, err := d.db.Exec(
		`INSERT INTO oab_files (oab_guid, is_snap, filename, body, sha256, size_bytes, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   body = VALUES(body),
		   sha256 = VALUES(sha256),
		   size_bytes = VALUES(size_bytes),
		   updated_at = VALUES(updated_at)`,
		guid, boolToTiny(f.IsSnap), f.Filename, f.Body, digest, sz, f.UpdatedAt,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// ListOABFiles lists stored filenames for one tenant container and snap flag.
func (d *SQLDirectory) ListOABFiles(oabGUID string, isSnap bool) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT filename FROM oab_files WHERE oab_guid = ? AND is_snap = ? ORDER BY filename`,
		strings.ToLower(oabGUID), boolToTiny(isSnap),
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr != nil {
			return nil, sErr
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// DeleteOABFilesExcept deletes files for (oabGUID, isSnap) not listed in keep.
func (d *SQLDirectory) DeleteOABFilesExcept(oabGUID string, isSnap bool, keep []string) error {
	guid := strings.ToLower(oabGUID)
	if len(keep) == 0 {
		_, err := d.db.Exec(`DELETE FROM oab_files WHERE oab_guid = ? AND is_snap = ?`, guid, boolToTiny(isSnap))
		return err
	}
	ph, args := stringPlaceholders(keep)
	fullArgs := make([]any, 0, 2+len(args))
	fullArgs = append(fullArgs, guid, boolToTiny(isSnap))
	fullArgs = append(fullArgs, args...)
	// #nosec G202 -- ph contains only ? placeholders; all keep names are bound arguments
	q := `DELETE FROM oab_files WHERE oab_guid = ? AND is_snap = ? AND filename NOT IN (` + ph + `)`
	_, err := d.db.Exec(q, fullArgs...)
	return err
}

// DeleteOrphanOABFiles deletes OAB rows whose oab_guid is absent from activeGUIDs.
func (d *SQLDirectory) DeleteOrphanOABFiles(activeGUIDs []string) error {
	if len(activeGUIDs) == 0 {
		_, err := d.db.Exec(`DELETE FROM oab_files`)
		return err
	}
	ph, args := stringPlaceholders(activeGUIDs)
	// #nosec G202 -- ph contains only ? placeholders; all GUIDs are bound arguments
	q := `DELETE FROM oab_files WHERE oab_guid NOT IN (` + ph + `)`
	_, err := d.db.Exec(q, args...)
	return err
}

func stringPlaceholders(vals []string) (string, []any) {
	ph := make([]string, len(vals))
	args := make([]any, len(vals))
	for i := range vals {
		ph[i] = "?"
		args[i] = vals[i]
	}
	return strings.Join(ph, ","), args
}
