package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
)

// Kind constants stored in antispam_artifacts.
const (
	AntispamArtifactBayesModel = "bayes_model"
	AntispamArtifactSARules    = "sa_rules"
)

// AntispamArtifactMeta holds metadata without transferring the full LONGBLOB payload.
type AntispamArtifactMeta struct {
	Kind      string
	SHA256    string
	Version   int64
	UpdatedAt int64
}

func isAllowedAntispamKind(kind string) bool {
	return kind == AntispamArtifactBayesModel || kind == AntispamArtifactSARules
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// GetAntispamArtifactMeta fetches version/hash metadata without reading the payload.
func (d *SQLDirectory) GetAntispamArtifactMeta(kind string) (AntispamArtifactMeta, bool, error) {
	if !isAllowedAntispamKind(kind) {
		return AntispamArtifactMeta{}, false, fmt.Errorf("directory: invalid antispam artifact kind %q", kind)
	}
	var m AntispamArtifactMeta
	err := d.db.QueryRow(
		`SELECT kind, sha256, version, updated_at FROM antispam_artifacts WHERE kind = ?`,
		kind,
	).Scan(&m.Kind, &m.SHA256, &m.Version, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AntispamArtifactMeta{}, false, nil
	}
	if err != nil {
		return AntispamArtifactMeta{}, false, err
	}
	return m, true, nil
}

// GetAntispamArtifact returns the stored bytes and metadata for kind.
func (d *SQLDirectory) GetAntispamArtifact(kind string) ([]byte, AntispamArtifactMeta, bool, error) {
	if !isAllowedAntispamKind(kind) {
		return nil, AntispamArtifactMeta{}, false, fmt.Errorf("directory: invalid antispam artifact kind %q", kind)
	}
	var body []byte
	var m AntispamArtifactMeta
	err := d.db.QueryRow(
		`SELECT kind, body, sha256, version, updated_at FROM antispam_artifacts WHERE kind = ?`,
		kind,
	).Scan(&m.Kind, &body, &m.SHA256, &m.Version, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, AntispamArtifactMeta{}, false, nil
	}
	if err != nil {
		return nil, AntispamArtifactMeta{}, false, err
	}
	return body, m, true, nil
}

// SaveAntispamArtifact stores or updates the shared antispam artifact, bumping version.
func (d *SQLDirectory) SaveAntispamArtifact(kind string, body []byte, updatedAt int64) (AntispamArtifactMeta, error) {
	if !isAllowedAntispamKind(kind) {
		return AntispamArtifactMeta{}, fmt.Errorf("directory: invalid antispam artifact kind %q", kind)
	}
	if len(body) == 0 {
		return AntispamArtifactMeta{}, errors.New("directory: antispam artifact body is empty")
	}
	digest := sha256HexBytes(body)
	res, err := d.db.Exec(
		`INSERT INTO antispam_artifacts (kind, body, sha256, version, updated_at)
		 VALUES (?, ?, ?, 1, ?)
		 ON DUPLICATE KEY UPDATE
		   body = VALUES(body),
		   sha256 = VALUES(sha256),
		   version = version + 1,
		   updated_at = VALUES(updated_at)`,
		kind, body, digest, updatedAt,
	)
	if err != nil {
		return AntispamArtifactMeta{}, err
	}
	if err := checkExecResult(res); err != nil {
		return AntispamArtifactMeta{}, err
	}
	meta, found, err := d.GetAntispamArtifactMeta(kind)
	if err != nil || !found {
		return AntispamArtifactMeta{Kind: kind, SHA256: digest, Version: 1, UpdatedAt: updatedAt}, err
	}
	return meta, nil
}

// SeedAntispamArtifactIfEmpty inserts an artifact only when no row exists for kind.
func (d *SQLDirectory) SeedAntispamArtifactIfEmpty(kind string, body []byte, updatedAt int64) (bool, error) {
	if !isAllowedAntispamKind(kind) {
		return false, fmt.Errorf("directory: invalid antispam artifact kind %q", kind)
	}
	if len(body) == 0 {
		return false, errors.New("directory: antispam artifact seed is empty")
	}
	digest := sha256HexBytes(body)
	res, err := d.db.Exec(
		`INSERT IGNORE INTO antispam_artifacts (kind, body, sha256, version, updated_at)
		 VALUES (?, ?, ?, 1, ?)`,
		kind, body, digest, updatedAt,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
