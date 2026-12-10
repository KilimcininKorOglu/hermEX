package directory

import (
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// BIMIRootCA holds an operator-installed Mark Verifying Authority (MVA) root CA
// certificate used to validate BIMI VMC/CMC certificates (RFC 9495 / BIMI WG).
type BIMIRootCA struct {
	ID                int64  `json:"id"`
	Label             string `json:"label"`
	CertPEM           string `json:"cert_pem"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	CreatedAt         int64  `json:"created_at"`
}

// AddBIMIRootCA validates a PEM-encoded X.509 CA certificate and stores it in
// bimi_root_cas, returning the persisted record.
func (d *SQLDirectory) AddBIMIRootCA(label, certPEM string) (BIMIRootCA, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return BIMIRootCA{}, errors.New("directory: BIMI root CA label is required")
	}
	cert, normalizedPEM, err := parseBIMIRootCert(certPEM)
	if err != nil {
		return BIMIRootCA{}, err
	}
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	now := time.Now().UnixMilli()
	res, err := d.db.Exec(
		`INSERT INTO bimi_root_cas (label, cert_pem, fingerprint_sha256, created_at) VALUES (?, ?, ?, ?)`,
		label, normalizedPEM, fp, now)
	if err != nil {
		return BIMIRootCA{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return BIMIRootCA{}, err
	}
	return BIMIRootCA{
		ID:                id,
		Label:             label,
		CertPEM:           normalizedPEM,
		FingerprintSHA256: fp,
		CreatedAt:         now,
	}, nil
}

// ListBIMIRootCAs returns all operator-configured BIMI VMC root CAs ordered by ID.
func (d *SQLDirectory) ListBIMIRootCAs() (out []BIMIRootCA, err error) {
	rows, err := d.db.Query(
		`SELECT id, label, cert_pem, fingerprint_sha256, created_at FROM bimi_root_cas ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ca BIMIRootCA
		if err := rows.Scan(&ca.ID, &ca.Label, &ca.CertPEM, &ca.FingerprintSHA256, &ca.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ca)
	}
	return out, rows.Err()
}

// DeleteBIMIRootCA removes a BIMI root CA by ID and reports whether a row existed.
func (d *SQLDirectory) DeleteBIMIRootCA(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM bimi_root_cas WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	return deletedAny(res)
}

func deletedAny(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func parseBIMIRootCert(certPEM string) (*x509.Certificate, string, error) {
	block, extra := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", errors.New("directory: BIMI root CA must be a PEM CERTIFICATE block")
	}
	if len(strings.TrimSpace(string(extra))) > 0 {
		return nil, "", errors.New("directory: BIMI root CA must contain exactly one PEM CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("directory: parse BIMI root CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, "", errors.New("directory: BIMI root certificate must have IsCA=true")
	}
	encoded := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return cert, encoded, nil
}
