package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/browserreport"
	"hermex/internal/tlsech"
)

// TransportSecuritySettings holds dynamic HTTP/3, TLS ECH, and browser
// reporting (Reporting-Endpoints / NEL) settings managed from the Admin Panel.
type TransportSecuritySettings struct {
	HTTP3Enabled        bool    `json:"http3_enabled"`
	ECHEnabled          bool    `json:"ech_enabled"`
	ECHPublicName       string  `json:"ech_public_name"`
	ECHActiveConfigID   int     `json:"ech_active_config_id"`
	CSPReportEnabled    bool    `json:"csp_report_enabled"`
	NELEnabled          bool    `json:"nel_enabled"`
	NELMaxAge           int     `json:"nel_max_age"`
	NELSuccessFraction  float64 `json:"nel_success_fraction"`
	NELFailureFraction  float64 `json:"nel_failure_fraction"`
	ReportRetentionDays int     `json:"report_retention_days"`
	UpdatedAt           int64   `json:"updated_at"`
}

// DefaultTransportSecuritySettings returns safe defaults with HTTP/3 and ECH
// opt-in (off) and privacy-scrubbed CSP/NEL reporting enabled.
func DefaultTransportSecuritySettings() TransportSecuritySettings {
	return TransportSecuritySettings{
		HTTP3Enabled:        false,
		ECHEnabled:          false,
		CSPReportEnabled:    true,
		NELEnabled:          true,
		NELMaxAge:           86400,
		NELSuccessFraction:  0,
		NELFailureFraction:  1.0,
		ReportRetentionDays: 30,
	}
}

// ECHKey represents a full RFC 9849 ECH keypair (including unwrapped private
// key for the gateway TLS listener; never serialize directly to admin APIs).
type ECHKey struct {
	ID            int64  `json:"id"`
	ConfigID      uint8  `json:"config_id"`
	PublicName    string `json:"public_name"`
	KEMID         uint16 `json:"kem_id"`
	ConfigListB64 string `json:"config_list_b64"`
	PrivateKeyB64 string `json:"-"`
	Status        string `json:"status"`
	SendAsRetry   bool   `json:"send_as_retry"`
	CreatedAt     int64  `json:"created_at"`
	RotatedAt     int64  `json:"rotated_at"`
}

// ECHKeySummary is the public, secret-free view of a stored ECH key.
type ECHKeySummary struct {
	ID            int64  `json:"id"`
	ConfigID      uint8  `json:"config_id"`
	PublicName    string `json:"public_name"`
	KEMID         uint16 `json:"kem_id"`
	ConfigListB64 string `json:"config_list_b64"`
	Status        string `json:"status"`
	SendAsRetry   bool   `json:"send_as_retry"`
	CreatedAt     int64  `json:"created_at"`
	RotatedAt     int64  `json:"rotated_at"`
}

// BrowserSecurityReport is one persisted, privacy-scrubbed CSP or NEL report.
type BrowserSecurityReport struct {
	ID                 int64  `json:"id"`
	Kind               string `json:"kind"`
	Host               string `json:"host"`
	DocumentURI        string `json:"document_uri"`
	BlockedURI         string `json:"blocked_uri"`
	EffectiveDirective string `json:"effective_directive"`
	Disposition        string `json:"disposition"`
	NELType            string `json:"nel_type"`
	StatusCode         int    `json:"status_code"`
	UserAgent          string `json:"user_agent"`
	ClientPrefix       string `json:"client_prefix"`
	RawJSON            string `json:"raw_json"`
	CreatedAt          int64  `json:"created_at"`
}

// BrowserSecurityReportFilter filters stored browser security reports.
type BrowserSecurityReportFilter struct {
	Kind  string
	Host  string
	Limit int
}

// BrowserSecurityReportSummary aggregates CSP/NEL report counts.
type BrowserSecurityReportSummary struct {
	Total    int64            `json:"total"`
	CSPCount int64            `json:"csp_count"`
	NELCount int64            `json:"nel_count"`
	ByHost   map[string]int64 `json:"by_host"`
	SinceMs  int64            `json:"since_ms"`
}

func validateNELBounds(s *TransportSecuritySettings) error {
	if s.NELMaxAge < 60 || s.NELMaxAge > 2592000 {
		return errors.New("directory: nel_max_age must be between 60 and 2592000")
	}
	if s.NELSuccessFraction < 0 || s.NELSuccessFraction > 1 {
		return errors.New("directory: nel_success_fraction must be between 0 and 1")
	}
	if s.NELFailureFraction < 0 || s.NELFailureFraction > 1 {
		return errors.New("directory: nel_failure_fraction must be between 0 and 1")
	}
	return nil
}

// ValidateTransportSecuritySettings checks numeric bounds and ECH public_name.
func ValidateTransportSecuritySettings(s *TransportSecuritySettings) error {
	name := strings.TrimSpace(s.ECHPublicName)
	if name != "" {
		clean, err := tlsech.ValidatePublicName(name)
		if err != nil {
			return fmt.Errorf("directory: invalid ech_public_name: %w", err)
		}
		s.ECHPublicName = clean
	} else {
		s.ECHPublicName = ""
	}
	if err := validateNELBounds(s); err != nil {
		return err
	}
	if s.ReportRetentionDays < 1 || s.ReportRetentionDays > 365 {
		return errors.New("directory: report_retention_days must be between 1 and 365")
	}
	if s.ECHActiveConfigID < 0 || s.ECHActiveConfigID > 255 {
		return errors.New("directory: ech_active_config_id must be between 0 and 255")
	}
	return nil
}

// GetTransportSecuritySettings returns dynamic HTTP/3, ECH, and reporting settings.
func (d *SQLDirectory) GetTransportSecuritySettings() (TransportSecuritySettings, bool, error) {
	var (
		s                 TransportSecuritySettings
		h3, ech, csp, nel int
	)
	err := d.db.QueryRow(`SELECT http3_enabled, ech_enabled, ech_public_name, ech_active_config_id,
		csp_report_enabled, nel_enabled, nel_max_age, nel_success_fraction, nel_failure_fraction,
		report_retention_days, updated_at
		FROM transport_security_settings WHERE id = 1`).Scan(
		&h3, &ech, &s.ECHPublicName, &s.ECHActiveConfigID,
		&csp, &nel, &s.NELMaxAge, &s.NELSuccessFraction, &s.NELFailureFraction,
		&s.ReportRetentionDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultTransportSecuritySettings(), false, nil
	}
	if err != nil {
		return TransportSecuritySettings{}, false, err
	}
	s.HTTP3Enabled = h3 != 0
	s.ECHEnabled = ech != 0
	s.CSPReportEnabled = csp != 0
	s.NELEnabled = nel != 0
	return s, true, nil
}

// SetTransportSecuritySettings validates and persists HTTP/3, ECH, and reporting settings.
func (d *SQLDirectory) SetTransportSecuritySettings(s TransportSecuritySettings) error {
	if err := ValidateTransportSecuritySettings(&s); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err := d.db.Exec(`INSERT INTO transport_security_settings
		(id, http3_enabled, ech_enabled, ech_public_name, ech_active_config_id,
		 csp_report_enabled, nel_enabled, nel_max_age, nel_success_fraction,
		 nel_failure_fraction, report_retention_days, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
		 http3_enabled = VALUES(http3_enabled),
		 ech_enabled = VALUES(ech_enabled),
		 ech_public_name = VALUES(ech_public_name),
		 ech_active_config_id = VALUES(ech_active_config_id),
		 csp_report_enabled = VALUES(csp_report_enabled),
		 nel_enabled = VALUES(nel_enabled),
		 nel_max_age = VALUES(nel_max_age),
		 nel_success_fraction = VALUES(nel_success_fraction),
		 nel_failure_fraction = VALUES(nel_failure_fraction),
		 report_retention_days = VALUES(report_retention_days),
		 updated_at = VALUES(updated_at)`,
		boolToInt(s.HTTP3Enabled), boolToInt(s.ECHEnabled), s.ECHPublicName, s.ECHActiveConfigID,
		boolToInt(s.CSPReportEnabled), boolToInt(s.NELEnabled), s.NELMaxAge, s.NELSuccessFraction,
		s.NELFailureFraction, s.ReportRetentionDays, now,
	)
	return err
}

// ListECHKeys lists stored ECH keys without private key material.
func (d *SQLDirectory) ListECHKeys() ([]ECHKeySummary, error) {
	rows, err := d.db.Query(`SELECT id, config_id, public_name, kem_id, config_list_b64, status,
		send_as_retry, created_at, COALESCE(rotated_at, 0)
		FROM ech_keys ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("ListECHKeys", cErr)
		}
	}()
	out := make([]ECHKeySummary, 0)
	for rows.Next() {
		var (
			k     ECHKeySummary
			retry int
		)
		if err := rows.Scan(&k.ID, &k.ConfigID, &k.PublicName, &k.KEMID, &k.ConfigListB64,
			&k.Status, &retry, &k.CreatedAt, &k.RotatedAt); err != nil {
			return nil, err
		}
		k.SendAsRetry = retry != 0
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListActiveECHKeys returns active and retiring ECH keys with unwrapped private
// keys so the gateway can decrypt in-flight ECH ClientHello messages during rotation.
func (d *SQLDirectory) ListActiveECHKeys() ([]ECHKey, error) {
	rows, err := d.db.Query(`SELECT id, config_id, public_name, kem_id, config_list_b64,
		private_key_enc, status, send_as_retry, created_at, COALESCE(rotated_at, 0)
		FROM ech_keys WHERE status IN ('active', 'retiring')
		ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("ListActiveECHKeys", cErr)
		}
	}()
	out := make([]ECHKey, 0)
	for rows.Next() {
		k, err := d.scanECHKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (d *SQLDirectory) scanECHKey(rows *sql.Rows) (ECHKey, error) {
	var (
		k     ECHKey
		enc   string
		retry int
	)
	if err := rows.Scan(&k.ID, &k.ConfigID, &k.PublicName, &k.KEMID, &k.ConfigListB64,
		&enc, &k.Status, &retry, &k.CreatedAt, &k.RotatedAt); err != nil {
		return ECHKey{}, err
	}
	plain, err := d.unwrapKey(wrapECHPrivateKey, enc)
	if err != nil {
		return ECHKey{}, err
	}
	k.PrivateKeyB64 = plain.plain
	k.SendAsRetry = retry != 0
	return k, nil
}

// RotateECHKey marks existing active keys as retiring (not advertised as retry),
// inserts a new active ECH key wrapped with key_secret, and updates settings.
func (d *SQLDirectory) RotateECHKey(k ECHKey) (int64, error) {
	cleanName, err := tlsech.ValidatePublicName(k.PublicName)
	if err != nil {
		return 0, err
	}
	if _, err := tlsech.BuildTLSKey(k.ConfigListB64, k.PrivateKeyB64, true); err != nil {
		return 0, err
	}
	enc, err := d.wrapKey(wrapECHPrivateKey, k.PrivateKeyB64)
	if err != nil {
		return 0, err
	}
	return d.insertRotatedECHKey(k, cleanName, enc)
}

func (d *SQLDirectory) insertRotatedECHKey(k ECHKey, cleanName, enc string) (int64, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() {
		if rErr := tx.Rollback(); rErr != nil && !errors.Is(rErr, sql.ErrTxDone) {
			return
		}
	}()
	now := time.Now().UnixMilli()
	if _, err := tx.Exec(`UPDATE ech_keys SET status = 'retiring', send_as_retry = 0, rotated_at = ? WHERE status = 'active'`, now); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO ech_keys (config_id, public_name, kem_id, config_list_b64, private_key_enc, status, send_as_retry, created_at)
		VALUES (?, ?, ?, ?, ?, 'active', 1, ?)`,
		k.ConfigID, cleanName, k.KEMID, k.ConfigListB64, enc, now)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO transport_security_settings
		(id, ech_public_name, ech_active_config_id, updated_at)
		VALUES (1, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
		 ech_public_name = VALUES(ech_public_name),
		 ech_active_config_id = VALUES(ech_active_config_id),
		 updated_at = VALUES(updated_at)`,
		cleanName, int(k.ConfigID), now); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// DeleteECHKey deletes a stored ECH key by ID.
func (d *SQLDirectory) DeleteECHKey(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM ech_keys WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecordBrowserSecurityReport inserts one privacy-scrubbed CSP or NEL report.
func (d *SQLDirectory) RecordBrowserSecurityReport(r BrowserSecurityReport) error {
	kind := strings.ToLower(strings.TrimSpace(r.Kind))
	if kind != browserreport.KindCSP && kind != browserreport.KindNEL {
		return fmt.Errorf("directory: invalid browser report kind %q", r.Kind)
	}
	ts := r.CreatedAt
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}
	_, err := d.db.Exec(`INSERT INTO browser_security_reports
		(kind, host, document_uri, blocked_uri, effective_directive, disposition,
		 nel_type, status_code, user_agent, client_prefix, raw_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		kind, clipStr(r.Host, 255), clipStr(r.DocumentURI, 512), clipStr(r.BlockedURI, 512),
		clipStr(r.EffectiveDirective, 128), clipStr(r.Disposition, 32), clipStr(r.NELType, 128),
		r.StatusCode, clipStr(r.UserAgent, 255), clipStr(r.ClientPrefix, 64),
		clipStr(r.RawJSON, browserreport.MaxRawJSONBytes), ts,
	)
	return err
}

// ListBrowserSecurityReports returns recent CSP/NEL reports matching the filter.
func (d *SQLDirectory) ListBrowserSecurityReports(f BrowserSecurityReportFilter) ([]BrowserSecurityReport, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	query, args := buildBrowserReportQuery(f, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("ListBrowserSecurityReports", cErr)
		}
	}()
	out := make([]BrowserSecurityReport, 0)
	for rows.Next() {
		var r BrowserSecurityReport
		if err := rows.Scan(&r.ID, &r.Kind, &r.Host, &r.DocumentURI, &r.BlockedURI,
			&r.EffectiveDirective, &r.Disposition, &r.NELType, &r.StatusCode,
			&r.UserAgent, &r.ClientPrefix, &r.RawJSON, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func buildBrowserReportQuery(f BrowserSecurityReportFilter, limit int) (string, []any) {
	clauses := make([]string, 0, 2)
	args := make([]any, 0, 3)
	if kind := strings.ToLower(strings.TrimSpace(f.Kind)); kind == browserreport.KindCSP || kind == browserreport.KindNEL {
		clauses = append(clauses, "kind = ?")
		args = append(args, kind)
	}
	if host := strings.ToLower(strings.TrimSpace(f.Host)); host != "" {
		clauses = append(clauses, "host = ?")
		args = append(args, host)
	}
	sqlText := `SELECT id, kind, host, document_uri, blocked_uri, effective_directive, disposition,
		nel_type, status_code, user_agent, client_prefix, raw_json, created_at
		FROM browser_security_reports`
	if len(clauses) > 0 {
		sqlText += " WHERE " + strings.Join(clauses, " AND ")
	}
	sqlText += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	return sqlText, args
}

// PruneBrowserSecurityReports removes reports older than cutoffMs.
func (d *SQLDirectory) PruneBrowserSecurityReports(cutoffMs int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM browser_security_reports WHERE created_at < ?`, cutoffMs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SummarizeBrowserSecurityReports aggregates report counts since sinceMs.
func (d *SQLDirectory) SummarizeBrowserSecurityReports(sinceMs int64) (BrowserSecurityReportSummary, error) {
	sum := BrowserSecurityReportSummary{ByHost: map[string]int64{}, SinceMs: sinceMs}
	rows, err := d.db.Query(`SELECT kind, host, COUNT(*) FROM browser_security_reports WHERE created_at >= ? GROUP BY kind, host`, sinceMs)
	if err != nil {
		return sum, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("SummarizeBrowserSecurityReports", cErr)
		}
	}()
	for rows.Next() {
		var (
			kind, host string
			cnt        int64
		)
		if err := rows.Scan(&kind, &host, &cnt); err != nil {
			return sum, err
		}
		sum.Total += cnt
		switch kind {
		case browserreport.KindCSP:
			sum.CSPCount += cnt
		case browserreport.KindNEL:
			sum.NELCount += cnt
		}
		sum.ByHost[host] += cnt
	}
	return sum, rows.Err()
}

func clipStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
