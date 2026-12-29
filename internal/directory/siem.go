package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SIEM sink kinds, wire formats, Syslog framing modes, and defaults.
const (
	SIEMKindSyslogTLS = "syslog_tls"
	SIEMKindSplunkHEC = "splunk_hec"

	SIEMFormatRFC5424    = "rfc5424"
	SIEMFormatCEF        = "cef"
	SIEMFormatLEEF       = "leef"
	SIEMFormatSplunkJSON = "splunk_json"

	SIEMFramingOctetCounting = "octet_counting"
	SIEMFramingNewline       = "newline"

	DefaultSIEMFacility           = 13 // RFC 5424 log audit
	DefaultSIEMAppName            = "hermEX"
	DefaultSIEMBatchSize          = 100
	MaxSIEMBatchSize              = 1000
	DefaultSIEMAutoPauseThreshold = 20
	DefaultSIEMGapGraceSec        = 15
)

// SIEMSink configures one real-time audit streaming destination (RFC 5424 TLS Syslog, CEF, LEEF, or Splunk HEC).
type SIEMSink struct {
	ID                 int64           `json:"id"`
	Name               string          `json:"name"`
	Kind               string          `json:"kind"`
	Format             string          `json:"format"`
	Endpoint           string          `json:"endpoint"`
	Framing            string          `json:"framing"`
	Facility           int             `json:"facility"`
	AppName            string          `json:"app_name"`
	HECToken           string          `json:"-"`
	HECTokenSet        bool            `json:"hec_token_set"`
	HECIndex           string          `json:"hec_index"`
	HECSource          string          `json:"hec_source"`
	HECSourcetype      string          `json:"hec_sourcetype"`
	CACertPEM          string          `json:"ca_cert_pem,omitempty"`
	CACertSet          bool            `json:"ca_cert_set"`
	ClientCertPEM      string          `json:"client_cert_pem,omitempty"`
	ClientKeyPEM       string          `json:"-"`
	ClientCertSet      bool            `json:"client_cert_set"`
	InsecureSkipVerify bool            `json:"insecure_skip_verify"`
	AllowInternal      bool            `json:"allow_internal"`
	Sources            []string        `json:"sources"`
	Categories         []string        `json:"categories"`
	Outcomes           []string        `json:"outcomes"`
	BatchSize          int             `json:"batch_size"`
	Enabled            bool            `json:"enabled"`
	Paused             bool            `json:"paused"`
	PausedReason       string          `json:"paused_reason"`
	LastSentAuditID    int64           `json:"last_sent_audit_id"`
	PendingGaps        map[int64]int64 `json:"pending_gaps,omitempty"`
	ConsecutiveFails   int             `json:"consecutive_fails"`
	NextAttemptAt      int64           `json:"next_attempt_at"`
	EventsSent         int64           `json:"events_sent"`
	LastSentAt         int64           `json:"last_sent_at"`
	LastError          string          `json:"last_error"`
	CreatedAt          int64           `json:"created_at"`
	UpdatedAt          int64           `json:"updated_at"`
}

// ValidSIEMKind reports whether kind is a supported SIEM transport.
func ValidSIEMKind(kind string) bool {
	return kind == SIEMKindSyslogTLS || kind == SIEMKindSplunkHEC
}

// ValidSIEMFormat reports whether format is valid for the given SIEM transport kind.
func ValidSIEMFormat(kind, format string) bool {
	switch kind {
	case SIEMKindSyslogTLS:
		return format == SIEMFormatRFC5424 || format == SIEMFormatCEF || format == SIEMFormatLEEF
	case SIEMKindSplunkHEC:
		return format == SIEMFormatSplunkJSON || format == SIEMFormatCEF || format == SIEMFormatLEEF || format == SIEMFormatRFC5424
	default:
		return false
	}
}

// ValidSIEMFraming reports whether framing is a valid RFC 5425/6587 framing mode.
func ValidSIEMFraming(framing string) bool {
	return framing == SIEMFramingOctetCounting || framing == SIEMFramingNewline
}

// SIEMSinkMatchesAudit reports whether ev passes the sink's optional source/category/outcome filters.
func SIEMSinkMatchesAudit(s SIEMSink, ev AuditEvent) bool {
	if len(s.Sources) > 0 && !slices.Contains(s.Sources, ev.Source) {
		return false
	}
	if len(s.Categories) > 0 && !slices.Contains(s.Categories, ev.Category) {
		return false
	}
	if len(s.Outcomes) > 0 && !slices.Contains(s.Outcomes, ev.Outcome) {
		return false
	}
	return true
}

const siemSinkCols = `id, name, kind, format, endpoint, framing, facility, app_name,
	hec_token_enc, hec_index, hec_source, hec_sourcetype, ca_cert_pem, client_cert_pem, client_key_enc,
	insecure_skip_verify, allow_internal, sources_json, categories_json, outcomes_json,
	batch_size, enabled, paused, paused_reason, last_sent_audit_id, pending_gaps_json,
	consecutive_fails, next_attempt_at, events_sent, last_sent_at, last_error, created_at, updated_at`

func normalizeSIEMSink(s SIEMSink) (SIEMSink, error) {
	s.Name = strings.TrimSpace(s.Name)
	s.Kind = strings.ToLower(strings.TrimSpace(s.Kind))
	s.Format = strings.ToLower(strings.TrimSpace(s.Format))
	s.Endpoint = strings.TrimSpace(s.Endpoint)
	s.Framing = strings.ToLower(strings.TrimSpace(s.Framing))
	if s.Name == "" || s.Endpoint == "" {
		return s, errors.New("directory: siem sink name and endpoint are required")
	}
	if !ValidSIEMKind(s.Kind) {
		return s, fmt.Errorf("directory: unsupported siem kind %q", s.Kind)
	}
	applySIEMSinkDefaults(&s)
	if !ValidSIEMFormat(s.Kind, s.Format) {
		return s, fmt.Errorf("directory: unsupported siem format %q for kind %q", s.Format, s.Kind)
	}
	if !ValidSIEMFraming(s.Framing) {
		return s, fmt.Errorf("directory: unsupported syslog framing %q", s.Framing)
	}
	s.Sources = cleanStringFilterList(s.Sources)
	s.Categories = cleanStringFilterList(s.Categories)
	s.Outcomes = cleanStringFilterList(s.Outcomes)
	return s, nil
}

func applySIEMSinkDefaults(s *SIEMSink) {
	if s.Format == "" {
		if s.Kind == SIEMKindSplunkHEC {
			s.Format = SIEMFormatSplunkJSON
		} else {
			s.Format = SIEMFormatRFC5424
		}
	}
	if s.Framing == "" {
		s.Framing = SIEMFramingOctetCounting
	}
	if s.Facility < 0 || s.Facility > 23 {
		s.Facility = DefaultSIEMFacility
	}
	s.AppName = capString(strings.TrimSpace(s.AppName), 48)
	if s.AppName == "" {
		s.AppName = DefaultSIEMAppName
	}
	s.HECIndex = capString(strings.TrimSpace(s.HECIndex), 128)
	s.HECSource = capString(strings.TrimSpace(s.HECSource), 128)
	if s.HECSource == "" {
		s.HECSource = "hermex:audit"
	}
	s.HECSourcetype = capString(strings.TrimSpace(s.HECSourcetype), 128)
	if s.HECSourcetype == "" {
		s.HECSourcetype = "hermex:audit"
	}
	s.BatchSize = clampSIEMBatchSize(s.BatchSize)
}

func clampSIEMBatchSize(n int) int {
	if n <= 0 {
		return DefaultSIEMBatchSize
	}
	return min(n, MaxSIEMBatchSize)
}

func cleanStringFilterList(in []string) []string {
	var out []string
	for i := range in {
		if v := strings.TrimSpace(in[i]); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func encodeJSONList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func decodeJSONList(raw string) []string {
	var out []string
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func encodePendingGaps(gaps map[int64]int64) string {
	if len(gaps) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(gaps)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func decodePendingGaps(raw string) map[int64]int64 {
	if strings.TrimSpace(raw) == "" {
		return map[int64]int64{}
	}
	var out map[int64]int64
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[int64]int64{}
	}
	return out
}

func (d *SQLDirectory) scanSIEMSink(row interface{ Scan(...any) error }) (SIEMSink, error) {
	var s SIEMSink
	var hecEnc, keyEnc, srcJSON, catJSON, outJSON, gapsJSON string
	err := row.Scan(
		&s.ID, &s.Name, &s.Kind, &s.Format, &s.Endpoint, &s.Framing, &s.Facility, &s.AppName,
		&hecEnc, &s.HECIndex, &s.HECSource, &s.HECSourcetype, &s.CACertPEM, &s.ClientCertPEM, &keyEnc,
		&s.InsecureSkipVerify, &s.AllowInternal, &srcJSON, &catJSON, &outJSON,
		&s.BatchSize, &s.Enabled, &s.Paused, &s.PausedReason, &s.LastSentAuditID, &gapsJSON,
		&s.ConsecutiveFails, &s.NextAttemptAt, &s.EventsSent, &s.LastSentAt, &s.LastError,
		&s.CreatedAt, &s.UpdatedAt,
	)
	if err != nil {
		return SIEMSink{}, err
	}
	if err = d.unwrapSIEMSinkSecrets(&s, hecEnc, keyEnc); err != nil {
		return SIEMSink{}, err
	}
	s.CACertSet = strings.TrimSpace(s.CACertPEM) != ""
	s.ClientCertSet = strings.TrimSpace(s.ClientCertPEM) != "" && s.ClientKeyPEM != ""
	s.Sources = decodeJSONList(srcJSON)
	s.Categories = decodeJSONList(catJSON)
	s.Outcomes = decodeJSONList(outJSON)
	s.PendingGaps = decodePendingGaps(gapsJSON)
	return s, nil
}

func (d *SQLDirectory) unwrapSIEMSinkSecrets(s *SIEMSink, hecEnc, keyEnc string) error {
	if hecEnc != "" {
		unw, err := d.unwrapKey(wrapSIEMHECToken, hecEnc)
		if err != nil {
			return err
		}
		s.HECToken = unw.plain
		s.HECTokenSet = unw.plain != ""
	}
	if keyEnc != "" {
		unw, err := d.unwrapKey(wrapSIEMClientKey, keyEnc)
		if err != nil {
			return err
		}
		s.ClientKeyPEM = unw.plain
	}
	return nil
}

func (d *SQLDirectory) wrapSIEMSinkSecrets(s SIEMSink) (hecEnc, keyEnc string, err error) {
	if s.HECToken != "" {
		hecEnc, err = d.wrapKey(wrapSIEMHECToken, s.HECToken)
		if err != nil {
			return "", "", err
		}
	}
	if s.ClientKeyPEM != "" {
		keyEnc, err = d.wrapKey(wrapSIEMClientKey, s.ClientKeyPEM)
		if err != nil {
			return "", "", err
		}
	}
	return hecEnc, keyEnc, nil
}

// MaxAuditEventID returns the highest audit_events.id currently stored (0 when empty).
func (d *SQLDirectory) MaxAuditEventID() (int64, error) {
	var id int64
	err := d.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM audit_events`).Scan(&id)
	return id, err
}

// ListSIEMSinks returns all configured SIEM streaming sinks ordered by id.
func (d *SQLDirectory) ListSIEMSinks() (out []SIEMSink, err error) {
	rows, err := d.db.Query(`SELECT ` + siemSinkCols + ` FROM siem_sinks ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SIEMSink{}
	for rows.Next() {
		s, sErr := d.scanSIEMSink(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListDueSIEMSinks returns enabled, unpaused SIEM sinks whose retry backoff has elapsed.
func (d *SQLDirectory) ListDueSIEMSinks(now int64) (out []SIEMSink, err error) {
	rows, err := d.db.Query(
		`SELECT `+siemSinkCols+` FROM siem_sinks WHERE enabled = 1 AND paused = 0 AND next_attempt_at <= ? ORDER BY id ASC`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SIEMSink{}
	for rows.Next() {
		s, sErr := d.scanSIEMSink(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetSIEMSink fetches one SIEM streaming sink by id.
func (d *SQLDirectory) GetSIEMSink(id int64) (SIEMSink, bool, error) {
	row := d.db.QueryRow(`SELECT `+siemSinkCols+` FROM siem_sinks WHERE id = ?`, id)
	s, err := d.scanSIEMSink(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SIEMSink{}, false, nil
	}
	if err != nil {
		return SIEMSink{}, false, err
	}
	return s, true, nil
}

// CreateSIEMSink inserts a new SIEM streaming sink with encrypted secrets.
func (d *SQLDirectory) CreateSIEMSink(s SIEMSink) (int64, error) {
	norm, err := normalizeSIEMSink(s)
	if err != nil {
		return 0, err
	}
	hecEnc, keyEnc, err := d.wrapSIEMSinkSecrets(norm)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO siem_sinks (
			name, kind, format, endpoint, framing, facility, app_name,
			hec_token_enc, hec_index, hec_source, hec_sourcetype, ca_cert_pem, client_cert_pem, client_key_enc,
			insecure_skip_verify, allow_internal, sources_json, categories_json, outcomes_json,
			batch_size, enabled, paused, paused_reason, last_sent_audit_id, pending_gaps_json,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		norm.Name, norm.Kind, norm.Format, norm.Endpoint, norm.Framing, norm.Facility, norm.AppName,
		hecEnc, norm.HECIndex, norm.HECSource, norm.HECSourcetype, norm.CACertPEM, norm.ClientCertPEM, keyEnc,
		norm.InsecureSkipVerify, norm.AllowInternal,
		encodeJSONList(norm.Sources), encodeJSONList(norm.Categories), encodeJSONList(norm.Outcomes),
		norm.BatchSize, norm.Enabled, norm.Paused, norm.PausedReason, norm.LastSentAuditID,
		encodePendingGaps(norm.PendingGaps), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateSIEMSink updates an existing SIEM sink while preserving omitted secrets.
func (d *SQLDirectory) UpdateSIEMSink(s SIEMSink) (bool, error) {
	cur, found, err := d.GetSIEMSink(s.ID)
	if err != nil || !found {
		return false, err
	}
	if s.HECToken == "" && s.HECTokenSet {
		s.HECToken = cur.HECToken
	}
	if s.ClientKeyPEM == "" && s.ClientCertSet {
		s.ClientKeyPEM = cur.ClientKeyPEM
	}
	norm, err := normalizeSIEMSink(s)
	if err != nil {
		return false, err
	}
	hecEnc, keyEnc, err := d.wrapSIEMSinkSecrets(norm)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE siem_sinks SET
			name = ?, kind = ?, format = ?, endpoint = ?, framing = ?, facility = ?, app_name = ?,
			hec_token_enc = ?, hec_index = ?, hec_source = ?, hec_sourcetype = ?,
			ca_cert_pem = ?, client_cert_pem = ?, client_key_enc = ?,
			insecure_skip_verify = ?, allow_internal = ?,
			sources_json = ?, categories_json = ?, outcomes_json = ?,
			batch_size = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		norm.Name, norm.Kind, norm.Format, norm.Endpoint, norm.Framing, norm.Facility, norm.AppName,
		hecEnc, norm.HECIndex, norm.HECSource, norm.HECSourcetype,
		norm.CACertPEM, norm.ClientCertPEM, keyEnc,
		norm.InsecureSkipVerify, norm.AllowInternal,
		encodeJSONList(norm.Sources), encodeJSONList(norm.Categories), encodeJSONList(norm.Outcomes),
		norm.BatchSize, norm.Enabled, time.Now().Unix(), norm.ID,
	)
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	return n > 0, rErr
}

// DeleteSIEMSink deletes a SIEM sink by id.
func (d *SQLDirectory) DeleteSIEMSink(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM siem_sinks WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	return n > 0, rErr
}

// SetSIEMSinkPaused pauses or resumes a SIEM sink (resuming clears consecutive failures and backoff).
func (d *SQLDirectory) SetSIEMSinkPaused(id int64, paused bool, reason string) (bool, error) {
	now := time.Now().Unix()
	var res sql.Result
	var err error
	if paused {
		res, err = d.db.Exec(
			`UPDATE siem_sinks SET paused = 1, paused_reason = ?, updated_at = ? WHERE id = ?`,
			capString(strings.TrimSpace(reason), 255), now, id,
		)
	} else {
		res, err = d.db.Exec(
			`UPDATE siem_sinks SET paused = 0, paused_reason = '', consecutive_fails = 0, next_attempt_at = 0, last_error = '', updated_at = ? WHERE id = ?`,
			now, id,
		)
	}
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	return n > 0, rErr
}

// ListAuditEventsForSIEM returns pending gap IDs plus up to limit audit events with id > afterID in ascending order.
func (d *SQLDirectory) ListAuditEventsForSIEM(afterID int64, gapIDs []int64, limit int) (out []AuditEvent, err error) {
	limit = clampSIEMBatchSize(limit)
	out = []AuditEvent{}
	if len(gapIDs) > 0 {
		gapEvents, gErr := d.listAuditEventsByIDs(gapIDs)
		if gErr != nil {
			return nil, gErr
		}
		out = append(out, gapEvents...)
	}
	rows, err := d.db.Query(
		`SELECT `+auditSelectCols+` FROM audit_events WHERE id > ? ORDER BY id ASC LIMIT ?`,
		afterID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		ev, sErr := scanAuditEvent(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) listAuditEventsByIDs(ids []int64) (out []AuditEvent, err error) {
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		marks[i] = "?"
		args[i] = ids[i]
	}
	rows, err := d.db.Query(
		// #nosec G202 -- marks contains only "?" placeholders
		`SELECT `+auditSelectCols+` FROM audit_events WHERE id IN (`+strings.Join(marks, ",")+`) ORDER BY id ASC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		ev, sErr := scanAuditEvent(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// UpdateSIEMSinkSuccess advances a sink's cursor, pending gap map, and delivery statistics.
func (d *SQLDirectory) UpdateSIEMSinkSuccess(id, lastAuditID int64, pendingGaps map[int64]int64, sentDelta int64, now int64) error {
	res, err := d.db.Exec(
		`UPDATE siem_sinks SET
			last_sent_audit_id = ?, pending_gaps_json = ?,
			consecutive_fails = 0, next_attempt_at = 0, last_error = '',
			events_sent = events_sent + ?, last_sent_at = ?, updated_at = ?
		WHERE id = ?`,
		lastAuditID, encodePendingGaps(pendingGaps), sentDelta, now, now, id,
	)
	if err == nil && res == nil {
		return errors.New("directory: unexpected nil exec result")
	}
	return err
}

// UpdateSIEMSinkFailure increments consecutive failure count, schedules retry backoff, and auto-pauses at threshold.
func (d *SQLDirectory) UpdateSIEMSinkFailure(id int64, errMsg string, nextAttemptAt int64, autoPauseThreshold int, now int64) (bool, error) {
	if autoPauseThreshold <= 0 {
		autoPauseThreshold = DefaultSIEMAutoPauseThreshold
	}
	var fails int
	if err := d.db.QueryRow(`SELECT consecutive_fails FROM siem_sinks WHERE id = ?`, id).Scan(&fails); err != nil {
		return false, err
	}
	nextFails := fails + 1
	paused := nextFails >= autoPauseThreshold
	reason := ""
	if paused {
		reason = fmt.Sprintf("auto-paused after %d consecutive delivery failures", nextFails)
	}
	res, err := d.db.Exec(
		`UPDATE siem_sinks SET
			consecutive_fails = ?, next_attempt_at = ?, last_error = ?,
			paused = CASE WHEN ? THEN 1 ELSE paused END,
			paused_reason = CASE WHEN ? THEN ? ELSE paused_reason END,
			updated_at = ?
		WHERE id = ?`,
		nextFails, nextAttemptAt, capString(strings.TrimSpace(errMsg), 512),
		paused, paused, reason, now, id,
	)
	if err == nil && res == nil {
		return paused, errors.New("directory: unexpected nil exec result")
	}
	return paused, err
}
