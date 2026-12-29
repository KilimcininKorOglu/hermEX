package directory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Default settings values for observability configuration when no row exists.
const (
	DefaultOTELSampleRate       = 0.1
	DefaultOTELServicePrefix    = "hermex"
	DefaultAlertEvalIntervalSec = 30
	DefaultAlertRetentionDays   = 30
)

// ObservabilitySettings holds operator configuration for Prometheus metrics,
// OpenTelemetry OTLP export, and alert evaluation cadence.
type ObservabilitySettings struct {
	MetricsEnabled            bool    `json:"metrics_enabled"`
	MetricsDomainLabels       bool    `json:"metrics_domain_labels"`
	MetricsBearerHash         string  `json:"-"`
	MetricsBearerPrefix       string  `json:"metrics_bearer_prefix"`
	OTELEnabled               bool    `json:"otel_enabled"`
	OTELEndpoint              string  `json:"otel_endpoint"`
	OTELHeaders               string  `json:"-"`
	OTELHeadersSet            bool    `json:"otel_headers_set"`
	OTELSampleRate            float64 `json:"otel_sample_rate"`
	OTELServicePrefix         string  `json:"otel_service_prefix"`
	OTELInsecure              bool    `json:"otel_insecure"`
	OTELAllowInternal         bool    `json:"otel_allow_internal"`
	AlertEvalIntervalSec      int     `json:"alert_eval_interval_sec"`
	AlertHistoryRetentionDays int     `json:"alert_history_retention_days"`
	UpdatedAt                 int64   `json:"updated_at"`
}

// AlertTarget defines a notification endpoint for threshold-based alerts.
type AlertTarget struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Enabled          bool   `json:"enabled"`
	URL              string `json:"url"`
	Secret           string `json:"-"`
	SecretSet        bool   `json:"secret_set"`
	EmailTo          string `json:"email_to"`
	AllowInternal    bool   `json:"allow_internal"`
	CustomHeaders    string `json:"-"`
	CustomHeadersSet bool   `json:"custom_headers_set"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
}

// AlertRule defines one threshold condition and notification targets.
type AlertRule struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	Metric          string  `json:"metric"`
	Operator        string  `json:"operator"`
	Threshold       float64 `json:"threshold"`
	WindowSeconds   int     `json:"window_seconds"`
	CooldownSeconds int     `json:"cooldown_seconds"`
	Severity        string  `json:"severity"`
	Enabled         bool    `json:"enabled"`
	NotifyResolved  bool    `json:"notify_resolved"`
	State           string  `json:"state"`
	LastValue       float64 `json:"last_value"`
	LastSummary     string  `json:"last_summary"`
	LastEvaluatedAt int64   `json:"last_evaluated_at"`
	FiringSince     int64   `json:"firing_since"`
	LastNotifiedAt  int64   `json:"last_notified_at"`
	TargetIDs       []int64 `json:"target_ids"`
	CreatedAt       int64   `json:"created_at"`
	UpdatedAt       int64   `json:"updated_at"`
}

// AlertEvent records one fired, resolved, or test alert notification attempt.
type AlertEvent struct {
	ID            int64   `json:"id"`
	RuleID        int64   `json:"rule_id"`
	RuleName      string  `json:"rule_name"`
	Metric        string  `json:"metric"`
	Severity      string  `json:"severity"`
	Status        string  `json:"status"`
	Value         float64 `json:"value"`
	Threshold     float64 `json:"threshold"`
	Summary       string  `json:"summary"`
	TargetID      int64   `json:"target_id"`
	TargetName    string  `json:"target_name"`
	DeliveryOK    bool    `json:"delivery_ok"`
	DeliveryError string  `json:"delivery_error"`
	OccurredAt    int64   `json:"occurred_at"`
}

// AlertEventFilter filters alert history queries.
type AlertEventFilter struct {
	RuleID int64
	Status string
	Limit  int
}

// DefaultObservabilitySettings returns safe baseline settings used before an
// operator explicitly saves a row.
func DefaultObservabilitySettings() ObservabilitySettings {
	return ObservabilitySettings{
		MetricsEnabled:            true,
		OTELSampleRate:            DefaultOTELSampleRate,
		OTELServicePrefix:         DefaultOTELServicePrefix,
		AlertEvalIntervalSec:      DefaultAlertEvalIntervalSec,
		AlertHistoryRetentionDays: DefaultAlertRetentionDays,
	}
}

func execNoRes(execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, ctx context.Context, query string, args ...any) error {
	res, err := execer.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("directory: nil sql result")
	}
	return nil
}

// HashMetricsToken computes the SHA-256 hex digest stored for /admin/metrics Bearer tokens.
func HashMetricsToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func clampObservabilitySettings(s ObservabilitySettings) (ObservabilitySettings, error) {
	s.OTELEndpoint = strings.TrimSpace(s.OTELEndpoint)
	s.OTELServicePrefix = strings.TrimSpace(s.OTELServicePrefix)
	if s.OTELServicePrefix == "" {
		s.OTELServicePrefix = DefaultOTELServicePrefix
	}
	if s.OTELSampleRate < 0 || s.OTELSampleRate > 1 {
		return s, errors.New("directory: otel_sample_rate must be between 0.0 and 1.0")
	}
	if s.AlertEvalIntervalSec <= 0 {
		s.AlertEvalIntervalSec = DefaultAlertEvalIntervalSec
	}
	if s.AlertEvalIntervalSec < 10 {
		return s, errors.New("directory: alert_eval_interval_sec must be at least 10")
	}
	if s.AlertHistoryRetentionDays < 1 {
		return s, errors.New("directory: alert_history_retention_days must be at least 1")
	}
	return s, nil
}

// GetObservabilitySettings reads singleton observability settings or returns defaults.
func (d *SQLDirectory) GetObservabilitySettings() (ObservabilitySettings, error) {
	var s ObservabilitySettings
	var mEn, mDom, oEn, oIns, oInt int
	var encHeaders string
	err := d.db.QueryRow(`SELECT metrics_enabled, metrics_domain_labels, metrics_bearer_hash, metrics_bearer_prefix,
		otel_enabled, otel_endpoint, otel_headers_enc, otel_sample_rate, otel_service_prefix,
		otel_insecure, otel_allow_internal, alert_eval_interval_sec, alert_history_retention_days, updated_at
		FROM observability_settings WHERE id = 1`).Scan(
		&mEn, &mDom, &s.MetricsBearerHash, &s.MetricsBearerPrefix,
		&oEn, &s.OTELEndpoint, &encHeaders, &s.OTELSampleRate, &s.OTELServicePrefix,
		&oIns, &oInt, &s.AlertEvalIntervalSec, &s.AlertHistoryRetentionDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultObservabilitySettings(), nil
	}
	if err != nil {
		return ObservabilitySettings{}, err
	}
	hdrs, uerr := d.unwrapKey(wrapOTLPHeaders, encHeaders)
	if uerr != nil {
		return ObservabilitySettings{}, uerr
	}
	s.MetricsEnabled = mEn != 0
	s.MetricsDomainLabels = mDom != 0
	s.OTELEnabled = oEn != 0
	s.OTELInsecure = oIns != 0
	s.OTELAllowInternal = oInt != 0
	s.OTELHeaders = hdrs.plain
	s.OTELHeadersSet = hdrs.plain != ""
	return s, nil
}

// SetObservabilitySettings persists singleton observability settings without
// clobbering the stored metrics bearer token hash.
func (d *SQLDirectory) SetObservabilitySettings(s ObservabilitySettings) error {
	clean, err := clampObservabilitySettings(s)
	if err != nil {
		return err
	}
	wrappedHdrs, err := d.wrapKey(wrapOTLPHeaders, clean.OTELHeaders)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	return execNoRes(d.db, context.Background(), `INSERT INTO observability_settings (
		id, metrics_enabled, metrics_domain_labels, metrics_bearer_hash, metrics_bearer_prefix,
		otel_enabled, otel_endpoint, otel_headers_enc, otel_sample_rate, otel_service_prefix,
		otel_insecure, otel_allow_internal, alert_eval_interval_sec, alert_history_retention_days, updated_at
	) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON DUPLICATE KEY UPDATE
		metrics_enabled = VALUES(metrics_enabled),
		metrics_domain_labels = VALUES(metrics_domain_labels),
		otel_enabled = VALUES(otel_enabled),
		otel_endpoint = VALUES(otel_endpoint),
		otel_headers_enc = VALUES(otel_headers_enc),
		otel_sample_rate = VALUES(otel_sample_rate),
		otel_service_prefix = VALUES(otel_service_prefix),
		otel_insecure = VALUES(otel_insecure),
		otel_allow_internal = VALUES(otel_allow_internal),
		alert_eval_interval_sec = VALUES(alert_eval_interval_sec),
		alert_history_retention_days = VALUES(alert_history_retention_days),
		updated_at = VALUES(updated_at)`,
		boolInt(clean.MetricsEnabled), boolInt(clean.MetricsDomainLabels),
		clean.MetricsBearerHash, clean.MetricsBearerPrefix,
		boolInt(clean.OTELEnabled), clean.OTELEndpoint, wrappedHdrs,
		clean.OTELSampleRate, clean.OTELServicePrefix,
		boolInt(clean.OTELInsecure), boolInt(clean.OTELAllowInternal),
		clean.AlertEvalIntervalSec, clean.AlertHistoryRetentionDays, now)
}

// SetMetricsBearerTokenHash stores a rotated /admin/metrics Bearer token hash and prefix.
func (d *SQLDirectory) SetMetricsBearerTokenHash(hash, prefix string) error {
	if strings.TrimSpace(hash) == "" {
		return errors.New("directory: metrics bearer hash is required")
	}
	def := DefaultObservabilitySettings()
	now := time.Now().Unix()
	return execNoRes(d.db, context.Background(), `INSERT INTO observability_settings (
		id, metrics_enabled, metrics_domain_labels, metrics_bearer_hash, metrics_bearer_prefix,
		otel_enabled, otel_endpoint, otel_headers_enc, otel_sample_rate, otel_service_prefix,
		otel_insecure, otel_allow_internal, alert_eval_interval_sec, alert_history_retention_days, updated_at
	) VALUES (1, 1, 0, ?, ?, 0, '', '', ?, ?, 0, 0, ?, ?, ?)
	ON DUPLICATE KEY UPDATE
		metrics_bearer_hash = VALUES(metrics_bearer_hash),
		metrics_bearer_prefix = VALUES(metrics_bearer_prefix),
		updated_at = VALUES(updated_at)`,
		hash, prefix, def.OTELSampleRate, def.OTELServicePrefix,
		def.AlertEvalIntervalSec, def.AlertHistoryRetentionDays, now)
}

// ClearMetricsBearerToken revokes the /admin/metrics Bearer token while keeping other settings intact.
func (d *SQLDirectory) ClearMetricsBearerToken() error {
	return execNoRes(d.db, context.Background(),
		`UPDATE observability_settings SET metrics_bearer_hash = '', metrics_bearer_prefix = '', updated_at = ? WHERE id = 1`,
		time.Now().Unix())
}

const alertTargetSelectCols = `id, name, kind, enabled, url, secret_enc, email_to, allow_internal, custom_headers_enc, created_at, updated_at`

func normalizeAlertTarget(t AlertTarget) (AlertTarget, error) {
	t.Name = strings.TrimSpace(t.Name)
	t.Kind = strings.ToLower(strings.TrimSpace(t.Kind))
	t.URL = strings.TrimSpace(t.URL)
	t.EmailTo = strings.TrimSpace(t.EmailTo)
	if t.Name == "" {
		return t, errors.New("directory: alert target name is required")
	}
	if t.Kind == "" {
		return t, errors.New("directory: alert target kind is required")
	}
	return t, nil
}

func (d *SQLDirectory) scanAlertTarget(row interface{ Scan(...any) error }) (AlertTarget, error) {
	var t AlertTarget
	var en, allowInt int
	var encSecret, encHdrs string
	if err := row.Scan(&t.ID, &t.Name, &t.Kind, &en, &t.URL, &encSecret, &t.EmailTo, &allowInt, &encHdrs, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return AlertTarget{}, err
	}
	sec, err := d.unwrapKey(wrapAlertWebhookSecret, encSecret)
	if err != nil {
		return AlertTarget{}, err
	}
	hdrs, err := d.unwrapKey(wrapAlertTargetHeaders, encHdrs)
	if err != nil {
		return AlertTarget{}, err
	}
	t.Enabled = en != 0
	t.AllowInternal = allowInt != 0
	t.Secret = sec.plain
	t.SecretSet = sec.plain != ""
	t.CustomHeaders = hdrs.plain
	t.CustomHeadersSet = hdrs.plain != ""
	return t, nil
}

// ListAlertTargets lists all configured alert targets sorted by name.
func (d *SQLDirectory) ListAlertTargets() ([]AlertTarget, error) {
	return queryRows(d.db, `SELECT `+alertTargetSelectCols+` FROM alert_targets ORDER BY name, id`, nil, func(rows *sql.Rows) (AlertTarget, error) {
		return d.scanAlertTarget(rows)
	})
}

// GetAlertTarget loads one alert target by ID.
func (d *SQLDirectory) GetAlertTarget(id int64) (AlertTarget, bool, error) {
	row := d.db.QueryRow(`SELECT `+alertTargetSelectCols+` FROM alert_targets WHERE id = ?`, id)
	t, err := d.scanAlertTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertTarget{}, false, nil
	}
	if err != nil {
		return AlertTarget{}, false, err
	}
	return t, true, nil
}

// CreateAlertTarget creates a new alert notification target with encrypted secrets at rest.
func (d *SQLDirectory) CreateAlertTarget(t AlertTarget) (int64, error) {
	clean, err := normalizeAlertTarget(t)
	if err != nil {
		return 0, err
	}
	secEnc, err := d.wrapKey(wrapAlertWebhookSecret, clean.Secret)
	if err != nil {
		return 0, err
	}
	hdrEnc, err := d.wrapKey(wrapAlertTargetHeaders, clean.CustomHeaders)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO alert_targets (name, kind, enabled, url, secret_enc, email_to, allow_internal, custom_headers_enc, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.Name, clean.Kind, boolInt(clean.Enabled), clean.URL, secEnc, clean.EmailTo, boolInt(clean.AllowInternal), hdrEnc, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateAlertTarget updates an existing alert target, preserving empty secrets.
func (d *SQLDirectory) UpdateAlertTarget(t AlertTarget) (bool, error) {
	clean, err := normalizeAlertTarget(t)
	if err != nil {
		return false, err
	}
	cur, found, err := d.GetAlertTarget(clean.ID)
	if err != nil || !found {
		return false, err
	}
	if clean.Secret == "" {
		clean.Secret = cur.Secret
	}
	if clean.CustomHeaders == "" {
		clean.CustomHeaders = cur.CustomHeaders
	}
	secEnc, err := d.wrapKey(wrapAlertWebhookSecret, clean.Secret)
	if err != nil {
		return false, err
	}
	hdrEnc, err := d.wrapKey(wrapAlertTargetHeaders, clean.CustomHeaders)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE alert_targets SET name=?, kind=?, enabled=?, url=?, secret_enc=?, email_to=?, allow_internal=?, custom_headers_enc=?, updated_at=? WHERE id=?`,
		clean.Name, clean.Kind, boolInt(clean.Enabled), clean.URL, secEnc, clean.EmailTo, boolInt(clean.AllowInternal), hdrEnc, time.Now().Unix(), clean.ID)
}

// DeleteAlertTarget deletes an alert target and cascades rule bindings.
func (d *SQLDirectory) DeleteAlertTarget(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM alert_targets WHERE id = ?`, id)
}

func execRowsAffected(db *sql.DB, query string, args ...any) (bool, error) {
	res, err := db.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

const alertRuleSelectCols = `id, name, metric, operator, threshold, window_seconds, cooldown_seconds, severity, enabled, notify_resolved, state, last_value, last_summary, last_evaluated_at, firing_since, last_notified_at, created_at, updated_at`

func normalizeAlertRule(r AlertRule) (AlertRule, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.Metric = strings.TrimSpace(r.Metric)
	r.Operator = strings.ToLower(strings.TrimSpace(r.Operator))
	r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	if r.Name == "" || r.Metric == "" {
		return r, errors.New("directory: alert rule name and metric are required")
	}
	if r.WindowSeconds <= 0 {
		r.WindowSeconds = 300
	}
	if r.CooldownSeconds < 0 {
		r.CooldownSeconds = 0
	}
	if r.Operator == "" {
		r.Operator = "gte"
	}
	if r.Severity == "" {
		r.Severity = "warning"
	}
	return r, nil
}

func scanAlertRuleRow(row interface{ Scan(...any) error }) (AlertRule, error) {
	var r AlertRule
	var en, notifyRes int
	if err := row.Scan(
		&r.ID, &r.Name, &r.Metric, &r.Operator, &r.Threshold,
		&r.WindowSeconds, &r.CooldownSeconds, &r.Severity, &en, &notifyRes,
		&r.State, &r.LastValue, &r.LastSummary, &r.LastEvaluatedAt,
		&r.FiringSince, &r.LastNotifiedAt, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return AlertRule{}, err
	}
	r.Enabled = en != 0
	r.NotifyResolved = notifyRes != 0
	return r, nil
}

func (d *SQLDirectory) loadRuleTargetIDs(ruleID int64) ([]int64, error) {
	return queryRows(d.db, `SELECT target_id FROM alert_rule_targets WHERE rule_id = ? ORDER BY target_id`, []any{ruleID}, scanOne[int64])
}

func replaceRuleTargetsTx(tx *sql.Tx, ruleID int64, targetIDs []int64) error {
	if err := execNoRes(tx, context.Background(), `DELETE FROM alert_rule_targets WHERE rule_id = ?`, ruleID); err != nil {
		return err
	}
	seen := make(map[int64]bool, len(targetIDs))
	for _, tid := range targetIDs {
		if tid <= 0 || seen[tid] {
			continue
		}
		seen[tid] = true
		if err := execNoRes(tx, context.Background(), `INSERT INTO alert_rule_targets (rule_id, target_id) VALUES (?, ?)`, ruleID, tid); err != nil {
			return err
		}
	}
	return nil
}

// ListAlertRules returns all threshold alert rules with their target IDs.
func (d *SQLDirectory) ListAlertRules() ([]AlertRule, error) {
	rules, err := queryRows(d.db, `SELECT `+alertRuleSelectCols+` FROM alert_rules ORDER BY name, id`, nil, func(rows *sql.Rows) (AlertRule, error) {
		return scanAlertRuleRow(rows)
	})
	if err != nil {
		return nil, err
	}
	for i := range rules {
		tids, terr := d.loadRuleTargetIDs(rules[i].ID)
		if terr != nil {
			return nil, terr
		}
		rules[i].TargetIDs = tids
	}
	return rules, nil
}

// GetAlertRule loads one alert rule by ID including target IDs.
func (d *SQLDirectory) GetAlertRule(id int64) (AlertRule, bool, error) {
	row := d.db.QueryRow(`SELECT `+alertRuleSelectCols+` FROM alert_rules WHERE id = ?`, id)
	r, err := scanAlertRuleRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertRule{}, false, nil
	}
	if err != nil {
		return AlertRule{}, false, err
	}
	tids, err := d.loadRuleTargetIDs(r.ID)
	if err != nil {
		return AlertRule{}, false, err
	}
	r.TargetIDs = tids
	return r, true, nil
}

// CreateAlertRule inserts a threshold alert rule and links its target IDs.
func (d *SQLDirectory) CreateAlertRule(r AlertRule) (id int64, err error) {
	clean, err := normalizeAlertRule(r)
	if err != nil {
		return 0, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	now := time.Now().Unix()
	res, err := tx.Exec(
		`INSERT INTO alert_rules (name, metric, operator, threshold, window_seconds, cooldown_seconds, severity, enabled, notify_resolved, state, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?)`,
		clean.Name, clean.Metric, clean.Operator, clean.Threshold, clean.WindowSeconds, clean.CooldownSeconds, clean.Severity,
		boolInt(clean.Enabled), boolInt(clean.NotifyResolved), now, now)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := replaceRuleTargetsTx(tx, id, clean.TargetIDs); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateAlertRule updates rule threshold settings and target bindings.
func (d *SQLDirectory) UpdateAlertRule(r AlertRule) (ok bool, err error) {
	clean, err := normalizeAlertRule(r)
	if err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	res, err := tx.Exec(
		`UPDATE alert_rules SET name=?, metric=?, operator=?, threshold=?, window_seconds=?, cooldown_seconds=?, severity=?, enabled=?, notify_resolved=?, updated_at=? WHERE id=?`,
		clean.Name, clean.Metric, clean.Operator, clean.Threshold, clean.WindowSeconds, clean.CooldownSeconds, clean.Severity,
		boolInt(clean.Enabled), boolInt(clean.NotifyResolved), time.Now().Unix(), clean.ID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if err := replaceRuleTargetsTx(tx, clean.ID, clean.TargetIDs); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteAlertRule deletes a rule and cascades target bindings.
func (d *SQLDirectory) DeleteAlertRule(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM alert_rules WHERE id = ?`, id)
}

// UpdateAlertRuleState persists live evaluation state for one alert rule.
func (d *SQLDirectory) UpdateAlertRuleState(id int64, state string, lastValue float64, summary string, evalAt, firingSince, lastNotified int64) error {
	if len(summary) > 512 {
		summary = summary[:512]
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE alert_rules SET state=?, last_value=?, last_summary=?, last_evaluated_at=?, firing_since=?, last_notified_at=? WHERE id=?`,
		state, lastValue, summary, evalAt, firingSince, lastNotified, id)
}

// InsertAlertEvent records one dispatched or attempted alert event row.
func (d *SQLDirectory) InsertAlertEvent(ev AlertEvent) (int64, error) {
	if ev.OccurredAt <= 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	if len(ev.Summary) > 512 {
		ev.Summary = ev.Summary[:512]
	}
	if len(ev.DeliveryError) > 512 {
		ev.DeliveryError = ev.DeliveryError[:512]
	}
	res, err := d.db.Exec(
		`INSERT INTO alert_events (rule_id, rule_name, metric, severity, status, value, threshold, summary, target_id, target_name, delivery_ok, delivery_error, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.RuleID, ev.RuleName, ev.Metric, ev.Severity, ev.Status, ev.Value, ev.Threshold, ev.Summary,
		ev.TargetID, ev.TargetName, boolInt(ev.DeliveryOK), ev.DeliveryError, ev.OccurredAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAlertEvents lists recent alert delivery events matching the filter.
func (d *SQLDirectory) ListAlertEvents(f AlertEventFilter) ([]AlertEvent, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query, args := buildAlertEventQuery(f, limit)
	return queryRows(d.db, query, args, func(rows *sql.Rows) (AlertEvent, error) {
		var ev AlertEvent
		var okInt int
		err := rows.Scan(&ev.ID, &ev.RuleID, &ev.RuleName, &ev.Metric, &ev.Severity, &ev.Status,
			&ev.Value, &ev.Threshold, &ev.Summary, &ev.TargetID, &ev.TargetName, &okInt, &ev.DeliveryError, &ev.OccurredAt)
		ev.DeliveryOK = okInt != 0
		return ev, err
	})
}

func buildAlertEventQuery(f AlertEventFilter, limit int) (string, []any) {
	var conds []string
	var args []any
	if f.RuleID > 0 {
		conds = append(conds, "rule_id = ?")
		args = append(args, f.RuleID)
	}
	if st := strings.TrimSpace(f.Status); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	q := `SELECT id, rule_id, rule_name, metric, severity, status, value, threshold, summary, target_id, target_name, delivery_ok, delivery_error, occurred_at FROM alert_events`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY occurred_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	return q, args
}

// PruneAlertEventsBefore removes historical alert events older than cutoffUnix.
func (d *SQLDirectory) PruneAlertEventsBefore(cutoffUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM alert_events WHERE occurred_at < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountRecentLogEvents counts matching central system_logs events recorded on or
// after sinceUnixNano for threshold alerting metrics.
func (d *SQLDirectory) CountRecentLogEvents(ctx context.Context, events []string, sinceUnixNano int64) (int64, error) {
	if len(events) == 0 {
		return 0, nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(events)), ",")
	args := make([]any, 0, len(events)+1)
	args = append(args, sinceUnixNano)
	for _, ev := range events {
		args = append(args, ev)
	}
	// #nosec G201 -- placeholders is a list of "?" matching len(events)
	query := fmt.Sprintf(`SELECT COUNT(*) FROM system_logs WHERE occurred_at_ns >= ? AND event IN (%s)`, placeholders)
	var count int64
	if err := d.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}
