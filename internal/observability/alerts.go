package observability

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/ssrfguard"
)

// Supported threshold alert metric names.
const (
	MetricDaemonDown                = "daemon_down"
	MetricMailqTotal                = "mailq_total"
	MetricMailqHeld                 = "mailq_held"
	MetricMailqOldestSeconds        = "mailq_oldest_seconds"
	MetricTLSCertExpiryDays         = "tls_cert_expiry_days"
	MetricAuthLockoutsRecent        = "auth_lockouts_recent"
	MetricLogSpillActive            = "log_spill_active"
	MetricMailboxFailuresRecent     = "mailbox_failures_recent"
	MetricAVErrorsRecent            = "av_errors_recent"
	MetricBackupFailuresRecent      = "backup_failures_recent"
	MetricBackupDrillFailuresRecent = "backup_drill_failures_recent"
	MetricBackupLastSuccessAgeHours = "backup_last_success_age_hours"
	MetricDNSDriftDomains           = "dns_drift_domains"
	MetricDNSSyncFailuresRecent     = "dns_sync_failures_recent"
	MetricQuotaWarningMailboxes     = "quota_warning_mailboxes"
	MetricQuotaCriticalMailboxes    = "quota_critical_mailboxes"
	MetricPodMaintenanceActive      = "pod_maintenance_active"
	MetricDNSBLListedIPs            = "dnsbl_listed_ips"
	MetricDNSBLPausedIPs            = "dnsbl_paused_ips"
	MetricConfigDriftChanges        = "config_drift_changes"
	MetricTLSPolicyFailureRatePct   = "tls_policy_failure_rate_pct"
	MetricBounceHardRatePct         = "bounce_hard_rate_pct"
)

// AllMetrics lists supported threshold alert metric names in stable order.
func AllMetrics() []string {
	return []string{
		MetricDaemonDown,
		MetricMailqTotal,
		MetricMailqHeld,
		MetricMailqOldestSeconds,
		MetricTLSCertExpiryDays,
		MetricAuthLockoutsRecent,
		MetricLogSpillActive,
		MetricMailboxFailuresRecent,
		MetricAVErrorsRecent,
		MetricBackupFailuresRecent,
		MetricBackupDrillFailuresRecent,
		MetricBackupLastSuccessAgeHours,
		MetricDNSDriftDomains,
		MetricDNSSyncFailuresRecent,
		MetricQuotaWarningMailboxes,
		MetricQuotaCriticalMailboxes,
		MetricPodMaintenanceActive,
		MetricDNSBLListedIPs,
		MetricDNSBLPausedIPs,
		MetricConfigDriftChanges,
		MetricTLSPolicyFailureRatePct,
		MetricBounceHardRatePct,
	}
}

// ValidMetric reports whether metric is a supported alert rule metric.
func ValidMetric(metric string) bool {
	for _, m := range AllMetrics() {
		if m == metric {
			return true
		}
	}
	return false
}

// ValidOperator reports whether op is one of gt, gte, lt, lte, eq.
func ValidOperator(op string) bool {
	switch op {
	case "gt", "gte", "lt", "lte", "eq":
		return true
	}
	return false
}

// ValidSeverity reports whether severity is info, warning, or critical.
func ValidSeverity(sev string) bool {
	switch sev {
	case "info", "warning", "critical":
		return true
	}
	return false
}

// ValidTargetKind reports whether kind is webhook, alertmanager, slack, discord, or email.
func ValidTargetKind(kind string) bool {
	switch kind {
	case "webhook", "alertmanager", "slack", "discord", "email":
		return true
	}
	return false
}

// CompareThreshold evaluates value against threshold using operator op.
func CompareThreshold(value float64, op string, threshold float64) bool {
	switch op {
	case "gt":
		return value > threshold
	case "gte":
		return value >= threshold
	case "lt":
		return value < threshold
	case "lte":
		return value <= threshold
	case "eq":
		return value == threshold
	}
	return false
}

// AlertPayload describes one firing, resolved, or test alert notification.
type AlertPayload struct {
	Event      string  `json:"event"`
	Status     string  `json:"status"`
	RuleID     int64   `json:"rule_id"`
	RuleName   string  `json:"rule_name"`
	Metric     string  `json:"metric"`
	Operator   string  `json:"operator"`
	Value      float64 `json:"value"`
	Threshold  float64 `json:"threshold"`
	Severity   string  `json:"severity"`
	Summary    string  `json:"summary"`
	OccurredAt int64   `json:"occurred_at"`
	NodeID     int     `json:"node_id"`
}

// MailSendFunc delivers a notification email for targets with kind == "email".
type MailSendFunc func(ctx context.Context, to, subject, body string) error

// SignWebhook computes HMAC-SHA256 signature over "<timestamp>.<body>" as "sha256=<hex>".
func SignWebhook(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(strconv.FormatInt(timestamp, 10))); err != nil {
		return ""
	}
	if _, err := mac.Write([]byte(".")); err != nil {
		return ""
	}
	if _, err := mac.Write(body); err != nil {
		return ""
	}
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// ValidateTargetConfig validates URL/SSRF, email, and custom headers before saving or testing.
func ValidateTargetConfig(t directory.AlertTarget) error {
	if !ValidTargetKind(t.Kind) {
		return fmt.Errorf("observability: unsupported target kind %q", t.Kind)
	}
	if _, err := ParseOTLPHeaders(t.CustomHeaders); err != nil {
		return err
	}
	if t.Kind == "email" {
		if strings.TrimSpace(t.EmailTo) == "" {
			return errors.New("observability: email_to is required for email targets")
		}
		return nil
	}
	return ssrfguard.ValidateURL(t.URL, t.AllowInternal)
}

// DispatchTarget delivers payload to target via SSRF-guarded HTTP or email.
func DispatchTarget(ctx context.Context, t directory.AlertTarget, p AlertPayload, sendMail MailSendFunc) error {
	if err := ValidateTargetConfig(t); err != nil {
		return err
	}
	if t.Kind == "email" {
		return dispatchEmailTarget(ctx, t, p, sendMail)
	}
	body, err := encodeTargetPayload(t.Kind, p)
	if err != nil {
		return err
	}
	hdrs, err := ParseOTLPHeaders(t.CustomHeaders)
	if err != nil {
		return err
	}
	return postAlertWebhook(ctx, t, p.Event, body, hdrs)
}

func dispatchEmailTarget(ctx context.Context, t directory.AlertTarget, p AlertPayload, sendMail MailSendFunc) error {
	if sendMail == nil {
		return errors.New("observability: mail alert sender is not configured")
	}
	subject := fmt.Sprintf("[hermEX %s] [%s] %s (%s)", strings.ToUpper(p.Status), strings.ToUpper(p.Severity), p.RuleName, p.Metric)
	body := fmt.Sprintf(
		"Rule: %s\r\nStatus: %s\r\nSeverity: %s\r\nMetric: %s\r\nValue: %.4f (threshold %s %.4f)\r\nSummary: %s\r\nTime: %s\r\n",
		p.RuleName, p.Status, p.Severity, p.Metric, p.Value, p.Operator, p.Threshold,
		p.Summary, time.Unix(p.OccurredAt, 0).UTC().Format(time.RFC3339),
	)
	return sendMail(ctx, t.EmailTo, subject, body)
}

func encodeTargetPayload(kind string, p AlertPayload) ([]byte, error) {
	switch kind {
	case "alertmanager":
		return encodeAlertmanager(p)
	case "slack":
		return encodeSlack(p)
	case "discord":
		return encodeDiscord(p)
	default:
		return json.Marshal(p)
	}
}

func encodeAlertmanager(p AlertPayload) ([]byte, error) {
	ts := time.Unix(p.OccurredAt, 0).UTC().Format(time.RFC3339)
	item := map[string]any{
		"labels": map[string]string{
			"alertname": p.RuleName,
			"metric":    p.Metric,
			"severity":  p.Severity,
			"status":    p.Status,
			"source":    "hermex",
		},
		"annotations": map[string]string{
			"summary":     p.Summary,
			"description": fmt.Sprintf("%s %s %.4f (current %.4f)", p.Metric, p.Operator, p.Threshold, p.Value),
		},
		"startsAt": ts,
	}
	if p.Status == "resolved" {
		item["endsAt"] = ts
	}
	return json.Marshal([]any{item})
}

func encodeSlack(p AlertPayload) ([]byte, error) {
	color := "#e11d48"
	if p.Status == "resolved" {
		color = "#16a34a"
	} else if p.Severity == "warning" {
		color = "#d97706"
	}
	return json.Marshal(map[string]any{
		"text": fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(p.Status), p.RuleName, p.Metric),
		"attachments": []map[string]any{{
			"color": color,
			"title": p.RuleName,
			"text":  p.Summary,
			"ts":    p.OccurredAt,
			"fields": []map[string]any{
				{"title": "Severity", "value": p.Severity, "short": true},
				{"title": "Value", "value": fmt.Sprintf("%.2f (%s %.2f)", p.Value, p.Operator, p.Threshold), "short": true},
			},
		}},
	})
}

func encodeDiscord(p AlertPayload) ([]byte, error) {
	color := 14749000
	if p.Status == "resolved" {
		color = 1483594
	} else if p.Severity == "warning" {
		color = 14251782
	}
	return json.Marshal(map[string]any{
		"content": fmt.Sprintf("**[%s]** %s", strings.ToUpper(p.Status), p.RuleName),
		"embeds": []map[string]any{{
			"title":       fmt.Sprintf("%s (%s)", p.RuleName, p.Metric),
			"description": p.Summary,
			"color":       color,
			"timestamp":   time.Unix(p.OccurredAt, 0).UTC().Format(time.RFC3339),
			"fields": []map[string]any{
				{"name": "Severity", "value": p.Severity, "inline": true},
				{"name": "Value", "value": fmt.Sprintf("%.2f", p.Value), "inline": true},
				{"name": "Threshold", "value": fmt.Sprintf("%s %.2f", p.Operator, p.Threshold), "inline": true},
			},
		}},
	})
}

func postAlertWebhook(ctx context.Context, t directory.AlertTarget, event string, body []byte, hdrs map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "hermEX-Alert/1.0")
	req.Header.Set("X-Hermex-Event", event)
	ts := time.Now().Unix()
	req.Header.Set("X-Hermex-Timestamp", strconv.FormatInt(ts, 10))
	if t.Kind == "webhook" && t.Secret != "" {
		req.Header.Set("X-Hermex-Signature-256", SignWebhook(t.Secret, ts, body))
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	client := ssrfguard.Client(t.AllowInternal)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return finishWebhookResponse(resp)
}

func finishWebhookResponse(resp *http.Response) error {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
	closeErr := resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("webhook status %d: %s", resp.StatusCode, msg)
	}
	if readErr != nil {
		return readErr
	}
	return closeErr
}

// MetricSample holds one measured metric value and explanation for rule evaluation.
type MetricSample struct {
	Value   float64
	Summary string
}

// EvalDeps supplies stores and callbacks required to evaluate alert rules.
type EvalDeps struct {
	Rules         []directory.AlertRule
	Targets       map[int64]directory.AlertTarget
	MeasureMetric func(ctx context.Context, metric string, windowSec int) (MetricSample, error)
	UpdateState   func(id int64, state string, lastValue float64, summary string, evalAt, firingSince, lastNotified int64) error
	InsertEvent   func(ev directory.AlertEvent) (int64, error)
	SendMail      MailSendFunc
	Logger        *logging.Logger
	NodeID        int
	Now           func() time.Time
}

// EvalReport summarizes one pass of EvaluateRules.
type EvalReport struct {
	Evaluated   int `json:"evaluated"`
	Firing      int `json:"firing"`
	Notified    int `json:"notified"`
	Resolved    int `json:"resolved"`
	FailedSends int `json:"failed_sends"`
}

// EvaluateRules measures metrics for enabled rules, manages state transitions
// and cooldowns, dispatches notifications, and writes alert history events.
func EvaluateRules(ctx context.Context, deps EvalDeps) (EvalReport, error) {
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().Unix()
	var rep EvalReport
	for _, rule := range deps.Rules {
		if !rule.Enabled {
			continue
		}
		rep.Evaluated++
		sample, err := deps.MeasureMetric(ctx, rule.Metric, rule.WindowSeconds)
		if err != nil {
			continue
		}
		rep.Firing += evalSingleRule(ctx, deps, rule, sample, now, &rep)
	}
	return rep, nil
}

func evalSingleRule(ctx context.Context, deps EvalDeps, rule directory.AlertRule, sample MetricSample, now int64, rep *EvalReport) int {
	breached := CompareThreshold(sample.Value, rule.Operator, rule.Threshold)
	nextState := "ok"
	firingSince := int64(0)
	if breached {
		nextState = "firing"
		firingSince = rule.FiringSince
		if firingSince == 0 {
			firingSince = now
		}
	}
	status, shouldNotify := transitionNotification(rule, breached, now)
	lastNotified := rule.LastNotifiedAt
	if shouldNotify {
		dispatchRuleTargets(ctx, deps, rule, sample, status, now, rep)
		lastNotified = now
	}
	if err := deps.UpdateState(rule.ID, nextState, sample.Value, sample.Summary, now, firingSince, lastNotified); err != nil && deps.Logger != nil {
		deps.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "alert_state_update_fail", Err: err.Error(), Fields: logging.Fields{"rule": rule.Name}})
	}
	if breached {
		return 1
	}
	return 0
}

func transitionNotification(rule directory.AlertRule, breached bool, now int64) (status string, notify bool) {
	wasFiring := rule.State == "firing"
	if breached {
		if !wasFiring || rule.LastNotifiedAt == 0 || (rule.CooldownSeconds > 0 && now-rule.LastNotifiedAt >= int64(rule.CooldownSeconds)) {
			return "firing", true
		}
		return "firing", false
	}
	if wasFiring && rule.NotifyResolved {
		return "resolved", true
	}
	return "ok", false
}

func dispatchRuleTargets(ctx context.Context, deps EvalDeps, rule directory.AlertRule, sample MetricSample, status string, now int64, rep *EvalReport) {
	if status == "resolved" {
		rep.Resolved++
	} else {
		rep.Notified++
	}
	payload := AlertPayload{
		Event:      "alert." + status,
		Status:     status,
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		Metric:     rule.Metric,
		Operator:   rule.Operator,
		Value:      sample.Value,
		Threshold:  rule.Threshold,
		Severity:   rule.Severity,
		Summary:    sample.Summary,
		OccurredAt: now,
		NodeID:     deps.NodeID,
	}
	for _, t := range resolveRuleTargets(rule.TargetIDs, deps.Targets) {
		sendOneAlertTarget(ctx, deps, rule, t, payload, rep)
	}
}

func resolveRuleTargets(ruleTargetIDs []int64, targets map[int64]directory.AlertTarget) []directory.AlertTarget {
	var ids []int64
	if len(ruleTargetIDs) > 0 {
		ids = ruleTargetIDs
	} else {
		ids = make([]int64, 0, len(targets))
		for id := range targets {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	}
	var out []directory.AlertTarget
	for _, tid := range ids {
		t, ok := targets[tid]
		if ok && t.Enabled {
			out = append(out, t)
		}
	}
	return out
}

func sendOneAlertTarget(ctx context.Context, deps EvalDeps, rule directory.AlertRule, t directory.AlertTarget, p AlertPayload, rep *EvalReport) {
	err := DispatchTarget(ctx, t, p, deps.SendMail)
	ok := err == nil
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
		rep.FailedSends++
	}
	if _, ierr := deps.InsertEvent(directory.AlertEvent{
		RuleID:        rule.ID,
		RuleName:      rule.Name,
		Metric:        rule.Metric,
		Severity:      rule.Severity,
		Status:        p.Status,
		Value:         p.Value,
		Threshold:     p.Threshold,
		Summary:       p.Summary,
		TargetID:      t.ID,
		TargetName:    t.Name,
		DeliveryOK:    ok,
		DeliveryError: errMsg,
		OccurredAt:    p.OccurredAt,
	}); ierr != nil && deps.Logger != nil {
		deps.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "alert_event_insert_fail", Err: ierr.Error(), Fields: logging.Fields{"rule": rule.Name}})
	}
}
