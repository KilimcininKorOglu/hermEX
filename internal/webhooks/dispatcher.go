package webhooks

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/observability"
	"hermex/internal/ssrfguard"
)

// Store supplies queued deliveries and updates delivery/subscription outcomes.
type Store interface {
	ListDueWebhookDeliveries(now int64, limit int) ([]directory.WebhookDelivery, error)
	GetWebhookSubscription(id int64) (directory.WebhookSubscription, bool, error)
	MarkWebhookDeliverySuccess(deliveryID, subID int64, statusCode int, preview string, now int64) error
	MarkWebhookDeliveryRetry(deliveryID, subID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error
	MarkWebhookDeliveryDeadLetter(deliveryID, subID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error
}

// DispatchReport summarizes one DispatchDue sweep.
type DispatchReport struct {
	Processed    int `json:"processed"`
	Delivered    int `json:"delivered"`
	Retried      int `json:"retried"`
	DeadLettered int `json:"dead_lettered"`
	PausedSubs   int `json:"paused_subs"`
}

var retrySchedule = []time.Duration{
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
}

// RetryDelay returns the next retry delay honoring Retry-After when supplied and valid.
func RetryDelay(attempt int, retryAfter time.Duration, hasRetryAfter bool) time.Duration {
	if hasRetryAfter {
		return clampRetryDelay(retryAfter)
	}
	idx := max(attempt-1, 0)
	if idx >= len(retrySchedule) {
		idx = len(retrySchedule) - 1
	}
	return retrySchedule[idx]
}

func clampRetryDelay(d time.Duration) time.Duration {
	if d < 5*time.Second {
		return 5 * time.Second
	}
	if d > 24*time.Hour {
		return 24 * time.Hour
	}
	return d
}

// ParseRetryAfter parses an RFC 9110 §10.2.3 Retry-After delta-seconds or HTTP-date header.
func ParseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs < 0 {
			secs = 0
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		diff := max(t.Sub(now), 0)
		return diff, true
	}
	return 0, false
}

func isPermanentHTTPStatus(code int) bool {
	if code < 400 || code >= 500 {
		return false
	}
	return code != http.StatusRequestTimeout && code != http.StatusTooEarly && code != http.StatusTooManyRequests
}

// SendTest dispatches an immediate synthetic webhook.test delivery for sub without persisting to outbox.
func SendTest(ctx context.Context, sub directory.WebhookSubscription, now int64) (int, string, error) {
	if err := ValidateSubscriptionConfig(sub); err != nil {
		return 0, "", err
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	uid := fmt.Sprintf("msg_test_%d_%d", sub.ID, now)
	body, err := MarshalTestEnvelope(uid, sub, now)
	if err != nil {
		return 0, "", err
	}
	status, _, preview, perr := postSignedWebhook(ctx, sub, uid, directory.WebhookEventTest, body, now)
	return status, preview, perr
}

func postSignedWebhook(ctx context.Context, sub directory.WebhookSubscription, uid, eventType string, body []byte, ts int64) (statusCode int, retryAfter time.Duration, preview string, err error) {
	if err := ssrfguard.ValidateURL(sub.URL, sub.AllowInternal); err != nil {
		return 0, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(body))
	if err != nil {
		return 0, 0, "", err
	}
	if err := applyWebhookRequestHeaders(req, sub, uid, eventType, body, ts); err != nil {
		return 0, 0, "", err
	}
	resp, err := ssrfguard.Client(sub.AllowInternal).Do(req)
	if err != nil {
		return 0, 0, "", err
	}
	return readWebhookHTTPResult(resp, time.Unix(ts, 0))
}

func applyWebhookRequestHeaders(req *http.Request, sub directory.WebhookSubscription, uid, eventType string, body []byte, ts int64) error {
	sigHeader, err := BuildSignatureHeader(sub, uid, ts, body, ts)
	if err != nil {
		return err
	}
	hdrs, err := ParseCustomHeaders(sub.CustomHeaders)
	if err != nil {
		return err
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	tsStr := strconv.FormatInt(ts, 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "hermEX-Webhook/1.0")
	req.Header.Set("webhook-id", uid)
	req.Header.Set("webhook-timestamp", tsStr)
	req.Header.Set("webhook-signature", sigHeader)
	req.Header.Set("X-Hermex-Event", eventType)
	req.Header.Set("X-Hermex-Delivery", uid)
	req.Header.Set("X-Hermex-Timestamp", tsStr)
	req.Header.Set("X-Hermex-Signature-256", observability.SignWebhook(sub.Secret, ts, body))
	return nil
}

func readWebhookHTTPResult(resp *http.Response, now time.Time) (int, time.Duration, string, error) {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
	closeErr := resp.Body.Close()
	preview := strings.TrimSpace(string(raw))
	ra, hasRA := ParseRetryAfter(resp.Header.Get("Retry-After"), now)
	if !hasRA {
		ra = -1
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if readErr != nil {
			return resp.StatusCode, ra, preview, readErr
		}
		return resp.StatusCode, ra, preview, closeErr
	}
	return resp.StatusCode, ra, preview, fmt.Errorf("webhook status %d: %s", resp.StatusCode, preview)
}

// DispatchDue claims due outbox items from store and delivers them concurrently.
func DispatchDue(ctx context.Context, store Store, limit, concurrency int, now int64) (DispatchReport, error) {
	if now <= 0 {
		now = time.Now().Unix()
	}
	if limit <= 0 {
		limit = 50
	}
	due, err := store.ListDueWebhookDeliveries(now, limit)
	if err != nil || len(due) == 0 {
		return DispatchReport{}, err
	}
	workers := normalizeConcurrency(concurrency, len(due))
	return runDeliveryPool(ctx, store, due, workers, now), nil
}

func normalizeConcurrency(concurrency, total int) int {
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 8 {
		concurrency = 8
	}
	if concurrency > total {
		concurrency = total
	}
	return concurrency
}

func runDeliveryPool(ctx context.Context, store Store, due []directory.WebhookDelivery, workers int, now int64) DispatchReport {
	jobs := make(chan directory.WebhookDelivery)
	var mu sync.Mutex
	var rep DispatchReport
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for deliv := range jobs {
				res := processSingleDelivery(ctx, store, deliv, now)
				mu.Lock()
				rep.Processed++
				rep.Delivered += res.Delivered
				rep.Retried += res.Retried
				rep.DeadLettered += res.DeadLettered
				rep.PausedSubs += res.PausedSubs
				mu.Unlock()
			}
		})
	}
	for idx := range due {
		jobs <- due[idx]
	}
	close(jobs)
	wg.Wait()
	return rep
}

func processSingleDelivery(ctx context.Context, store Store, deliv directory.WebhookDelivery, now int64) DispatchReport {
	sub, ok, err := store.GetWebhookSubscription(deliv.SubscriptionID)
	if err != nil || !ok {
		return DispatchReport{}
	}
	if !sub.Enabled || sub.Paused {
		return DispatchReport{}
	}
	reqCtx, cancel := context.WithTimeout(ctx, ssrfguard.PostTimeout)
	defer cancel()

	statusCode, retryAfter, preview, postErr := postSignedWebhook(reqCtx, sub, deliv.DeliveryUID, deliv.EventType, []byte(deliv.PayloadJSON), now)
	if postErr == nil {
		if merr := store.MarkWebhookDeliverySuccess(deliv.ID, sub.ID, statusCode, preview, now); merr != nil {
			return DispatchReport{}
		}
		return DispatchReport{Delivered: 1}
	}
	return recordFailedDelivery(store, sub, deliv, statusCode, retryAfter, preview, postErr.Error(), now)
}

func recordFailedDelivery(store Store, sub directory.WebhookSubscription, deliv directory.WebhookDelivery, statusCode int, retryAfter time.Duration, preview, errMsg string, now int64) DispatchReport {
	attempts := deliv.Attempts + 1
	maxAttempts := deliv.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = directory.DefaultWebhookMaxAttempts
	}
	if statusCode == http.StatusGone {
		return finalizeDeadLetter(store, sub, deliv, attempts, statusCode, errMsg, preview, "auto-paused on HTTP 410 Gone", now)
	}
	if attempts >= maxAttempts || isPermanentHTTPStatus(statusCode) {
		return finalizeDeadLetter(store, sub, deliv, attempts, statusCode, errMsg, preview, "", now)
	}
	delay := RetryDelay(attempts, retryAfter, retryAfter >= 0)
	nextAt := now + int64(delay.Seconds())
	if merr := store.MarkWebhookDeliveryRetry(deliv.ID, sub.ID, attempts, statusCode, nextAt, errMsg, preview, now); merr != nil {
		return DispatchReport{}
	}
	return DispatchReport{Retried: 1}
}

func finalizeDeadLetter(store Store, sub directory.WebhookSubscription, deliv directory.WebhookDelivery, attempts, statusCode int, errMsg, preview, forcePause string, now int64) DispatchReport {
	err := store.MarkWebhookDeliveryDeadLetter(
		deliv.ID, sub.ID, attempts, statusCode, errMsg, preview,
		directory.DefaultWebhookAutoPauseThreshold, forcePause, now,
	)
	if err != nil {
		return DispatchReport{}
	}
	paused := 0
	if forcePause != "" || sub.ConsecutiveFailures+1 >= directory.DefaultWebhookAutoPauseThreshold {
		paused = 1
	}
	return DispatchReport{DeadLettered: 1, PausedSubs: paused}
}
