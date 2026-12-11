package webhooks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/observability"
)

type fakeWebhookStore struct {
	sub      directory.WebhookSubscription
	deliver  directory.WebhookDelivery
	status   string
	attempts int
	nextAt   int64
	lastCode int
	lastErr  string
	pauseMsg string
}

func (f *fakeWebhookStore) ListDueWebhookDeliveries(now int64, limit int) ([]directory.WebhookDelivery, error) {
	if (f.status == directory.WebhookDeliveryPending || f.status == directory.WebhookDeliveryRetry) && f.deliver.NextAttemptAt <= now {
		cp := f.deliver
		cp.Attempts = f.attempts
		cp.Status = f.status
		return []directory.WebhookDelivery{cp}, nil
	}
	return nil, nil
}

func (f *fakeWebhookStore) GetWebhookSubscription(id int64) (directory.WebhookSubscription, bool, error) {
	if id == f.sub.ID {
		return f.sub, true, nil
	}
	return directory.WebhookSubscription{}, false, nil
}

func (f *fakeWebhookStore) MarkWebhookDeliverySuccess(deliveryID, subID int64, statusCode int, preview string, now int64) error {
	f.status = directory.WebhookDeliveryDelivered
	f.attempts++
	f.lastCode = statusCode
	f.sub.ConsecutiveFailures = 0
	return nil
}

func (f *fakeWebhookStore) MarkWebhookDeliveryRetry(deliveryID, subID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error {
	f.status = directory.WebhookDeliveryRetry
	f.attempts = attempts
	f.nextAt = nextAttemptAt
	f.lastCode = statusCode
	f.lastErr = errMsg
	f.sub.ConsecutiveFailures++
	return nil
}

func (f *fakeWebhookStore) MarkWebhookDeliveryDeadLetter(deliveryID, subID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error {
	f.status = directory.WebhookDeliveryDeadLetter
	f.attempts = attempts
	f.lastCode = statusCode
	f.lastErr = errMsg
	f.sub.ConsecutiveFailures++
	if forcePauseReason != "" {
		f.sub.Paused = true
		f.pauseMsg = forcePauseReason
	} else if autoPauseThreshold > 0 && f.sub.ConsecutiveFailures >= autoPauseThreshold {
		f.sub.Paused = true
		f.pauseMsg = "auto-paused"
	}
	return nil
}

func TestStandardWebhookSigningAndRotation(t *testing.T) {
	s1, err := GenerateSecret()
	if err != nil || !strings.HasPrefix(s1, SecretPrefix) {
		t.Fatalf("GenerateSecret = (%q, %v)", s1, err)
	}
	s2, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1700000100)
	sub := directory.WebhookSubscription{
		ID: 1, Name: "Test", URL: "https://hooks.example.com/wh",
		Secret: s2, PrevSecret: s1, PrevExpiresAt: now + 3600,
	}
	body := []byte(`{"id":"msg_abc","event":"mail.delivered.inbound"}`)
	hdr, err := BuildSignatureHeader(sub, "msg_abc", now, body, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyStandardWebhook(s2, "msg_abc", now, hdr, body, now+5, 300) {
		t.Fatal("primary rotated secret failed verification")
	}
	if !VerifyStandardWebhook(s1, "msg_abc", now, hdr, body, now+5, 300) {
		t.Fatal("previous grace secret failed verification")
	}
	if VerifyStandardWebhook(s1, "msg_abc", now, hdr, body, now+900, 300) {
		t.Fatal("expected expired tolerance window to fail verification")
	}
}

func TestDispatchSignedDeliveryAndHeaders(t *testing.T) {
	sec, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	var gotID, gotSig, gotLegacySig, gotEvent, gotHdr string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = r.Header.Get("webhook-id")
		gotSig = r.Header.Get("webhook-signature")
		gotLegacySig = r.Header.Get("X-Hermex-Signature-256")
		gotEvent = r.Header.Get("X-Hermex-Event")
		gotHdr = r.Header.Get("X-Custom")
		rawBody, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			t.Fatalf("read body: %v", rerr)
		}
		gotBody = rawBody
		w.WriteHeader(http.StatusAccepted)
		if _, werr := w.Write([]byte("accepted")); werr != nil {
			t.Fatalf("write resp: %v", werr)
		}
	}))
	defer ts.Close()

	now := time.Now().Unix()
	store := &fakeWebhookStore{
		status: directory.WebhookDeliveryPending,
		sub: directory.WebhookSubscription{
			ID: 7, Name: "Cap", URL: ts.URL, Secret: sec,
			CustomHeaders: "X-Custom: ok", Enabled: true, AllowInternal: true, MaxAttempts: 3,
		},
		deliver: directory.WebhookDelivery{
			ID: 10, SubscriptionID: 7, DeliveryUID: "msg_123", EventType: directory.WebhookEventDLPViolation,
			PayloadJSON: `{"id":"msg_123","event":"dlp.violation"}`, NextAttemptAt: now - 1, MaxAttempts: 3,
		},
	}
	rep, err := DispatchDue(context.Background(), store, 10, 2, now)
	if err != nil || rep.Delivered != 1 || store.status != directory.WebhookDeliveryDelivered {
		t.Fatalf("DispatchDue = (%+v, err=%v, status=%s)", rep, err, store.status)
	}
	assertCapturedWebhookHeaders(t, sec, now, gotID, gotEvent, gotHdr, gotSig, gotLegacySig, gotBody)
}

func assertCapturedWebhookHeaders(t *testing.T, sec string, now int64, gotID, gotEvent, gotHdr, gotSig, gotLegacySig string, gotBody []byte) {
	t.Helper()
	if gotID != "msg_123" || gotEvent != directory.WebhookEventDLPViolation || gotHdr != "ok" {
		t.Fatalf("unexpected headers id=%q event=%q custom=%q", gotID, gotEvent, gotHdr)
	}
	if !VerifyStandardWebhook(sec, "msg_123", now, gotSig, gotBody, now, 60) {
		t.Fatalf("standard signature verification failed: %q", gotSig)
	}
	wantLegacy := observability.SignWebhook(sec, now, gotBody)
	if gotLegacySig != wantLegacy {
		t.Fatalf("X-Hermex-Signature-256 = %q, want %q", gotLegacySig, wantLegacy)
	}
}

func TestDispatchRetryAfter429Gone410AndCircuitBreaker(t *testing.T) {
	var mode atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		case 1:
			w.WriteHeader(http.StatusGone)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	now := time.Now().Unix()
	store := &fakeWebhookStore{
		status: directory.WebhookDeliveryPending,
		sub: directory.WebhookSubscription{
			ID: 9, Name: "Policy", URL: ts.URL, Secret: "whsec_dGVzdA==",
			Enabled: true, AllowInternal: true, MaxAttempts: 5,
		},
		deliver: directory.WebhookDelivery{
			ID: 20, SubscriptionID: 9, DeliveryUID: "msg_retry", EventType: directory.WebhookEventMailBounced,
			PayloadJSON: `{"id":"msg_retry"}`, NextAttemptAt: now - 1, MaxAttempts: 5,
		},
	}
	assertDispatchRetryAfter429(t, store, now)
	assertDispatchGoneAndBreaker(t, &mode, store, now)
}

func assertDispatchRetryAfter429(t *testing.T, store *fakeWebhookStore, now int64) {
	t.Helper()
	rep, err := DispatchDue(context.Background(), store, 10, 1, now)
	if err != nil || rep.Retried != 1 || store.nextAt != now+120 {
		t.Fatalf("429 Retry-After = (%+v, err=%v, next=%d want %d)", rep, err, store.nextAt, now+120)
	}
}

func assertDispatchGoneAndBreaker(t *testing.T, mode *atomic.Int32, store *fakeWebhookStore, now int64) {
	t.Helper()
	mode.Store(1)
	store.deliver.NextAttemptAt = now + 120
	rep2, err := DispatchDue(context.Background(), store, 10, 1, now+120)
	if err != nil || rep2.DeadLettered != 1 || !store.sub.Paused {
		t.Fatalf("410 Gone pause = (%+v, err=%v, paused=%t)", rep2, err, store.sub.Paused)
	}
	if !strings.Contains(store.pauseMsg, strconv.Itoa(http.StatusGone)) {
		t.Fatalf("expected 410 pause reason, got %q", store.pauseMsg)
	}
	mode.Store(2)
	store.sub.Paused = false
	store.sub.ConsecutiveFailures = directory.DefaultWebhookAutoPauseThreshold - 1
	store.status = directory.WebhookDeliveryRetry
	store.deliver.NextAttemptAt = now + 130
	rep3, err := DispatchDue(context.Background(), store, 10, 1, now+130)
	if err != nil || rep3.DeadLettered != 1 || rep3.PausedSubs != 1 || !store.sub.Paused {
		t.Fatalf("404 circuit breaker = (%+v, err=%v, paused=%t)", rep3, err, store.sub.Paused)
	}
}

func TestSSRFAndReservedHeaderGuards(t *testing.T) {
	sub := directory.WebhookSubscription{
		Name: "Loop", URL: "http://127.0.0.1:8080/wh", Events: []string{"*"}, AllowInternal: false,
	}
	if err := ValidateSubscriptionConfig(sub); err == nil {
		t.Fatal("expected loopback URL without allow_internal to fail SSRF validation")
	}
	sub.AllowInternal = true
	sub.CustomHeaders = "webhook-signature: forged"
	if err := ValidateSubscriptionConfig(sub); err == nil {
		t.Fatal("expected reserved signature header override to fail")
	}
}
