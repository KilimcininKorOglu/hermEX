package inboundroute

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/webhooks"
)

type memOutboxStore struct {
	route      directory.InboundRoute
	deliveries []directory.InboundRouteDelivery
	storedAtts []directory.InboundRouteAttachment
	signingKey []byte
	succeeded  int
	retried    int
	dead       int
	paused     bool
}

func (m *memOutboxStore) ListDueInboundRouteDeliveries(now int64, _ int) ([]directory.InboundRouteDelivery, error) {
	var out []directory.InboundRouteDelivery
	for i := range m.deliveries {
		d := m.deliveries[i]
		if (d.Status == directory.WebhookDeliveryPending || d.Status == directory.WebhookDeliveryRetry) && d.NextAttemptAt <= now {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memOutboxStore) GetInboundRoute(id int64) (directory.InboundRoute, bool, error) {
	if m.route.ID == id {
		return m.route, true, nil
	}
	return directory.InboundRoute{}, false, nil
}

func (m *memOutboxStore) MarkInboundRouteDeliverySuccess(id, _ int64, code int, _ string, _ int64) error {
	m.succeeded++
	for i := range m.deliveries {
		if m.deliveries[i].ID == id {
			m.deliveries[i].Status = directory.WebhookDeliveryDelivered
			m.deliveries[i].LastStatusCode = code
		}
	}
	return nil
}

func (m *memOutboxStore) MarkInboundRouteDeliveryRetry(id, _ int64, attempts, code int, next int64, _, _ string, _ int64) error {
	m.retried++
	for i := range m.deliveries {
		if m.deliveries[i].ID == id {
			m.deliveries[i].Status = directory.WebhookDeliveryRetry
			m.deliveries[i].Attempts = attempts
			m.deliveries[i].NextAttemptAt = next
			m.deliveries[i].LastStatusCode = code
		}
	}
	return nil
}

func (m *memOutboxStore) MarkInboundRouteDeliveryDeadLetter(id, _ int64, attempts, code int, _, _ string, _ int, force string, _ int64) error {
	m.dead++
	if force != "" {
		m.paused = true
	}
	for i := range m.deliveries {
		if m.deliveries[i].ID == id {
			m.deliveries[i].Status = directory.WebhookDeliveryDeadLetter
			m.deliveries[i].Attempts = attempts
			m.deliveries[i].LastStatusCode = code
		}
	}
	return nil
}

func (m *memOutboxStore) StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error {
	m.storedAtts = append(m.storedAtts, att)
	return nil
}

func (m *memOutboxStore) InboundAttachmentSigningKey() ([]byte, bool) {
	return m.signingKey, len(m.signingKey) > 0
}

func TestDispatchDueSigningRetryAnd410Pause(t *testing.T) {
	secret, err := webhooks.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	var gotSig, gotAuth, gotID, gotTS string
	var gotBody []byte
	status := http.StatusCreated
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("webhook-signature")
		gotAuth = r.Header.Get("Authorization")
		gotID = r.Header.Get("webhook-id")
		gotTS = r.Header.Get("webhook-timestamp")
		raw, rErr := io.ReadAll(r.Body)
		if rErr != nil {
			t.Errorf("read body: %v", rErr)
		}
		gotBody = raw
		w.WriteHeader(status)
	}))
	t.Cleanup(ts.Close)

	now := time.Now().Unix()
	store := &memOutboxStore{
		route: directory.InboundRoute{
			ID: 1, Name: "Test", DomainName: "acme.test", TargetURL: ts.URL,
			Template: directory.InboundTemplateGeneric, DeliveryMode: directory.InboundDeliveryModeCopy,
			AttachmentMode: directory.InboundAttachMetadataOnly, Secret: secret,
			AuthHeader: "Authorization: Bearer secret-tok", Enabled: true, AllowInternal: true, MaxAttempts: 3,
		},
		deliveries: []directory.InboundRouteDelivery{
			{ID: 10, RouteID: 1, DeliveryUID: "inb_10", PayloadJSON: `{"ok":1}`, Status: directory.WebhookDeliveryPending, MaxAttempts: 3, NextAttemptAt: now},
		},
	}
	rep, err := DispatchDue(context.Background(), store, 10, 2, now)
	if err != nil || rep.Delivered != 1 || store.succeeded != 1 {
		t.Fatalf("dispatch success = (%+v, %v)", rep, err)
	}
	assertValidInboundSig(t, secret, gotID, gotTS, gotSig, gotAuth, gotBody, now)
	status = http.StatusGone
	assert410AutoPause(t, store, now)
}

func assertValidInboundSig(t *testing.T, secret, gotID, gotTS, gotSig, gotAuth string, gotBody []byte, now int64) {
	t.Helper()
	tsNum, err := strconv.ParseInt(gotTS, 10, 64)
	if err != nil || !webhooks.VerifyStandardWebhook(secret, gotID, tsNum, gotSig, gotBody, now, 300) {
		t.Fatalf("invalid webhook signature: id=%q ts=%q sig=%q err=%v", gotID, gotTS, gotSig, err)
	}
	if gotAuth != "Bearer secret-tok" {
		t.Fatalf("Authorization = %q, want Bearer secret-tok", gotAuth)
	}
}

func assert410AutoPause(t *testing.T, store *memOutboxStore, now int64) {
	t.Helper()
	store.deliveries = append(store.deliveries, directory.InboundRouteDelivery{
		ID: 11, RouteID: 1, DeliveryUID: "inb_11", PayloadJSON: `{"ok":2}`, Status: directory.WebhookDeliveryPending, MaxAttempts: 3, NextAttemptAt: now,
	})
	rep410, err := DispatchDue(context.Background(), store, 10, 2, now)
	if err != nil || rep410.DeadLettered != 1 || !store.paused {
		t.Fatalf("410 handling = (%+v, %v, paused=%t)", rep410, err, store.paused)
	}
}

func TestAttachmentsSignedURLAndSimulation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	store := &memOutboxStore{signingKey: key}
	now := time.Now().Unix()
	route := directory.InboundRoute{
		ID: 5, DomainName: "acme.test", Template: directory.InboundTemplateGeneric,
		DeliveryMode: directory.InboundDeliveryModeCopy, AttachmentMode: directory.InboundAttachSignedURL,
		SignedURLTTLSec: 300, Secret: "whsec_dGVzdA==", AuthHeader: "Authorization: Bearer super-secret", Enabled: true,
	}
	atts, err := PrepareAttachments(store, route, "inb_5", []ParsedAttachment{
		{Filename: "doc.pdf", ContentType: "application/pdf", SizeBytes: 4, SHA256: "abcd", Data: []byte("data")},
	}, now)
	if err != nil || len(atts) != 1 || len(store.storedAtts) != 1 {
		t.Fatalf("PrepareAttachments = (%+v, %v)", atts, err)
	}
	assertSignedTokenChecks(t, key, atts[0], now)
	assertSimulationRedaction(t, route, now)
}

func assertSignedTokenChecks(t *testing.T, key []byte, att RenderedAttachment, now int64) {
	t.Helper()
	sig, err := SignAttachmentToken(key, att.ID, att.ExpiresAt)
	if err != nil || !VerifyAttachmentSig(key, att.ID, att.ExpiresAt, sig, now) {
		t.Fatalf("VerifyAttachmentSig failed for valid token: %v", err)
	}
	if VerifyAttachmentSig(key, att.ID, att.ExpiresAt, "00"+sig[2:], now) {
		t.Fatal("forged signature must be rejected")
	}
	if VerifyAttachmentSig(key, att.ID, now-1, sig, now) {
		t.Fatal("expired signature must be rejected")
	}
}

func assertSimulationRedaction(t *testing.T, route directory.InboundRoute, now int64) {
	t.Helper()
	sim, err := SimulateRoute(route, []byte("From: a@b.test\r\nTo: s@acme.test\r\nSubject: Test\r\n\r\nHello"), "a@b.test", "s@acme.test", false, now)
	if err != nil || sim.Headers["Authorization"] != "<redacted>" || strings.Contains(sim.Headers["Authorization"], "super-secret") {
		t.Fatalf("SimulateRoute leaked header or failed: %+v err=%v", sim.Headers, err)
	}
}
