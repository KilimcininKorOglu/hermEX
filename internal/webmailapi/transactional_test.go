package webmailapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

type fakeTxMailDir struct {
	validKey string
	auth     directory.TransactionalKeyAuth
	used     int
	idem     map[string]directory.TransactionalIdempotencyRecord
	refunds  int
}

func (f *fakeTxMailDir) Authenticate(string, string) (string, bool) { return "", false }
func (f *fakeTxMailDir) Resolve(string) (string, bool)              { return "", false }
func (f *fakeTxMailDir) IsLocalDomain(dom string) (bool, error) {
	return strings.EqualFold(dom, "acme.test"), nil
}
func (f *fakeTxMailDir) AuthenticateTransactionalKey(raw string) (directory.TransactionalKeyAuth, bool, error) {
	if raw != f.validKey {
		return directory.TransactionalKeyAuth{}, false, nil
	}
	return f.auth, true, nil
}
func (f *fakeTxMailDir) ConsumeTransactionalKeyQuota(_ int64, count int, _ time.Time) (int, bool, error) {
	if f.used+count > f.auth.HourlyQuota {
		return max(f.auth.HourlyQuota-f.used, 0), false, nil
	}
	f.used += count
	return f.auth.HourlyQuota - f.used, true, nil
}
func (f *fakeTxMailDir) RefundTransactionalKeyQuota(_ int64, count int, _ time.Time) error {
	f.refunds += count
	f.used = max(f.used-count, 0)
	return nil
}
func (f *fakeTxMailDir) LookupTransactionalIdempotency(_ int64, key string, _ time.Time) (directory.TransactionalIdempotencyRecord, bool, error) {
	r, ok := f.idem[key]
	return r, ok, nil
}
func (f *fakeTxMailDir) SaveTransactionalIdempotency(_ int64, key, msgID string, count int, now time.Time) error {
	f.idem[key] = directory.TransactionalIdempotencyRecord{IdemKey: key, MessageID: msgID, RecipientCount: count, CreatedAt: now.Unix()}
	return nil
}

func TestTransactionalSendEndpoint(t *testing.T) {
	sp, err := relay.Open(t.TempDir() + "/spool.sqlite3")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := sp.Close(); cErr != nil {
			t.Log(cErr)
		}
	})
	dir := &fakeTxMailDir{
		validKey: "hxtx_valid_test",
		auth: directory.TransactionalKeyAuth{
			ID: 1, Name: "App", Prefix: "hxtx_valid_tes",
			ScopeType: directory.TransactionalScopeDomain, ScopeID: 1,
			AllowedDomains: map[string]bool{"acme.test": true},
			AllowedSenders: []string{"noreply@acme.test"},
			HourlyQuota:    2,
		},
		idem: map[string]directory.TransactionalIdempotencyRecord{},
	}
	srv := NewServer(dir, dir, sp, "mail.acme.test", []byte("0123456789abcdef0123456789abcdef"), "", false)
	h := srv.Handler()

	// Missing and bad keys rejected with 401.
	rec := postTxJSON(h, "", map[string]any{"from": "noreply@acme.test", "to": []string{"a@out.test"}, "subject": "hi", "text": "body"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing key status=%d, want 401", rec.Code)
	}
	// Spoofed sender rejected with 403.
	rec = postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{"from": "evil@acme.test", "to": []string{"a@out.test"}, "subject": "hi", "text": "body"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed sender status=%d, want 403", rec.Code)
	}
	// Mixing raw + structured rejected with 400.
	rec = postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{"raw": "From: noreply@acme.test\r\nTo: a@out.test\r\n\r\nhi", "subject": "conflict"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mixed raw+structured status=%d, want 400", rec.Code)
	}
	// Reserved header rejected with 400.
	rec = postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{
		"from": "noreply@acme.test", "to": []string{"a@out.test"}, "subject": "hi", "text": "body",
		"headers": map[string]string{"DKIM-Signature": "forged"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved header status=%d, want 400", rec.Code)
	}

	assertTxSendSuccessReplayAnd429(t, h)
}

func assertTxSendSuccessReplayAnd429(t *testing.T, h http.Handler) {
	t.Helper()
	// Structured JSON with attachment and idempotency key succeeds (uses 1 quota).
	rec := postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{
		"from": "noreply@acme.test", "from_name": "Alerts", "to": []string{"ext1@out.test"},
		"subject": "Build ok", "text": "done", "html": "<p>done</p>",
		"headers":         map[string]string{"X-App": "ci"},
		"attachments":     []map[string]string{{"filename": "log.txt", "contentType": "text/plain", "content": base64.StdEncoding.EncodeToString([]byte("log"))}},
		"priority":        5,
		"idempotency_key": "k-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("structured send status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Idempotent replay succeeds without consuming additional quota.
	rec = postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{
		"from": "noreply@acme.test", "to": []string{"ext1@out.test"}, "subject": "Build ok", "text": "done", "idempotency_key": "k-1",
	})
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"idempotent_replay":true`) {
		t.Fatalf("replay status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Raw RFC 5322 via X-API-Key succeeds (uses 2nd quota slot).
	rawReq := httptest.NewRequest(http.MethodPost, "/api/v1/transactional/send", bytes.NewReader(mustJSON(map[string]any{
		"raw": "From: noreply@acme.test\r\nTo: ext2@out.test\r\nBcc: secret@out.test\r\nSubject: Raw\r\n\r\nhi",
	})))
	rawReq.Header.Set("X-API-Key", "hxtx_valid_test")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rawReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("raw send status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3rd recipient exceeds hourly quota -> 429 + Retry-After.
	rec = postTxJSON(h, "Bearer hxtx_valid_test", map[string]any{
		"from": "noreply@acme.test", "to": []string{"ext3@out.test"}, "subject": "Over", "text": "x",
	})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over quota status=%d retry=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}

func postTxJSON(h http.Handler, authHdr string, payload any) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/transactional/send", bytes.NewReader(mustJSON(payload)))
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
