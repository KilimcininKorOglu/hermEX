package mobilepush

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/directory"
)

func testECKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func testRSAKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func decryptAES128GCM(t *testing.T, uaPriv *ecdh.PrivateKey, authSecret, wire []byte) []byte {
	t.Helper()
	if len(wire) < 21 {
		t.Fatalf("wire too short: %d", len(wire))
	}
	salt := wire[:16]
	idLen := int(wire[20])
	asPubBytes := wire[21 : 21+idLen]
	ct := wire[21+idLen:]
	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := uaPriv.ECDH(asPub)
	if err != nil {
		t.Fatal(err)
	}
	ikm, err := deriveWebPushIKM(shared, authSecret, uaPriv.PublicKey().Bytes(), asPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	cek, nonce, err := deriveWebPushCEKAndNonce(ikm, salt)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	return plain[:len(plain)-1]
}

func testAPNsConfig(t *testing.T, endpoint string) directory.MobilePushConfig {
	t.Helper()
	cfg := directory.DefaultMobilePushConfig(directory.MobilePushScopeGlobal, 0)
	cfg.Enabled = true
	cfg.APNSEnabled = true
	cfg.APNSAuthMode = directory.MobilePushAPNSAuthToken
	cfg.APNSTeamID = "TEAM1234"
	cfg.APNSKeyID = "KEYID123"
	cfg.APNSTopic = "com.hermex.mail"
	cfg.APNSPrivateKeyPEM = testECKeyPEM(t)
	cfg.APNSEndpointOverride = endpoint
	return cfg
}

func assertAPNsDeliveryResult(t *testing.T, res SendResult, seenAuth, seenTopic, seenType string, seenBody []byte) {
	t.Helper()
	if res.Outcome != OutcomeDelivered {
		t.Fatalf("expected delivered, got %+v", res)
	}
	if !strings.HasPrefix(seenAuth, "bearer ") || seenTopic != "com.hermex.mail" || seenType != "background" {
		t.Fatalf("bad headers auth=%q topic=%q type=%q", seenAuth, seenTopic, seenType)
	}
	if !strings.Contains(string(seenBody), `"account-id":"acct-42"`) || strings.Contains(string(seenBody), "hidden@example.com") {
		t.Fatalf("bad xapple payload: %s", string(seenBody))
	}
}

func TestAPNsTokenWakeupXAppleAndDeadToken(t *testing.T) {
	var seenAuth, seenTopic, seenType string
	var seenBody []byte
	var status atomic.Int32
	status.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenTopic = r.Header.Get("apns-topic")
		seenType = r.Header.Get("apns-push-type")
		b, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			t.Errorf("read body: %v", rerr)
		}
		seenBody = b
		code := int(status.Load())
		w.WriteHeader(code)
		if code == http.StatusGone {
			if _, werr := io.WriteString(w, `{"reason":"Unregistered"}`); werr != nil {
				t.Errorf("write error body: %v", werr)
			}
		}
	}))
	defer srv.Close()

	cfg := testAPNsConfig(t, srv.URL)
	dev := directory.MobilePushDevice{
		ID: 7, Provider: directory.MobilePushProviderAPNs, Protocol: directory.MobilePushProtocolIMAPXApple,
		DeviceToken: "deadbeef01234567", AccountID: "acct-42",
	}
	deliv := directory.MobilePushDelivery{
		EventType: directory.MobilePushEventMailNew, Mailbox: "INBOX", UnreadCount: 3,
		CoalescedCount: 2, PreviewSender: "hidden@example.com", PreviewSubject: "Hidden",
	}
	res := SendAPNs(context.Background(), cfg, dev, deliv, NewAPNsTokenCache(), time.Unix(1700000000, 0))
	assertAPNsDeliveryResult(t, res, seenAuth, seenTopic, seenType, seenBody)
	status.Store(http.StatusGone)
	if dead := SendAPNs(context.Background(), cfg, dev, deliv, NewAPNsTokenCache(), time.Unix(1700000000, 0)); dead.Outcome != OutcomeDeadToken {
		t.Fatalf("expected dead_token on 410, got %+v", dead)
	}
}

func TestFCMOAuthCacheAndUnregistered(t *testing.T) {
	var tokenHits atomic.Int32
	var fcmStatus atomic.Int32
	fcmStatus.Store(http.StatusOK)

	tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"tok-abc","expires_in":3600}`); err != nil {
			t.Errorf("write token: %v", err)
		}
	}))
	defer tokSrv.Close()

	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-abc" {
			t.Errorf("bad auth header: %q", r.Header.Get("Authorization"))
		}
		code := int(fcmStatus.Load())
		w.WriteHeader(code)
		if code == http.StatusNotFound {
			if _, err := io.WriteString(w, `{"error":{"status":"UNREGISTERED","message":"gone"}}`); err != nil {
				t.Errorf("write fcm error: %v", err)
			}
		}
	}))
	defer fcmSrv.Close()

	sa, err := json.Marshal(ServiceAccountCreds{
		ClientEmail: "push@hermex.iam.gserviceaccount.com",
		PrivateKey:  testRSAKeyPEM(t),
		ProjectID:   "hermex-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := directory.DefaultMobilePushConfig(directory.MobilePushScopeGlobal, 0)
	cfg.Enabled = true
	cfg.FCMEnabled = true
	cfg.FCMProjectID = "hermex-test"
	cfg.FCMServiceAccount = string(sa)
	cfg.FCMEndpointOverride = fcmSrv.URL
	cfg.FCMTokenURLOverride = tokSrv.URL

	cache := NewFCMTokenCache()
	dev := directory.MobilePushDevice{ID: 2, Provider: directory.MobilePushProviderFCM, DeviceToken: "fcm-tok-1"}
	deliv := directory.MobilePushDelivery{EventType: directory.MobilePushEventMailNew, Mailbox: "INBOX", UnreadCount: 1, CoalescedCount: 1}
	now := time.Unix(1700000000, 0)

	if r1 := SendFCM(context.Background(), cfg, dev, deliv, cache, now); r1.Outcome != OutcomeDelivered {
		t.Fatalf("first fcm send failed: %+v", r1)
	}
	fcmStatus.Store(http.StatusNotFound)
	if r2 := SendFCM(context.Background(), cfg, dev, deliv, cache, now.Add(time.Minute)); r2.Outcome != OutcomeDeadToken {
		t.Fatalf("expected dead_token on 404, got %+v", r2)
	}
	if tokenHits.Load() != 1 {
		t.Fatalf("expected cached OAuth token (1 hit), got %d", tokenHits.Load())
	}
}

func TestUnifiedPushEncryptionVAPIDAndSSRF(t *testing.T) {
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	if _, rerr := rand.Read(authSecret); rerr != nil {
		t.Fatal(rerr)
	}
	var gotEnc, gotAuth string
	var gotWire []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEnc = r.Header.Get("Content-Encoding")
		gotAuth = r.Header.Get("Authorization")
		b, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			t.Errorf("read up body: %v", rerr)
		}
		gotWire = b
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	// SSRF refusal when allow_internal is false.
	strictCfg := directory.DefaultMobilePushConfig(directory.MobilePushScopeGlobal, 0)
	strictCfg.Enabled = true
	strictCfg.UnifiedPushEnabled = true
	if err := ValidateUnifiedPushEndpoint(srv.URL, strictCfg); err == nil {
		t.Fatal("expected SSRF block on loopback URL")
	}

	cfg := strictCfg
	cfg.UnifiedPushAllowInternal = true
	cfg.UnifiedPushRequireEncryption = true
	cfg.UnifiedPushVAPIDEnabled = true
	cfg.UnifiedPushBlockedHosts = "blocked.example.com"
	if err := ValidateUnifiedPushEndpoint("https://blocked.example.com/hook", cfg); err == nil {
		t.Fatal("expected blocked host refusal")
	}

	dev := directory.MobilePushDevice{
		ID:          3,
		Provider:    directory.MobilePushProviderUnifiedPush,
		DeviceToken: srv.URL,
		P256dh:      base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
		AuthSecret:  base64.RawURLEncoding.EncodeToString(authSecret),
	}
	deliv := directory.MobilePushDelivery{EventType: directory.MobilePushEventMailNew, Mailbox: "INBOX", UnreadCount: 4, CoalescedCount: 1}
	res := SendUnifiedPush(context.Background(), cfg, dev, deliv, "mail.hermex.test", []byte("0123456789abcdef"), time.Unix(1700000000, 0))
	if res.Outcome != OutcomeDelivered {
		t.Fatalf("expected unifiedpush delivered, got %+v", res)
	}
	if gotEnc != "aes128gcm" || !strings.HasPrefix(gotAuth, "vapid t=") {
		t.Fatalf("unexpected headers enc=%q auth=%q", gotEnc, gotAuth)
	}
	plain := decryptAES128GCM(t, uaPriv, authSecret, gotWire)
	if !strings.Contains(string(plain), `"unread":4`) {
		t.Fatalf("unexpected decrypted payload: %s", string(plain))
	}
}

func TestRetryScheduleAndBackoff(t *testing.T) {
	if got := RetryDelay(1, 0); got != 15*time.Second {
		t.Fatalf("attempt 1 = %v, want 15s", got)
	}
	if got := RetryDelay(2, 0); got != 60*time.Second {
		t.Fatalf("attempt 2 = %v, want 60s", got)
	}
	if got := RetryDelay(1, 120*time.Second); got != 120*time.Second {
		t.Fatalf("Retry-After = %v, want 120s", got)
	}
}
