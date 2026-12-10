package jmap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestWebPushRFC8291AppendixAVector(t *testing.T) {
	uaPub := "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	asPrivRaw, err := base64.RawURLEncoding.DecodeString("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
	if err != nil {
		t.Fatal(err)
	}
	asPriv, err := ecdh.P256().NewPrivateKey(asPrivRaw)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := base64.RawURLEncoding.DecodeString("DGv6ra1nlYgDCS1FRnbzlw")
	if err != nil {
		t.Fatal(err)
	}
	got, err := encryptWebPushDeterministic(
		uaPub,
		"BTBZMqHH6r4Tts7J_aSIgg",
		[]byte("When I grow up, I want to be a watermelon"),
		salt,
		asPriv,
	)
	if err != nil {
		t.Fatalf("encryptWebPushDeterministic: %v", err)
	}
	wantHdr, err := base64.RawURLEncoding.DecodeString("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
	if err != nil {
		t.Fatal(err)
	}
	wantCT, err := base64.RawURLEncoding.DecodeString("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ")
	if err != nil {
		t.Fatal(err)
	}
	want := append(wantHdr, wantCT...)
	if !bytes.Equal(got, want) {
		t.Fatalf("RFC 8291 vector mismatch:\ngot =%x\nwant=%x", got, want)
	}
}

func decryptWebPushForTest(t *testing.T, uaPriv *ecdh.PrivateKey, authB64 string, enc []byte) []byte {
	t.Helper()
	salt, asPubBytes, ct := splitWebPushFrameForTest(t, enc)
	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	if err != nil {
		t.Fatalf("asPub: %v", err)
	}
	shared, err := uaPriv.ECDH(asPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	authSecret, err := decodeB64Flexible(authB64)
	if err != nil {
		t.Fatal(err)
	}
	ikm, err := deriveWebPushIKM(shared, authSecret, uaPriv.PublicKey().Bytes(), asPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	return unsealWebPushForTest(t, ikm, salt, ct)
}

func splitWebPushFrameForTest(t *testing.T, enc []byte) (salt, asPubBytes, ct []byte) {
	t.Helper()
	if len(enc) < 21 {
		t.Fatalf("ciphertext too short: %d", len(enc))
	}
	if rs := binary.BigEndian.Uint32(enc[16:20]); rs != webPushRecordSize {
		t.Fatalf("recordSize=%d, want %d", rs, webPushRecordSize)
	}
	idLen := int(enc[20])
	if len(enc) < 21+idLen+16 {
		t.Fatalf("truncated header")
	}
	return enc[:16], enc[21 : 21+idLen], enc[21+idLen:]
}

func unsealWebPushForTest(t *testing.T, ikm, salt, ct []byte) []byte {
	t.Helper()
	cek, nonce, err := deriveWebPushCEKAndNonce(ikm, salt)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("gcm.Open: %v", err)
	}
	if len(plain) == 0 || plain[len(plain)-1] != 0x02 {
		t.Fatalf("missing 0x02 delimiter: %x", plain)
	}
	return plain[:len(plain)-1]
}

type pushCapture struct {
	mu      sync.Mutex
	reqs    []capturedPush
	status  atomic.Int32
	notifyC chan struct{}
}

type capturedPush struct {
	auth    string
	enc     string
	ttl     string
	rawBody []byte
}

func newPushCaptureServer(t *testing.T, initialStatus int) (*httptest.Server, *pushCapture) {
	t.Helper()
	capRec := &pushCapture{notifyC: make(chan struct{}, 16)}
	capRec.status.Store(int32(initialStatus))
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		capRec.mu.Lock()
		capRec.reqs = append(capRec.reqs, capturedPush{
			auth:    r.Header.Get("Authorization"),
			enc:     r.Header.Get("Content-Encoding"),
			ttl:     r.Header.Get("TTL"),
			rawBody: body,
		})
		capRec.mu.Unlock()
		select {
		case capRec.notifyC <- struct{}{}:
		default:
		}
		w.WriteHeader(int(capRec.status.Load()))
	}))
	t.Cleanup(ts.Close)
	return ts, capRec
}

func TestPushWorkerEncryptedDelivery429And410Cleanup(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	srv.allowInternalPush = true
	srv.SetPushSecret("unit-test-vapid-secret")

	uaPriv, err := ecdh.P256().GenerateKey(nilReader{})
	if err != nil {
		t.Fatal(err)
	}
	p256dh := base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes())
	authB64 := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))

	sink, capRec := newPushCaptureServer(t, http.StatusCreated)
	srv.testPushClient = sink.Client()
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"PushSubscription/set", map[string]any{
			"create": map[string]any{
				"p1": map[string]any{
					"deviceClientId": "dev-enc",
					"url":            sink.URL + "/push",
					"types":          []string{"Email", "Mailbox"},
					"keys":           map[string]any{"p256dh": p256dh, "auth": authB64},
				},
			},
		}, "c0"},
	})
	createdID := res.MethodResponses[0][1].(map[string]any)["created"].(map[string]any)["p1"].(map[string]any)["id"].(string)

	waitForPushCount(t, capRec, 1)
	verifMsg := readAndVerifyCapturedPush(t, capRec, 0, uaPriv, authB64)
	code := verifMsg["verificationCode"].(string)

	ctx := t.Context()
	go srv.StartPushWorker(ctx)
	time.Sleep(30 * time.Millisecond)

	jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"PushSubscription/set", map[string]any{
			"update": map[string]any{createdID: map[string]any{"verificationCode": code}},
		}, "v0"},
	})
	time.Sleep(30 * time.Millisecond)

	appendInboxTestMsg(t, aliceMbox, "Subject: PushWake\r\n\r\nhi")
	srv.notifyWatchers()

	waitForPushCount(t, capRec, 2)
	sc := readAndVerifyCapturedPush(t, capRec, 1, uaPriv, authB64)
	if sc["@type"] != "StateChange" {
		t.Fatalf("expected StateChange push, got %v", sc)
	}

	// Simulate 410 Gone auto-deletion on next mutation.
	capRec.status.Store(http.StatusGone)
	appendInboxTestMsg(t, aliceMbox, "Subject: GoneTest\r\n\r\nbye")
	srv.notifyWatchers()
	waitForPushCount(t, capRec, 3)
	time.Sleep(30 * time.Millisecond)
	subs, err := dir.ListJMAPPushSubscriptions("alice@test.example")
	if err != nil || len(subs) != 0 {
		t.Fatalf("expected 410 subscription auto-deleted, got %d (err=%v)", len(subs), err)
	}
}

func appendInboxTestMsg(t *testing.T, mbox, raw string) {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
}

type nilReader struct{}

func (nilReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i + 1)
	}
	return len(p), nil
}

func waitForPushCount(t *testing.T, capRec *pushCapture, want int) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		capRec.mu.Lock()
		n := len(capRec.reqs)
		capRec.mu.Unlock()
		if n >= want {
			return
		}
		select {
		case <-capRec.notifyC:
		case <-deadline:
			t.Fatalf("timed out waiting for %d pushes (got %d)", want, n)
		}
	}
}

func readAndVerifyCapturedPush(t *testing.T, capRec *pushCapture, idx int, uaPriv *ecdh.PrivateKey, authB64 string) map[string]any {
	t.Helper()
	capRec.mu.Lock()
	rec := capRec.reqs[idx]
	capRec.mu.Unlock()
	if rec.enc != "aes128gcm" || !strings.HasPrefix(rec.auth, "vapid t=") || rec.ttl == "" {
		t.Fatalf("unexpected push headers: enc=%q auth=%q ttl=%q", rec.enc, rec.auth, rec.ttl)
	}
	plain := decryptWebPushForTest(t, uaPriv, authB64, rec.rawBody)
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		t.Fatalf("unmarshal decrypted push: %v", err)
	}
	return out
}

func TestPushHostileInputsAndLimits(t *testing.T) {
	dir, _, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	// Default allowInternalPush=false blocks loopback URLs even over HTTPS.
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"PushSubscription/set", map[string]any{
			"create": map[string]any{
				"pSSRF":  map[string]any{"deviceClientId": "d1", "url": "https://127.0.0.1/hook"},
				"pPlain": map[string]any{"deviceClientId": "d2", "url": "http://example.com/hook"},
			},
		}, "c0"},
	})
	nc := res.MethodResponses[0][1].(map[string]any)["notCreated"].(map[string]any)
	if nc["pSSRF"] == nil || nc["pPlain"] == nil {
		t.Fatalf("expected SSRF and HTTP push URLs rejected, got %v", nc)
	}

	// Disable PushEnabled -> PushSubscription/set create returns forbidden.
	dir.mu.Lock()
	dir.jmapCfg.PushEnabled = false
	dir.mu.Unlock()
	disRes := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"PushSubscription/set", map[string]any{
			"create": map[string]any{"p1": map[string]any{"deviceClientId": "d1", "url": "https://push.example/x"}},
		}, "c1"},
	})
	if disRes.MethodResponses[0][0] != "error" || disRes.MethodResponses[0][1].(map[string]any)["type"] != "forbidden" {
		t.Fatalf("expected forbidden when PushEnabled=false, got %v", disRes.MethodResponses)
	}
}
