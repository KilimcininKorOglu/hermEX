package worm

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

type memWORMStore struct {
	mu      sync.Mutex
	target  directory.WORMTarget
	records map[int64]directory.WORMRecord
	queue   []directory.WORMQueueItem
	nextID  int64
}

func newMemWORMStore(tgt directory.WORMTarget) *memWORMStore {
	return &memWORMStore{target: tgt, records: map[int64]directory.WORMRecord{}, nextID: 1}
}

func (m *memWORMStore) GetWORMTarget(id int64) (directory.WORMTarget, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.target.ID != id {
		return directory.WORMTarget{}, false, nil
	}
	return m.target, true, nil
}

func (m *memWORMStore) GetWORMPolicy(int64) (directory.WORMPolicy, bool, error) {
	return directory.WORMPolicy{}, false, nil
}

func (m *memWORMStore) SaveWORMSelfTSAMaterial(_ int64, certPEM, keyPEM string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.target.SelfTSACertPEM = certPEM
	m.target.SelfTSAKeyPEM = keyPEM
	return nil
}

func (m *memWORMStore) RecordWORMTargetTest(_ int64, ok bool, errText string, at int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.target.LastTestOK = ok
	m.target.LastTestError = errText
	m.target.LastTestedAt = at
	return nil
}

func (m *memWORMStore) ClaimDueWORMQueueItems(int64, int) ([]directory.WORMQueueItem, error) {
	return m.queue, nil
}

func (m *memWORMStore) MarkWORMQueueSealed(_ int64, rec directory.WORMRecord) (directory.WORMRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.ID = m.nextID
	m.nextID++
	m.records[rec.ID] = rec
	return rec, nil
}

func (m *memWORMStore) MarkWORMQueueRetry(int64, string, int64) error { return nil }

func (m *memWORMStore) GetWORMRecord(id int64) (directory.WORMRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	return r, ok, nil
}

func (m *memWORMStore) ExtendWORMRecordRetention(id, newUntil int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return false, nil
	}
	r.RetainUntil = newUntil
	m.records[id] = r
	return true, nil
}

func (m *memWORMStore) SetWORMRecordLegalHold(id int64, hold bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return false, nil
	}
	r.LegalHold = hold
	m.records[id] = r
	return true, nil
}

func (m *memWORMStore) RecordWORMVerification(id int64, ok bool, errText string, at int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.records[id]
	r.VerifyOK = ok
	r.VerifyError = errText
	r.VerifiedAt = at
	m.records[id] = r
	return nil
}

func TestRFC3161SelfSignedAndExternalTSA(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedTSA("Unit Test TSA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTSA: %v", err)
	}
	digest := sha256.Sum256([]byte("immutable-eml-bytes"))
	tsqDER, nonce, err := BuildTimeStampReq(digest[:], "1.3.6.1.4.1.59999.2.1")
	if err != nil || len(tsqDER) == 0 {
		t.Fatalf("BuildTimeStampReq: %v", err)
	}
	tsr, err := SignSelfSignedTimeStamp(digest[:], "1.3.6.1.4.1.59999.2.1", nonce, certPEM, keyPEM, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignSelfSignedTimeStamp: %v", err)
	}
	if _, vErr := VerifyTimeStampResp(tsr.TSRDER, digest[:], nonce, certPEM); vErr != nil {
		t.Fatalf("VerifyTimeStampResp failed: %v", vErr)
	}
	wrong := sha256.Sum256([]byte("tampered-eml-bytes"))
	if _, wErr := VerifyTimeStampResp(tsr.TSRDER, wrong[:], nonce, certPEM); wErr == nil {
		t.Fatalf("expected imprint mismatch to fail")
	}
	assertExternalTSAOverHTTP(t, digest[:], certPEM, keyPEM)
}

func assertExternalTSAOverHTTP(t *testing.T, digest []byte, certPEM, keyPEM string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, rErr := io.ReadAll(r.Body)
		if rErr != nil || r.Header.Get("Content-Type") != "application/timestamp-query" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var req timeStampReq
		if _, uErr := asn1.Unmarshal(body, &req); uErr != nil {
			http.Error(w, "bad asn1", http.StatusBadRequest)
			return
		}
		out, sErr := SignSelfSignedTimeStamp(req.MessageImprint.HashedMessage, "", req.Nonce, certPEM, keyPEM, time.Now().UTC())
		if sErr != nil {
			http.Error(w, sErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		if _, wErr := w.Write(out.TSRDER); wErr != nil {
			t.Errorf("write tsr: %v", wErr)
		}
	}))
	defer srv.Close()
	tgt := directory.WORMTarget{TSAMode: directory.WORMTSAModeExternal, TSAURL: srv.URL, AllowInternal: true, TSACAPEM: certPEM}
	res, err := RequestExternalTSA(context.Background(), tgt, digest)
	if err != nil || res.Serial == "" {
		t.Fatalf("RequestExternalTSA failed: res=%+v err=%v", res, err)
	}
}

func TestLocalWORMSealVerifyTamperAndHold(t *testing.T) {
	root := t.TempDir()
	tgt := directory.WORMTarget{
		ID: 1, Name: "Local", Kind: directory.WORMTargetKindLocal, Enabled: true,
		LocalPath: root, LockMode: directory.WORMLockModeCompliance, DefaultRetentionDays: 30,
		TSAMode: directory.WORMTSAModeSelfSigned,
	}
	st := newMemWORMStore(tgt)
	now := time.Now().UTC()
	rec, err := SealItem(context.Background(), st, directory.WORMQueueItem{
		TargetID: 1, SourceType: directory.WORMSourceJournaling,
		Sender: "alice@a.test", Recipients: []string{"bob@a.test"},
		RawEML: []byte("From: alice@a.test\r\nSubject: Legal\r\n\r\nRecord\r\n"),
	}, now)
	if err != nil {
		t.Fatalf("SealItem: %v", err)
	}
	vRes, err := VerifyRecord(context.Background(), st, rec.ID, now)
	if err != nil || !vRes.OK || !vRes.HashOK || !vRes.LockOK || !vRes.TimestampOK {
		t.Fatalf("VerifyRecord failed: res=%+v err=%v", vRes, err)
	}
	if hErr := UpdateLegalHold(context.Background(), st, rec.ID, true); hErr != nil {
		t.Fatalf("UpdateLegalHold: %v", hErr)
	}
	if sErr := ExtendRetention(context.Background(), st, rec.ID, rec.RetainUntil-10); sErr == nil {
		t.Fatalf("expected shortening retention to fail")
	}
	assertLocalWORMTamperFails(t, st, root, rec, now)
}

func assertLocalWORMTamperFails(t *testing.T, st Store, root string, rec directory.WORMRecord, now time.Time) {
	t.Helper()
	// Tampering file on disk must fail VerifyRecord.
	full := filepath.Join(root, filepath.FromSlash(rec.ObjectKey))
	if cErr := os.Chmod(full, 0o600); cErr != nil {
		t.Fatal(cErr)
	}
	if wErr := os.WriteFile(full, []byte("TAMPERED"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	badRes, err := VerifyRecord(context.Background(), st, rec.ID, now)
	if err != nil || badRes.OK || badRes.HashOK {
		t.Fatalf("expected tamper detection failure: res=%+v err=%v", badRes, err)
	}
}

type mockS3State struct {
	mu      sync.Mutex
	objects map[string][]byte
	modes   map[string]string
	retains map[string]string
	holds   map[string]string
}

func newMockS3Server(t *testing.T) *httptest.Server {
	t.Helper()
	ms := &mockS3State{
		objects: map[string][]byte{}, modes: map[string]string{},
		retains: map[string]string{}, holds: map[string]string{},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockS3Req(ms, w, r)
	}))
}

func handleMockS3Req(ms *mockS3State, w http.ResponseWriter, r *http.Request) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Query().Has("object-lock") {
		writeMockResp(w, `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
		return
	}
	if r.URL.Query().Has("retention") {
		handleMockS3Retention(ms, w, r)
		return
	}
	if r.URL.Query().Has("legal-hold") {
		handleMockS3LegalHold(ms, w, r)
		return
	}
	handleMockS3Object(ms, w, r)
}

func handleMockS3Retention(ms *mockS3State, w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		if r.Header.Get("Content-MD5") == "" {
			http.Error(w, "missing Content-MD5", http.StatusBadRequest)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		text := string(b)
		if strings.Contains(text, "COMPLIANCE") {
			ms.modes[r.URL.Path] = "COMPLIANCE"
		}
		ms.retains[r.URL.Path] = extractXMLTag(text, "RetainUntilDate")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeMockResp(w, `<Retention><Mode>`+ms.modes[r.URL.Path]+`</Mode><RetainUntilDate>`+ms.retains[r.URL.Path]+`</RetainUntilDate></Retention>`)
}

func handleMockS3LegalHold(ms *mockS3State, w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ms.holds[r.URL.Path] = extractXMLTag(string(b), "Status")
		w.WriteHeader(http.StatusOK)
		return
	}
	st := ms.holds[r.URL.Path]
	if st == "" {
		st = "OFF"
	}
	writeMockResp(w, `<LegalHold><Status>`+st+`</Status></LegalHold>`)
}

func handleMockS3Object(ms *mockS3State, w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		if r.Header.Get("Content-MD5") == "" || r.Header.Get("x-amz-object-lock-mode") == "" {
			http.Error(w, "missing lock headers", http.StatusBadRequest)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ms.objects[r.URL.Path] = b
		ms.modes[r.URL.Path] = r.Header.Get("x-amz-object-lock-mode")
		ms.retains[r.URL.Path] = r.Header.Get("x-amz-object-lock-retain-until-date")
		ms.holds[r.URL.Path] = r.Header.Get("x-amz-object-lock-legal-hold")
		w.Header().Set("x-amz-version-id", "ver-123")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeMockResp(w, string(ms.objects[r.URL.Path]))
}

func writeMockResp(w http.ResponseWriter, body string) {
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(body)); err != nil {
		return
	}
}

func extractXMLTag(xmlText, tag string) string {
	start := strings.Index(xmlText, "<"+tag+">")
	end := strings.Index(xmlText, "</"+tag+">")
	if start < 0 || end <= start {
		return ""
	}
	return xmlText[start+len(tag)+2 : end]
}

func TestS3ObjectLockStoreRoundTrip(t *testing.T) {
	srv := newMockS3Server(t)
	defer srv.Close()
	tgt := directory.WORMTarget{
		ID: 2, Name: "S3 Mock", Kind: directory.WORMTargetKindS3, Enabled: true,
		S3Endpoint: srv.URL, S3Region: "us-east-1", S3Bucket: "vault", S3Prefix: "eml",
		S3AccessKey: "ak", S3SecretKey: "sk", S3PathStyle: true, AllowInternal: true,
		LockMode: directory.WORMLockModeCompliance, DefaultRetentionDays: 365, TSAMode: directory.WORMTSAModeSelfSigned,
	}
	st := newMemWORMStore(tgt)
	if err := TestTarget(context.Background(), st, 2, time.Now().UTC()); err != nil {
		t.Fatalf("TestTarget S3 failed: %v", err)
	}
	rec, err := SealItem(context.Background(), st, directory.WORMQueueItem{
		TargetID: 2, SourceType: directory.WORMSourceJournaling,
		RawEML: []byte("From: a@x.test\r\nSubject: S3\r\n\r\nBody\r\n"), LegalHold: true,
	}, time.Now().UTC())
	if err != nil || rec.VersionID != "ver-123" {
		t.Fatalf("SealItem S3 failed: rec=%+v err=%v", rec, err)
	}
	vRes, err := VerifyRecord(context.Background(), st, rec.ID, time.Now().UTC())
	if err != nil || !vRes.OK || !vRes.RemoteHold || vRes.RemoteMode != "COMPLIANCE" {
		t.Fatalf("VerifyRecord S3 failed: res=%+v err=%v", vRes, err)
	}
}
