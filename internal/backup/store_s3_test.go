package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"hermex/internal/directory"
)

type mockS3Server struct {
	mu         sync.Mutex
	accessKey  string
	secretKey  string
	region     string
	bucket     string
	objects    map[string][]byte
	uploads    map[string]map[string][]byte
	lastSSE    string
	abortedIDs []string
}

func newMockS3Server(access, secret, region, bucket string) *mockS3Server {
	return &mockS3Server{
		accessKey: access,
		secretKey: secret,
		region:    region,
		bucket:    bucket,
		objects:   make(map[string][]byte),
		uploads:   make(map[string]map[string][]byte),
	}
}

func (m *mockS3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !m.verifySigV4(r) {
		http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/"+m.bucket)
	key = strings.TrimPrefix(key, "/")
	q := r.URL.Query()

	m.mu.Lock()
	defer m.mu.Unlock()

	if key == "" && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2" {
		m.serveList(w, q.Get("prefix"))
		return
	}
	if _, ok := q["uploads"]; ok && r.Method == http.MethodPost {
		uid := "up-1"
		m.uploads[uid] = make(map[string][]byte)
		m.writeStr(w, fmt.Sprintf(`<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, uid))
		return
	}
	if uid := q.Get("uploadId"); uid != "" {
		m.handleMultipart(w, r, key, uid, q.Get("partNumber"))
		return
	}
	m.handleObject(w, r, key)
}

func (m *mockS3Server) verifySigV4(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	const pfx = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, pfx) {
		return false
	}
	amzDate := r.Header.Get("x-amz-date")
	if len(amzDate) < 8 {
		return false
	}
	dateStamp := amzDate[:8]
	fields := parseAuthKV(strings.TrimPrefix(auth, pfx))
	wantCred := m.accessKey + "/" + dateStamp + "/" + m.region + "/s3/aws4_request"
	if fields["Credential"] != wantCred {
		return false
	}
	hdrCopy := r.Header.Clone()
	hdrCopy.Set("Host", r.Host)
	canonHdrs, _ := canonicalizeHeaders(hdrCopy)
	canonReq := r.Method + "\n" + encodeS3URIPath(r.URL.Path) + "\n" + canonicalizeQuery(r.URL.Query()) +
		"\n" + canonHdrs + "\n" + fields["SignedHeaders"] + "\n" + r.Header.Get("x-amz-content-sha256")
	crSum := sha256.Sum256([]byte(canonReq))
	strToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + dateStamp + "/" + m.region + "/s3/aws4_request\n" + hex.EncodeToString(crSum[:])
	wantSig := hex.EncodeToString(hmacSHA256Bytes(deriveSigV4Key(m.secretKey, dateStamp, m.region, "s3"), []byte(strToSign)))
	return hmac.Equal([]byte(fields["Signature"]), []byte(wantSig))
}

func parseAuthKV(s string) map[string]string {
	out := make(map[string]string)
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if k, v, ok := strings.Cut(p, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (m *mockS3Server) serveList(w http.ResponseWriter, prefix string) {
	keys := make([]string, 0, len(m.objects))
	for k := range m.objects {
		if prefix == "" || strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)+2)
	parts = append(parts, `<ListBucketResult><IsTruncated>false</IsTruncated>`)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf(`<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-06T02:00:00Z</LastModified><ETag>"abc"</ETag></Contents>`,
			k, len(m.objects[k])))
	}
	parts = append(parts, `</ListBucketResult>`)
	m.writeStr(w, strings.Join(parts, ""))
}

func (m *mockS3Server) writeStr(w http.ResponseWriter, s string) {
	if _, err := w.Write([]byte(s)); err != nil {
		return
	}
}

func (m *mockS3Server) handleMultipart(w http.ResponseWriter, r *http.Request, key, uid, partNum string) {
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.uploads[uid][partNum] = data
		w.Header().Set("ETag", `"`+partNum+`"`)
	case http.MethodPost:
		var req completeMultipartReq
		if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chunks := make([][]byte, 0, len(req.Parts))
		for _, p := range req.Parts {
			chunks = append(chunks, m.uploads[uid][fmt.Sprintf("%d", p.PartNumber)])
		}
		m.objects[key] = bytes.Join(chunks, nil)
		delete(m.uploads, uid)
	case http.MethodDelete:
		m.abortedIDs = append(m.abortedIDs, uid)
		delete(m.uploads, uid)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (m *mockS3Server) handleObject(w http.ResponseWriter, r *http.Request, key string) {
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.lastSSE = r.Header.Get("x-amz-server-side-encryption")
		m.objects[key] = data
	case http.MethodGet:
		val, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.writeStr(w, string(val))
	case http.MethodHead:
		val, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(val)))
		w.Header().Set("ETag", `"single"`)
	case http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func TestS3StoreSigV4MultipartListGetDeleteAndSSRF(t *testing.T) {
	srv := newMockS3Server("AKIA1", "SECRET1", "eu-central-1", "hermex-bucket")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	if _, err := NewObjectStore(directory.BackupTarget{
		Kind: "s3", S3Endpoint: ts.URL, S3Region: "eu-central-1", S3Bucket: "hermex-bucket",
		S3AccessKey: "AKIA1", S3SecretKey: "SECRET1", S3PathStyle: true, AllowInternal: false,
	}); err == nil {
		t.Fatal("expected SSRF rejection for loopback endpoint when allow_internal=false")
	}
	st, err := newS3Store(directory.BackupTarget{
		Kind: "s3", S3Endpoint: ts.URL, S3Region: "eu-central-1", S3Bucket: "hermex-bucket",
		S3Prefix: "prod", S3AccessKey: "AKIA1", S3SecretKey: "SECRET1", S3PathStyle: true,
		S3SSE: "AES256", AllowInternal: true,
	})
	if err != nil {
		t.Fatalf("newS3Store: %v", err)
	}
	st.partSize = 512
	st.threshSize = 1024

	ctx := context.Background()
	if err := st.Test(ctx); err != nil {
		t.Fatalf("Test: %v", err)
	}
	bigBytes := uploadS3SingleAndMultipart(t, ctx, st, srv)
	verifyS3ListGetAndDelete(t, ctx, st, bigBytes)
	if _, err := url.Parse(ts.URL); err != nil {
		t.Fatal(err)
	}
}

func uploadS3SingleAndMultipart(t *testing.T, ctx context.Context, st *s3Store, srv *mockS3Server) []byte {
	t.Helper()
	smallPath := filepath.Join(t.TempDir(), "small.bin")
	if err := os.WriteFile(smallPath, []byte("small-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFile(ctx, "db/small.tar.zst", smallPath); err != nil {
		t.Fatalf("PutFile(small): %v", err)
	}
	if srv.lastSSE != "AES256" {
		t.Fatalf("SSE header = %q, want AES256", srv.lastSSE)
	}
	bigBytes := bytes.Repeat([]byte("chunk-"), 300)
	bigPath := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(bigPath, bigBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFile(ctx, "full/big.tar.zst", bigPath); err != nil {
		t.Fatalf("PutFile(multipart): %v", err)
	}
	return bigBytes
}

func verifyS3ListGetAndDelete(t *testing.T, ctx context.Context, st *s3Store, bigBytes []byte) {
	t.Helper()
	objs, err := st.List(ctx, "")
	if err != nil || len(objs) != 2 {
		t.Fatalf("List = %+v err=%v", objs, err)
	}
	dl := filepath.Join(t.TempDir(), "dl.bin")
	if err := st.GetFile(ctx, "full/big.tar.zst", dl); err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	got, err := os.ReadFile(dl)
	if err != nil || !bytes.Equal(got, bigBytes) {
		t.Fatalf("GetFile content mismatch")
	}
	if err := st.Delete(ctx, "db/small.tar.zst"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := st.Delete(ctx, "full/big.tar.zst"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok, err := st.Head(ctx, "full/big.tar.zst"); err != nil || ok {
		t.Fatalf("Head after delete = ok=%v err=%v", ok, err)
	}
}
