package webmailapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/smime"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TestSmimeServerMode proves a .p12 uploaded in server mode is stored encrypted at
// rest, unlocks server-side, and signs: the server-held-key path.
func TestSmimeServerMode(t *testing.T) {
	dir := t.TempDir()
	st0, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	mustClose(t, st0)

	secret := []byte("smime-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.test", secret, "", false)
	p12 := testP12(t)
	// A wrong passphrase is refused and stores nothing.
	wrong := smimePost(t, srv, secret, dir, map[string]string{
		"mode": "server", "p12": base64.StdEncoding.EncodeToString(p12), "passphrase": "not-it",
	})
	if wrong.Code == http.StatusOK {
		t.Error("an upload with the wrong passphrase was accepted")
	}
	stw, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	_, stored, err := stw.GetSmimeIdentity()
	mustNoErr(t, "read identity", err)
	mustClose(t, stw)
	if stored {
		t.Error("a refused upload stored an identity")
	}

	rec := smimePost(t, srv, secret, dir, map[string]string{
		"mode": "server", "p12": base64.StdEncoding.EncodeToString(p12), "passphrase": "userpass",
	})
	wantStatus(t, "server upload", rec, http.StatusOK)

	st, err := objectstore.Open(dir)
	mustNoErr(t, "reopen mailbox", err)
	defer mustClose(t, st)
	id, ok, err := st.GetSmimeIdentity()
	mustNoErr(t, "read the stored identity", err)
	if !ok || len(id.P12) == 0 {
		t.Fatalf("not stored as server mode: ok=%v p12=%d bytes", ok, len(id.P12))
	}
	wantEq(t, "stored mode", id.Mode, "server")
	// At rest the key is not the uploaded file under the user's own passphrase.
	if bytes.Equal(id.P12, p12) {
		t.Error("the uploaded PKCS#12 was stored as is, not re-encrypted at rest")
	}
	if _, _, ok := unlockSmimeIdentity(st, secret); !ok {
		t.Fatal("server identity did not unlock")
	}
	out, err := srv.applySmime(dir, []byte("From: a@b.test\r\nSubject: hi\r\n\r\nbody\r\n"), nil, true, false)
	mustNoErr(t, "server-mode sign", err)
	wantEq(t, "server-mode output is signed", smime.IsSigned(out), true)
}

// testP12 builds a throwaway identity encoded as a PKCS#12 under "userpass",
// the file a server-mode upload carries.
func testP12(t *testing.T) []byte {
	t.Helper()
	ident := makeTestIdentity(t)
	certPEM, keyPEM := ident.certPEM, ident.keyPEM
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	mustNoErr(t, "build key pair", err)
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	mustNoErr(t, "parse certificate", err)
	p12, err := pkcs12.Modern.Encode(pair.PrivateKey, cert, nil, "userpass")
	mustNoErr(t, "encode p12", err)
	return p12
}

// makeTestIdentity builds a throwaway self-signed identity.
func makeTestIdentity(t *testing.T) pemIdentity {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "alice@hermex.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return pemIdentity{certPEM: string(cp), keyPEM: string(kp)}
}

// pemIdentity is a throwaway certificate and its private key, both in PEM.
type pemIdentity struct {
	certPEM, keyPEM string
}

// smimePost issues an authenticated POST to the certificate endpoint.
func smimePost(t *testing.T, srv *Server, secret []byte, dir string, body any) *httptest.ResponseRecorder {
	t.Helper()
	token, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	raw := mustEncode(t, body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/smime/certificate", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// smimeReq issues an authenticated GET/DELETE to the certificate endpoint.
func smimeReq(t *testing.T, srv *Server, secret []byte, method, dir string) *httptest.ResponseRecorder {
	t.Helper()
	token := mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
	req := httptest.NewRequest(method, "/api/v1/smime/certificate", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// TestSmimePublishViewDelete proves a public certificate publishes, reads back,
// and clears: the only server-side role in the client-side S/MIME model.
func TestSmimePublishViewDelete(t *testing.T) {
	dir := t.TempDir()
	if st, err := objectstore.Open(dir); err != nil {
		t.Fatalf("open: %v", err)
	} else {
		mustClose(t, st)
	}
	certPEM := makeTestIdentity(t).certPEM
	secret := []byte("smime-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.test", secret, "", false)

	if rec := smimePost(t, srv, secret, dir, map[string]string{"cert": certPEM}); rec.Code != 200 {
		t.Fatalf("publish = %d: %s", rec.Code, rec.Body.String())
	}
	// The view names the certificate that was published (makeTestIdentity's subject).
	if got := okBody[map[string]any](t, "view", smimeReq(t, srv, secret, http.MethodGet, dir)); got["subject"] != "CN=alice@hermex.test" {
		t.Errorf("after publish, view = %v, want subject CN=alice@hermex.test", got)
	}
	if rec := smimeReq(t, srv, secret, http.MethodDelete, dir); rec.Code != 200 {
		t.Errorf("delete = %d", rec.Code)
	}
	rec := smimeReq(t, srv, secret, http.MethodGet, dir)
	got := okBody[map[string]any](t, "view after delete", rec)
	if got["hasKeys"] != false {
		t.Errorf("after delete, view = %v, want hasKeys:false", got)
	}
}

// TestSmimeRejectPrivateKey proves the server refuses a request carrying a private
// key; the key must stay in the browser.
func TestSmimeRejectPrivateKey(t *testing.T) {
	ident := makeTestIdentity(t)
	certPEM, keyPEM := ident.certPEM, ident.keyPEM
	secret := []byte("smime-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.test", secret, "", false)
	dir := freshMailbox(t)
	if rec := smimePost(t, srv, secret, dir, map[string]string{"cert": certPEM, "key": keyPEM}); rec.Code != http.StatusBadRequest {
		t.Errorf("request with a private key = %d, want 400", rec.Code)
	}
	// Garbage in place of a certificate is refused too.
	if rec := smimePost(t, srv, secret, dir, map[string]string{"cert": "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----"}); rec.Code == http.StatusOK {
		t.Errorf("a malformed certificate was accepted")
	}
	st := openMailbox(t, dir)
	_, stored, err := st.GetSmimeIdentity()
	mustNoErr(t, "read identity", err)
	if stored {
		t.Error("a refused request stored an identity")
	}
}

func TestSmimeServerModeEncryptsGCMAndOpensOpaqueSigned(t *testing.T) {
	dir := t.TempDir()
	st0, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	mustClose(t, st0)

	secret := []byte("smime-4-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.test", secret, "", false)
	rec := smimePost(t, srv, secret, dir, map[string]string{
		"mode": "server", "p12": base64.StdEncoding.EncodeToString(testP12(t)), "passphrase": "userpass",
	})
	wantStatus(t, "upload", rec, http.StatusOK)

	enc, err := srv.applySmime(dir, []byte("From: a@b.test\r\nSubject: s\r\n\r\nsecret payload\r\n"), nil, false, true)
	mustNoErr(t, "server-mode gcm encrypt", err)
	wantEq(t, "encrypted flag", smime.IsEncrypted(enc), true)

	st, err := objectstore.Open(dir)
	mustNoErr(t, "reopen", err)
	defer mustClose(t, st)
	out, sm := srv.smimeOpen(st, enc, "alice@hermex.test")
	wantEq(t, "decrypted flag", sm.Encrypted, true)
	if !bytes.Contains(out, []byte("secret payload")) {
		t.Fatalf("decrypted body missing payload: %q", out)
	}

	key, cert, ok := unlockSmimeIdentity(st, secret)
	if !ok {
		t.Fatal("unlock identity failed")
	}
	opaque, err := smime.SignOpaque([]byte("Content-Type: text/plain\r\n\r\nopaque body\r\n"), cert, key)
	mustNoErr(t, "SignOpaque", err)
	var d mailDetailJSON
	srv.applySmimeStatus(&d, st, opaque)
	wantEq(t, "opaque signed", d.SmimeSigned, true)
	wantEq(t, "opaque not encrypted", d.SmimeEncrypted, false)
	if d.Body != "opaque body\r\n" && d.Body != "opaque body" {
		t.Fatalf("opaque unwrapped body = %q", d.Body)
	}
}
