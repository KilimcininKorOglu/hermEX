package webmailapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
)

type fakeMCWebmailAuth struct {
	domains       []directory.DomainInfo
	certs         []directory.TLSCertData
	allowUnsigned bool
	oauthAvail    bool
	oauthReq      bool
}

func (f fakeMCWebmailAuth) Authenticate(string, string) (string, bool) { return "/tmp/mb", true }
func (f fakeMCWebmailAuth) ListDomains() ([]directory.DomainInfo, error) {
	return f.domains, nil
}
func (f fakeMCWebmailAuth) LoadTLSCerts() ([]directory.TLSCertData, error) { return f.certs, nil }
func (f fakeMCWebmailAuth) GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error) {
	return directory.MobileConfigSettings{AllowUnsigned: f.allowUnsigned}, true, nil
}
func (f fakeMCWebmailAuth) OAuthDomainStatus(string) (bool, bool) {
	return f.oauthAvail, f.oauthReq
}

func webmailTestCert(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	kDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kDER}))
}

func TestDeviceSetupAndMobileConfigDownload(t *testing.T) {
	certPEM, keyPEM := webmailTestCert(t, "mail.hermex.test")
	secret := []byte("01234567890123456789012345678901")
	auth := fakeMCWebmailAuth{
		domains: []directory.DomainInfo{{ID: 1, Name: "hermex.test", Status: 0, MobileConfigEnabled: true}},
		certs:   []directory.TLSCertData{{Name: "mail.hermex.test", CertPEM: certPEM, KeyPEM: keyPEM}},
	}
	h := NewServer(auth, nil, nil, "mail.hermex.test", secret, "", false).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/device-setup", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: "/tmp/mb", Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookie, Value: tok}
	assertDeviceSetupInfoAndDownload(t, h, cookie)
	assertDeviceSetupDisabledDomain(t, auth, secret, cookie)
}

func assertDeviceSetupInfoAndDownload(t *testing.T, h http.Handler, cookie *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/device-setup", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("device-setup expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var info deviceSetupResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	if !info.MobileConfigEnabled || !info.SigningReady || len(info.Protocols) == 0 {
		t.Fatalf("unexpected device-setup info: %+v", info)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/device-setup/mobileconfig?mode=suite", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-MobileConfig-Signed") != "true" {
		t.Fatalf("download expected signed 200, got %d headers=%v", rec.Code, rec.Header())
	}
	p7, err := pkcs7.Parse(rec.Body.Bytes())
	if err != nil || !strings.Contains(string(p7.Content), "alice@hermex.test") {
		t.Fatalf("invalid signed payload: err=%v", err)
	}
}

func assertDeviceSetupDisabledDomain(t *testing.T, auth fakeMCWebmailAuth, secret []byte, cookie *http.Cookie) {
	t.Helper()
	auth.domains = []directory.DomainInfo{{ID: 1, Name: "hermex.test", Status: 0, MobileConfigEnabled: false}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/device-setup/mobileconfig?mode=suite", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	NewServer(auth, nil, nil, "mail.hermex.test", secret, "", false).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when disabled for domain, got %d", rec.Code)
	}
}
