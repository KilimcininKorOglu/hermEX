package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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

type fakeMCGatewayDir struct {
	domains       []directory.DomainInfo
	aliases       []directory.DomainAlias
	certs         []directory.TLSCertData
	allowUnsigned bool
	oauthAvail    bool
	oauthReq      bool
}

func (f fakeMCGatewayDir) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }
func (f fakeMCGatewayDir) ListDomainAliases() ([]directory.DomainAlias, error) {
	return f.aliases, nil
}
func (f fakeMCGatewayDir) LoadTLSCerts() ([]directory.TLSCertData, error) { return f.certs, nil }
func (f fakeMCGatewayDir) GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error) {
	return directory.MobileConfigSettings{AllowUnsigned: f.allowUnsigned}, true, nil
}
func (f fakeMCGatewayDir) OAuthDomainStatus(string) (bool, bool) {
	return f.oauthAvail, f.oauthReq
}

func makeGatewayCert(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	kDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kDER}))
}

func TestWithMobileConfigGatewayHandler(t *testing.T) {
	certPEM, keyPEM := makeGatewayCert(t, "mail.hermex.test")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	dir := fakeMCGatewayDir{
		domains: []directory.DomainInfo{
			{ID: 1, Name: "hermex.test", Status: 0, MobileConfigEnabled: true},
			{ID: 2, Name: "off.test", Status: 0, MobileConfigEnabled: false},
		},
		aliases: []directory.DomainAlias{{AliasDomain: "alias.test", TargetDomainID: 1, Status: 0}},
		certs:   []directory.TLSCertData{{Name: "mail.hermex.test", CertPEM: certPEM, KeyPEM: keyPEM}},
	}
	h := withMobileConfig("mail.hermex.test", "", "", dir, nil, next)

	assertGatewayPassthroughAndSigned(t, h)
	assertGatewayRefusals(t, h, dir.domains, next)
}

func assertGatewayPassthroughAndSigned(t *testing.T, h http.Handler) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("expected passthrough 418, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/apple/mobileconfig?emailaddress=alice@alias.test&mode=suite", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-MobileConfig-Signed") != "true" {
		t.Fatalf("expected signed 200, got %d headers=%v", rec.Code, rec.Header())
	}
	p7, err := pkcs7.Parse(rec.Body.Bytes())
	if err != nil || !strings.Contains(string(p7.Content), "alice@alias.test") {
		t.Fatalf("invalid signed body: err=%v", err)
	}
}

func assertGatewayRefusals(t *testing.T, h http.Handler, domains []directory.DomainInfo, next http.Handler) {
	t.Helper()
	for _, target := range []string{"alice@off.test", "alice@external.invalid"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mail/mobileconfig?emailaddress="+target, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: expected 404, got %d", target, rec.Code)
		}
	}
	noCert := fakeMCGatewayDir{domains: domains, allowUnsigned: false}
	rec := httptest.NewRecorder()
	withMobileConfig("mail.hermex.test", "", "", noCert, nil, next).ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodGet, "/mail/mobileconfig?emailaddress=alice@hermex.test", nil),
	)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without cert, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mail/mobileconfig?emailaddress=alice@hermex.test&mode=eas&platform=macos", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for eas+macos, got %d", rec.Code)
	}
}
