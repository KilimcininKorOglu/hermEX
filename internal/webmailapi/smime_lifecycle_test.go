package webmailapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type smimeStaticAccounts map[string]string

func (a smimeStaticAccounts) Resolve(addr string) (string, bool) {
	p, ok := a[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

type fakeSMIMELifeDir struct {
	domains []directory.DomainInfo
	profile directory.SMIMEIssuerProfile
	hasProf bool
	certs   map[string]directory.SMIMEUserCert
}

func (f *fakeSMIMELifeDir) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }

func (f *fakeSMIMELifeDir) GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error) {
	if f.hasProf && f.profile.ID == id {
		return f.profile, true, nil
	}
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (f *fakeSMIMELifeDir) ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error) {
	if f.hasProf && (f.profile.DomainID == domainID || f.profile.DomainID == 0) {
		return f.profile, true, nil
	}
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (f *fakeSMIMELifeDir) UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error) {
	f.profile = p
	return p, true, nil
}

func (f *fakeSMIMELifeDir) GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error) {
	c, ok := f.certs[strings.ToLower(username)]
	return c, ok, nil
}

func (f *fakeSMIMELifeDir) UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error) {
	if f.certs == nil {
		f.certs = map[string]directory.SMIMEUserCert{}
	}
	f.certs[strings.ToLower(c.Username)] = c
	return c, nil
}

func (f *fakeSMIMELifeDir) FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error) {
	return directory.SMIMEUserCert{}, false, nil
}

func (f *fakeSMIMELifeDir) ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error) {
	return nil, nil
}

func newTestESTServer(t *testing.T) *httptest.Server {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockESTEnroll(t, caCert, caKey, w, r)
	}))
}

func handleMockESTEnroll(t *testing.T, caCert *x509.Certificate, caKey *rsa.PrivateKey, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	body, rerr := io.ReadAll(r.Body)
	if rerr != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	csrDER, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
	if derr != nil {
		http.Error(w, "bad b64", http.StatusBadRequest)
		return
	}
	csr, perr := x509.ParseCertificateRequest(csrDER)
	if perr != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: csr.Subject, EmailAddresses: csr.EmailAddresses,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	der, cerr := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if cerr != nil {
		http.Error(w, "sign err", http.StatusInternalServerError)
		return
	}
	p7, serr := pkcs7.DegenerateCertificate(der)
	if serr != nil {
		http.Error(w, "p7 err", http.StatusInternalServerError)
		return
	}
	if _, werr := w.Write([]byte(base64.StdEncoding.EncodeToString(p7))); werr != nil {
		t.Error(werr)
	}
}

func newTestSMIMELifeMailbox(t *testing.T) string {
	t.Helper()
	maildir := t.TempDir()
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return maildir
}

func TestSMIMELifecycleStatusAndRenew(t *testing.T) {
	estSrv := newTestESTServer(t)
	defer estSrv.Close()

	maildir := newTestSMIMELifeMailbox(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := NewServer(nil, smimeStaticAccounts{"alice@example.com": maildir}, nil, "mail.example.com", secret, "", false)
	srv.SetSMIMELifecycle(&fakeSMIMELifeDir{
		domains: []directory.DomainInfo{{ID: 7, Name: "example.com"}},
		hasProf: true,
		profile: directory.SMIMEIssuerProfile{
			ID: 1, DomainID: 7, Name: "EST", Protocol: directory.SMIMEProtocolEST, Enabled: true,
			EndpointURL: estSrv.URL, AllowInternal: true, KeyAlgorithm: directory.SMIMEKeyAlgECDSAP256,
			ESTPassword: "must-never-leak-password",
		},
	})

	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/smime/lifecycle", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthRec.Code)
	}

	tok, terr := mintToken(secret, sessionClaims{Email: "alice@example.com", Mailbox: maildir, Exp: time.Now().Add(time.Hour).Unix()})
	if terr != nil {
		t.Fatal(terr)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/smime/lifecycle", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "must-never-leak-password") {
		t.Fatalf("status check failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	renewReq := httptest.NewRequest(http.MethodPost, "/api/v1/smime/lifecycle/renew", bytes.NewReader([]byte(`{"force":false}`)))
	renewReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	renewRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(renewRec, renewReq)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("renew failed: code=%d body=%s", renewRec.Code, renewRec.Body.String())
	}
	var out struct {
		Cert directory.SMIMEUserCert `json:"cert"`
	}
	if err := json.Unmarshal(renewRec.Body.Bytes(), &out); err != nil || out.Cert.Status != directory.SMIMECertActive {
		t.Fatalf("expected active cert, got %+v err=%v", out.Cert, err)
	}
}
