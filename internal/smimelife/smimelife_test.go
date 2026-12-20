package smimelife

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	hxpgp "hermex/internal/openpgp"
	"hermex/internal/smime"
)

type fakeAccounts map[string]string

func (f fakeAccounts) Resolve(addr string) (string, bool) {
	p, ok := f[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

type fakeSMIMEDir struct {
	profiles map[int64]directory.SMIMEIssuerProfile
	certs    map[string]directory.SMIMEUserCert
	rules    []directory.GatewayEncryptionRule
	partner  []directory.GatewayPartnerKey
	events   []directory.GatewayEncryptionEvent
}

func newFakeSMIMEDir() *fakeSMIMEDir {
	return &fakeSMIMEDir{
		profiles: map[int64]directory.SMIMEIssuerProfile{},
		certs:    map[string]directory.SMIMEUserCert{},
	}
}

func (d *fakeSMIMEDir) GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error) {
	p, ok := d.profiles[id]
	return p, ok, nil
}

func (d *fakeSMIMEDir) ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error) {
	for _, p := range d.profiles {
		if p.Enabled && (p.DomainID == domainID || p.DomainID == 0) {
			return p, true, nil
		}
	}
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (d *fakeSMIMEDir) UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error) {
	d.profiles[p.ID] = p
	return p, true, nil
}

func (d *fakeSMIMEDir) GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error) {
	c, ok := d.certs[strings.ToLower(username)]
	return c, ok, nil
}

func (d *fakeSMIMEDir) UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error) {
	c.Username = strings.ToLower(c.Username)
	d.certs[c.Username] = c
	return c, nil
}

func (d *fakeSMIMEDir) FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error) {
	c, ok := d.certs[strings.ToLower(username)]
	if ok && c.Status == directory.SMIMECertPendingACME && c.PendingChallengeFrom == strings.ToLower(challengeFrom) {
		return c, true, nil
	}
	return directory.SMIMEUserCert{}, false, nil
}

func (d *fakeSMIMEDir) ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error) {
	var out []directory.SMIMEUserCert
	for _, c := range d.certs {
		if len(out) >= limit {
			break
		}
		if c.Status == directory.SMIMECertActive && c.NotAfter <= now+30*86400 {
			out = append(out, c)
		}
	}
	return out, nil
}

func (d *fakeSMIMEDir) MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (directory.GatewayEncryptionRule, bool, error) {
	rcpt := strings.ToLower(recipient)
	parts := strings.SplitN(rcpt, "@", 2)
	for _, r := range d.rules {
		if r.Enabled && (r.DomainID == 0 || r.DomainID == senderDomainID) {
			if r.PartnerEmail == rcpt || (r.PartnerEmail == "" && len(parts) == 2 && r.PartnerDomain == parts[1]) {
				return r, true, nil
			}
		}
	}
	return directory.GatewayEncryptionRule{}, false, nil
}

func (d *fakeSMIMEDir) ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) ([]directory.GatewayPartnerKey, error) {
	rcpt := strings.ToLower(recipient)
	parts := strings.SplitN(rcpt, "@", 2)
	var out []directory.GatewayPartnerKey
	for _, k := range d.partner {
		if k.Enabled && k.Kind == kind && (k.DomainID == 0 || k.DomainID == senderDomainID) {
			if k.PartnerEmail == rcpt || (k.PartnerEmail == "" && len(parts) == 2 && k.PartnerDomain == parts[1]) {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

func (d *fakeSMIMEDir) RecordGatewayEncryptionEvent(ev directory.GatewayEncryptionEvent) error {
	d.events = append(d.events, ev)
	return nil
}

type testCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key}
}

func (ca testCA) issueFromCSR(t *testing.T, csrDER []byte, serial int64) *x509.Certificate {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(serial),
		Subject:        csr.Subject,
		EmailAddresses: csr.EmailAddresses,
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func openTestMailbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return dir
}

func generateSelfSignedIdentity(t *testing.T, email string) (crypto.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(42),
		Subject:        pkix.Name{CommonName: email},
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestESTEnrollAndBrowserVaultPreservation(t *testing.T) {
	ca := newTestCA(t)
	srv := newMockESTServer(t, ca)
	defer srv.Close()

	maildir := openTestMailbox(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	dir := newFakeSMIMEDir()
	dir.profiles[1] = directory.SMIMEIssuerProfile{
		ID: 1, DomainID: 1, Name: "Corp EST", Protocol: directory.SMIMEProtocolEST, Enabled: true,
		EndpointURL: srv.URL, ESTAuthMode: directory.SMIMEESTAuthBasic, ESTUsername: "svc", ESTPassword: "pw",
		KeyAlgorithm: directory.SMIMEKeyAlgECDSAP256, KeyUsageMode: directory.SMIMEKeyUsageDual, AllowInternal: true,
	}
	mgr := &Manager{Dir: dir, Accounts: fakeAccounts{"alice@example.com": maildir}, WebmailSecret: secret}

	certRec, err := mgr.EnrollUser(context.Background(), "alice@example.com", 1, 1, false)
	if err != nil {
		t.Fatalf("EST enroll failed: %v", err)
	}
	if certRec.Status != directory.SMIMECertActive {
		t.Fatalf("expected active, got %s", certRec.Status)
	}
	if _, _, ok := UnlockServerIdentity(maildir, secret); !ok {
		t.Fatal("expected unlocked server identity after EST enrollment")
	}
	assertBrowserVaultPreserved(t, mgr, maildir, secret)
}

func newMockESTServer(t *testing.T, ca testCA) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "svc" || pass != "pw" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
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
		leaf := ca.issueFromCSR(t, csrDER, 7)
		p7, perr := pkcs7.DegenerateCertificate(leaf.Raw)
		if perr != nil {
			http.Error(w, "p7 fail", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		if _, werr := w.Write([]byte(base64.StdEncoding.EncodeToString(p7))); werr != nil {
			t.Error(werr)
		}
	}))
}

func assertBrowserVaultPreserved(t *testing.T, mgr *Manager, maildir string, secret []byte) {
	t.Helper()
	key, cert := generateSelfSignedIdentity(t, "alice@example.com")
	p12, err := pkcs12.Modern.Encode(key, cert, nil, "browser-only-pass")
	if err != nil {
		t.Fatal(err)
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatal(err)
	}
	if serr := st.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "browser", Cert: cert.Raw, P12: p12}); serr != nil {
		t.Fatal(serr)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	rec, err := mgr.EnrollUser(context.Background(), "alice@example.com", 1, 1, false)
	if err != nil {
		t.Fatalf("browser preserve returned error: %v", err)
	}
	if rec.Status != directory.SMIMECertSkippedBrowser {
		t.Fatalf("expected skipped_browser, got %s", rec.Status)
	}
	if _, _, unlocked := UnlockServerIdentity(maildir, secret); unlocked {
		t.Fatal("browser vault identity must not be overwritten without force=true")
	}
}

func TestSCEPEnrollCertRep(t *testing.T) {
	ca := newTestCA(t)
	srv := newMockSCEPServer(t, ca)
	defer srv.Close()

	maildir := openTestMailbox(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	dir := newFakeSMIMEDir()
	dir.profiles[2] = directory.SMIMEIssuerProfile{
		ID: 2, DomainID: 1, Name: "Corp SCEP", Protocol: directory.SMIMEProtocolSCEP, Enabled: true,
		EndpointURL: srv.URL, SCEPChallengePassword: "scep-secret", AllowInternal: true,
	}
	mgr := &Manager{Dir: dir, Accounts: fakeAccounts{"bob@example.com": maildir}, WebmailSecret: secret}
	rec, err := mgr.EnrollUser(context.Background(), "bob@example.com", 1, 2, false)
	if err != nil {
		t.Fatalf("SCEP enroll failed: %v", err)
	}
	if rec.Status != directory.SMIMECertActive {
		t.Fatalf("expected active SCEP cert, got %s", rec.Status)
	}
}

func newMockSCEPServer(t *testing.T, ca testCA) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("operation") {
		case "GetCACert":
			if _, err := w.Write(ca.cert.Raw); err != nil {
				t.Error(err)
			}
		case "PKIOperation":
			handleMockSCEPPKI(t, ca, w, r)
		default:
			http.Error(w, "bad op", http.StatusBadRequest)
		}
	}))
}

func handleMockSCEPPKI(t *testing.T, ca testCA, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	csrDER, replyCert, err := decryptMockSCEPReq(ca, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out, err := buildMockSCEPReply(t, ca, csrDER, replyCert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, werr := w.Write(out); werr != nil {
		t.Error(werr)
	}
}

func decryptMockSCEPReq(ca testCA, r *http.Request) ([]byte, *x509.Certificate, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, nil, err
	}
	reqP7, err := pkcs7.Parse(body)
	if err != nil {
		return nil, nil, err
	}
	envP7, err := pkcs7.Parse(reqP7.Content)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := envP7.Decrypt(ca.cert, ca.key)
	return csrDER, reqP7.GetOnlySigner(), err
}

func buildMockSCEPReply(t *testing.T, ca testCA, csrDER []byte, replyCert *x509.Certificate) ([]byte, error) {
	t.Helper()
	leaf := ca.issueFromCSR(t, csrDER, 99)
	p7Certs, err := pkcs7.DegenerateCertificate(leaf.Raw)
	if err != nil {
		return nil, err
	}
	envReply, err := pkcs7.Encrypt(p7Certs, []*x509.Certificate{replyCert})
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(envReply)
	if err != nil {
		return nil, err
	}
	if serr := sd.AddSigner(ca.cert, ca.key, pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{{Type: oidSCEPPKIStatus, Value: "0"}},
	}); serr != nil {
		return nil, serr
	}
	return sd.Finish()
}

func TestACMEEmailReply00FullRoundTrip(t *testing.T) {
	ca := newTestCA(t)
	tok1 := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef1234"))
	tok2 := base64.RawURLEncoding.EncodeToString([]byte("fedcba98765432104321"))
	var issuedDER []byte
	srv := newMockACMEServer(t, ca, tok2, &issuedDER)
	defer srv.Close()

	maildir := openTestMailbox(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	dir := newFakeSMIMEDir()
	dir.profiles[3] = directory.SMIMEIssuerProfile{
		ID: 3, DomainID: 1, Name: "ACME Email", Protocol: directory.SMIMEProtocolACMEEmail, Enabled: true,
		EndpointURL: srv.URL + "/directory", ACMEAccountEmail: "ops@example.com", AllowInternal: true,
	}
	mgr := &Manager{Dir: dir, Accounts: fakeAccounts{"alice@example.com": maildir}, WebmailSecret: secret}

	pending, err := mgr.EnrollUser(context.Background(), "alice@example.com", 1, 3, false)
	if err != nil || pending.Status != directory.SMIMECertPendingACME {
		t.Fatalf("expected pending_acme, got %+v err=%v", pending, err)
	}
	challengeRaw := []byte("From: ca@issuer.example\r\nTo: alice@example.com\r\nAuto-Submitted: auto-generated\r\nMessage-ID: <ch1@issuer.example>\r\nSubject: ACME: " + tok1 + "\r\n\r\nchallenge\r\n")
	var replied []byte
	consumed, err := mgr.HandleInboundACMEChallenge(context.Background(), challengeRaw, "alice@example.com", func(from, to string, raw []byte) error {
		replied = raw
		return nil
	})
	if err != nil || !consumed {
		t.Fatalf("challenge handling failed: consumed=%v err=%v", consumed, err)
	}
	if !bytes.Contains(replied, []byte("-----BEGIN ACME RESPONSE-----")) {
		t.Fatalf("missing RFC 8823 response block: %s", string(replied))
	}
	if dir.certs["alice@example.com"].Status != directory.SMIMECertActive {
		t.Fatalf("expected active cert after ACME completion, got %s", dir.certs["alice@example.com"].Status)
	}
	if _, _, ok := UnlockServerIdentity(maildir, secret); !ok {
		t.Fatal("expected unlocked server identity after ACME completion")
	}
}

func newMockACMEServer(t *testing.T, ca testCA, tok2 string, issuedDER *[]byte) *httptest.Server {
	t.Helper()
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		routeMockACME(t, ca, base, tok2, issuedDER, w, r)
	}))
	base = srv.URL
	return srv
}

func routeMockACME(t *testing.T, ca testCA, base, tok2 string, issuedDER *[]byte, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if handleMockACMEStatic(t, base, tok2, w, r.URL.Path) {
		return
	}
	switch r.URL.Path {
	case "/finalize/1":
		handleMockACMEFinalize(t, ca, base, issuedDER, w, r)
	case "/cert/1":
		if _, err := w.Write(*issuedDER); err != nil {
			t.Error(err)
		}
	default:
		http.NotFound(w, r)
	}
}

func handleMockACMEStatic(t *testing.T, base, tok2 string, w http.ResponseWriter, path string) bool {
	t.Helper()
	switch path {
	case "/directory":
		writeJSON(t, w, map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/order"})
	case "/nonce":
		w.WriteHeader(http.StatusOK)
	case "/acct":
		w.Header().Set("Location", base+"/acct/1")
		writeJSON(t, w, map[string]string{"status": "valid"})
	case "/order":
		w.Header().Set("Location", base+"/order/1")
		writeJSON(t, w, map[string]any{"status": "pending", "authorizations": []string{base + "/authz/1"}, "finalize": base + "/finalize/1"})
	case "/authz/1":
		writeJSON(t, w, map[string]any{"status": "pending", "challenges": []map[string]string{{"type": "email-reply-00", "url": base + "/chall/1", "from": "ca@issuer.example", "token": tok2}}})
	case "/chall/1":
		writeJSON(t, w, map[string]string{"status": "valid"})
	case "/order/1":
		writeJSON(t, w, map[string]any{"status": "ready", "finalize": base + "/finalize/1"})
	default:
		return false
	}
	return true
}

func handleMockACMEFinalize(t *testing.T, ca testCA, base string, issuedDER *[]byte, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		t.Fatal(err)
	}
	rawPay, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(rawPay, &req); err != nil {
		t.Fatal(err)
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ca.issueFromCSR(t, csrDER, 123)
	*issuedDER = []byte(EncodeCertPEM(leaf))
	writeJSON(t, w, map[string]string{"status": "valid", "certificate": base + "/cert/1"})
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}

func TestGatewayEncryptionPoliciesAndAutoSign(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	senderDir := openTestMailbox(t)
	sKey, sCert := generateSelfSignedIdentity(t, "alice@corp.example")
	if _, err := InstallServerIdentity(senderDir, secret, sKey, sCert, true); err != nil {
		t.Fatal(err)
	}
	pKey, pCert := generateSelfSignedIdentity(t, "sec@partner.example")

	dir := newFakeSMIMEDir()
	dir.rules = []directory.GatewayEncryptionRule{{
		ID: 10, DomainID: 1, Name: "Partner S/MIME", PartnerDomain: "partner.example", Enabled: true,
		Mode: directory.GatewayEncModeSMIME, Policy: directory.GatewayEncPolicyRequire,
		AutoSign: true, EncryptSentCopy: true, SMIMECipher: directory.SMIMECipherAES256GCM,
	}}
	deps := GatewayDeps{Dir: dir, Accounts: fakeAccounts{"alice@corp.example": senderDir}, WebmailSecret: secret}
	plain := []byte("From: alice@corp.example\r\nTo: sec@partner.example\r\nSubject: Secret\r\nContent-Type: text/plain\r\n\r\nclassified body\r\n")

	if _, _, err := ApplyGatewayEncryption(context.Background(), deps, "alice@corp.example", 1, []string{"sec@partner.example"}, plain); !errors.Is(err, ErrGatewayKeyMissing) {
		t.Fatalf("require rule must fail closed when partner key missing, got %v", err)
	}
	dir.partner = []directory.GatewayPartnerKey{{
		ID: 1, DomainID: 1, PartnerEmail: "sec@partner.example", Kind: directory.GatewayKeyKindSMIMECert,
		Fingerprint: CertFingerprintSHA256(pCert), KeyData: EncodeCertPEM(pCert), Enabled: true,
	}}
	enc, evs, err := ApplyGatewayEncryption(context.Background(), deps, "alice@corp.example", 1, []string{"sec@partner.example"}, plain)
	if err != nil || !smime.IsEncrypted(enc) || len(evs) != 1 || !evs[0].Signed {
		t.Fatalf("expected signed+encrypted S/MIME, got err=%v encrypted=%v evs=%+v", err, smime.IsEncrypted(enc), evs)
	}
	dec, err := smime.Decrypt(enc, pCert, pKey)
	if err != nil || !bytes.Contains(dec, []byte("classified body")) {
		t.Fatalf("partner failed to decrypt message: err=%v", err)
	}
	if _, serr := smime.Decrypt(enc, sCert, sKey); serr != nil {
		t.Fatalf("sender failed to decrypt sent copy: %v", serr)
	}
}

func mustGenerateTestPGP(t *testing.T, name, email string) (string, string) {
	t.Helper()
	pubArmor, privArmor, revArmor, info, err := hxpgp.GenerateKey(name, email, hxpgp.AlgoCurve25519, "pass123", 30)
	if err != nil || privArmor == "" || revArmor == "" || info.Fingerprint == "" {
		t.Fatalf("pgp generate failed: %v", err)
	}
	return pubArmor, info.Fingerprint
}

func TestGatewayOpenPGPOpportunisticAndWKD(t *testing.T) {
	pubArmor, fp := mustGenerateTestPGP(t, "Partner", "pgp@partner.org")
	dir := newFakeSMIMEDir()
	dir.rules = []directory.GatewayEncryptionRule{{
		ID: 20, DomainID: 1, Name: "PGP Opt", PartnerDomain: "partner.org", Enabled: true,
		Mode: directory.GatewayEncModeOpenPGP, Policy: directory.GatewayEncPolicyOpportunistic, LookupWKD: true,
	}}
	deps := GatewayDeps{Dir: dir}
	plain := []byte("From: alice@corp.example\r\nTo: pgp@partner.org\r\nSubject: Hi\r\nContent-Type: text/plain\r\n\r\nhello pgp\r\n")
	out, evs, err := ApplyGatewayEncryption(context.Background(), deps, "alice@corp.example", 1, []string{"pgp@partner.org"}, plain)
	if err != nil || !bytes.Equal(out, plain) || evs[0].Outcome != directory.GatewayEncOutcomePlaintext {
		t.Fatalf("opportunistic rule must fall back to plaintext, got err=%v evs=%+v", err, evs)
	}
	dir.partner = []directory.GatewayPartnerKey{{
		ID: 2, DomainID: 1, PartnerEmail: "pgp@partner.org", Kind: directory.GatewayKeyKindOpenPGPKey,
		Fingerprint: fp, KeyData: pubArmor, Enabled: true,
	}}
	enc, evs, err := ApplyGatewayEncryption(context.Background(), deps, "alice@corp.example", 1, []string{"pgp@partner.org"}, plain)
	if err != nil || !hxpgp.IsEncrypted(enc) || evs[0].Outcome != directory.GatewayEncOutcomeEncrypted {
		t.Fatalf("expected PGP/MIME encrypted message, got err=%v enc=%v evs=%+v", err, hxpgp.IsEncrypted(enc), evs)
	}
}

func TestECDSAJWKThumbprintStable(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tp1, err := ecJWKThumbprint(k)
	if err != nil || len(tp1) < 32 {
		t.Fatalf("bad thumbprint: %q err=%v", tp1, err)
	}
	tp2, err := ecJWKThumbprint(k)
	if err != nil || tp1 != tp2 {
		t.Fatalf("thumbprint unstable: %q vs %q", tp1, tp2)
	}
}

func mustExportTestBinaryPGP(t *testing.T, pubArmor string) []byte {
	t.Helper()
	ent, parseInfo, err := hxpgp.ParsePublicKey(pubArmor)
	if err != nil || parseInfo.Fingerprint == "" {
		t.Fatalf("parse pgp key failed: %v", err)
	}
	binKey, err := hxpgp.ExportPublicBinary(ent)
	if err != nil {
		t.Fatal(err)
	}
	return binKey
}

func TestDiscoverWKDAndSSRFRejection(t *testing.T) {
	pubArmor, fp := mustGenerateTestPGP(t, "WKD User", "wkd@partner.example")
	if fp == "" {
		t.Fatal("missing fingerprint")
	}
	binKey := mustExportTestBinaryPGP(t, pubArmor)
	var seenURL string
	deps := GatewayDeps{
		HTTPClient: func(allowInternal bool) *http.Client {
			if allowInternal {
				t.Fatal("WKD client must never allow internal URLs")
			}
			return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenURL = r.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(binKey)),
					Header:     http.Header{"Content-Type": {"application/octet-stream"}},
				}, nil
			})}
		},
	}
	rule := directory.GatewayEncryptionRule{LookupWKD: true}
	got, ok := DiscoverOpenPGPKey(context.Background(), deps, 1, "wkd@partner.example", rule)
	if !ok || got.Source != KeySourceWKD || !strings.Contains(seenURL, "/.well-known/openpgpkey/") {
		t.Fatalf("expected WKD discovery, got ok=%v src=%q url=%q", ok, got.Source, seenURL)
	}
	if _, localOK := DiscoverOpenPGPKey(context.Background(), deps, 1, "wkd@127.0.0.1", rule); localOK {
		t.Fatal("SSRF guard must block loopback WKD host")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
