package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pgpcrypto "github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/config"
	"hermex/internal/directory"
	pgplib "hermex/internal/openpgp"
	"hermex/internal/securitytxt"
)

type fakeSecTxtDir struct {
	policies map[int64]directory.SecurityTxtPolicy
	secrets  map[int64]directory.SecurityTxtSigningSecrets
	domains  []directory.DomainInfo
}

func (f *fakeSecTxtDir) GetSecurityTxtPolicy(domainID int64) (directory.SecurityTxtPolicy, bool, error) {
	p, ok := f.policies[domainID]
	return p, ok, nil
}

func (f *fakeSecTxtDir) GetSecurityTxtSigningSecrets(domainID int64) (directory.SecurityTxtSigningSecrets, bool, error) {
	s, ok := f.secrets[domainID]
	return s, ok, nil
}

func (f *fakeSecTxtDir) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }

func TestWithSecurityTxtServingOverridesAndRedirect(t *testing.T) {
	pub, priv, _, info, err := pgplib.GenerateKey("Sec", "sec@hermex.test", pgplib.AlgoCurve25519, "pw", 365)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubEnt, _, err := pgplib.ParsePublicKey(pub)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	exp := time.Now().UTC().Add(180 * 24 * time.Hour).UnixMilli()
	d := &fakeSecTxtDir{
		domains: []directory.DomainInfo{
			{ID: 1, Name: "hermex.test", Status: 0},
			{ID: 2, Name: "off.test", Status: 0},
		},
		policies: map[int64]directory.SecurityTxtPolicy{
			0: {
				DomainID: 0, Enabled: true, SignMode: securitytxt.SignModeManaged,
				Contacts: []string{"mailto:sec@hermex.test"}, ExpiresAt: exp,
				AutoCanonical: true, PublishEncryptionURL: true,
				PGPPublicKey: pub, PGPFingerprint: info.Fingerprint, HasSigningKey: true, UpdatedAt: 1,
			},
			2: {DomainID: 2, Enabled: false, SignMode: securitytxt.SignModeUnsigned},
		},
		secrets: map[int64]directory.SecurityTxtSigningSecrets{
			0: {PublicKeyArmor: pub, PrivateKeyArmor: priv, Passphrase: "pw", Fingerprint: info.Fingerprint},
		},
	}
	cfg := &config.Config{Hostname: "mail.hermex.test", AdminHostname: "admin.hermex.test"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "proxied", http.StatusTeapot)
	})
	h := withSecurityTxt(cfg, d, nil, next)
	assertGatewaySecTxtResponses(t, h, pubEnt)
}

func assertGatewaySecTxtResponses(t *testing.T, h http.Handler, pubEnt *pgpcrypto.Entity) {
	t.Helper()
	rec := doHostReq(h, http.MethodGet, "mail.hermex.test", securitytxt.WellKnownPath)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("mail security.txt = %d %q", rec.Code, rec.Body.String())
	}
	ver, err := pgplib.Verify(rec.Body.Bytes(), pgpcrypto.EntityList{pubEnt})
	if err != nil || !ver.Verified {
		t.Fatalf("gateway PGP signature verify failed: %+v %v", ver, err)
	}
	redir := doHostReq(h, http.MethodGet, "mail.hermex.test", securitytxt.LegacyPath)
	if redir.Code != http.StatusMovedPermanently || redir.Header().Get("Location") != securitytxt.WellKnownPath {
		t.Fatalf("legacy redirect = %d loc=%q", redir.Code, redir.Header().Get("Location"))
	}
	keyRec := doHostReq(h, http.MethodGet, "admin.hermex.test", securitytxt.PublicKeyPath)
	if keyRec.Code != http.StatusOK || !strings.Contains(keyRec.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("key endpoint = %d %q", keyRec.Code, keyRec.Body.String())
	}
	assertGatewaySecTxtRefusals(t, h)
}

func assertGatewaySecTxtRefusals(t *testing.T, h http.Handler) {
	t.Helper()
	if rec := doHostReq(h, http.MethodGet, "off.test", securitytxt.WellKnownPath); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled override = %d, want 404", rec.Code)
	}
	if rec := doHostReq(h, http.MethodGet, "unknown.example", securitytxt.WellKnownPath); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host = %d, want 404", rec.Code)
	}
	if rec := doHostReq(h, http.MethodPost, "mail.hermex.test", securitytxt.WellKnownPath); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", rec.Code)
	}
	if rec := doHostReq(h, http.MethodGet, "mail.hermex.test", "/inbox"); rec.Code != http.StatusTeapot {
		t.Fatalf("non-security path = %d, want 418 passthrough", rec.Code)
	}
}

func doHostReq(h http.Handler, method, host, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://"+host+path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
