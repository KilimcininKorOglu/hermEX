package webmailapi

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/golang-jwt/jwt/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"hermex/internal/directory"
	"hermex/internal/sso"
)

const (
	webNSAML   = "urn:oasis:names:tc:SAML:2.0:assertion"
	webNSAMLP  = "urn:oasis:names:tc:SAML:2.0:protocol"
	webSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
)

type ssoTestDir struct {
	*oauthTestDir
	ssoMu       sync.Mutex
	providers   map[int64]directory.SSOProvider
	bindings    map[string]directory.SSODomainBinding
	states      map[string]directory.SSOAuthState
	replays     map[string]int64
	ssoSessions map[string]directory.SSOSession
	inactive    map[string]bool
	totpActive  map[string]bool
	sloHits     int64
}

func newSSOTestDir(t *testing.T) *ssoTestDir {
	t.Helper()
	return &ssoTestDir{
		oauthTestDir: newOAuthTestDir(t),
		providers:    make(map[int64]directory.SSOProvider),
		bindings:     make(map[string]directory.SSODomainBinding),
		states:       make(map[string]directory.SSOAuthState),
		replays:      make(map[string]int64),
		ssoSessions:  make(map[string]directory.SSOSession),
		inactive:     make(map[string]bool),
		totpActive:   make(map[string]bool),
	}
}

func (d *ssoTestDir) ListEnabledSSOProviders(target string) ([]directory.SSOProvider, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	var out []directory.SSOProvider
	for id, p := range d.providers {
		if id == 0 || !providerVisibleForTarget(p, target) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func providerVisibleForTarget(p directory.SSOProvider, target string) bool {
	if !p.Enabled {
		return false
	}
	if target == directory.SSOTargetWebmail {
		return p.WebmailEnabled
	}
	if target == directory.SSOTargetAdmin {
		return p.AdminEnabled
	}
	return true
}

func (d *ssoTestDir) GetSSOProviderBySlug(slug string) (directory.SSOProvider, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	for id, p := range d.providers {
		if id != 0 && strings.EqualFold(p.Slug, slug) {
			return p, true, nil
		}
	}
	return directory.SSOProvider{}, false, nil
}

func (d *ssoTestDir) GetSSOProvider(id int64) (directory.SSOProvider, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	p, ok := d.providers[id]
	return p, ok, nil
}

func extractDomainPart(addrOrDomain string) string {
	s := strings.ToLower(strings.TrimSpace(addrOrDomain))
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		return s[at+1:]
	}
	return s
}

func (d *ssoTestDir) LookupSSODomainPolicy(addrOrDomain string) (directory.SSODomainPolicy, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	dom := extractDomainPart(addrOrDomain)
	b, ok := d.bindings[dom]
	if !ok || !b.Enabled {
		return directory.SSODomainPolicy{}, nil
	}
	p, pOK := d.providers[b.ProviderID]
	if !pOK || !p.Enabled {
		return directory.SSODomainPolicy{}, nil
	}
	return directory.SSODomainPolicy{
		Bound:        true,
		EnforceSSO:   b.EnforceSSO,
		ProviderID:   p.ID,
		ProviderSlug: p.Slug,
		ProviderName: p.Name,
		ProviderType: p.ProviderType,
	}, nil
}

func (d *ssoTestDir) IsPasswordLoginDisabledForPortal(target, email string) (bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	if d.isDomainPasswordBlockedLocked(target, email) {
		return true, nil
	}
	for id, p := range d.providers {
		if id != 0 && p.DisablePasswordLogin && providerVisibleForTarget(p, target) {
			return true, nil
		}
	}
	return false, nil
}

func (d *ssoTestDir) isDomainPasswordBlockedLocked(target, email string) bool {
	if target != directory.SSOTargetWebmail || email == "" {
		return false
	}
	b, ok := d.bindings[extractDomainPart(email)]
	if !ok || !b.Enabled || !b.EnforceSSO {
		return false
	}
	p, pOK := d.providers[b.ProviderID]
	return pOK && providerVisibleForTarget(p, directory.SSOTargetWebmail)
}

func (d *ssoTestDir) ResolveActiveUserForSSO(address string) (directory.SSOUserResolution, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	lower := strings.ToLower(strings.TrimSpace(address))
	uid, ok := d.userIDs[lower]
	if !ok || d.inactive[lower] {
		return directory.SSOUserResolution{}, false, nil
	}
	return directory.SSOUserResolution{
		UserID:  uid,
		Email:   lower,
		Maildir: "/tmp/mail/" + lower,
	}, true, nil
}

func (d *ssoTestDir) CreateSSOAuthState(st directory.SSOAuthState) error {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	d.states[st.StateHash] = st
	return nil
}

func (d *ssoTestDir) ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (directory.SSOAuthState, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	st, ok := d.states[stateHash]
	if !ok {
		return directory.SSOAuthState{}, false, nil
	}
	delete(d.states, stateHash)
	if st.ProviderID != providerID || st.Target != target || st.ExpiresAt < now {
		return directory.SSOAuthState{}, false, nil
	}
	return st, true, nil
}

func (d *ssoTestDir) RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	if expVal, dup := d.replays[replayKey]; dup && expVal >= 0 {
		return false, nil
	}
	d.replays[replayKey] = expiresAt
	return true, nil
}

func (d *ssoTestDir) SaveSSOSession(sess directory.SSOSession) error {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	d.ssoSessions[sess.SessionJTI] = sess
	return nil
}

func (d *ssoTestDir) GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	sess, ok := d.ssoSessions[sessionJTI]
	return sess, ok, nil
}

func (d *ssoTestDir) DeleteSSOSession(sessionJTI string) error {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	delete(d.ssoSessions, sessionJTI)
	return nil
}

func (d *ssoTestDir) TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	var n int64
	for jti, s := range d.ssoSessions {
		if s.ProviderID == providerID && s.SAMLNameID == nameID && (sessionIndex == "" || s.SAMLSessionIndex == sessionIndex) {
			delete(d.ssoSessions, jti)
			n++
		}
	}
	d.sloHits += n
	return n, nil
}

func (d *ssoTestDir) TOTPEnrollment(user string) (directory.TOTPEnrollment, bool, error) {
	d.ssoMu.Lock()
	defer d.ssoMu.Unlock()
	if d.totpActive[strings.ToLower(strings.TrimSpace(user))] {
		return directory.TOTPEnrollment{Secret: "JBSWY3DPEHPK3PXP", Enabled: true}, true, nil
	}
	return directory.TOTPEnrollment{}, false, nil
}

func (d *ssoTestDir) BeginTOTPEnrollment(string, string) error         { return nil }
func (d *ssoTestDir) ActivateTOTP(string, int64, []string) error       { return nil }
func (d *ssoTestDir) DisableTOTP(string) error                         { return nil }
func (d *ssoTestDir) ConsumeTOTPStep(string, int64) (bool, error)      { return false, nil }
func (d *ssoTestDir) ConsumeRecoveryCode(string, string) (bool, error) { return false, nil }
func (d *ssoTestDir) RecoveryCodesRemaining(string) (int, error)       { return 0, nil }

type testWebOIDCIdP struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	kid       string
	challenge string
	nonce     string
	email     string
}

func newTestWebOIDCIdP(t *testing.T, email string) *testWebOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	idp := &testWebOIDCIdP{key: key, kid: "web-k1", email: email}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("GET /jwks.json", idp.handleJWKS)
	mux.HandleFunc("POST /token", idp.handleToken)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (f *testWebOIDCIdP) handleDiscovery(w http.ResponseWriter, req *http.Request) {
	if req == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]string{
		"issuer":                 f.server.URL,
		"authorization_endpoint": f.server.URL + "/authorize",
		"token_endpoint":         f.server.URL + "/token",
		"jwks_uri":               f.server.URL + "/jwks.json",
		"end_session_endpoint":   f.server.URL + "/logout",
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *testWebOIDCIdP) handleJWKS(w http.ResponseWriter, req *http.Request) {
	if req == nil {
		return
	}
	pub := f.key.PublicKey
	if err := json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": f.kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *testWebOIDCIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if f.challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   f.server.URL,
		"sub":   "oidc-sub-" + f.email,
		"aud":   "webmail-client",
		"exp":   now + 300,
		"iat":   now,
		"nonce": f.nonce,
		"email": f.email,
	})
	tok.Header["kid"] = f.kid
	idToken, err := tok.SignedString(f.key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at-web",
		"id_token":     idToken,
		"token_type":   "Bearer",
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

type testXMLKeyStore struct {
	key  *rsa.PrivateKey
	cert []byte
}

func (k testXMLKeyStore) GetKeyPair() (*rsa.PrivateKey, []byte, error) {
	return k.key, k.cert, nil
}

type webSAMLFixture struct {
	prov    directory.SSOProvider
	idpCert *x509.Certificate
	idpKey  *rsa.PrivateKey
}

func newWebSAMLFixture(t *testing.T, id int64, slug string) webSAMLFixture {
	t.Helper()
	spCertPEM, spKeyPEM, err := sso.GenerateSAMLSPKeyPair("http://mail.sso.test/api/v1/auth/sso/" + slug + "/metadata")
	if err != nil {
		t.Fatalf("sp keypair: %v", err)
	}
	idpCertPEM, idpKeyPEM, err := sso.GenerateSAMLSPKeyPair("https://idp.web.test/saml")
	if err != nil {
		t.Fatalf("idp keypair: %v", err)
	}
	idpCert, idpKey := parseTestPEMCertAndKey(t, idpCertPEM, idpKeyPEM)
	return webSAMLFixture{
		idpCert: idpCert,
		idpKey:  idpKey,
		prov: directory.SSOProvider{
			ID:                       id,
			Slug:                     slug,
			Name:                     "Corp SAML",
			ProviderType:             "saml2",
			Enabled:                  true,
			WebmailEnabled:           true,
			SAMLIdPEntityID:          "https://idp.web.test/saml",
			SAMLSSOURL:               "https://idp.web.test/saml/sso",
			SAMLSLOURL:               "https://idp.web.test/saml/slo",
			SAMLIdPCertsPEM:          idpCertPEM,
			SAMLSPCertPEM:            spCertPEM,
			SAMLSPKeyPEM:             spKeyPEM,
			SAMLEmailAttribute:       "email",
			SAMLSignRequests:         true,
			SAMLWantAssertionsSigned: true,
		},
	}
}

func parseTestPEMCertAndKey(t *testing.T, certPEM, keyPEM string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	certBlock, rest := pem.Decode([]byte(certPEM))
	if certBlock == nil || len(rest) > len(certPEM) {
		t.Fatalf("decode cert PEM failed")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyBlock, restKey := pem.Decode([]byte(keyPEM))
	if keyBlock == nil || len(restKey) > len(keyPEM) {
		t.Fatalf("decode key PEM failed")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		rsaKey, rErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if rErr != nil {
			t.Fatalf("parse key: %v / %v", err, rErr)
		}
		return cert, rsaKey
	}
	rsaKey, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected RSA private key")
	}
	return cert, rsaKey
}

func signWebTestXMLElement(t *testing.T, el *etree.Element, cert *x509.Certificate, key *rsa.PrivateKey) {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(testXMLKeyStore{key: key, cert: cert.Raw})
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"); err != nil {
		t.Fatalf("SetSignatureMethod: %v", err)
	}
	sig, err := ctx.ConstructSignature(el, true)
	if err != nil {
		t.Fatalf("ConstructSignature: %v", err)
	}
	el.AddChild(sig)
}

func buildWebSignedSAMLResponse(t *testing.T, fix webSAMLFixture, reqID, email string) string {
	t.Helper()
	now := time.Now().UTC()
	acsURL := "http://mail.sso.test/api/v1/auth/sso/" + fix.prov.Slug + "/acs"
	audience := "http://mail.sso.test/api/v1/auth/sso/" + fix.prov.Slug + "/metadata"

	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", webNSAML)
	a.CreateAttr("ID", "_assert-"+email)
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", now.Format(time.RFC3339))
	a.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	addSAMLSubjectAndConds(a, now, email, acsURL, reqID, audience)
	signWebTestXMLElement(t, a, fix.idpCert, fix.idpKey)

	doc := etree.NewDocument()
	r := doc.CreateElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", webNSAMLP)
	r.CreateAttr("xmlns:saml", webNSAML)
	r.CreateAttr("ID", "_resp-"+email)
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", now.Format(time.RFC3339))
	r.CreateAttr("Destination", acsURL)
	r.CreateAttr("InResponseTo", reqID)
	r.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	r.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", webSuccess)
	r.AddChild(a)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("write SAMLResponse: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func addSAMLSubjectAndConds(a *etree.Element, now time.Time, email, acsURL, reqID, audience string) {
	exp := now.Add(5 * time.Minute).Format(time.RFC3339)
	subj := a.CreateElement("saml:Subject")
	nid := subj.CreateElement("saml:NameID")
	nid.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
	nid.SetText(email)
	scd := subj.CreateElement("saml:SubjectConfirmation").CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", exp)
	scd.CreateAttr("Recipient", acsURL)
	scd.CreateAttr("InResponseTo", reqID)

	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", now.Add(-time.Minute).Format(time.RFC3339))
	cond.CreateAttr("NotOnOrAfter", exp)
	cond.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(audience)

	auth := a.CreateElement("saml:AuthnStatement")
	auth.CreateAttr("AuthnInstant", now.Format(time.RFC3339))
	auth.CreateAttr("SessionIndex", "web-sess-idx-1")

	attr := a.CreateElement("saml:AttributeStatement").CreateElement("saml:Attribute")
	attr.CreateAttr("Name", "email")
	attr.CreateElement("saml:AttributeValue").SetText(email)
}

func setupWebmailSSOServer(t *testing.T) (*Server, *ssoTestDir, http.Handler) {
	t.Helper()
	dir := newSSOTestDir(t)
	srv := NewServer(dir, dir.accounts, nil, "mail.sso.test", []byte("secret-key-at-least-32-bytes-long!"), "", false)
	mgr := sso.NewManager(dir)
	mgr.AllowInternalForTests()
	srv.SetSSOManager(mgr, dir)
	return srv, dir, srv.Handler()
}

func findCookieValue(cookies []*http.Cookie, name string) (string, bool) {
	for i := range cookies {
		if cookies[i].Name == name && cookies[i].Value != "" {
			return cookies[i].Value, true
		}
	}
	return "", false
}

func TestWebmailSSOProvidersAndDomainEnforcement(t *testing.T) {
	srv, dir, h := setupWebmailSSOServer(t)
	if srv == nil {
		t.Fatal("nil server")
	}
	idp := newTestWebOIDCIdP(t, "u@example.com")
	dir.providers[1] = directory.SSOProvider{
		ID:             1,
		Slug:           "corp-oidc",
		Name:           "Corp OIDC",
		ProviderType:   "oidc",
		Enabled:        true,
		WebmailEnabled: true,
		Issuer:         idp.server.URL,
		ClientID:       "webmail-client",
		ClientSecret:   "web-sec",
	}
	dir.providers[2] = directory.SSOProvider{
		ID:           2,
		Slug:         "admin-only",
		Name:         "Admin Only",
		ProviderType: "oidc",
		Enabled:      true,
		AdminEnabled: true,
		Issuer:       idp.server.URL,
		ClientID:     "adm-client",
	}
	dir.bindings["example.com"] = directory.SSODomainBinding{
		ID:         1,
		DomainID:   1,
		Domain:     "example.com",
		ProviderID: 1,
		EnforceSSO: true,
		Enabled:    true,
	}

	rec := doWithCookies(h, http.MethodGet, "/api/v1/auth/sso/providers?email=u@example.com", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET providers = %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Providers []struct {
			Slug    string `json:"slug"`
			Matched bool   `json:"matched"`
		} `json:"providers"`
		PasswordDisabled bool `json:"password_login_disabled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Providers) != 1 || payload.Providers[0].Slug != "corp-oidc" || !payload.Providers[0].Matched || !payload.PasswordDisabled {
		t.Fatalf("unexpected providers payload: %+v", payload)
	}

	loginRec := doWithCookies(h, http.MethodPost, "/api/v1/auth/login", `{"email":"u@example.com","password":"pw"}`, nil)
	if loginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when domain enforce_sso=true, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
}

func TestWebmailSSOOIDCLoginAndRPInitiatedLogout(t *testing.T) {
	_, dir, h := setupOIDCWebTestFixture(t)
	idpURL := dir.providers[1].Issuer

	badNext := doWebRequest(h, http.MethodGet, "http://mail.sso.test/api/v1/auth/sso/corp-oidc/login?next=//evil.test", "", nil)
	if badNext.Code != http.StatusFound {
		t.Fatalf("open-redirect login = %d", badNext.Code)
	}
	cookies := completeWebOIDCCallback(t, h, dir, "/calendar")
	if len(dir.ssoSessions) != 1 {
		t.Fatalf("expected 1 saved SSO session, got %d", len(dir.ssoSessions))
	}
	logoutRec := doWebRequest(h, http.MethodPost, "http://mail.sso.test/api/v1/auth/logout", "", cookies)
	if logoutRec.Code != http.StatusOK || !strings.Contains(logoutRec.Body.String(), idpURL+"/logout") {
		t.Fatalf("logout = %d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	if len(dir.ssoSessions) != 0 {
		t.Fatalf("expected SSO session deleted on logout")
	}
}

type oidcHookDir struct {
	*ssoTestDir
	idp *testWebOIDCIdP
}

func setupOIDCWebTestFixture(t *testing.T) (*Server, *oidcHookDir, http.Handler) {
	t.Helper()
	srv, baseDir, h := setupWebmailSSOServer(t)
	idp := newTestWebOIDCIdP(t, "u@example.com")
	baseDir.providers[1] = directory.SSOProvider{
		ID:             1,
		Slug:           "corp-oidc",
		Name:           "Corp OIDC",
		ProviderType:   "oidc",
		Enabled:        true,
		WebmailEnabled: true,
		Issuer:         idp.server.URL,
		ClientID:       "webmail-client",
		ClientSecret:   "web-sec",
	}
	return srv, &oidcHookDir{ssoTestDir: baseDir, idp: idp}, h
}

func completeWebOIDCCallback(t *testing.T, h http.Handler, d *oidcHookDir, next string) []*http.Cookie {
	t.Helper()
	startRec := doWebRequest(h, http.MethodGet, "http://mail.sso.test/api/v1/auth/sso/corp-oidc/login?next="+url.QueryEscape(next), "", nil)
	if startRec.Code != http.StatusFound {
		t.Fatalf("start login = %d", startRec.Code)
	}
	authURL, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	q := authURL.Query()
	d.idp.challenge = q.Get("code_challenge")
	d.idp.nonce = q.Get("nonce")
	cbTarget := "http://mail.sso.test/api/v1/auth/sso/corp-oidc/callback?state=" + url.QueryEscape(q.Get("state")) + "&code=c1"
	cbRec := doWebRequest(h, http.MethodGet, cbTarget, "", nil)
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != next {
		t.Fatalf("callback = %d loc=%q", cbRec.Code, cbRec.Header().Get("Location"))
	}
	cookies := cbRec.Result().Cookies()
	assertWebSessionCookies(t, cookies)
	return cookies
}

func assertWebSessionCookies(t *testing.T, cookies []*http.Cookie) {
	t.Helper()
	if sessVal, ok := findCookieValue(cookies, sessionCookie); !ok || sessVal == "" {
		t.Fatalf("missing session cookie")
	}
	if marker, ok := findCookieValue(cookies, sessionMarkerCookie); !ok || marker != "1" {
		t.Fatalf("missing marker cookie")
	}
}

func doWebRequest(h http.Handler, method, target, formBody string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(formBody))
	if formBody != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := range cookies {
		req.AddCookie(cookies[i])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func extractSAMLRequestIDFromLocation(t *testing.T, loc string) (reqID, relay string) {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse SAML redirect: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("base64 SAMLRequest: %v", err)
	}
	fl := flate.NewReader(bytes.NewReader(raw))
	xmlBytes, err := io.ReadAll(fl)
	if err != nil {
		t.Fatalf("inflate SAMLRequest: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		t.Fatalf("parse SAMLRequest XML: %v", err)
	}
	return doc.Root().SelectAttrValue("ID", ""), u.Query().Get("RelayState")
}

func driveWebSAMLPostACS(t *testing.T, h http.Handler, fix webSAMLFixture, slug, email, next string) *httptest.ResponseRecorder {
	t.Helper()
	startURL := "http://mail.sso.test/api/v1/auth/sso/" + slug + "/login"
	if next != "" {
		startURL += "?next=" + url.QueryEscape(next)
	}
	startRec := doWebRequest(h, http.MethodGet, startURL, "", nil)
	if startRec.Code != http.StatusFound {
		t.Fatalf("SAML start = %d", startRec.Code)
	}
	reqID, relay := extractSAMLRequestIDFromLocation(t, startRec.Header().Get("Location"))
	form := url.Values{
		"SAMLResponse": {buildWebSignedSAMLResponse(t, fix, reqID, email)},
		"RelayState":   {relay},
	}.Encode()
	return doWebRequest(h, http.MethodPost, "http://mail.sso.test/api/v1/auth/sso/"+slug+"/acs", form, nil)
}

func TestWebmailSSOSAMLMetadataACSAndSLO(t *testing.T) {
	srv, dir, h := setupWebmailSSOServer(t)
	if srv == nil {
		t.Fatal("nil server")
	}
	fix := newWebSAMLFixture(t, 3, "corp-saml")
	dir.providers[3] = fix.prov

	metaRec := doWebRequest(h, http.MethodGet, "http://mail.sso.test/api/v1/auth/sso/corp-saml/metadata", "", nil)
	if metaRec.Code != http.StatusOK || !strings.Contains(metaRec.Body.String(), "AssertionConsumerService") {
		t.Fatalf("metadata = %d body=%s", metaRec.Code, metaRec.Body.String())
	}
	acsRec := driveWebSAMLPostACS(t, h, fix, "corp-saml", "u@example.com", "/settings")
	if acsRec.Code != http.StatusFound || acsRec.Header().Get("Location") != "/settings" {
		t.Fatalf("ACS = %d loc=%q", acsRec.Code, acsRec.Header().Get("Location"))
	}
	assertWebSessionCookies(t, acsRec.Result().Cookies())

	sloForm := buildSignedLogoutPostForm(t, fix, "u@example.com", "web-sess-idx-1")
	sloRec := doWebRequest(h, http.MethodPost, "http://mail.sso.test/api/v1/auth/sso/corp-saml/slo", sloForm, nil)
	if sloRec.Code != http.StatusFound || dir.sloHits != 1 {
		t.Fatalf("SLO = %d sloHits=%d", sloRec.Code, dir.sloHits)
	}
}

func buildSignedLogoutPostForm(t *testing.T, fix webSAMLFixture, email, sessIdx string) string {
	t.Helper()
	doc := etree.NewDocument()
	lr := doc.CreateElement("samlp:LogoutRequest")
	lr.CreateAttr("xmlns:samlp", webNSAMLP)
	lr.CreateAttr("xmlns:saml", webNSAML)
	lr.CreateAttr("ID", "_slo-"+sessIdx)
	lr.CreateAttr("Version", "2.0")
	lr.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	lr.CreateAttr("Destination", "http://mail.sso.test/api/v1/auth/sso/corp-saml/slo")
	lr.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	nid := lr.CreateElement("saml:NameID")
	nid.SetText(email)
	lr.CreateElement("samlp:SessionIndex").SetText(sessIdx)
	signWebTestXMLElement(t, lr, fix.idpCert, fix.idpKey)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("write LogoutRequest: %v", err)
	}
	return url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {"idp-slo"}}.Encode()
}

func TestWebmailSSOUnknownUserRefused(t *testing.T) {
	srv, dir, h := setupWebmailSSOServer(t)
	if srv == nil {
		t.Fatal("nil server")
	}
	fix := newWebSAMLFixture(t, 4, "corp-saml")
	dir.providers[4] = fix.prov

	badACS := driveWebSAMLPostACS(t, h, fix, "corp-saml", "nobody@example.com", "")
	if badACS.Code != http.StatusFound || !strings.Contains(badACS.Header().Get("Location"), "sso_error=account_not_found") {
		t.Fatalf("expected account_not_found redirect, got %d loc=%q", badACS.Code, badACS.Header().Get("Location"))
	}
}

func TestWebmailSSOEnforceLocal2FA(t *testing.T) {
	srv, dir, h := setupWebmailSSOServer(t)
	if srv == nil {
		t.Fatal("nil server")
	}
	fix := newWebSAMLFixture(t, 4, "corp-saml")
	fix.prov.EnforceLocal2FA = true
	dir.providers[4] = fix.prov
	dir.totpActive["u@example.com"] = true

	acs2FA := driveWebSAMLPostACS(t, h, fix, "corp-saml", "u@example.com", "/calendar")
	if acs2FA.Code != http.StatusFound || acs2FA.Header().Get("Location") != "/second-factor?next=%2Fcalendar" {
		t.Fatalf("expected /second-factor redirect, got %d loc=%q", acs2FA.Code, acs2FA.Header().Get("Location"))
	}
	cookies2FA := acs2FA.Result().Cookies()
	if sessVal, ok := findCookieValue(cookies2FA, sessionCookie); !ok || sessVal == "" {
		t.Fatalf("missing pending session cookie")
	}
	sessRec := doWebRequest(h, http.MethodGet, "http://mail.sso.test/api/v1/sessions", "", cookies2FA)
	if sessRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /sessions with pending 2FA session, got %d body=%s", sessRec.Code, sessRec.Body.String())
	}
	sfRec := doWithCookies(h, http.MethodPost, "http://mail.sso.test/api/v1/auth/2fa/verify", `{"code":"000000"}`, cookies2FA)
	if sfRec.Code != http.StatusUnauthorized || !strings.Contains(sfRec.Body.String(), "invalid code") {
		t.Fatalf("expected 401 invalid code on 2fa/verify with pending cookie, got %d body=%s", sfRec.Code, sfRec.Body.String())
	}
}
