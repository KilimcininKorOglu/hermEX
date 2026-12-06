package admin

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
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/golang-jwt/jwt/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"hermex/internal/directory"
	"hermex/internal/sso"
)

const (
	admNSAML   = "urn:oasis:names:tc:SAML:2.0:assertion"
	admNSAMLP  = "urn:oasis:names:tc:SAML:2.0:protocol"
	admSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
)

func ssoAdminBaseDir(roles ...directory.AdminRole) *fakeDir {
	d := oauthAPIDir(roles...)
	d.users = []directory.UserInfo{
		{ID: 7, Username: "admin@a.test", DomainID: 1, Status: 0},
		{ID: 99, Username: "user@a.test", DomainID: 1, Status: 0},
	}
	d.ssoUsers = map[string]directory.SSOUserResolution{
		"admin@a.test": {UserID: 7, Email: "admin@a.test", Maildir: "/mbox/admin"},
		"user@a.test":  {UserID: 99, Email: "user@a.test", Maildir: "/mbox/user"},
	}
	return d
}

func newAdminSSOServer(t *testing.T, d Directory) (*Server, *httptest.Server) {
	t.Helper()
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret-sso-admin-key-32bytes"))
	srv.ssoMgr.AllowInternalForTests()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func doAdminAPIReq(t *testing.T, method, urlStr, sess, csrf, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, urlStr, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	cli := &http.Client{
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, urlStr, err)
	}
	return resp
}

func doAdminFormPost(t *testing.T, urlStr string, form url.Values, cookies []*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, urlStr, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest POST %s: %v", urlStr, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := range cookies {
		req.AddCookie(cookies[i])
	}
	cli := &http.Client{
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", urlStr, err)
	}
	return resp
}

func doAdminGetNoRedirect(t *testing.T, urlStr string, cookies []*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		t.Fatalf("NewRequest GET %s: %v", urlStr, err)
	}
	for i := range cookies {
		req.AddCookie(cookies[i])
	}
	cli := &http.Client{
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", urlStr, err)
	}
	return resp
}

func TestSSOProvidersRBACSecretsAndMetadataImport(t *testing.T) {
	dDom := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	srvDom, tsDom := newAdminSSOServer(t, dDom)
	if srvDom == nil {
		t.Fatal("nil server")
	}
	sessDom, csrfDom := loginCookies(t, tsDom)
	wantStatus(t, authedGET(t, tsDom, "/admin/sso/providers", "bad-cookie"), http.StatusUnauthorized, "unauth sso providers")
	wantStatus(t, authedGET(t, tsDom, "/admin/sso/providers", sessDom), http.StatusForbidden, "domain admin list sso providers")
	wantStatus(t, authedPOST(t, tsDom, "/admin/sso/providers", sessDom, csrfDom, `{"slug":"x","name":"x","provider_type":"saml2"}`), http.StatusForbidden, "domain admin create sso")

	assertReadOnlySSOPermissions(t)
	assertSysAdminSSOCRUDAndRotation(t)
}

func assertReadOnlySSOPermissions(t *testing.T) {
	t.Helper()
	dRO := ssoAdminBaseDir()
	dRO.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	dRO.ssoProviders = map[int64]directory.SSOProvider{
		1: {ID: 1, Slug: "corp", Name: "Corp", ProviderType: "oidc", Issuer: "https://idp.a.test", ClientSecret: "secret-ro-mask", SAMLSPKeyPEM: "PRIVATE KEY BLOCK", Enabled: true},
	}
	srvRO, tsRO := newAdminSSOServer(t, dRO)
	if srvRO == nil {
		t.Fatal("nil server")
	}
	sessRO, csrfRO := loginCookies(t, tsRO)
	body := wantBody(t, authedGET(t, tsRO, "/admin/sso/providers", sessRO), http.StatusOK, "ro list sso")
	wantNotContains(t, body, "secret-ro-mask", "secret leaked")
	wantNotContains(t, body, "PRIVATE KEY", "sp private key leaked")
	wantContains(t, body, `"client_secret_set":true`, "secret set flag")
	wantContains(t, body, `"saml_sp_key_set":true`, "sp key set flag")
	wantStatus(t, authedPOST(t, tsRO, "/admin/sso/providers", sessRO, csrfRO, `{"slug":"ro-x","name":"x","issuer":"https://idp.a.test"}`), http.StatusForbidden, "ro create sso")
}

func assertSysAdminSSOCRUDAndRotation(t *testing.T) {
	t.Helper()
	dSys := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminSystem})
	srvSys, tsSys := newAdminSSOServer(t, dSys)
	if srvSys == nil {
		t.Fatal("nil server")
	}
	sess, csrf := loginCookies(t, tsSys)
	created := wantBody(t, authedPOST(t, tsSys, "/admin/sso/providers", sess, csrf, `{"slug":"corp-saml","name":"Corp SAML","provider_type":"saml2","webmail_enabled":true,"admin_enabled":true}`), http.StatusCreated, "create saml provider")
	wantContains(t, created, `"id":1`, "created id 1")
	cert1 := dSys.ssoProviders[1].SAMLSPCertPEM
	if !strings.Contains(cert1, "BEGIN CERTIFICATE") || !strings.Contains(dSys.ssoProviders[1].SAMLSPKeyPEM, "BEGIN") {
		t.Fatalf("expected auto-generated SAML SP keypair, got cert=%q", cert1)
	}

	idpCertPEM, idpKeyPEM, certErr := sso.GenerateSAMLSPKeyPair("https://idp.a.test/saml")
	if certErr != nil || idpKeyPEM == "" {
		t.Fatalf("GenerateSAMLSPKeyPair: %v", certErr)
	}
	cb, remCert := pem.Decode([]byte(idpCertPEM))
	if cb == nil || len(remCert) > len(idpCertPEM) {
		t.Fatalf("pem decode failed")
	}
	metaXML := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.a.test/saml"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(cb.Bytes) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.a.test/saml/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	metaBody, err := json.Marshal(map[string]string{"metadata_xml": metaXML})
	if err != nil {
		t.Fatalf("marshal metadata req: %v", err)
	}
	imp := wantBody(t, doAdminAPIReq(t, http.MethodPost, tsSys.URL+"/admin/sso/providers/1/import-metadata", sess, csrf, string(metaBody)), http.StatusOK, "import metadata")
	wantContains(t, imp, "https://idp.a.test/saml/sso", "imported SSO URL")

	rot := wantBody(t, doAdminAPIReq(t, http.MethodPost, tsSys.URL+"/admin/sso/providers/1/rotate-sp-key", sess, csrf, "{}"), http.StatusOK, "rotate sp key")
	wantContains(t, rot, `"saml_sp_key_set":true`, "rotated key flag")
	if dSys.ssoProviders[1].SAMLSPCertPEM == cert1 {
		t.Fatalf("expected new SP cert after rotation")
	}
	uiHTML := wantBody(t, authedGET(t, tsSys, "/admin/ui/sso/providers/1", sess), http.StatusOK, "sso provider detail UI")
	wantContains(t, uiHTML, "/admin/sso/auth/corp-saml/acs", "admin acs copy URL")
	wantContains(t, uiHTML, "/api/v1/auth/sso/corp-saml/acs", "webmail acs copy URL")
}

func TestSSOBindingsDomainAndOrgScope(t *testing.T) {
	d := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	d.ssoProviders = map[int64]directory.SSOProvider{
		1: {ID: 1, Slug: "corp", Name: "Corp", ProviderType: "oidc", Issuer: "https://idp.a.test", Enabled: true, WebmailEnabled: true},
	}
	d.ssoBindings = map[int64]directory.SSODomainBinding{
		1: {ID: 1, DomainID: 1, Domain: "a.test", ProviderID: 1, ProviderSlug: "corp", ProviderName: "Corp", Enabled: true},
		2: {ID: 2, DomainID: 2, Domain: "b.test", ProviderID: 1, ProviderSlug: "corp", ProviderName: "Corp", Enabled: true},
	}
	srv, ts := newAdminSSOServer(t, d)
	if srv == nil {
		t.Fatal("nil server")
	}
	sess, csrf := loginCookies(t, ts)
	wantStatus(t, authedGET(t, ts, "/admin/sso/bindings/1", sess), http.StatusOK, "own binding read")
	wantStatus(t, authedGET(t, ts, "/admin/sso/bindings/2", sess), http.StatusForbidden, "other binding read")
	wantStatus(t, authedPOST(t, ts, "/admin/sso/bindings", sess, csrf, `{"domain_id":2,"provider_id":1}`), http.StatusForbidden, "other domain bind refused")
	wantStatus(t, authedPUT(t, ts, "/admin/sso/bindings/1", sess, csrf, `{"enforce_sso":true}`), http.StatusNoContent, "own binding updated")
	list := wantBody(t, authedGET(t, ts, "/admin/sso/bindings", sess), http.StatusOK, "list sso bindings")
	wantContains(t, list, "a.test", "own binding visible")
	wantNotContains(t, list, "b.test", "other binding hidden")
}

type adminOIDCIdP struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	kid       string
	challenge string
	nonce     string
	email     string
}

func newAdminOIDCIdP(t *testing.T, email string) *adminOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	idp := &adminOIDCIdP{key: key, kid: "adm-k1", email: email}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("GET /jwks.json", idp.handleJWKS)
	mux.HandleFunc("POST /token", idp.handleToken)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (f *adminOIDCIdP) handleDiscovery(w http.ResponseWriter, req *http.Request) {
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

func (f *adminOIDCIdP) handleJWKS(w http.ResponseWriter, req *http.Request) {
	if req == nil {
		return
	}
	pub := f.key.PublicKey
	if err := json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": f.kid,
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *adminOIDCIdP) handleToken(w http.ResponseWriter, r *http.Request) {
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
		"iss": f.server.URL, "sub": "adm-sub-" + f.email, "aud": "adm-client",
		"exp": now + 300, "iat": now, "nonce": f.nonce, "email": f.email,
	})
	tok.Header["kid"] = f.kid
	idToken, err := tok.SignedString(f.key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"access_token": "at-adm", "id_token": idToken, "token_type": "Bearer"}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func driveAdminOIDCCallback(t *testing.T, ts *httptest.Server, idp *adminOIDCIdP, slug string) *http.Response {
	t.Helper()
	start := doAdminGetNoRedirect(t, ts.URL+"/admin/sso/auth/"+slug+"/login", nil)
	if start.StatusCode != http.StatusFound {
		t.Fatalf("admin sso start = %d", start.StatusCode)
	}
	u, err := url.Parse(start.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	q := u.Query()
	idp.challenge = q.Get("code_challenge")
	idp.nonce = q.Get("nonce")
	return doAdminGetNoRedirect(t, ts.URL+"/admin/sso/auth/"+slug+"/callback?state="+url.QueryEscape(q.Get("state"))+"&code=c1", nil)
}

func TestAdminSSOOIDCLoginFailClosedAndLogout(t *testing.T) {
	d := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminSystem})
	idp := newAdminOIDCIdP(t, "user@a.test")
	d.ssoProviders = map[int64]directory.SSOProvider{
		1: {ID: 1, Slug: "adm-oidc", Name: "Admin OIDC", ProviderType: "oidc", Enabled: true, AdminEnabled: true, Issuer: idp.server.URL, ClientID: "adm-client", ClientSecret: "sec"},
	}
	srv, ts := newAdminSSOServer(t, d)
	if srv == nil {
		t.Fatal("nil server")
	}

	nonAdmin := driveAdminOIDCCallback(t, ts, idp, "adm-oidc")
	if nonAdmin.StatusCode != http.StatusFound || !strings.Contains(nonAdmin.Header.Get("Location"), "sso_error=not_admin") {
		t.Fatalf("expected non-admin refused with not_admin, got %d loc=%q", nonAdmin.StatusCode, nonAdmin.Header.Get("Location"))
	}
	if len(nonAdmin.Cookies()) != 0 {
		t.Fatalf("expected 0 cookies for non-admin refusal, got %v", nonAdmin.Cookies())
	}

	idp.email = "admin@a.test"
	admResp := driveAdminOIDCCallback(t, ts, idp, "adm-oidc")
	if admResp.StatusCode != http.StatusSeeOther || admResp.Header.Get("Location") != "/admin/ui/" {
		t.Fatalf("expected 303 to /admin/ui/, got %d loc=%q", admResp.StatusCode, admResp.Header.Get("Location"))
	}
	cookies := admResp.Cookies()
	sessVal, csrfVal := findAdminCookies(t, cookies)
	wantStatus(t, authedGET(t, ts, "/admin/whoami", sessVal), http.StatusOK, "whoami after SSO")
	assertAuditHasSSOAction(t, d, "auth.sso_login")

	logout := doAdminFormPost(t, ts.URL+"/admin/ui/logout", url.Values{"_csrf": {csrfVal}}, cookies)
	if logout.StatusCode != http.StatusSeeOther || !strings.HasPrefix(logout.Header.Get("Location"), idp.server.URL+"/logout") {
		t.Fatalf("expected OIDC end_session redirect on UI logout, got %d loc=%q", logout.StatusCode, logout.Header.Get("Location"))
	}
}

func findAdminCookies(t *testing.T, cookies []*http.Cookie) (sessVal, csrfVal string) {
	t.Helper()
	for i := range cookies {
		if cookies[i].Name == sessionCookie {
			sessVal = cookies[i].Value
		}
		if cookies[i].Name == csrfCookie {
			csrfVal = cookies[i].Value
		}
	}
	if sessVal == "" || csrfVal == "" {
		t.Fatalf("missing admin session or csrf cookie: %v", cookies)
	}
	return sessVal, csrfVal
}

func assertAuditHasSSOAction(t *testing.T, d *fakeDir, wantAction string) {
	t.Helper()
	for i := range d.auditEvents {
		if d.auditEvents[i].Action == wantAction {
			return
		}
	}
	t.Fatalf("expected audit action %q, got %+v", wantAction, d.auditEvents)
}

type admXMLKeyStore struct {
	key  *rsa.PrivateKey
	cert []byte
}

func (k admXMLKeyStore) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return k.key, k.cert, nil }

type admSAMLFixture struct {
	prov    directory.SSOProvider
	idpCert *x509.Certificate
	idpKey  *rsa.PrivateKey
	baseURL string
}

func newAdminSAMLFixture(t *testing.T, baseURL, slug string) admSAMLFixture {
	t.Helper()
	spCert, spKey, err := sso.GenerateSAMLSPKeyPair(baseURL + "/admin/sso/auth/" + slug + "/metadata")
	if err != nil {
		t.Fatalf("sp keypair: %v", err)
	}
	idpCertPEM, idpKeyPEM, err := sso.GenerateSAMLSPKeyPair("https://idp.adm.test/saml")
	if err != nil {
		t.Fatalf("idp keypair: %v", err)
	}
	idpCert, idpKey := parseAdminPEMPair(t, idpCertPEM, idpKeyPEM)
	return admSAMLFixture{
		idpCert: idpCert, idpKey: idpKey, baseURL: baseURL,
		prov: directory.SSOProvider{
			ID: 5, Slug: slug, Name: "Corp SAML", ProviderType: "saml2", Enabled: true, AdminEnabled: true,
			SAMLIdPEntityID: "https://idp.adm.test/saml", SAMLSSOURL: "https://idp.adm.test/saml/sso", SAMLSLOURL: "https://idp.adm.test/saml/slo",
			SAMLIdPCertsPEM: idpCertPEM, SAMLSPCertPEM: spCert, SAMLSPKeyPEM: spKey, SAMLEmailAttribute: "email", SAMLSignRequests: true, SAMLWantAssertionsSigned: true,
		},
	}
}

func parseAdminPEMPair(t *testing.T, certPEM, keyPEM string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	cb, remC := pem.Decode([]byte(certPEM))
	if cb == nil || len(remC) > len(certPEM) {
		t.Fatalf("decode cert PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	kb, remK := pem.Decode([]byte(keyPEM))
	if kb == nil || len(remK) > len(keyPEM) {
		t.Fatalf("decode key PEM")
	}
	if rsaPKCS1, err := x509.ParsePKCS1PrivateKey(kb.Bytes); err == nil {
		return cert, rsaPKCS1
	}
	kAny, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	rsaK, ok := kAny.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("not RSA private key")
	}
	return cert, rsaK
}

func signAdmXMLElement(t *testing.T, el *etree.Element, cert *x509.Certificate, key *rsa.PrivateKey) {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(admXMLKeyStore{key: key, cert: cert.Raw})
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

func driveAdminSAMLPostACS(t *testing.T, fix admSAMLFixture, email string) *http.Response {
	t.Helper()
	start := doAdminGetNoRedirect(t, fix.baseURL+"/admin/sso/auth/"+fix.prov.Slug+"/login", nil)
	if start.StatusCode != http.StatusFound {
		t.Fatalf("SAML start = %d", start.StatusCode)
	}
	reqID, relay := extractAdmSAMLReqID(t, start.Header.Get("Location"))
	acsURL := fix.baseURL + "/admin/sso/auth/" + fix.prov.Slug + "/acs"
	audURL := fix.baseURL + "/admin/sso/auth/" + fix.prov.Slug + "/metadata"
	respB64 := buildAdmSignedSAMLResponse(t, fix, acsURL, audURL, reqID, email)
	return doAdminFormPost(t, acsURL, url.Values{"SAMLResponse": {respB64}, "RelayState": {relay}}, nil)
}

func extractAdmSAMLReqID(t *testing.T, loc string) (reqID, relay string) {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	fl := flate.NewReader(bytes.NewReader(raw))
	xmlBytes, err := io.ReadAll(fl)
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		t.Fatalf("xml: %v", err)
	}
	return doc.Root().SelectAttrValue("ID", ""), u.Query().Get("RelayState")
}

func buildAdmSignedSAMLResponse(t *testing.T, fix admSAMLFixture, acsURL, audURL, reqID, email string) string {
	t.Helper()
	now := time.Now().UTC()
	exp := now.Add(5 * time.Minute).Format(time.RFC3339)
	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", admNSAML)
	a.CreateAttr("ID", "_adm-a-"+reqID)
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", now.Format(time.RFC3339))
	a.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	nid := a.CreateElement("saml:Subject").CreateElement("saml:NameID")
	nid.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
	nid.SetText(email)
	scd := a.FindElement("saml:Subject").CreateElement("saml:SubjectConfirmation").CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", exp)
	scd.CreateAttr("Recipient", acsURL)
	scd.CreateAttr("InResponseTo", reqID)
	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", now.Add(-time.Minute).Format(time.RFC3339))
	cond.CreateAttr("NotOnOrAfter", exp)
	cond.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(audURL)
	auth := a.CreateElement("saml:AuthnStatement")
	auth.CreateAttr("AuthnInstant", now.Format(time.RFC3339))
	auth.CreateAttr("SessionIndex", "adm-sess-1")
	attr := a.CreateElement("saml:AttributeStatement").CreateElement("saml:Attribute")
	attr.CreateAttr("Name", "email")
	attr.CreateElement("saml:AttributeValue").SetText(email)
	signAdmXMLElement(t, a, fix.idpCert, fix.idpKey)

	doc := etree.NewDocument()
	r := doc.CreateElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", admNSAMLP)
	r.CreateAttr("xmlns:saml", admNSAML)
	r.CreateAttr("ID", "_adm-r-"+reqID)
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", now.Format(time.RFC3339))
	r.CreateAttr("Destination", acsURL)
	r.CreateAttr("InResponseTo", reqID)
	r.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	r.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", admSuccess)
	r.AddChild(a)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("write SAMLResponse: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestAdminSSOSAMLACSDisablePasswordAndBreakGlass(t *testing.T) {
	d := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminSystem})
	srv, ts := newAdminSSOServer(t, d)
	if srv == nil {
		t.Fatal("nil server")
	}
	fix := newAdminSAMLFixture(t, ts.URL, "corp-saml")
	fix.prov.DisablePasswordLogin = true
	d.ssoProviders = map[int64]directory.SSOProvider{5: fix.prov}

	metaBody := wantBody(t, doAdminGetNoRedirect(t, ts.URL+"/admin/sso/auth/corp-saml/metadata", nil), http.StatusOK, "admin SP metadata")
	wantContains(t, metaBody, "/admin/sso/auth/corp-saml/acs", "metadata has ACS")

	acsResp := driveAdminSAMLPostACS(t, fix, "admin@a.test")
	if acsResp.StatusCode != http.StatusSeeOther || acsResp.Header.Get("Location") != "/admin/ui/" {
		t.Fatalf("SAML ACS = %d loc=%q", acsResp.StatusCode, acsResp.Header.Get("Location"))
	}
	if len(d.ssoSessions) != 1 {
		t.Fatalf("expected 1 SSO session saved, got %d", len(d.ssoSessions))
	}

	assertLoginPageBreakGlassBehavior(t, ts)
	assertAdminSAMLSLO(t, ts, fix, d)
}

func assertLoginPageBreakGlassBehavior(t *testing.T, ts *httptest.Server) {
	t.Helper()
	loginHTML := wantBody(t, doAdminGetNoRedirect(t, ts.URL+"/admin/ui/login", nil), http.StatusOK, "admin login page with password disabled")
	wantContains(t, loginHTML, "/admin/sso/auth/corp-saml/login", "SSO button visible")
	wantNotContains(t, loginHTML, `name="password"`, "password input hidden when disabled")

	blocked := doAdminFormPost(t, ts.URL+"/admin/ui/login", url.Values{"login": {"admin@a.test"}, "password": {"pw"}}, nil)
	if blocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled UI password submit, got %d", blocked.StatusCode)
	}

	bypassHTML := wantBody(t, doAdminGetNoRedirect(t, ts.URL+"/admin/ui/login?local=1", nil), http.StatusOK, "break-glass login page")
	wantContains(t, bypassHTML, `name="password"`, "password input visible with ?local=1")
	okResp := doAdminFormPost(t, ts.URL+"/admin/ui/login?local=1", url.Values{"login": {"admin@a.test"}, "password": {"pw"}}, nil)
	if okResp.StatusCode != http.StatusSeeOther || okResp.Header.Get("Location") != "/admin/ui/" {
		t.Fatalf("expected ?local=1 break-glass login to succeed, got %d", okResp.StatusCode)
	}
}

func assertAdminSAMLSLO(t *testing.T, ts *httptest.Server, fix admSAMLFixture, d *fakeDir) {
	t.Helper()
	doc := etree.NewDocument()
	lr := doc.CreateElement("samlp:LogoutRequest")
	lr.CreateAttr("xmlns:samlp", admNSAMLP)
	lr.CreateAttr("xmlns:saml", admNSAML)
	lr.CreateAttr("ID", "_adm-slo-1")
	lr.CreateAttr("Version", "2.0")
	lr.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	lr.CreateAttr("Destination", ts.URL+"/admin/sso/auth/corp-saml/slo")
	lr.CreateElement("saml:Issuer").SetText(fix.prov.SAMLIdPEntityID)
	lr.CreateElement("saml:NameID").SetText("admin@a.test")
	lr.CreateElement("samlp:SessionIndex").SetText("adm-sess-1")
	signAdmXMLElement(t, lr, fix.idpCert, fix.idpKey)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("write LogoutRequest: %v", err)
	}
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {"r1"}}
	sloResp := doAdminFormPost(t, ts.URL+"/admin/sso/auth/corp-saml/slo", form, nil)
	if sloResp.StatusCode != http.StatusFound || len(d.ssoSessions) != 0 {
		t.Fatalf("SLO failed: status=%d remaining_sessions=%d", sloResp.StatusCode, len(d.ssoSessions))
	}
}

type sso2FADir struct {
	*fakeDir
}

func (s *sso2FADir) TOTPEnrollment(string) (directory.TOTPEnrollment, bool, error) {
	return directory.TOTPEnrollment{Secret: "JBSWY3DPEHPK3PXP", Enabled: true}, true, nil
}
func (s *sso2FADir) BeginTOTPEnrollment(string, string) error         { return nil }
func (s *sso2FADir) ActivateTOTP(string, int64, []string) error       { return nil }
func (s *sso2FADir) DisableTOTP(string) error                         { return nil }
func (s *sso2FADir) ConsumeTOTPStep(string, int64) (bool, error)      { return false, nil }
func (s *sso2FADir) ConsumeRecoveryCode(string, string) (bool, error) { return false, nil }
func (s *sso2FADir) RecoveryCodesRemaining(string) (int, error)       { return 0, nil }

func TestAdminSSOEnforceLocal2FA(t *testing.T) {
	base := ssoAdminBaseDir(directory.AdminRole{Role: directory.AdminSystem})
	d := &sso2FADir{fakeDir: base}
	srv, ts := newAdminSSOServer(t, d)
	if srv == nil {
		t.Fatal("nil server")
	}
	fix := newAdminSAMLFixture(t, ts.URL, "corp-saml")
	fix.prov.EnforceLocal2FA = true
	base.ssoProviders = map[int64]directory.SSOProvider{5: fix.prov}

	acsResp := driveAdminSAMLPostACS(t, fix, "admin@a.test")
	if acsResp.StatusCode != http.StatusSeeOther || acsResp.Header.Get("Location") != "/admin/ui/second-factor" {
		t.Fatalf("expected 303 to /admin/ui/second-factor, got %d loc=%q", acsResp.StatusCode, acsResp.Header.Get("Location"))
	}
	sessVal, csrfVal := findAdminCookies(t, acsResp.Cookies())
	if csrfVal == "" {
		t.Fatal("missing csrf")
	}
	wantStatus(t, authedGET(t, ts, "/admin/whoami", sessVal), http.StatusForbidden, "pending 2FA session gated from API")
}
