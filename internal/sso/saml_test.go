package sso

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"hermex/internal/directory"
)

type testKeyStore struct {
	key  *rsa.PrivateKey
	cert []byte
}

func (k testKeyStore) GetKeyPair() (*rsa.PrivateKey, []byte, error) {
	return k.key, k.cert, nil
}

func newTestSAMLFixture(t *testing.T) (spCertPEM, spKeyPEM string, idpCert *x509.Certificate, idpKey *rsa.PrivateKey, idpCertPEM string, urls SPURLSet, prov directory.SSOProvider) {
	t.Helper()
	urls = SPURLSet{
		EntityID:    "https://mail.sso.test/api/v1/auth/sso/corp-saml/metadata",
		MetadataURL: "https://mail.sso.test/api/v1/auth/sso/corp-saml/metadata",
		ACSURL:      "https://mail.sso.test/api/v1/auth/sso/corp-saml/acs",
		SLOURL:      "https://mail.sso.test/api/v1/auth/sso/corp-saml/slo",
	}
	var err error
	spCertPEM, spKeyPEM, err = GenerateSAMLSPKeyPair(urls.EntityID)
	if err != nil {
		t.Fatalf("GenerateSAMLSPKeyPair: %v", err)
	}
	var idpKeyPEM string
	idpCertPEM, idpKeyPEM, err = GenerateSAMLSPKeyPair("https://idp.example.test/saml")
	if err != nil {
		t.Fatalf("GenerateSAMLSPKeyPair idp: %v", err)
	}
	idpCert, idpKey, err = parseSPKeyPair(idpCertPEM, idpKeyPEM)
	if err != nil {
		t.Fatalf("parseSPKeyPair idp: %v", err)
	}
	prov = directory.SSOProvider{
		ID:                       10,
		Slug:                     "corp-saml",
		Name:                     "Corp SAML",
		ProviderType:             "saml2",
		Enabled:                  true,
		WebmailEnabled:           true,
		SAMLIdPEntityID:          "https://idp.example.test/saml",
		SAMLSSOURL:               "https://idp.example.test/saml/sso",
		SAMLSLOURL:               "https://idp.example.test/saml/slo",
		SAMLIdPCertsPEM:          idpCertPEM,
		SAMLSPCertPEM:            spCertPEM,
		SAMLSPKeyPEM:             spKeyPEM,
		SAMLEmailAttribute:       "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		SAMLSignRequests:         true,
		SAMLWantAssertionsSigned: true,
	}
	return spCertPEM, spKeyPEM, idpCert, idpKey, idpCertPEM, urls, prov
}

func signElementWithCert(t *testing.T, el *etree.Element, idpCert *x509.Certificate, idpKey *rsa.PrivateKey) {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(testKeyStore{key: idpKey, cert: idpCert.Raw})
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"); err != nil {
		t.Fatalf("SetSignatureMethod: %v", err)
	}
	sig, err := ctx.ConstructSignature(el, true)
	if err != nil {
		t.Fatalf("ConstructSignature: %v", err)
	}
	// Place ds:Signature right after Issuer as IdPs do.
	iss := findChildLocal(el, "Issuer")
	if iss != nil {
		children := append([]etree.Token{}, el.Child...)
		var rebuilt []etree.Token
		for _, ch := range children {
			rebuilt = append(rebuilt, ch)
			if ch == iss {
				rebuilt = append(rebuilt, sig)
			}
		}
		el.Child = rebuilt
		return
	}
	el.AddChild(sig)
}

func buildSignedAssertion(t *testing.T, assertID, issuer, audience, acsURL, reqID, email, attrName string, notBefore, notOnOrAfter time.Time, idpCert *x509.Certificate, idpKey *rsa.PrivateKey, sign bool) *etree.Element {
	t.Helper()
	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", nsSAML)
	a.CreateAttr("ID", assertID)
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	a.CreateElement("saml:Issuer").SetText(issuer)

	subj := a.CreateElement("saml:Subject")
	nid := subj.CreateElement("saml:NameID")
	nid.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
	nid.SetText(email)
	sc := subj.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", notOnOrAfter.UTC().Format(time.RFC3339))
	scd.CreateAttr("Recipient", acsURL)
	scd.CreateAttr("InResponseTo", reqID)

	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", notBefore.UTC().Format(time.RFC3339))
	cond.CreateAttr("NotOnOrAfter", notOnOrAfter.UTC().Format(time.RFC3339))
	ar := cond.CreateElement("saml:AudienceRestriction")
	ar.CreateElement("saml:Audience").SetText(audience)

	authStmt := a.CreateElement("saml:AuthnStatement")
	authStmt.CreateAttr("AuthnInstant", time.Now().UTC().Format(time.RFC3339))
	authStmt.CreateAttr("SessionIndex", "sess-idx-42")

	stmt := a.CreateElement("saml:AttributeStatement")
	attr := stmt.CreateElement("saml:Attribute")
	attr.CreateAttr("Name", attrName)
	attr.CreateElement("saml:AttributeValue").SetText(email)

	if sign {
		signElementWithCert(t, a, idpCert, idpKey)
	}
	return a
}

func buildSAMLResponseDoc(respID, issuer, acsURL, reqID, statusCode string, child *etree.Element) *etree.Document {
	doc := etree.NewDocument()
	r := doc.CreateElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", nsSAMLP)
	r.CreateAttr("xmlns:saml", nsSAML)
	r.CreateAttr("ID", respID)
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	r.CreateAttr("Destination", acsURL)
	r.CreateAttr("InResponseTo", reqID)
	r.CreateElement("saml:Issuer").SetText(issuer)
	st := r.CreateElement("samlp:Status")
	sc := st.CreateElement("samlp:StatusCode")
	sc.CreateAttr("Value", statusCode)
	if child != nil {
		r.AddChild(child)
	}
	return doc
}

func encryptAssertionAESGCM(t *testing.T, spPub *rsa.PublicKey, plainXML []byte, useSHA256 bool) *etree.Element {
	t.Helper()
	cek := make([]byte, 32)
	if _, err := rand.Read(cek); err != nil {
		t.Fatalf("rand cek: %v", err)
	}
	blk, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	sealed := gcm.Seal(nonce, nonce, plainXML, nil)

	// #nosec G401 -- SHA-1 test case covers legacy IdP xmlenc#rsa-oaep-mgf1p compatibility
	oaepHash := sha1.New()
	keyAlg := "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	digAlg := "http://www.w3.org/2000/09/xmldsig#sha1"
	if useSHA256 {
		oaepHash = sha256.New()
		keyAlg = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
		digAlg = "http://www.w3.org/2001/04/xmlenc#sha256"
	}
	encKeyBytes, err := rsa.EncryptOAEP(oaepHash, rand.Reader, spPub, cek, nil)
	if err != nil {
		t.Fatalf("rsa EncryptOAEP: %v", err)
	}

	ea := etree.NewElement("saml:EncryptedAssertion")
	ed := ea.CreateElement("xenc:EncryptedData")
	ed.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	ed.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
	em := ed.CreateElement("xenc:EncryptionMethod")
	em.CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#aes256-gcm")

	ki := ed.CreateElement("ds:KeyInfo")
	ki.CreateAttr("xmlns:ds", nsDS)
	ek := ki.CreateElement("xenc:EncryptedKey")
	km := ek.CreateElement("xenc:EncryptionMethod")
	km.CreateAttr("Algorithm", keyAlg)
	dm := km.CreateElement("ds:DigestMethod")
	dm.CreateAttr("Algorithm", digAlg)
	ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(encKeyBytes))

	ed.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(sealed))
	return ea
}

func startSAMLFlowHelper(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet, next string) (reqID, relayState string) {
	t.Helper()
	redirURL, err := mgr.StartSAMLLogin(prov, directory.SSOTargetWebmail, urls, next)
	if err != nil {
		t.Fatalf("StartSAMLLogin: %v", err)
	}
	u, err := url.Parse(redirURL)
	if err != nil {
		t.Fatalf("parse redir: %v", err)
	}
	q := u.Query()
	rawReq, err := inflateBase64(q.Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("inflate AuthnRequest: %v", err)
	}
	reqDoc, err := parseSafeSAMLXML(rawReq)
	if err != nil {
		t.Fatalf("parse AuthnRequest: %v", err)
	}
	return reqDoc.Root().SelectAttrValue("ID", ""), q.Get("RelayState")
}

func TestSAMLMetadataAuthnSignedEncryptedAndSLO(t *testing.T) {
	_, _, idpCert, idpKey, _, urls, prov := newTestSAMLFixture(t)
	store := newMemSSOStore()
	mgr := NewManager(store)

	verifySAMLMetadataSteps(t, mgr, prov, urls, idpCert)
	reqID, relay := verifySignedAuthnRequestRedirect(t, mgr, prov, urls)
	res := verifyEncryptedAssertionLogin(t, mgr, prov, urls, idpCert, idpKey, reqID, relay)
	verifySAMLSLORoundtrip(t, mgr, store, prov, urls, idpKey, res)
}

func verifySAMLMetadataSteps(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet, idpCert *x509.Certificate) {
	t.Helper()
	spMeta, err := BuildSAMLSPMetadata(prov, urls)
	if err != nil || !strings.Contains(string(spMeta), urls.ACSURL) {
		t.Fatalf("BuildSAMLSPMetadata failed: err=%v xml=%s", err, spMeta)
	}
	idpMetaXML := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/saml"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(idpCert.Raw) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/saml/slo"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/saml/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(idpMetaXML)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	if _, err := mgr.FetchSAMLIdPMetadata(context.Background(), srv.URL); err == nil {
		t.Fatal("expected SSRF guard on loopback metadata URL")
	}
	mgr.AllowInternalForTests()
	parsedMeta, err := mgr.FetchSAMLIdPMetadata(context.Background(), srv.URL)
	if err != nil || parsedMeta.SSOURL != "https://idp.example.test/saml/sso" {
		t.Fatalf("FetchSAMLIdPMetadata failed: %+v err=%v", parsedMeta, err)
	}
}

func verifySignedAuthnRequestRedirect(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet) (reqID, relay string) {
	t.Helper()
	spCert, _, err := parseSPKeyPair(prov.SAMLSPCertPEM, prov.SAMLSPKeyPEM)
	if err != nil {
		t.Fatalf("parseSPKeyPair: %v", err)
	}
	redirURL, err := mgr.StartSAMLLogin(prov, directory.SSOTargetWebmail, urls, "/inbox")
	if err != nil {
		t.Fatalf("StartSAMLLogin: %v", err)
	}
	u, err := url.Parse(redirURL)
	if err != nil {
		t.Fatalf("parse redir: %v", err)
	}
	if !verifyRedirectSignature([]*x509.Certificate{spCert}, u.Query()) {
		t.Fatal("expected AuthnRequest HTTP-Redirect signature to verify against SP cert")
	}
	rawReq, err := inflateBase64(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("inflate AuthnRequest: %v", err)
	}
	reqDoc, err := parseSafeSAMLXML(rawReq)
	if err != nil {
		t.Fatalf("parse AuthnRequest: %v", err)
	}
	return reqDoc.Root().SelectAttrValue("ID", ""), u.Query().Get("RelayState")
}

func verifyEncryptedAssertionLogin(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet, idpCert *x509.Certificate, idpKey *rsa.PrivateKey, reqID, relay string) LoginResult {
	t.Helper()
	spCert, _, err := parseSPKeyPair(prov.SAMLSPCertPEM, prov.SAMLSPKeyPEM)
	if err != nil {
		t.Fatalf("parseSPKeyPair: %v", err)
	}
	now := time.Now().UTC()
	assertion := buildSignedAssertion(t, "_a_enc1", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqID, "alice@sso.test", prov.SAMLEmailAttribute, now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, true)
	aDoc := etree.NewDocument()
	aDoc.SetRoot(assertion)
	plainAssertion, err := aDoc.WriteToBytes()
	if err != nil {
		t.Fatalf("serialize assertion: %v", err)
	}
	encAssertion := encryptAssertionAESGCM(t, spCert.PublicKey.(*rsa.PublicKey), plainAssertion, true)
	respBytes, err := buildSAMLResponseDoc("_resp1", prov.SAMLIdPEntityID, urls.ACSURL, reqID, samlOK, encAssertion).WriteToBytes()
	if err != nil {
		t.Fatalf("serialize response: %v", err)
	}
	res, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(respBytes), relay)
	if err != nil {
		t.Fatalf("CompleteSAMLLogin encrypted: %v", err)
	}
	if res.Email != "alice@sso.test" || res.NextPath != "/inbox" || res.SAMLSessionIndex != "sess-idx-42" {
		t.Fatalf("unexpected SAML result: %+v", res)
	}
	return res
}

func verifySAMLSLORoundtrip(t *testing.T, mgr *Manager, store *memSSOStore, prov directory.SSOProvider, urls SPURLSet, idpKey *rsa.PrivateKey, res LoginResult) {
	t.Helper()
	now := time.Now().UTC()
	if err := store.SaveSSOSession(directory.SSOSession{
		SessionJTI: "jti-slo-1", ProviderID: prov.ID, Target: directory.SSOTargetWebmail,
		UserID: 1, UserEmail: "alice@sso.test", SAMLNameID: res.SAMLNameID,
		SAMLNameIDFormat: res.SAMLNameIDFormat, SAMLSessionIndex: res.SAMLSessionIndex, ExpiresAt: now.Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("SaveSSOSession: %v", err)
	}
	sloURL, err := mgr.StartSAMLSLO(prov, directory.SSOTargetWebmail, urls, directory.SSOSession{
		SAMLNameID: res.SAMLNameID, SAMLSessionIndex: res.SAMLSessionIndex,
	})
	if err != nil || sloURL == "" {
		t.Fatalf("StartSAMLSLO: err=%v url=%q", err, sloURL)
	}
	qSLO := buildSignedIdPSLOQuery(t, prov, urls, idpKey, res)
	sloRes, err := mgr.ProcessSAMLSLO(prov, directory.SSOTargetWebmail, urls, qSLO, nil)
	if err != nil || !sloRes.IsLogoutRequest || sloRes.RevokedCount != 1 || sloRes.RedirectURL == "" {
		t.Fatalf("ProcessSAMLSLO failed: %+v err=%v", sloRes, err)
	}
}

func buildSignedIdPSLOQuery(t *testing.T, prov directory.SSOProvider, urls SPURLSet, idpKey *rsa.PrivateKey, res LoginResult) url.Values {
	t.Helper()
	lrXML, err := buildLogoutRequestXML("_idp_lr1", directory.SSOProvider{SAMLSLOURL: urls.SLOURL, SAMLNameIDFormat: res.SAMLNameIDFormat}, SPURLSet{EntityID: prov.SAMLIdPEntityID}, directory.SSOSession{SAMLNameID: res.SAMLNameID, SAMLSessionIndex: res.SAMLSessionIndex})
	if err != nil {
		t.Fatalf("buildLogoutRequestXML: %v", err)
	}
	payload, err := deflateBase64(lrXML)
	if err != nil {
		t.Fatalf("deflate LogoutRequest: %v", err)
	}
	parts := []string{"SAMLRequest=" + url.QueryEscape(payload), "RelayState=" + url.QueryEscape("rs-slo"), "SigAlg=" + url.QueryEscape(algRSASHA)}
	sum := sha256.Sum256([]byte(strings.Join(parts, "&")))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idpKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign idp slo: %v", err)
	}
	return url.Values{
		"SAMLRequest": []string{payload},
		"RelayState":  []string{"rs-slo"},
		"SigAlg":      []string{algRSASHA},
		"Signature":   []string{base64.StdEncoding.EncodeToString(sig)},
	}
}
