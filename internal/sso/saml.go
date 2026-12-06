package sso

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	nsSAMLP   = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsSAML    = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsMD      = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDS      = "http://www.w3.org/2000/09/xmldsig#"
	bindPOST  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindRedir = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	algRSASHA = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	samlOK    = "urn:oasis:names:tc:SAML:2.0:status:Success"
)

// SAMLIdPMetadata captures parsed SAML 2.0 Identity Provider descriptor fields.
type SAMLIdPMetadata struct {
	EntityID string
	SSOURL   string
	SLOURL   string
	CertsPEM string
}

func hasForbiddenXMLProlog(raw []byte) bool {
	upper := strings.ToUpper(string(raw))
	return strings.Contains(upper, "<!DOCTYPE") || strings.Contains(upper, "<!ENTITY")
}

func parseSafeSAMLXML(raw []byte) (*etree.Document, error) {
	if len(raw) == 0 || len(raw) > maxHTTPBodyBytes {
		return nil, errors.New("sso: invalid SAML XML size")
	}
	if hasForbiddenXMLProlog(raw) {
		return nil, errors.New("sso: SAML XML contains forbidden DOCTYPE or ENTITY")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, err
	}
	if doc.Root() == nil {
		return nil, errors.New("sso: empty SAML XML document")
	}
	if err := ensureUniqueXMLIDs(doc.Root()); err != nil {
		return nil, err
	}
	return doc, nil
}

func ensureUniqueXMLIDs(root *etree.Element) error {
	seen := make(map[string]struct{})
	var walk func(el *etree.Element) error
	walk = func(el *etree.Element) error {
		for _, a := range el.Attr {
			if strings.EqualFold(a.Key, "ID") && a.Value != "" {
				if _, dup := seen[a.Value]; dup {
					return errors.New("sso: duplicate XML ID attribute rejected")
				}
				seen[a.Value] = struct{}{}
			}
		}
		for _, c := range el.ChildElements() {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root)
}

func findChildLocal(parent *etree.Element, localName string) *etree.Element {
	if parent == nil {
		return nil
	}
	for _, c := range parent.ChildElements() {
		if c.Tag == localName {
			return c
		}
	}
	return nil
}

func findDescendantLocal(parent *etree.Element, localName string) *etree.Element {
	if parent == nil {
		return nil
	}
	for _, c := range parent.ChildElements() {
		if c.Tag == localName {
			return c
		}
		if d := findDescendantLocal(c, localName); d != nil {
			return d
		}
	}
	return nil
}

func childAttrValue(parent *etree.Element, childLocal, attrKey string) string {
	c := findChildLocal(parent, childLocal)
	if c == nil {
		return ""
	}
	return c.SelectAttrValue(attrKey, "")
}

// BuildSAMLSPMetadata renders standards-compliant SAML 2.0 SPSSODescriptor XML.
func BuildSAMLSPMetadata(p directory.SSOProvider, urls SPURLSet) ([]byte, error) {
	if urls.EntityID == "" || urls.ACSURL == "" {
		return nil, errors.New("sso: entityID and ACS URL are required for SAML metadata")
	}
	doc := etree.NewDocument()
	ed := doc.CreateElement("md:EntityDescriptor")
	ed.CreateAttr("xmlns:md", nsMD)
	ed.CreateAttr("xmlns:ds", nsDS)
	ed.CreateAttr("entityID", urls.EntityID)

	sp := ed.CreateElement("md:SPSSODescriptor")
	sp.CreateAttr("AuthnRequestsSigned", boolStr(p.SAMLSignRequests && p.SAMLSPCertPEM != ""))
	sp.CreateAttr("WantAssertionsSigned", boolStr(p.SAMLWantAssertionsSigned))
	sp.CreateAttr("protocolSupportEnumeration", nsSAMLP)

	appendSPMetadataKeys(sp, p.SAMLSPCertPEM)
	appendSPMetadataEndpoints(sp, p.SAMLNameIDFormat, urls)
	doc.Indent(2)
	return doc.WriteToBytes()
}

func appendSPMetadataKeys(sp *etree.Element, certPEM string) {
	if strings.TrimSpace(certPEM) == "" {
		return
	}
	cert, _, err := parseSPKeyPair(certPEM, certPEM)
	if err == nil && cert != nil {
		addMetadataKey(sp, "signing", base64.StdEncoding.EncodeToString(cert.Raw))
		addMetadataKey(sp, "encryption", base64.StdEncoding.EncodeToString(cert.Raw))
		return
	}
	certs, cErr := parseIdPCerts(certPEM)
	if cErr == nil && len(certs) > 0 {
		b64 := base64.StdEncoding.EncodeToString(certs[0].Raw)
		addMetadataKey(sp, "signing", b64)
		addMetadataKey(sp, "encryption", b64)
	}
}

func addMetadataKey(sp *etree.Element, use, b64Cert string) {
	kd := sp.CreateElement("md:KeyDescriptor")
	kd.CreateAttr("use", use)
	ki := kd.CreateElement("ds:KeyInfo")
	x5d := ki.CreateElement("ds:X509Data")
	xc := x5d.CreateElement("ds:X509Certificate")
	xc.SetText(b64Cert)
}

func appendSPMetadataEndpoints(sp *etree.Element, nameIDFmt string, urls SPURLSet) {
	if urls.SLOURL != "" {
		for _, binding := range []string{bindRedir, bindPOST} {
			slo := sp.CreateElement("md:SingleLogoutService")
			slo.CreateAttr("Binding", binding)
			slo.CreateAttr("Location", urls.SLOURL)
		}
	}
	if nameIDFmt == "" {
		nameIDFmt = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	}
	sp.CreateElement("md:NameIDFormat").SetText(nameIDFmt)
	acs := sp.CreateElement("md:AssertionConsumerService")
	acs.CreateAttr("Binding", bindPOST)
	acs.CreateAttr("Location", urls.ACSURL)
	acs.CreateAttr("index", "0")
	acs.CreateAttr("isDefault", "true")
}

// FetchSAMLIdPMetadata downloads and parses an external IdP metadata XML document.
func (m *Manager) FetchSAMLIdPMetadata(ctx context.Context, metaURL string) (SAMLIdPMetadata, error) {
	if err := ssrfguard.ValidateURL(metaURL, m.allowInternal); err != nil {
		return SAMLIdPMetadata{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return SAMLIdPMetadata{}, err
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return SAMLIdPMetadata{}, err
	}
	defer closeHTTPBody(resp)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return SAMLIdPMetadata{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SAMLIdPMetadata{}, fmt.Errorf("sso: metadata HTTP %d", resp.StatusCode)
	}
	return ParseSAMLIdPMetadata(raw)
}

// ParseSAMLIdPMetadata extracts entityID, SSO URL, SLO URL, and signing X.509 PEM certificates.
func ParseSAMLIdPMetadata(rawXML []byte) (SAMLIdPMetadata, error) {
	doc, err := parseSafeSAMLXML(rawXML)
	if err != nil {
		return SAMLIdPMetadata{}, err
	}
	ed := findEntityDescriptor(doc.Root())
	if ed == nil {
		return SAMLIdPMetadata{}, errors.New("sso: EntityDescriptor not found in metadata")
	}
	idp := findChildLocal(ed, "IDPSSODescriptor")
	if idp == nil {
		return SAMLIdPMetadata{}, errors.New("sso: IDPSSODescriptor not found in metadata")
	}
	out := SAMLIdPMetadata{
		EntityID: strings.TrimSpace(ed.SelectAttrValue("entityID", "")),
		SSOURL:   pickMetadataBindingURL(idp, "SingleSignOnService", bindRedir, bindPOST),
		SLOURL:   pickMetadataBindingURL(idp, "SingleLogoutService", bindRedir, bindPOST),
	}
	out.CertsPEM = collectMetadataSigningCerts(idp)
	if out.SSOURL == "" || out.CertsPEM == "" {
		return SAMLIdPMetadata{}, errors.New("sso: IdP metadata missing SSO URL or signing certificate")
	}
	return out, nil
}

func findEntityDescriptor(root *etree.Element) *etree.Element {
	if root.Tag == "EntityDescriptor" {
		return root
	}
	return findChildLocal(root, "EntityDescriptor")
}

func pickMetadataBindingURL(idp *etree.Element, elemName string, bindings ...string) string {
	for _, wantBinding := range bindings {
		for _, el := range idp.ChildElements() {
			if el.Tag == elemName && el.SelectAttrValue("Binding", "") == wantBinding {
				if loc := strings.TrimSpace(el.SelectAttrValue("Location", "")); loc != "" {
					return loc
				}
			}
		}
	}
	return ""
}

func collectMetadataSigningCerts(idp *etree.Element) string {
	var pems []string
	seen := make(map[string]struct{})
	for _, kd := range idp.ChildElements() {
		if kd.Tag != "KeyDescriptor" {
			continue
		}
		use := strings.ToLower(strings.TrimSpace(kd.SelectAttrValue("use", "")))
		if use != "" && use != "signing" {
			continue
		}
		x5 := findDescendantLocal(kd, "X509Certificate")
		if x5 == nil {
			continue
		}
		pemStr, err := formatCertDERAsPEM(x5.Text())
		if err != nil {
			continue
		}
		if _, dup := seen[pemStr]; !dup {
			seen[pemStr] = struct{}{}
			pems = append(pems, pemStr)
		}
	}
	return strings.Join(pems, "")
}

// StartSAMLLogin builds a compressed HTTP-Redirect AuthnRequest URL and stores state/requestID.
func (m *Manager) StartSAMLLogin(p directory.SSOProvider, target string, urls SPURLSet, nextPath string) (string, error) {
	if p.SAMLSSOURL == "" {
		return "", errors.New("sso: SAML SSO URL not configured")
	}
	reqID, relayState, err := newSAMLIdentifiers()
	if err != nil {
		return "", err
	}
	xmlBytes, err := buildAuthnRequestXML(reqID, p, urls)
	if err != nil {
		return "", err
	}
	st := directory.SSOAuthState{
		StateHash:   directory.HashSSOKey(relayState),
		ProviderID:  p.ID,
		Target:      target,
		RequestID:   reqID,
		RedirectURI: urls.ACSURL,
		NextPath:    nextPath,
		ExpiresAt:   time.Now().Add(authStateTTL).Unix(),
	}
	if err := m.store.CreateSSOAuthState(st); err != nil {
		return "", err
	}
	return buildHTTPRedirectURL(p.SAMLSSOURL, "SAMLRequest", xmlBytes, relayState, p)
}

func newSAMLIdentifiers() (reqID, relay string, err error) {
	r, err := randomURLToken(20)
	if err != nil {
		return "", "", err
	}
	relay, err = randomURLToken(24)
	if err != nil {
		return "", "", err
	}
	return "_hx" + strings.ReplaceAll(r, "-", "a"), relay, nil
}

func buildAuthnRequestXML(reqID string, p directory.SSOProvider, urls SPURLSet) ([]byte, error) {
	doc := etree.NewDocument()
	req := doc.CreateElement("samlp:AuthnRequest")
	req.CreateAttr("xmlns:samlp", nsSAMLP)
	req.CreateAttr("xmlns:saml", nsSAML)
	req.CreateAttr("ID", reqID)
	req.CreateAttr("Version", "2.0")
	req.CreateAttr("IssueInstant", time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	req.CreateAttr("Destination", p.SAMLSSOURL)
	req.CreateAttr("ProtocolBinding", bindPOST)
	req.CreateAttr("AssertionConsumerServiceURL", urls.ACSURL)

	req.CreateElement("saml:Issuer").SetText(urls.EntityID)
	nid := req.CreateElement("samlp:NameIDPolicy")
	nidFmt := p.SAMLNameIDFormat
	if nidFmt == "" {
		nidFmt = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	}
	nid.CreateAttr("Format", nidFmt)
	nid.CreateAttr("AllowCreate", "false")
	return doc.WriteToBytes()
}

func deflateBase64(xmlBytes []byte) (string, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(xmlBytes); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func buildHTTPRedirectURL(targetURL, paramName string, xmlBytes []byte, relayState string, p directory.SSOProvider) (string, error) {
	payload, err := deflateBase64(xmlBytes)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}
	parts := []string{paramName + "=" + url.QueryEscape(payload)}
	if relayState != "" {
		parts = append(parts, "RelayState="+url.QueryEscape(relayState))
	}
	if p.SAMLSignRequests && p.SAMLSPKeyPEM != "" && p.SAMLSPCertPEM != "" {
		sigPart, err := signRedirectQuery(parts, p.SAMLSPCertPEM, p.SAMLSPKeyPEM)
		if err != nil {
			return "", err
		}
		parts = append(parts, sigPart...)
	}
	sep := "?"
	if u.RawQuery != "" {
		sep = "&"
	}
	return u.String() + sep + strings.Join(parts, "&"), nil
}

func signRedirectQuery(parts []string, certPEM, keyPEM string) ([]string, error) {
	_, key, err := parseSPKeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	signedParts := append(parts, "SigAlg="+url.QueryEscape(algRSASHA))
	rawQuery := strings.Join(signedParts, "&")
	sum := sha256.Sum256([]byte(rawQuery))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, err
	}
	return []string{
		"SigAlg=" + url.QueryEscape(algRSASHA),
		"Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig)),
	}, nil
}

// CompleteSAMLLogin verifies an HTTP-POST SAMLResponse, protects against XSW/XXE/replay,
// decrypts EncryptedAssertion if present, validates all conditions, and returns LoginResult.
func (m *Manager) CompleteSAMLLogin(p directory.SSOProvider, target string, urls SPURLSet, samlResponseB64, relayState string) (LoginResult, error) {
	if strings.TrimSpace(samlResponseB64) == "" || strings.TrimSpace(relayState) == "" {
		return LoginResult{}, errors.New("sso: missing SAMLResponse or RelayState")
	}
	st, ok, err := m.store.ConsumeSSOAuthState(directory.HashSSOKey(relayState), p.ID, target, time.Now().Unix())
	if err != nil || !ok {
		return LoginResult{}, errors.New("sso: invalid or expired SAML state")
	}
	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(samlResponseB64))
	if err != nil {
		return LoginResult{}, errors.New("sso: invalid base64 SAMLResponse")
	}
	doc, err := parseSafeSAMLXML(rawXML)
	if err != nil {
		return LoginResult{}, err
	}
	return m.validateAndExtractSAMLResponse(p, urls, doc.Root(), st)
}

func (m *Manager) validateAndExtractSAMLResponse(p directory.SSOProvider, urls SPURLSet, root *etree.Element, st directory.SSOAuthState) (LoginResult, error) {
	valCtx, err := newSAMLValidationContext(p.SAMLIdPCertsPEM)
	if err != nil {
		return LoginResult{}, err
	}
	respEl, respSigned, err := validateResponseEnvelope(valCtx, root)
	if err != nil {
		return LoginResult{}, err
	}
	if err := checkResponseMeta(respEl, p.SAMLIdPEntityID, urls.ACSURL, st.RequestID); err != nil {
		return LoginResult{}, err
	}
	assertionEl, err := resolveAndValidateAssertion(valCtx, p, respEl, respSigned)
	if err != nil {
		return LoginResult{}, err
	}
	return m.extractValidatedAssertion(p, urls, assertionEl, st)
}

func newSAMLValidationContext(certsPEM string) (*dsig.ValidationContext, error) {
	certs, err := parseIdPCerts(certsPEM)
	if err != nil {
		return nil, err
	}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: certs})
	ctx.Clock = dsig.NewFakeClockAt(time.Now().UTC())
	return ctx, nil
}

func validateResponseEnvelope(valCtx *dsig.ValidationContext, root *etree.Element) (*etree.Element, bool, error) {
	if root.Tag != "Response" {
		return nil, false, errors.New("sso: XML root is not SAML Response")
	}
	if findChildLocal(root, "Signature") == nil {
		return root, false, nil
	}
	validated, err := valCtx.Validate(root)
	if err != nil {
		return nil, false, fmt.Errorf("sso: invalid Response signature: %w", err)
	}
	return validated, true, nil
}

func checkResponseMeta(resp *etree.Element, expectedIssuer, acsURL, reqID string) error {
	statusEl := findChildLocal(resp, "Status")
	codeEl := findChildLocal(statusEl, "StatusCode")
	if codeEl == nil || codeEl.SelectAttrValue("Value", "") != samlOK {
		return errors.New("sso: SAML Response status is not Success")
	}
	if dest := strings.TrimSpace(resp.SelectAttrValue("Destination", "")); dest != "" && dest != acsURL {
		return errors.New("sso: SAML Destination mismatch")
	}
	if inResp := strings.TrimSpace(resp.SelectAttrValue("InResponseTo", "")); inResp != "" && inResp != reqID {
		return errors.New("sso: SAML Response InResponseTo mismatch")
	}
	if expectedIssuer != "" {
		if iss := findChildLocal(resp, "Issuer"); iss != nil && strings.TrimSpace(iss.Text()) != expectedIssuer {
			return errors.New("sso: SAML Response Issuer mismatch")
		}
	}
	return nil
}

func resolveAndValidateAssertion(valCtx *dsig.ValidationContext, p directory.SSOProvider, respEl *etree.Element, respSigned bool) (*etree.Element, error) {
	if enc := findChildLocal(respEl, "EncryptedAssertion"); enc != nil {
		_, priv, err := parseSPKeyPair(p.SAMLSPCertPEM, p.SAMLSPKeyPEM)
		if err != nil {
			return nil, err
		}
		plainXML, err := decryptEncryptedAssertion(enc, priv)
		if err != nil {
			return nil, err
		}
		aDoc, err := parseSafeSAMLXML(plainXML)
		if err != nil {
			return nil, err
		}
		return validateAssertionElement(valCtx, aDoc.Root(), respSigned, true)
	}
	assertions := childrenByLocalName(respEl, "Assertion")
	if len(assertions) != 1 {
		return nil, errors.New("sso: SAML Response must contain exactly one Assertion")
	}
	// When EncryptedAssertion is not used, ensure unsigned extra Assertions cannot sit alongside.
	return validateAssertionElement(valCtx, assertions[0], respSigned, p.SAMLWantAssertionsSigned)
}

func validateAssertionElement(valCtx *dsig.ValidationContext, el *etree.Element, respSigned, requireSigned bool) (*etree.Element, error) {
	if el == nil || el.Tag != "Assertion" {
		return nil, errors.New("sso: SAML Assertion element missing")
	}
	if findChildLocal(el, "Signature") != nil {
		validated, err := valCtx.Validate(el)
		if err != nil {
			return nil, fmt.Errorf("sso: invalid Assertion signature: %w", err)
		}
		return validated, nil
	}
	if requireSigned || !respSigned {
		return nil, errors.New("sso: unsigned SAML Assertion rejected")
	}
	return el, nil
}

func childrenByLocalName(parent *etree.Element, name string) []*etree.Element {
	var out []*etree.Element
	for _, c := range parent.ChildElements() {
		if c.Tag == name {
			out = append(out, c)
		}
	}
	return out
}

func (m *Manager) extractValidatedAssertion(p directory.SSOProvider, urls SPURLSet, assertion *etree.Element, st directory.SSOAuthState) (LoginResult, error) {
	assertionID := strings.TrimSpace(assertion.SelectAttrValue("ID", ""))
	if assertionID == "" {
		return LoginResult{}, errors.New("sso: SAML Assertion missing ID")
	}
	if p.SAMLIdPEntityID != "" {
		iss := findChildLocal(assertion, "Issuer")
		if iss == nil || strings.TrimSpace(iss.Text()) != p.SAMLIdPEntityID {
			return LoginResult{}, errors.New("sso: SAML Assertion Issuer mismatch")
		}
	}
	now := time.Now().UTC()
	expUnix, err := checkAssertionConditions(assertion, urls.EntityID, now)
	if err != nil {
		return LoginResult{}, err
	}
	nameID, nameFmt, err := checkSubjectConfirmation(assertion, urls.ACSURL, st.RequestID, now)
	if err != nil {
		return LoginResult{}, err
	}
	if err := m.recordReplay(p.ID, assertionID, expUnix); err != nil {
		return LoginResult{}, err
	}
	email := extractSAMLAssertionEmail(assertion, nameID, p.SAMLEmailAttribute)
	if email == "" {
		return LoginResult{}, errors.New("sso: email attribute/NameID not found in SAML Assertion")
	}
	return LoginResult{
		Email:            email,
		NextPath:         st.NextPath,
		SAMLNameID:       nameID,
		SAMLNameIDFormat: nameFmt,
		SAMLSessionIndex: extractSessionIndex(assertion),
	}, nil
}

func checkAssertionConditions(assertion *etree.Element, entityID string, now time.Time) (int64, error) {
	cond := findChildLocal(assertion, "Conditions")
	if cond == nil {
		return 0, errors.New("sso: SAML Assertion missing Conditions")
	}
	if err := checkSAMLTimeWindow(cond.SelectAttrValue("NotBefore", ""), cond.SelectAttrValue("NotOnOrAfter", ""), now); err != nil {
		return 0, err
	}
	expTime, err := parseSAMLTime(cond.SelectAttrValue("NotOnOrAfter", ""))
	if err != nil {
		return 0, errors.New("sso: SAML Conditions missing NotOnOrAfter")
	}
	if !audienceMatches(cond, entityID) {
		return 0, errors.New("sso: SAML AudienceRestriction mismatch")
	}
	return expTime.Add(samlClockSkew).Unix(), nil
}

func checkSAMLTimeWindow(notBeforeRaw, notOnOrAfterRaw string, now time.Time) error {
	if notBeforeRaw != "" {
		nb, err := parseSAMLTime(notBeforeRaw)
		if err != nil || now.Add(samlClockSkew).Before(nb) {
			return errors.New("sso: SAML NotBefore check failed")
		}
	}
	if notOnOrAfterRaw != "" {
		noa, err := parseSAMLTime(notOnOrAfterRaw)
		if err != nil || !now.Add(-samlClockSkew).Before(noa) {
			return errors.New("sso: SAML NotOnOrAfter expired")
		}
	}
	return nil
}

func parseSAMLTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid saml timestamp")
}

func audienceMatches(cond *etree.Element, entityID string) bool {
	for _, ar := range childrenByLocalName(cond, "AudienceRestriction") {
		for _, aud := range childrenByLocalName(ar, "Audience") {
			if strings.TrimSpace(aud.Text()) == entityID {
				return true
			}
		}
	}
	return false
}

func checkSubjectConfirmation(assertion *etree.Element, acsURL, reqID string, now time.Time) (nameID, format string, err error) {
	subj := findChildLocal(assertion, "Subject")
	if subj == nil {
		return "", "", errors.New("sso: SAML Assertion missing Subject")
	}
	nidEl := findChildLocal(subj, "NameID")
	if nidEl != nil {
		nameID = strings.TrimSpace(nidEl.Text())
		format = strings.TrimSpace(nidEl.SelectAttrValue("Format", ""))
	}
	sc := findChildLocal(subj, "SubjectConfirmation")
	scd := findChildLocal(sc, "SubjectConfirmationData")
	if scd == nil {
		return "", "", errors.New("sso: SAML Assertion missing SubjectConfirmationData")
	}
	if err := checkSAMLTimeWindow("", scd.SelectAttrValue("NotOnOrAfter", ""), now); err != nil {
		return "", "", err
	}
	if rec := strings.TrimSpace(scd.SelectAttrValue("Recipient", "")); rec != acsURL {
		return "", "", errors.New("sso: SAML SubjectConfirmationData Recipient mismatch")
	}
	if inResp := strings.TrimSpace(scd.SelectAttrValue("InResponseTo", "")); inResp != reqID {
		return "", "", errors.New("sso: SAML SubjectConfirmationData InResponseTo mismatch")
	}
	return nameID, format, nil
}

func (m *Manager) recordReplay(providerID int64, assertionID string, expUnix int64) error {
	key := directory.HashSSOKey(fmt.Sprintf("%d:%s", providerID, assertionID))
	first, err := m.store.RecordSAMLAssertionReplay(key, expUnix)
	if err != nil {
		return err
	}
	if !first {
		return errors.New("sso: SAML Assertion replay rejected")
	}
	return nil
}

func extractSAMLAssertionEmail(assertion *etree.Element, nameID, attrName string) string {
	candidates := []string{
		strings.TrimSpace(attrName),
		"email",
		"mail",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
	}
	stmt := findChildLocal(assertion, "AttributeStatement")
	for _, want := range candidates {
		if want == "" {
			continue
		}
		if val := findSAMLAttributeValue(stmt, want); val != "" {
			return val
		}
	}
	lower := strings.ToLower(strings.TrimSpace(nameID))
	if strings.Contains(lower, "@") {
		return lower
	}
	return ""
}

func findSAMLAttributeValue(stmt *etree.Element, want string) string {
	if stmt == nil {
		return ""
	}
	for _, attr := range childrenByLocalName(stmt, "Attribute") {
		n := strings.TrimSpace(attr.SelectAttrValue("Name", ""))
		fn := strings.TrimSpace(attr.SelectAttrValue("FriendlyName", ""))
		if !strings.EqualFold(n, want) && !strings.EqualFold(fn, want) {
			continue
		}
		valEl := findChildLocal(attr, "AttributeValue")
		if valEl == nil {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(valEl.Text()))
		if strings.Contains(val, "@") {
			return val
		}
	}
	return ""
}

func extractSessionIndex(assertion *etree.Element) string {
	authStmt := findChildLocal(assertion, "AuthnStatement")
	if authStmt == nil {
		return ""
	}
	return strings.TrimSpace(authStmt.SelectAttrValue("SessionIndex", ""))
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
