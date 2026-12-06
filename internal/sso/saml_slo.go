package sso

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"

	"hermex/internal/directory"
)

// SLOResult summarizes the outcome of processing an incoming SAML Single Logout message.
type SLOResult struct {
	IsLogoutRequest bool
	RedirectURL     string
	RevokedCount    int64
}

// StartSAMLSLO builds a signed HTTP-Redirect LogoutRequest URL for SP-initiated SLO.
func (m *Manager) StartSAMLSLO(p directory.SSOProvider, target string, urls SPURLSet, sess directory.SSOSession) (string, error) {
	if p.SAMLSLOURL == "" || sess.SAMLNameID == "" {
		return "", nil
	}
	reqID, relayState, err := newSAMLIdentifiers()
	if err != nil {
		return "", err
	}
	xmlBytes, err := buildLogoutRequestXML(reqID, p, urls, sess)
	if err != nil {
		return "", err
	}
	st := directory.SSOAuthState{
		StateHash:  directory.HashSSOKey(relayState),
		ProviderID: p.ID,
		Target:     target,
		RequestID:  reqID,
		ExpiresAt:  time.Now().Add(authStateTTL).Unix(),
	}
	if err := m.store.CreateSSOAuthState(st); err != nil {
		return "", err
	}
	return buildHTTPRedirectURL(p.SAMLSLOURL, "SAMLRequest", xmlBytes, relayState, p)
}

func buildLogoutRequestXML(reqID string, p directory.SSOProvider, urls SPURLSet, sess directory.SSOSession) ([]byte, error) {
	doc := etree.NewDocument()
	lr := doc.CreateElement("samlp:LogoutRequest")
	lr.CreateAttr("xmlns:samlp", nsSAMLP)
	lr.CreateAttr("xmlns:saml", nsSAML)
	lr.CreateAttr("ID", reqID)
	lr.CreateAttr("Version", "2.0")
	lr.CreateAttr("IssueInstant", time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	lr.CreateAttr("Destination", p.SAMLSLOURL)
	lr.CreateElement("saml:Issuer").SetText(urls.EntityID)

	nid := lr.CreateElement("saml:NameID")
	fmtVal := sess.SAMLNameIDFormat
	if fmtVal == "" {
		fmtVal = p.SAMLNameIDFormat
	}
	if fmtVal != "" {
		nid.CreateAttr("Format", fmtVal)
	}
	nid.SetText(sess.SAMLNameID)

	if sess.SAMLSessionIndex != "" {
		lr.CreateElement("samlp:SessionIndex").SetText(sess.SAMLSessionIndex)
	}
	return doc.WriteToBytes()
}

// ProcessSAMLSLO validates and executes an IdP-initiated LogoutRequest or SP-initiated LogoutResponse.
func (m *Manager) ProcessSAMLSLO(p directory.SSOProvider, target string, urls SPURLSet, q url.Values, postForm url.Values) (SLOResult, error) {
	if p.SAMLIdPCertsPEM == "" {
		return SLOResult{}, errors.New("sso: IdP certificate required for SAML SLO")
	}
	if q.Get("SAMLRequest") != "" || q.Get("SAMLResponse") != "" {
		return m.processRedirectSLO(p, target, urls, q)
	}
	if postForm.Get("SAMLRequest") != "" || postForm.Get("SAMLResponse") != "" {
		return m.processPostSLO(p, target, urls, postForm)
	}
	return SLOResult{}, errors.New("sso: missing SAMLRequest or SAMLResponse")
}

func (m *Manager) processRedirectSLO(p directory.SSOProvider, target string, urls SPURLSet, q url.Values) (SLOResult, error) {
	certs, err := parseIdPCerts(p.SAMLIdPCertsPEM)
	if err != nil {
		return SLOResult{}, err
	}
	sigValid := verifyRedirectSignature(certs, q)

	isReq := q.Get("SAMLRequest") != ""
	rawB64 := q.Get("SAMLRequest")
	if !isReq {
		rawB64 = q.Get("SAMLResponse")
	}
	rawXML, err := inflateBase64(rawB64)
	if err != nil {
		return SLOResult{}, err
	}
	doc, err := parseSafeSAMLXML(rawXML)
	if err != nil {
		return SLOResult{}, err
	}
	el, err := verifyRedirectOrEmbeddedSig(p.SAMLIdPCertsPEM, doc.Root(), sigValid)
	if err != nil {
		return SLOResult{}, err
	}
	return m.dispatchVerifiedSLOElement(p, target, urls, el, q.Get("RelayState"))
}

func (m *Manager) processPostSLO(p directory.SSOProvider, target string, urls SPURLSet, form url.Values) (SLOResult, error) {
	isReq := form.Get("SAMLRequest") != ""
	rawB64 := form.Get("SAMLRequest")
	if !isReq {
		rawB64 = form.Get("SAMLResponse")
	}
	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rawB64))
	if err != nil {
		return SLOResult{}, errors.New("sso: invalid base64 SAML POST SLO")
	}
	doc, err := parseSafeSAMLXML(rawXML)
	if err != nil {
		return SLOResult{}, err
	}
	el, err := verifyRedirectOrEmbeddedSig(p.SAMLIdPCertsPEM, doc.Root(), false)
	if err != nil {
		return SLOResult{}, err
	}
	return m.dispatchVerifiedSLOElement(p, target, urls, el, form.Get("RelayState"))
}

func verifyRedirectOrEmbeddedSig(certsPEM string, root *etree.Element, redirectSigValid bool) (*etree.Element, error) {
	if findChildLocal(root, "Signature") != nil {
		valCtx, err := newSAMLValidationContext(certsPEM)
		if err != nil {
			return nil, err
		}
		validated, err := valCtx.Validate(root)
		if err != nil {
			return nil, err
		}
		return validated, nil
	}
	if !redirectSigValid {
		return nil, errors.New("sso: SAML SLO message signature required")
	}
	return root, nil
}

func (m *Manager) dispatchVerifiedSLOElement(p directory.SSOProvider, target string, urls SPURLSet, el *etree.Element, relayState string) (SLOResult, error) {
	switch el.Tag {
	case "LogoutRequest":
		return m.handleIncomingLogoutRequest(p, urls, el, relayState)
	case "LogoutResponse":
		return m.handleIncomingLogoutResponse(p, target, urls, el, relayState)
	default:
		return SLOResult{}, errors.New("sso: unexpected SAML SLO root element")
	}
}

func (m *Manager) handleIncomingLogoutRequest(p directory.SSOProvider, urls SPURLSet, el *etree.Element, relayState string) (SLOResult, error) {
	if err := checkSLOMetadata(el, p.SAMLIdPEntityID, urls.SLOURL); err != nil {
		return SLOResult{}, err
	}
	nidEl := findChildLocal(el, "NameID")
	if nidEl == nil || strings.TrimSpace(nidEl.Text()) == "" {
		return SLOResult{}, errors.New("sso: LogoutRequest missing NameID")
	}
	sessIdx := ""
	if idxEl := findChildLocal(el, "SessionIndex"); idxEl != nil {
		sessIdx = strings.TrimSpace(idxEl.Text())
	}
	count, err := m.store.TerminateSAMLSSOSessions(p.ID, strings.TrimSpace(nidEl.Text()), sessIdx)
	if err != nil {
		return SLOResult{}, err
	}
	respURL := ""
	if p.SAMLSLOURL != "" {
		inRespTo := strings.TrimSpace(el.SelectAttrValue("ID", ""))
		respXML, err := buildLogoutResponseXML(inRespTo, p, urls)
		if err != nil {
			return SLOResult{}, err
		}
		respURL, err = buildHTTPRedirectURL(p.SAMLSLOURL, "SAMLResponse", respXML, relayState, p)
		if err != nil {
			return SLOResult{}, err
		}
	}
	return SLOResult{IsLogoutRequest: true, RedirectURL: respURL, RevokedCount: count}, nil
}

func (m *Manager) handleIncomingLogoutResponse(p directory.SSOProvider, target string, urls SPURLSet, el *etree.Element, relayState string) (SLOResult, error) {
	if err := checkSLOMetadata(el, p.SAMLIdPEntityID, urls.SLOURL); err != nil {
		return SLOResult{}, err
	}
	statusEl := findChildLocal(el, "Status")
	codeEl := findChildLocal(statusEl, "StatusCode")
	if codeEl == nil || codeEl.SelectAttrValue("Value", "") != samlOK {
		return SLOResult{}, errors.New("sso: LogoutResponse status not Success")
	}
	if relayState != "" {
		st, ok, err := m.store.ConsumeSSOAuthState(directory.HashSSOKey(relayState), p.ID, target, time.Now().Unix())
		if err != nil || !ok {
			return SLOResult{}, errors.New("sso: invalid or expired SAML SLO RelayState")
		}
		inResp := strings.TrimSpace(el.SelectAttrValue("InResponseTo", ""))
		if inResp != "" && inResp != st.RequestID {
			return SLOResult{}, errors.New("sso: LogoutResponse InResponseTo mismatch")
		}
	}
	return SLOResult{}, nil
}

func checkSLOMetadata(el *etree.Element, expectedIssuer, sloURL string) error {
	if dest := strings.TrimSpace(el.SelectAttrValue("Destination", "")); dest != "" && sloURL != "" && dest != sloURL {
		return errors.New("sso: SAML SLO Destination mismatch")
	}
	if expectedIssuer != "" {
		if iss := findChildLocal(el, "Issuer"); iss == nil || strings.TrimSpace(iss.Text()) != expectedIssuer {
			return errors.New("sso: SAML SLO Issuer mismatch")
		}
	}
	return nil
}

func buildLogoutResponseXML(inResponseTo string, p directory.SSOProvider, urls SPURLSet) ([]byte, error) {
	id, _, err := newSAMLIdentifiers()
	if err != nil {
		return nil, err
	}
	doc := etree.NewDocument()
	lr := doc.CreateElement("samlp:LogoutResponse")
	lr.CreateAttr("xmlns:samlp", nsSAMLP)
	lr.CreateAttr("xmlns:saml", nsSAML)
	lr.CreateAttr("ID", id)
	lr.CreateAttr("Version", "2.0")
	lr.CreateAttr("IssueInstant", time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	lr.CreateAttr("Destination", p.SAMLSLOURL)
	if inResponseTo != "" {
		lr.CreateAttr("InResponseTo", inResponseTo)
	}
	lr.CreateElement("saml:Issuer").SetText(urls.EntityID)
	st := lr.CreateElement("samlp:Status")
	sc := st.CreateElement("samlp:StatusCode")
	sc.CreateAttr("Value", samlOK)
	return doc.WriteToBytes()
}

func inflateBase64(b64 string) ([]byte, error) {
	compressed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(compressed) > maxHTTPBodyBytes {
		return nil, errors.New("sso: invalid compressed SAML payload")
	}
	zr := flate.NewReader(bytes.NewReader(compressed))
	defer closeFlateReader(zr)
	out, err := io.ReadAll(io.LimitReader(zr, maxHTTPBodyBytes+1))
	if err != nil || len(out) > maxHTTPBodyBytes {
		return nil, errors.New("sso: decompressed SAML payload too large or invalid")
	}
	return out, nil
}

func closeFlateReader(r io.ReadCloser) {
	if closeErr := r.Close(); closeErr != nil {
		return
	}
}

func verifyRedirectSignature(certs []*x509.Certificate, q url.Values) bool {
	sigB64 := q.Get("Signature")
	sigAlg := q.Get("SigAlg")
	if sigB64 == "" || sigAlg == "" {
		return false
	}
	hashKind, ok := redirectHashAlg(sigAlg)
	if !ok {
		return false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	signedStr := buildSignedRedirectString(q)
	h := hashKind.New()
	if _, err := h.Write([]byte(signedStr)); err != nil {
		return false
	}
	digest := h.Sum(nil)
	return verifyDigestWithAnyCert(certs, hashKind, digest, sigBytes)
}

func verifyDigestWithAnyCert(certs []*x509.Certificate, hashKind crypto.Hash, digest, sig []byte) bool {
	for _, c := range certs {
		pub, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			continue
		}
		if err := rsa.VerifyPKCS1v15(pub, hashKind, digest, sig); err == nil {
			return true
		}
	}
	return false
}

func redirectHashAlg(sigAlg string) (crypto.Hash, bool) {
	switch sigAlg {
	case algRSASHA:
		return crypto.SHA256, true
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":
		return crypto.SHA384, true
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":
		return crypto.SHA512, true
	default:
		return 0, false
	}
}

func buildSignedRedirectString(q url.Values) string {
	var parts []string
	for _, k := range []string{"SAMLRequest", "SAMLResponse", "RelayState", "SigAlg"} {
		if v := q.Get(k); v != "" || k == "RelayState" && q.Has("RelayState") {
			parts = append(parts, k+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}
