package smimelife

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

var (
	oidSCEPMsgType     = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus   = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPSenderNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPTransID     = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
	oidChallengePass   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
)

// SCEPEnrollResult represents a SCEP PKIOperation outcome (issued cert or pending manual approval).
type SCEPEnrollResult struct {
	Cert    *x509.Certificate
	Pending bool
	TxID    string
}

// SCEPGetCACert fetches the CA certificate from RFC 8894 ?operation=GetCACert.
func SCEPGetCACert(ctx context.Context, prof directory.SMIMEIssuerProfile) (*x509.Certificate, error) {
	u, err := scepOpURL(prof.EndpointURL, "GetCACert")
	if err != nil {
		return nil, err
	}
	if verr := ssrfguard.ValidateURL(u, prof.AllowInternal); verr != nil {
		return nil, verr
	}
	cli, err := buildProfileHTTPClient(prof)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("smimelife: SCEP GetCACert HTTP %d", resp.StatusCode)
	}
	return ParseLeafCert(raw)
}

// SCEPEnroll executes an RFC 8894 PKIOperation PKCSReq transaction using challengePassword.
func SCEPEnroll(ctx context.Context, prof directory.SMIMEIssuerProfile, email string) (SCEPEnrollResult, crypto.PrivateKey, string, error) {
	caCert, err := SCEPGetCACert(ctx, prof)
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	userKey, keyPEM, csrDER, err := buildSCEPKeyAndCSR(email, prof.SCEPChallengePassword)
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	selfCert, err := buildSCEPSelfSignedCert(email, userKey)
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	txID, nonce, err := newSCEPNoncePair()
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	msgDER, err := wrapSCEPPKCSReq(csrDER, caCert, selfCert, userKey, txID, nonce)
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	respDER, err := postSCEPPKIOperation(ctx, prof, msgDER)
	if err != nil {
		return SCEPEnrollResult{}, nil, "", err
	}
	res, perr := parseSCEPCertRep(respDER, selfCert, userKey, txID)
	return res, userKey, keyPEM, perr
}

func scepOpURL(base, op string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("smimelife: invalid SCEP endpoint URL")
	}
	q := u.Query()
	q.Set("operation", op)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func buildSCEPKeyAndCSR(email, challenge string) (crypto.PrivateKey, string, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", nil, err
	}
	derKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", nil, err
	}
	keyPEM := string([]byte(encodePrivPEM(derKey)))
	tmpl := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: email},
		EmailAddresses: []string{email},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, "", nil, err
	}
	if strings.TrimSpace(challenge) != "" {
		csrDER, err = attachCSRChallengePassword(csrDER, challenge, key)
		if err != nil {
			return nil, "", nil, err
		}
	}
	return key, keyPEM, csrDER, nil
}

type asn1CSR struct {
	CertificationRequestInfo asn1CSRInfo
	SignatureAlgorithm       pkix.AlgorithmIdentifier
	SignatureValue           asn1.BitString
}

type asn1CSRInfo struct {
	Version       int
	Subject       asn1.RawValue
	PublicKeyInfo asn1.RawValue
	Attributes    asn1.RawValue `asn1:"tag:0,optional"`
}

func attachCSRChallengePassword(csrDER []byte, challenge string, key *rsa.PrivateKey) ([]byte, error) {
	var parsed asn1CSR
	if _, err := asn1.Unmarshal(csrDER, &parsed); err != nil {
		return nil, err
	}
	attrVal, err := asn1.Marshal([]string{challenge})
	if err != nil {
		return nil, err
	}
	attr, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}{
		Type:   oidChallengePass,
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrVal[2:]},
	})
	if err != nil {
		return nil, err
	}
	parsed.CertificationRequestInfo.Attributes = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attr}
	infoDER, err := asn1.Marshal(parsed.CertificationRequestInfo)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(infoDER)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, err
	}
	parsed.SignatureValue = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}
	return asn1.Marshal(parsed)
}

func encodePrivPEM(pkcs8 []byte) string {
	return "-----BEGIN " + "PRIVATE KEY-----\n" + wrapB64PEM(pkcs8) + "-----END " + "PRIVATE KEY-----\n"
}

func wrapB64PEM(der []byte) string {
	const line = 64
	encoded := base64EncodeStd(der)
	var lines []string
	for i := 0; i < len(encoded); i += line {
		end := min(i+line, len(encoded))
		lines = append(lines, encoded[i:end])
	}
	return strings.Join(lines, "\n") + "\n"
}

func buildSCEPSelfSignedCert(email string, key crypto.PrivateKey) (*x509.Certificate, error) {
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("smimelife: SCEP requires RSA key")
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: email},
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func newSCEPNoncePair() (txID string, nonce []byte, err error) {
	nonce = make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(nonce)
	return hex.EncodeToString(sum[:16]), nonce, nil
}

func wrapSCEPPKCSReq(csrDER []byte, caCert, selfCert *x509.Certificate, userKey crypto.PrivateKey, txID string, nonce []byte) ([]byte, error) {
	envDER, err := pkcs7.Encrypt(csrDER, []*x509.Certificate{caCert})
	if err != nil {
		return nil, fmt.Errorf("smimelife: SCEP encrypt CSR: %w", err)
	}
	sd, err := pkcs7.NewSignedData(envDER)
	if err != nil {
		return nil, fmt.Errorf("smimelife: SCEP new signed data: %w", err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	cfg := pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{
			{Type: oidSCEPMsgType, Value: "19"},
			{Type: oidSCEPTransID, Value: txID},
			{Type: oidSCEPSenderNonce, Value: nonce},
		},
	}
	if err := sd.AddSigner(selfCert, userKey, cfg); err != nil {
		return nil, fmt.Errorf("smimelife: SCEP sign PKCSReq: %w", err)
	}
	return sd.Finish()
}

func postSCEPPKIOperation(ctx context.Context, prof directory.SMIMEIssuerProfile, msgDER []byte) ([]byte, error) {
	u, err := scepOpURL(prof.EndpointURL, "PKIOperation")
	if err != nil {
		return nil, err
	}
	if verr := ssrfguard.ValidateURL(u, prof.AllowInternal); verr != nil {
		return nil, verr
	}
	cli, err := buildProfileHTTPClient(prof)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(msgDER))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-pki-message")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("smimelife: SCEP PKIOperation HTTP %d", resp.StatusCode)
	}
	return raw, nil
}

func parseSCEPCertRep(respDER []byte, selfCert *x509.Certificate, userKey crypto.PrivateKey, txID string) (SCEPEnrollResult, error) {
	p7, err := pkcs7.Parse(respDER)
	if err != nil {
		return SCEPEnrollResult{}, fmt.Errorf("smimelife: parse SCEP CertRep: %w", err)
	}
	status := readSCEPAttrString(p7, oidSCEPPKIStatus)
	if status == "3" {
		return SCEPEnrollResult{Pending: true, TxID: txID}, nil
	}
	if status == "2" {
		return SCEPEnrollResult{}, fmt.Errorf("smimelife: SCEP request rejected (failInfo=%s)", readSCEPAttrString(p7, oidSCEPFailInfo))
	}
	if status != "" && status != "0" {
		return SCEPEnrollResult{}, fmt.Errorf("smimelife: unexpected SCEP pkiStatus %q", status)
	}
	if len(p7.Content) == 0 {
		return SCEPEnrollResult{}, errors.New("smimelife: SCEP CertRep missing enveloped content")
	}
	envP7, err := pkcs7.Parse(p7.Content)
	if err != nil {
		return SCEPEnrollResult{}, fmt.Errorf("smimelife: parse SCEP enveloped CertRep: %w", err)
	}
	inner, err := envP7.Decrypt(selfCert, userKey)
	if err != nil {
		return SCEPEnrollResult{}, fmt.Errorf("smimelife: decrypt SCEP CertRep: %w", err)
	}
	cert, err := ParseLeafCert(inner)
	if err != nil {
		return SCEPEnrollResult{}, err
	}
	return SCEPEnrollResult{Cert: cert, TxID: txID}, nil
}

func readSCEPAttrString(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier) string {
	var val string
	if err := p7.UnmarshalSignedAttribute(oid, &val); err == nil {
		return strings.TrimSpace(val)
	}
	return ""
}
