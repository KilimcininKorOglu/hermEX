package worm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

var (
	oidSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSAWithSHA256      = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSignedData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrContentType      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidAttrSigningCertV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidDefaultSelfTSAPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1, 1}
)

// TimestampResult holds a verified RFC 3161 response and its key metadata.
type TimestampResult struct {
	TSRDER    []byte
	Serial    string
	GenTime   time.Time
	PolicyOID string
	Mode      string
	URL       string
}

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional"`
}

type pkiStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type timeStampResp struct {
	Status         pkiStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        time.Time `asn1:"generalized"`
	Ordering       bool      `asn1:"optional,default:false"`
	Nonce          *big.Int  `asn1:"optional"`
}

type contentInfoASN1 struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type cmsAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type cmsSignerInfo struct {
	Version            int
	SID                cmsIssuerAndSerial
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        []cmsAttribute `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type essCertIDv2 struct {
	CertHash []byte
}

type signingCertificateV2 struct {
	Certs []essCertIDv2
}

// ParseOID converts a dotted decimal OID string to an asn1.ObjectIdentifier.
func ParseOID(raw string) (asn1.ObjectIdentifier, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("worm: invalid policy OID %q", raw)
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i := range parts {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("worm: invalid policy OID arc %q", parts[i])
		}
		oid[i] = n
	}
	return oid, nil
}

// BuildTimeStampReq builds a DER-encoded RFC 3161 SHA-256 TimeStampReq with a 64-bit random nonce.
func BuildTimeStampReq(sha256Digest []byte, policyOID string) ([]byte, *big.Int, error) {
	if len(sha256Digest) != sha256.Size {
		return nil, nil, fmt.Errorf("worm: expected %d-byte SHA-256 digest, got %d", sha256.Size, len(sha256Digest))
	}
	oid, err := ParseOID(policyOID)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, nil, err
	}
	req := timeStampReq{
		Version: 1,
		MessageImprint: messageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
			HashedMessage: sha256Digest,
		},
		ReqPolicy: oid,
		Nonce:     nonce,
		CertReq:   true,
	}
	der, err := asn1.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	return der, nonce, nil
}

// RequestExternalTSA sends an RFC 3161 HTTP query using an SSRF-guarded client and verifies the reply.
func RequestExternalTSA(ctx context.Context, target directory.WORMTarget, sha256Digest []byte) (TimestampResult, error) {
	if err := ssrfguard.ValidateURL(target.TSAURL, target.AllowInternal); err != nil {
		return TimestampResult{}, fmt.Errorf("worm: invalid tsa url: %w", err)
	}
	tsqDER, nonce, err := BuildTimeStampReq(sha256Digest, target.TSAPolicyOID)
	if err != nil {
		return TimestampResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.TSAURL, bytes.NewReader(tsqDER))
	if err != nil {
		return TimestampResult{}, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply, application/timestamp-response")
	if auth := strings.TrimSpace(target.TSAAuthHeader); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	client := newGuardedHTTPClient(target.AllowInternal, 20*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return TimestampResult{}, fmt.Errorf("worm: tsa request failed: %w", err)
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TimestampResult{}, fmt.Errorf("worm: tsa HTTP status %d", resp.StatusCode)
	}
	tsrDER, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return TimestampResult{}, err
	}
	verified, err := VerifyTimeStampResp(tsrDER, sha256Digest, nonce, target.TSACAPEM)
	if err != nil {
		return TimestampResult{}, err
	}
	verified.Mode = directory.WORMTSAModeExternal
	verified.URL = target.TSAURL
	return verified, nil
}

// GenerateSelfSignedTSA mints an ECDSA P-256 certificate and private key with ExtKeyUsageTimeStamping.
func GenerateSelfSignedTSA(commonName string) (certPEM, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = "hermEX Self-Signed TSA"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, nil
}

// SignSelfSignedTimeStamp emits an RFC 3161 + RFC 5816 DER TimeStampResp signed by certPEM/keyPEM.
func SignSelfSignedTimeStamp(sha256Digest []byte, policyOID string, nonce *big.Int, certPEM, keyPEM string, now time.Time) (TimestampResult, error) {
	if len(sha256Digest) != sha256.Size {
		return TimestampResult{}, errors.New("worm: sha256 digest must be 32 bytes")
	}
	cert, priv, err := parseSelfTSAPair(certPEM, keyPEM)
	if err != nil {
		return TimestampResult{}, err
	}
	polOID, err := resolveSelfTSAPolicy(policyOID)
	if err != nil {
		return TimestampResult{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return TimestampResult{}, err
	}
	genTime := now.UTC().Truncate(time.Second)
	tstDER, err := asn1.Marshal(tstInfo{
		Version:        1,
		Policy:         polOID,
		MessageImprint: messageImprint{HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256}, HashedMessage: sha256Digest},
		SerialNumber:   serial,
		GenTime:        genTime,
		Nonce:          nonce,
	})
	if err != nil {
		return TimestampResult{}, err
	}
	tokenDER, err := buildCMSTimeStampToken(tstDER, cert, priv, genTime)
	if err != nil {
		return TimestampResult{}, err
	}
	tsrDER, err := asn1.Marshal(timeStampResp{
		Status:         pkiStatusInfo{Status: 0},
		TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
	})
	if err != nil {
		return TimestampResult{}, err
	}
	return TimestampResult{
		TSRDER:    tsrDER,
		Serial:    serial.Text(16),
		GenTime:   genTime,
		PolicyOID: polOID.String(),
		Mode:      directory.WORMTSAModeSelfSigned,
	}, nil
}

func resolveSelfTSAPolicy(raw string) (asn1.ObjectIdentifier, error) {
	if strings.TrimSpace(raw) == "" {
		return oidDefaultSelfTSAPolicy, nil
	}
	return ParseOID(raw)
}

func parseSelfTSAPair(certPEM, keyPEM string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, trailingCert := pem.Decode([]byte(certPEM))
	if cb == nil || len(bytes.TrimSpace(trailingCert)) > 0 {
		return nil, nil, errors.New("worm: invalid self-signed TSA cert PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, trailingKey := pem.Decode([]byte(keyPEM))
	if kb == nil || len(bytes.TrimSpace(trailingKey)) > 0 {
		return nil, nil, errors.New("worm: invalid self-signed TSA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func buildCMSTimeStampToken(tstDER []byte, cert *x509.Certificate, priv *ecdsa.PrivateKey, genTime time.Time) ([]byte, error) {
	certHash := sha256.Sum256(cert.Raw)
	scV2 := signingCertificateV2{Certs: []essCertIDv2{{CertHash: certHash[:]}}}
	msgDigest := sha256.Sum256(tstDER)
	signedAttrs, err := buildSortedCMSAttrs([]attrSpec{
		{oidAttrContentType, oidTSTInfo},
		{oidAttrSigningTime, genTime},
		{oidAttrMessageDigest, msgDigest[:]},
		{oidAttrSigningCertV2, scV2},
	})
	if err != nil {
		return nil, err
	}
	sig, err := signCMSSetOfAttrs(signedAttrs, priv)
	if err != nil {
		return nil, err
	}
	tstOctet, err := asn1.Marshal(tstDER)
	if err != nil {
		return nil, err
	}
	sd := cmsSignedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256}},
		EncapContentInfo: encapContentInfo{
			EContentType: oidTSTInfo,
			EContent:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tstOctet},
		},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert.Raw},
		SignerInfos: []cmsSignerInfo{{
			Version:            1,
			SID:                cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, SerialNumber: cert.SerialNumber},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
			SignedAttrs:        signedAttrs,
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256},
			Signature:          sig,
		}},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfoASN1{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	})
}

type attrSpec struct {
	oid asn1.ObjectIdentifier
	val any
}

func buildSortedCMSAttrs(specs []attrSpec) ([]cmsAttribute, error) {
	type encodedAttr struct {
		raw  []byte
		attr cmsAttribute
	}
	items := make([]encodedAttr, len(specs))
	for i := range specs {
		vDER, err := asn1.Marshal(specs[i].val)
		if err != nil {
			return nil, err
		}
		a := cmsAttribute{
			Type:  specs[i].oid,
			Value: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: vDER},
		}
		r, err := asn1.Marshal(a)
		if err != nil {
			return nil, err
		}
		items[i] = encodedAttr{raw: r, attr: a}
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].raw, items[j].raw) < 0
	})
	out := make([]cmsAttribute, len(items))
	for i := range items {
		out[i] = items[i].attr
	}
	return out, nil
}

func signCMSSetOfAttrs(attrs []cmsAttribute, priv *ecdsa.PrivateKey) ([]byte, error) {
	encoded, err := asn1.Marshal(struct {
		Attrs []cmsAttribute `asn1:"set"`
	}{Attrs: attrs})
	if err != nil {
		return nil, err
	}
	// Strip outer SEQUENCE tag so digest is computed over the SET OF Attribute per RFC 5652 section 5.4.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(encoded, &seq); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(seq.Bytes)
	return ecdsa.SignASN1(rand.Reader, priv, digest[:])
}

// VerifyTimeStampResp validates RFC 3161 status, CMS signature, TSTInfo imprint, and optional nonce.
func VerifyTimeStampResp(tsrDER, expectedSHA256 []byte, expectedNonce *big.Int, caPEM string) (TimestampResult, error) {
	var resp timeStampResp
	if rest, err := asn1.Unmarshal(tsrDER, &resp); err != nil || len(rest) > 0 {
		return TimestampResult{}, errors.New("worm: malformed RFC 3161 TimeStampResp")
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return TimestampResult{}, fmt.Errorf("worm: RFC 3161 TSA rejected request (status=%d)", resp.Status.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return TimestampResult{}, errors.New("worm: RFC 3161 response missing TimeStampToken")
	}
	tst, err := parseAndVerifyCMSToken(resp.TimeStampToken.FullBytes, caPEM)
	if err != nil {
		return TimestampResult{}, err
	}
	if err := checkTSTInfo(tst, expectedSHA256, expectedNonce); err != nil {
		return TimestampResult{}, err
	}
	return TimestampResult{
		TSRDER:    tsrDER,
		Serial:    tst.SerialNumber.Text(16),
		GenTime:   tst.GenTime.UTC(),
		PolicyOID: tst.Policy.String(),
	}, nil
}

func parseAndVerifyCMSToken(tokenDER []byte, caPEM string) (tstInfo, error) {
	var ci contentInfoASN1
	if _, err := asn1.Unmarshal(tokenDER, &ci); err != nil || !ci.ContentType.Equal(oidSignedData) {
		return tstInfo{}, errors.New("worm: TimeStampToken is not CMS SignedData")
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return tstInfo{}, errors.New("worm: malformed CMS SignedData in TimeStampToken")
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		return tstInfo{}, errors.New("worm: TimeStampToken eContentType is not id-ct-TSTInfo")
	}
	var tstOctet []byte
	if _, err := asn1.Unmarshal(sd.EncapContentInfo.EContent.Bytes, &tstOctet); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo octet string")
	}
	tst, err := parseTSTInfo(tstOctet)
	if err != nil {
		return tstInfo{}, err
	}
	if err := verifyPKCS7Signature(tokenDER, caPEM, tst.GenTime); err != nil {
		return tstInfo{}, err
	}
	return tst, nil
}

func parseTSTInfo(tstDER []byte) (tstInfo, error) {
	var rawFields []asn1.RawValue
	rest, err := asn1.Unmarshal(tstDER, &rawFields)
	if err != nil || len(rest) > 0 || len(rawFields) < 5 {
		return tstInfo{}, errors.New("worm: malformed TSTInfo sequence")
	}
	tst, err := parseRequiredTSTFields(rawFields[:5])
	if err != nil {
		return tstInfo{}, err
	}
	if err := parseOptionalTSTFields(&tst, rawFields[5:]); err != nil {
		return tstInfo{}, err
	}
	return tst, nil
}

func parseRequiredTSTFields(fields []asn1.RawValue) (tstInfo, error) {
	var tst tstInfo
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &tst.Version); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo version")
	}
	if _, err := asn1.Unmarshal(fields[1].FullBytes, &tst.Policy); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo policy")
	}
	if _, err := asn1.Unmarshal(fields[2].FullBytes, &tst.MessageImprint); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo messageImprint")
	}
	if _, err := asn1.Unmarshal(fields[3].FullBytes, &tst.SerialNumber); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo serialNumber")
	}
	if _, err := asn1.UnmarshalWithParams(fields[4].FullBytes, &tst.GenTime, "generalized"); err != nil {
		return tstInfo{}, errors.New("worm: malformed TSTInfo genTime")
	}
	return tst, nil
}

func parseOptionalTSTFields(tst *tstInfo, fields []asn1.RawValue) error {
	for i := range fields {
		f := fields[i]
		if f.Class == asn1.ClassUniversal && f.Tag == asn1.TagInteger {
			if _, err := asn1.Unmarshal(f.FullBytes, &tst.Nonce); err != nil {
				return errors.New("worm: malformed TSTInfo nonce")
			}
		} else if f.Class == asn1.ClassUniversal && f.Tag == asn1.TagBoolean {
			if _, err := asn1.Unmarshal(f.FullBytes, &tst.Ordering); err != nil {
				return errors.New("worm: malformed TSTInfo ordering")
			}
		}
	}
	return nil
}

func verifyPKCS7Signature(tokenDER []byte, caPEM string, genTime time.Time) error {
	p7, err := pkcs7.Parse(tokenDER)
	if err != nil {
		return fmt.Errorf("worm: parse CMS signature: %w", err)
	}
	var pool *x509.CertPool
	if strings.TrimSpace(caPEM) != "" {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return errors.New("worm: invalid TSA CA PEM")
		}
	}
	if pool != nil {
		if err := p7.VerifyWithChainAtTime(pool, genTime); err != nil {
			return fmt.Errorf("worm: TSA signature chain verify failed: %w", err)
		}
	} else if err := p7.Verify(); err != nil {
		return fmt.Errorf("worm: TSA signature verify failed: %w", err)
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return errors.New("worm: TSA token missing single signer certificate")
	}
	if !slices.Contains(signer.ExtKeyUsage, x509.ExtKeyUsageTimeStamping) {
		return errors.New("worm: TSA certificate lacks ExtKeyUsageTimeStamping")
	}
	return nil
}

func checkTSTInfo(tst tstInfo, expectedSHA256 []byte, expectedNonce *big.Int) error {
	if tst.Version != 1 {
		return fmt.Errorf("worm: unsupported TSTInfo version %d", tst.Version)
	}
	if !tst.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		return errors.New("worm: TSA returned non-SHA256 message imprint")
	}
	if !bytes.Equal(tst.MessageImprint.HashedMessage, expectedSHA256) {
		return errors.New("worm: TSA message imprint mismatch")
	}
	if expectedNonce != nil && (tst.Nonce == nil || tst.Nonce.Cmp(expectedNonce) != 0) {
		return errors.New("worm: TSA nonce mismatch")
	}
	if tst.SerialNumber == nil {
		return errors.New("worm: TSA response missing serial number")
	}
	return nil
}
