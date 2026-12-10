package smime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOpaqueSignedVerifyAndDetect(t *testing.T) {
	id := newIdentity(t)
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nOpaque signed hello!\r\n")
	opaque, err := SignOpaque(inner, id.cert, id.key)
	if err != nil {
		t.Fatalf("SignOpaque: %v", err)
	}
	assertOpaqueDetectFlags(t, opaque)
	sig, err := Verify(opaque)
	if err != nil {
		t.Fatalf("Verify(opaque): %v", err)
	}
	if !bytes.Equal(sig.Content, inner) || sig.Signer == nil || !sig.Signer.Equal(id.cert) {
		t.Fatalf("unexpected opaque verify output: content=%q signer=%v", sig.Content, sig.Signer)
	}
	if out, derr := Decrypt(opaque, id.cert, id.key); !errors.Is(derr, ErrNotEncrypted) || out != nil {
		t.Fatalf("Decrypt(opaque) = (%v, %v), want ErrNotEncrypted", out, derr)
	}
}

func assertOpaqueDetectFlags(t *testing.T, opaque []byte) {
	t.Helper()
	if !IsSigned(opaque) || !IsOpaqueSigned(opaque) || IsEncrypted(opaque) || !IsSMIME(opaque) {
		t.Fatalf("detect flags wrong for opaque signed: signed=%v opaque=%v enc=%v smime=%v",
			IsSigned(opaque), IsOpaqueSigned(opaque), IsEncrypted(opaque), IsSMIME(opaque))
	}
}

func TestAuthEnvelopedGCMTamperAndAAD(t *testing.T) {
	id := newIdentity(t)
	plain := []byte("Content-Type: text/plain\r\n\r\nAuthenticated GCM body\r\n")
	cek, nonce := makeGCMKeyAndNonce(t)
	authAttr, aadDER := makeSampleAuthAttrAndAAD(t)
	ct, tag, err := sealAESGCM(cek, nonce, 16, plain, aadDER)
	if err != nil {
		t.Fatal(err)
	}
	der := buildAuthEnvelopedWithAADDER(t, cek, id.cert, nonce, ct, authAttr, tag)
	mimeMsg := []byte("Content-Type: application/pkcs7-mime; smime-type=authEnveloped-data\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64Wrap(der) + "\r\n")
	if !IsEncrypted(mimeMsg) || IsOpaqueSigned(mimeMsg) {
		t.Fatal("authEnveloped-data detection mismatch")
	}
	got, err := Decrypt(mimeMsg, id.cert, id.key)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt with AAD = (%q, %v), want %q", got, err, plain)
	}
	badDER := bytes.Replace(der, ct, append(append([]byte(nil), ct[:len(ct)-1]...), ct[len(ct)-1]^0xff), 1)
	badMsg := []byte("Content-Type: application/pkcs7-mime\r\n\r\n" + base64.StdEncoding.EncodeToString(badDER) + "\r\n")
	if out, derr := Decrypt(badMsg, id.cert, id.key); !errors.Is(derr, ErrUndecryptable) || out != nil {
		t.Fatalf("expected ErrUndecryptable on tampered GCM, got (%v, %v)", out, derr)
	}
}

func makeGCMKeyAndNonce(t *testing.T) ([]byte, []byte) {
	t.Helper()
	cek, nonce := make([]byte, 32), make([]byte, 12)
	if err := fillRandom(cek); err != nil {
		t.Fatal(err)
	}
	if err := fillRandom(nonce); err != nil {
		t.Fatal(err)
	}
	return cek, nonce
}

func makeSampleAuthAttrAndAAD(t *testing.T) (authAttr, aadDER []byte) {
	t.Helper()
	authAttr, err := asn1.Marshal(struct {
		Type asn1.ObjectIdentifier
		Vals asn1.RawValue `asn1:"set"`
	}{
		Type: oidCMSData,
		Vals: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: []byte{0x04, 0x02, 0x6f, 0x6b}},
	})
	if err != nil {
		t.Fatal(err)
	}
	aadDER, err = asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: authAttr})
	if err != nil {
		t.Fatal(err)
	}
	return authAttr, aadDER
}

func buildAuthEnvelopedWithAADDER(t *testing.T, cek []byte, cert *x509.Certificate, nonce, ct, authAttr, tag []byte) []byte {
	t.Helper()
	recipsDER, err := buildRecipientInfos(cek, []*x509.Certificate{cert})
	if err != nil {
		t.Fatal(err)
	}
	gcmParamDER, err := asn1.Marshal(cmsGCMParameters{Nonce: nonce, ICVLen: 16})
	if err != nil {
		t.Fatal(err)
	}
	verDER, err := asn1.Marshal(0)
	if err != nil {
		t.Fatal(err)
	}
	eci := cmsEncryptedContentInfo{
		ContentType: oidCMSData,
		ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256GCM,
			Parameters: asn1.RawValue{FullBytes: gcmParamDER},
		},
		EncryptedContent: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ct},
	}
	eciDER, err := asn1.Marshal(eci)
	if err != nil {
		t.Fatal(err)
	}
	authAttrsDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: authAttr})
	if err != nil {
		t.Fatal(err)
	}
	macDER, err := asn1.Marshal(tag)
	if err != nil {
		t.Fatal(err)
	}
	var seq []byte
	seq = append(seq, verDER...)
	seq = append(seq, recipsDER...)
	seq = append(seq, eciDER...)
	seq = append(seq, authAttrsDER...)
	seq = append(seq, macDER...)
	authEncDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: seq})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authEncDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mintCAAndLeaf(t *testing.T, ocspURL, crlURL string) (ca *x509.Certificate, caKey *rsa.PrivateKey, leaf *x509.Certificate) {
	t.Helper()
	var err error
	caKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(42),
		Subject:        pkix.Name{CommonName: "alice@example.test"},
		EmailAddresses: []string{"alice@example.test"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageOCSPSigning},
	}
	if ocspURL != "" {
		leafTmpl.OCSPServer = []string{ocspURL}
	}
	if crlURL != "" {
		leafTmpl.CRLDistributionPoints = []string{crlURL}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return ca, caKey, leaf
}

type mockRevocationState struct {
	ca         *x509.Certificate
	caKey      crypto.Signer
	leaf       *x509.Certificate
	ocspStatus int
	failHTTP   bool
	crlRevoked bool
	hits       int
}

func (m *mockRevocationState) handleHTTP(t *testing.T, w http.ResponseWriter, r *http.Request) {
	m.hits++
	if m.failHTTP {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/ocsp" {
		m.serveOCSP(t, w)
		return
	}
	m.serveCRL(t, w)
}

func (m *mockRevocationState) serveOCSP(t *testing.T, w http.ResponseWriter) {
	respDER, err := ocsp.CreateResponse(m.ca, m.ca, ocsp.Response{
		Status: m.ocspStatus, SerialNumber: m.leaf.SerialNumber,
		ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
	}, m.caKey)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if n, werr := w.Write(respDER); werr != nil || n == 0 {
		t.Errorf("write OCSP: %v", werr)
	}
}

func (m *mockRevocationState) serveCRL(t *testing.T, w http.ResponseWriter) {
	var entries []x509.RevocationListEntry
	if m.crlRevoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: m.leaf.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)})
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, m.ca, m.caKey)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if n, werr := w.Write(crlDER); werr != nil || n == 0 {
		t.Errorf("write CRL: %v", werr)
	}
}

func TestRevocationCheckerOCSPAndCRLAndSoftFail(t *testing.T) {
	state := &mockRevocationState{ocspStatus: ocsp.Good}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.handleHTTP(t, w, r)
	}))
	t.Cleanup(ts.Close)

	state.ca, state.caKey, state.leaf = mintCAAndLeaf(t, ts.URL+"/ocsp", ts.URL+"/crl")
	rc := NewRevocationChecker(ts.Client())

	assertRevocationStatus(t, rc, state.leaf, state.ca, StatusGood, nil)
	assertRevocationStatus(t, rc, state.leaf, state.ca, StatusGood, nil)
	if state.hits != 1 {
		t.Fatalf("expected 1 cached hit, got %d", state.hits)
	}

	state.ocspStatus = ocsp.Revoked
	assertRevocationStatus(t, NewRevocationChecker(ts.Client()), state.leaf, state.ca, StatusRevoked, ErrCertRevoked)

	state.ca, state.caKey, state.leaf = mintCAAndLeaf(t, "", ts.URL+"/crl")
	state.crlRevoked = true
	assertRevocationStatus(t, NewRevocationChecker(ts.Client()), state.leaf, state.ca, StatusRevoked, ErrCertRevoked)

	state.failHTTP = true
	assertRevocationStatus(t, NewRevocationChecker(ts.Client()), state.leaf, state.ca, StatusUnknown, nil)
}

func assertRevocationStatus(t *testing.T, rc *RevocationChecker, leaf, ca *x509.Certificate, wantSt RevocationStatus, wantErr error) {
	t.Helper()
	st, err := rc.Check(context.Background(), leaf, ca)
	if wantErr != nil {
		if !errors.Is(err, wantErr) || st != wantSt {
			t.Fatalf("Check = (%v, %v), want (%v, %v)", st, err, wantSt, wantErr)
		}
		return
	}
	if err != nil || st != wantSt {
		t.Fatalf("Check = (%v, %v), want (%v, nil)", st, err, wantSt)
	}
}
