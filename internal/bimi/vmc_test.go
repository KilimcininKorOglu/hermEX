package bimi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func buildTestLogotypeExt(t *testing.T, svg []byte, compress bool, hashOverride []byte) pkix.Extension {
	t.Helper()
	payload := encodeLogotypePayload(t, svg, compress)
	sum := sha256.Sum256(svg)
	hashVal := sum[:]
	if hashOverride != nil {
		hashVal = hashOverride
	}
	details := asn1LogotypeDetails{
		MediaType:    "image/svg+xml",
		LogotypeHash: []asn1HashAndValue{{HashAlg: asn1AlgorithmID{Algorithm: OIDSHA256}, HashValue: hashVal}},
		LogotypeURI:  []string{"data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(payload)},
	}
	detailsDER := mustMarshalDER(t, details)
	imgDER := mustMarshalTaggedDER(t, asn1.ClassUniversal, asn1.TagSequence, detailsDER)
	imagesDER := mustMarshalTaggedDER(t, asn1.ClassUniversal, asn1.TagSequence, imgDER)
	directDER := mustMarshalTaggedDER(t, asn1.ClassContextSpecific, 0, imagesDER)
	subjDER := mustMarshalTaggedDER(t, asn1.ClassContextSpecific, 2, directDER)
	return pkix.Extension{Id: OIDLogotypeExt, Value: mustMarshalTaggedDER(t, asn1.ClassUniversal, asn1.TagSequence, subjDER)}
}

func encodeLogotypePayload(t *testing.T, svg []byte, compress bool) []byte {
	t.Helper()
	if !compress {
		return svg
	}
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if n, err := gw.Write(svg); err != nil || n != len(svg) {
		t.Fatalf("gzip svg: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return gz.Bytes()
}

func mustMarshalDER(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustMarshalTaggedDER(t *testing.T, class, tag int, body []byte) []byte {
	t.Helper()
	return mustMarshalDER(t, asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: body})
}

func mintTestVMCPEM(t *testing.T, domain string, withEKU bool, ext pkix.Extension) (*x509.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test BIMI Root"},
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
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{},
	}
	if withEKU {
		leafTmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{OIDBIMIEKU}
	}
	if len(ext.Value) > 0 {
		leafTmpl.ExtraExtensions = []pkix.Extension{ext}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pemChain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	return caCert, pemChain
}

func serveVMCPEM(t *testing.T, pemChain []byte) (*httptest.Server, string) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vmc.pem" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if n, err := w.Write(pemChain); err != nil || n == 0 {
			t.Errorf("write vmc response: %v", err)
		}
	}))
	t.Cleanup(ts.Close)
	return ts, ts.URL + "/vmc.pem"
}

func TestVerifyVMCSuccessAndEvaluate(t *testing.T) {
	validSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" baseProfile="tiny-ps" version="1.2"><title>Brand</title><rect width="10" height="10"/></svg>`)
	ext := buildTestLogotypeExt(t, validSVG, true, nil)
	root, chainPEM := mintTestVMCPEM(t, "brand.example", true, ext)
	ts, vmcURL := serveVMCPEM(t, chainPEM)

	r := fakeResolver{
		txts: map[string][]string{
			"default._bimi.brand.example": {"v=BIMI1; l=https://brand.example/logo.svg; a=" + vmcURL},
		},
	}
	res := EvaluateWithOptions(context.Background(), r, "brand.example", true, "reject", EvaluateOptions{
		HTTPClient: ts.Client(),
		ExtraRoots: []*x509.Certificate{root},
	})
	if res.Status != "pass" || !res.Verified || !bytes.Equal(res.IndicatorSVG, validSVG) {
		t.Fatalf("EvaluateWithOptions valid VMC = %+v", res)
	}

	// Untrusted root (empty ExtraRoots) must fail VMC validation -> Status="fail", Verified=false.
	failRes := EvaluateWithOptions(context.Background(), r, "brand.example", true, "reject", EvaluateOptions{
		HTTPClient: ts.Client(),
	})
	if failRes.Status != "fail" || failRes.Verified {
		t.Fatalf("EvaluateWithOptions untrusted VMC = %+v, want fail/false", failRes)
	}
}

func TestVerifyVMCRejectsBadEKUHashAndScriptSVG(t *testing.T) {
	validSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle cx="5" cy="5" r="4"/></svg>`)
	rootNoEKU, pemNoEKU := mintTestVMCPEM(t, "bad.example", false, buildTestLogotypeExt(t, validSVG, false, nil))
	ts1, u1 := serveVMCPEM(t, pemNoEKU)
	if res, err := VerifyVMC(context.Background(), VerifyOptions{Client: ts1.Client(), AuthorityURL: u1, Domain: "bad.example", ExtraRoots: []*x509.Certificate{rootNoEKU}}); err == nil {
		t.Fatalf("expected missing BIMI EKU error, got %+v", res)
	}

	rootBadHash, pemBadHash := mintTestVMCPEM(t, "bad.example", true, buildTestLogotypeExt(t, validSVG, false, make([]byte, 32)))
	ts2, u2 := serveVMCPEM(t, pemBadHash)
	if res, err := VerifyVMC(context.Background(), VerifyOptions{Client: ts2.Client(), AuthorityURL: u2, Domain: "bad.example", ExtraRoots: []*x509.Certificate{rootBadHash}}); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch error, got (%+v, %v)", res, err)
	}

	for _, badSVG := range [][]byte{
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"></svg>`),
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><use href="https://evil.test/x.svg"/></svg>`),
	} {
		if err := ValidateSVGTinyPS(badSVG); err == nil {
			t.Errorf("expected ValidateSVGTinyPS to reject %s", badSVG)
		}
	}
}
