package directory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func testCACertPEM(t *testing.T, cn string, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, "generate CA key", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	mustNoErr(t, "create CA cert", err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestBIMIRootCACRUD(t *testing.T) {
	d := freshSQL(t)
	caPEM := testCACertPEM(t, "Test BIMI Root CA", true)
	leafPEM := testCACertPEM(t, "Leaf Not CA", false)

	assertRootCAErr(t, "empty label rejected", func() (BIMIRootCA, error) {
		return d.AddBIMIRootCA("  ", caPEM)
	})
	assertRootCAErr(t, "non-CA cert rejected", func() (BIMIRootCA, error) {
		return d.AddBIMIRootCA("Leaf", leafPEM)
	})
	assertRootCAErr(t, "garbage PEM rejected", func() (BIMIRootCA, error) {
		return d.AddBIMIRootCA("Bad", "not-pem")
	})

	added, err := d.AddBIMIRootCA("Test MVA Root", caPEM)
	mustNoErr(t, "add BIMI root CA", err)
	if added.ID <= 0 || len(added.FingerprintSHA256) != 64 {
		t.Fatalf("unexpected added BIMIRootCA: %+v", added)
	}

	// Duplicate fingerprint must fail cleanly.
	assertRootCAErr(t, "duplicate BIMI root rejected", func() (BIMIRootCA, error) {
		return d.AddBIMIRootCA("Duplicate", caPEM)
	})

	list, err := d.ListBIMIRootCAs()
	mustNoErr(t, "list BIMI root CAs", err)
	wantEq(t, "root CA count", len(list), 1)
	wantEq(t, "listed label", list[0].Label, "Test MVA Root")
	wantEq(t, "listed fingerprint", list[0].FingerprintSHA256, added.FingerprintSHA256)

	ok, err := d.DeleteBIMIRootCA(added.ID)
	mustNoErr(t, "delete BIMI root CA", err)
	wantEq(t, "deleted existing row", ok, true)

	ok, err = d.DeleteBIMIRootCA(added.ID)
	mustNoErr(t, "delete missing BIMI root CA", err)
	wantEq(t, "deleted missing row", ok, false)
}

func assertRootCAErr(t *testing.T, msg string, fn func() (BIMIRootCA, error)) {
	t.Helper()
	got, err := fn()
	if err == nil {
		t.Fatalf("%s: expected error, got %+v", msg, got)
	}
}

func TestFindServingTLSCertPEM(t *testing.T) {
	d := freshSQL(t)
	if pemStr, found, err := d.FindServingTLSCertPEM("mail.example.test"); err != nil || found || pemStr != "" {
		t.Fatalf("empty db = (%q, %v, %v), want empty false nil", pemStr, found, err)
	}
	defPEM := testCACertPEM(t, "default.example", false)
	hostPEM := testCACertPEM(t, "mail.example.test", false)
	mustNoErr(t, "set default cert", d.SetTLSCert("", defPEM, "k", 9999999999999))
	mustNoErr(t, "set host cert", d.SetTLSCert("mail.example.test", hostPEM, "k", 9999999999999))

	gotHost, found, err := d.FindServingTLSCertPEM("MAIL.EXAMPLE.TEST")
	mustNoErr(t, "find host cert", err)
	wantEq(t, "host cert found", found, true)
	wantEq(t, "host cert PEM", gotHost, hostPEM)

	gotFallback, found, err := d.FindServingTLSCertPEM("other.example.test")
	mustNoErr(t, "find fallback cert", err)
	wantEq(t, "fallback cert found", found, true)
	wantEq(t, "fallback cert PEM", gotFallback, defPEM)
}
