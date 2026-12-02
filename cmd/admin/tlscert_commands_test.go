package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestTLSCertCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-tls-certs", "upload-tls-cert", "delete-tls-cert", "set-tls-mode",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseTLSModeFlags(t *testing.T) {
	var s directory.TLSSettings
	flags := []string{"--email=admin@example.com", "--ca-url=https://acme.example.com", "--agree-tos"}
	if err := parseTLSModeFlags(flags, &s); err != nil {
		t.Fatalf("parseTLSModeFlags failed: %v", err)
	}
	if s.ACMEEmail != "admin@example.com" || s.ACMECAURL != "https://acme.example.com" || !s.ACMEAgreed {
		t.Errorf("parseTLSModeFlags failed: %+v", s)
	}
	if err := parseTLSModeFlags([]string{"--emial=typo@example.com"}, &s); err == nil {
		t.Error("parseTLSModeFlags should fail on unknown option")
	}
}

func TestCertCoversHost(t *testing.T) {
	names := []string{"mail.example.com", "*.sub.example.com"}
	if !certCoversHost(names, "mail.example.com") || !certCoversHost(names, "a.sub.example.com") {
		t.Error("certCoversHost should match exact and single-label wildcard host")
	}
	for _, host := range []string{"other.example.org", "x.y.sub.example.com", "*.sub.example.com"} {
		if host != "*.sub.example.com" && certCoversHost(names, host) {
			t.Errorf("certCoversHost unexpectedly matched %q", host)
		}
	}
}

func TestParseCertificateLeaf(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"mail.example.com"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privKey)})

	leaf, err := parseCertificateLeaf(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parseCertificateLeaf failed: %v", err)
	}
	if leaf.Subject.CommonName != "mail.example.com" {
		t.Errorf("leaf CommonName = %q, want mail.example.com", leaf.Subject.CommonName)
	}
}
