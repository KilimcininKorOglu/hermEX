package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSelfSignedPair(t *testing.T, dir, prefix, cn string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestProviderSetFileCertificateHotSwap(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writeSelfSignedPair(t, dir, "one", "one.hermex.test")
	c2, k2 := writeSelfSignedPair(t, dir, "two", "two.hermex.test")
	badCert := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(badCert, []byte("not pem"), 0o600); err != nil {
		t.Fatalf("write bad cert: %v", err)
	}

	p, err := New(nil, &fakeStore{}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := p.SetFileCertificate(c1, k1); err != nil {
		t.Fatalf("SetFileCertificate(1): %v", err)
	}
	assertServedFallbackCN(t, p, "one.hermex.test")
	if err := p.SetFileCertificate(badCert, k1); err == nil {
		t.Fatalf("expected error on invalid PEM")
	}
	assertServedFallbackCN(t, p, "one.hermex.test")
	if err := p.SetFileCertificate(c2, k2); err != nil {
		t.Fatalf("SetFileCertificate(2): %v", err)
	}
	assertServedFallbackCN(t, p, "two.hermex.test")
	if err := p.SetFileCertificate("", ""); err != nil {
		t.Fatalf("clear cert: %v", err)
	}
	if p.TLSEnabled() {
		t.Fatalf("expected TLSEnabled=false after clearing fallback cert")
	}
}

func assertServedFallbackCN(t *testing.T, p *Provider, wantCN string) {
	t.Helper()
	got, err := p.getCertificate(&tls.ClientHelloInfo{ServerName: "fallback.test"})
	if err != nil || got.Leaf.Subject.CommonName != wantCN {
		t.Fatalf("served fallback CN mismatch: err=%v got=%v want=%s", err, got, wantCN)
	}
}
