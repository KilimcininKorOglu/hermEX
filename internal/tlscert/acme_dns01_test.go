package tlscert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"hermex/internal/directory"
)

type stubDNSResolver struct{}

func (stubDNSResolver) ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error) {
	if name == "dns.test" || strings.HasSuffix(name, ".dns.test") {
		return directory.ACMEDNSProvider{Name: "cf", Provider: directory.ACMEDNSProviderCloudflare, Enabled: true}, true, nil
	}
	return directory.ACMEDNSProvider{}, false, nil
}

func TestACMEProviderChallengeModesAndLiveUpdate(t *testing.T) {
	store := &certmagic.FileStorage{Path: t.TempDir()}
	p, err := NewACMEWithOptions(nil, store, directory.TLSSettings{
		Mode:          "acme",
		ACMEEmail:     "ops@example.com",
		ACMECAURL:     "https://acme.example.test/dir",
		ACMEAgreed:    true,
		ACMEChallenge: directory.ACMEChallengeTLSALPN01,
	}, ACMEOptions{DNSResolver: stubDNSResolver{}})
	if err != nil {
		t.Fatalf("NewACMEWithOptions: %v", err)
	}
	if p.ChallengeMode() != directory.ACMEChallengeTLSALPN01 {
		t.Fatalf("initial ChallengeMode = %q, want tls-alpn-01", p.ChallengeMode())
	}
	if _, err := p.TLSConfig(); err != nil {
		t.Fatalf("TLSConfig in tls-alpn-01: %v", err)
	}

	p.UpdateSettings(directory.TLSSettings{
		Mode:          "acme",
		ACMEEmail:     "ops@example.com",
		ACMECAURL:     "https://acme.example.test/dir",
		ACMEAgreed:    true,
		ACMEChallenge: directory.ACMEChallengeDNS01,
		ACMEWildcard:  true,
	})
	if p.ChallengeMode() != directory.ACMEChallengeDNS01 {
		t.Fatalf("updated ChallengeMode = %q, want dns-01", p.ChallengeMode())
	}
	if _, err := p.TLSConfig(); err != nil {
		t.Fatalf("TLSConfig in dns-01: %v", err)
	}

	p.UpdateSettings(directory.TLSSettings{
		Mode:          "acme",
		ACMEEmail:     "ops@example.com",
		ACMECAURL:     "https://acme.example.test/dir",
		ACMEAgreed:    true,
		ACMEChallenge: directory.ACMEChallengeAuto,
	})
	if p.ChallengeMode() != directory.ACMEChallengeAuto {
		t.Fatalf("updated ChallengeMode = %q, want auto", p.ChallengeMode())
	}
}

func TestPartitionAutoNames(t *testing.T) {
	alpn, dns := partitionAutoNames(
		[]string{"*.wild.test", "mail.dns.test", "mail.plain.test"},
		stubDNSResolver{},
	)
	if len(dns) != 2 || dns[0] != "*.wild.test" || dns[1] != "mail.dns.test" {
		t.Fatalf("dns names = %v, want [*.wild.test mail.dns.test]", dns)
	}
	if len(alpn) != 1 || alpn[0] != "mail.plain.test" {
		t.Fatalf("alpn names = %v, want [mail.plain.test]", alpn)
	}
}

func TestLoadObtainedWildcardCert(t *testing.T) {
	store := &certmagic.FileStorage{Path: t.TempDir()}
	p, err := NewACMEWithOptions(nil, store, directory.TLSSettings{
		Mode:          "acme",
		ACMEEmail:     "ops@example.com",
		ACMECAURL:     "https://acme.example.test/dir",
		ACMEAgreed:    true,
		ACMEChallenge: directory.ACMEChallengeAuto,
	}, ACMEOptions{DNSResolver: stubDNSResolver{}})
	if err != nil {
		t.Fatal(err)
	}

	certPEM, keyPEM := genTestWildcardCert(t, "*.wild.test")
	issuerKey := p.dnsIssuer.IssuerKey()
	ctx := context.Background()
	if err := store.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, "*.wild.test"), certPEM); err != nil {
		t.Fatal(err)
	}
	if err := store.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, "*.wild.test"), keyPEM); err != nil {
		t.Fatal(err)
	}

	gotCert, gotKey, notAfter, ok, err := p.LoadObtainedCert(ctx, "*.wild.test")
	if err != nil || !ok {
		t.Fatalf("LoadObtainedCert wildcard failed: ok=%v err=%v", ok, err)
	}
	if len(gotCert) == 0 || len(gotKey) == 0 || notAfter <= time.Now().UnixMilli() {
		t.Fatalf("invalid loaded cert metadata: notAfter=%d", notAfter)
	}
}

func TestConfigForCertAutoRouting(t *testing.T) {
	store := &certmagic.FileStorage{Path: t.TempDir()}
	p, err := NewACMEWithOptions(nil, store, directory.TLSSettings{
		Mode:          "acme",
		ACMEEmail:     "ops@example.com",
		ACMECAURL:     "https://acme.example.test/dir",
		ACMEAgreed:    true,
		ACMEChallenge: directory.ACMEChallengeAuto,
	}, ACMEOptions{DNSResolver: stubDNSResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg := p.configForCert(certmagic.Certificate{Names: []string{"*.wild.test"}}); gotCfg != p.dnsMagic {
		t.Fatal("expected wildcard renewal config to route to dnsMagic")
	}
	if gotCfg := p.configForCert(certmagic.Certificate{Names: []string{"mail.plain.test"}}); gotCfg != p.alpnMagic {
		t.Fatal("expected plain renewal config to route to alpnMagic")
	}
}

func genTestWildcardCert(t *testing.T, dnsName string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}
