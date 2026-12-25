package mobileconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
)

func selfSignedPair(t *testing.T, cn string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func assertValidXML(t *testing.T, raw []byte) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				return
			}
			t.Fatalf("invalid XML plist: %v\n%s", err, raw)
		}
		if tok == nil {
			return
		}
	}
}

func TestBuildProfileSuiteAndEscaping(t *testing.T) {
	in := ProfileInput{
		Email:        "alice@example.test",
		DisplayName:  "Alice <Lead> & Ops",
		Hostname:     "mail.example.test",
		Organization: "Acme & Co",
		Mode:         ModeSuite,
	}
	res, err := BuildProfile(in, "", "", true)
	if err != nil {
		t.Fatalf("BuildProfile suite: %v", err)
	}
	if res.Signed || res.ContentType != MIMETypeUnsigned {
		t.Fatalf("expected unsigned XML response, got signed=%t ct=%s", res.Signed, res.ContentType)
	}
	assertValidXML(t, res.Bytes)
	body := string(res.Bytes)
	for _, want := range []string{
		"com.apple.mail.managed",
		"com.apple.caldav.account",
		"com.apple.carddav.account",
		"Alice &lt;Lead&gt; &amp; Ops",
		"https://mail.example.test/dav/principals/alice@example.test/",
		"<integer>993</integer>",
		"<integer>465</integer>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("suite plist missing %q", want)
		}
	}
	// Re-building with identical inputs must yield the same deterministic UUIDs.
	res2, err := BuildProfile(in, "", "", true)
	if err != nil || string(res2.Bytes) != body {
		t.Fatalf("expected deterministic XML output, err=%v", err)
	}
}

func TestBuildProfileEASAndOAuth(t *testing.T) {
	in := ProfileInput{
		Email:          "bob@example.test",
		Hostname:       "mail.example.test",
		Mode:           ModeEAS,
		AuthMode:       AuthAuto,
		Platform:       PlatformIOS,
		OAuthAvailable: true,
		OAuthRequired:  true,
	}
	res, err := BuildProfile(in, "", "", true)
	if err != nil {
		t.Fatalf("BuildProfile eas: %v", err)
	}
	assertValidXML(t, res.Bytes)
	body := string(res.Bytes)
	for _, want := range []string{
		"com.apple.eas.account",
		"<key>OAuth</key>",
		"https://mail.example.test/oauth2/authorize",
		"https://mail.example.test/oauth2/token",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("EAS plist missing %q", want)
		}
	}
}

func TestBuildProfileRejectsHostileAndConflictingInputs(t *testing.T) {
	cases := []struct {
		name string
		in   ProfileInput
	}{
		{"eas_and_imap", ProfileInput{Email: "a@b.test", Hostname: "mail.b.test", Components: []string{"eas", "imap"}}},
		{"eas_on_macos", ProfileInput{Email: "a@b.test", Hostname: "mail.b.test", Mode: ModeEAS, Platform: PlatformMacOS}},
		{"bad_email_crlf", ProfileInput{Email: "a@b.test\r\nX:1", Hostname: "mail.b.test"}},
		{"bad_hostname_scheme", ProfileInput{Email: "a@b.test", Hostname: "https://mail.b.test"}},
		{"bad_display_ctl", ProfileInput{Email: "a@b.test", Hostname: "mail.b.test", DisplayName: "Alice\x00Bob"}},
		{"oauth_unavailable", ProfileInput{Email: "a@b.test", Hostname: "mail.b.test", Mode: ModeEAS, AuthMode: AuthOAuth2, OAuthAvailable: false}},
		{"unknown_component", ProfileInput{Email: "a@b.test", Hostname: "mail.b.test", Components: []string{"pop3"}}},
	}
	for _, tc := range cases {
		if _, err := BuildProfile(tc.in, "", "", true); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: expected ErrInvalidInput, got %v", tc.name, err)
		}
	}
}

func TestBuildProfileSigningAndFailClosed(t *testing.T) {
	in := ProfileInput{Email: "alice@example.test", Hostname: "mail.example.test", Mode: ModeSuite}
	if _, err := BuildProfile(in, "", "", false); !errors.Is(err, ErrNoSigningCert) {
		t.Fatalf("expected ErrNoSigningCert when allowUnsigned=false, got %v", err)
	}
	certPEM, keyPEM := selfSignedPair(t, "mail.example.test")
	res, err := BuildProfile(in, certPEM, keyPEM, false)
	if err != nil {
		t.Fatalf("BuildProfile signed: %v", err)
	}
	if !res.Signed || res.ContentType != MIMETypeSigned {
		t.Fatalf("expected signed DER response, got signed=%t ct=%s", res.Signed, res.ContentType)
	}
	p7, err := pkcs7.Parse(res.Bytes)
	if err != nil {
		t.Fatalf("parse PKCS#7: %v", err)
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("verify PKCS#7: %v", err)
	}
	if !strings.Contains(string(p7.Content), "com.apple.mail.managed") {
		t.Fatalf("signed content missing mail payload")
	}
}

type fakeCertLoader struct {
	certs []directory.TLSCertData
}

func (f fakeCertLoader) LoadTLSCerts() ([]directory.TLSCertData, error) {
	return f.certs, nil
}

func TestResolveSigningCertPrecedence(t *testing.T) {
	exactC, exactK := selfSignedPair(t, "mail.example.test")
	wildC, wildK := selfSignedPair(t, "*.example.test")
	defC, defK := selfSignedPair(t, "default.test")
	loader := fakeCertLoader{certs: []directory.TLSCertData{
		{Name: "", CertPEM: defC, KeyPEM: defK},
		{Name: "*.example.test", CertPEM: wildC, KeyPEM: wildK},
		{Name: "mail.example.test", CertPEM: exactC, KeyPEM: exactK},
	}}
	gotC, _, ok, err := ResolveSigningCert(loader, "mail.example.test", "", "")
	if err != nil || !ok || gotC != exactC {
		t.Fatalf("expected exact cert match, ok=%t err=%v", ok, err)
	}
	gotC, _, ok, err = ResolveSigningCert(loader, "autodiscover.example.test", "", "")
	if err != nil || !ok || gotC != wildC {
		t.Fatalf("expected wildcard cert match, ok=%t err=%v", ok, err)
	}
	gotC, _, ok, err = ResolveSigningCert(loader, "other.org", "", "")
	if err != nil || !ok || gotC != defC {
		t.Fatalf("expected default cert match, ok=%t err=%v", ok, err)
	}
}
