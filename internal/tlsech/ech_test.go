package tlsech

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func testSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func closeTestConn(t *testing.T, name string, c net.Conn) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("close %s: %v", name, err)
	}
}

func TestGenerateKeyAndStdlibECHHandshake(t *testing.T) {
	// Source: RFC 9849 ECHConfigList wire format + Go crypto/tls ECH handshake interoperability.
	gen, err := GenerateKey(7, "mail.example.test")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tlsKey, err := BuildTLSKey(gen.ConfigListB64, gen.PrivateKeyB64, true)
	if err != nil {
		t.Fatalf("BuildTLSKey: %v", err)
	}
	cert := testSelfSignedCert(t, "mail.example.test")
	serverConn, clientConn := net.Pipe()
	defer closeTestConn(t, "serverConn", serverConn)
	defer closeTestConn(t, "clientConn", clientConn)

	srv := tls.Server(serverConn, &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{tlsKey},
	})
	cli := tls.Client(clientConn, &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "mail.example.test",
		InsecureSkipVerify:             true, // #nosec G402 -- self-signed in-memory ECH test cert
		EncryptedClientHelloConfigList: gen.ConfigList,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client ECH handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server ECH handshake failed: %v", err)
	}
	if !cli.ConnectionState().ECHAccepted || !srv.ConnectionState().ECHAccepted {
		t.Fatalf("expected ECHAccepted on both sides: cli=%t srv=%t",
			cli.ConnectionState().ECHAccepted, srv.ConnectionState().ECHAccepted)
	}
}

func TestValidatePublicNameRejectsHostileInput(t *testing.T) {
	for _, bad := range []string{"", "https://mail.test", "*.example.com", "mail.test:443", "-bad.test", "bad label.test"} {
		if _, err := ValidatePublicName(bad); !errors.Is(err, ErrInvalidPublicName) {
			t.Fatalf("ValidatePublicName(%q) = %v, want ErrInvalidPublicName", bad, err)
		}
	}
	if _, err := BuildTLSKey("not-base64!!!", "", true); err == nil {
		t.Fatal("expected invalid base64 to fail")
	}
}

func TestFormatAndParseHTTPSRecord(t *testing.T) {
	// Source: RFC 9460 HTTPS (type 65) ServiceMode presentation format.
	gen, err := GenerateKey(1, "mail.example.test")
	if err != nil {
		t.Fatal(err)
	}
	rec := FormatHTTPSRecord([]string{"h3", "h2"}, gen.ConfigListB64)
	alpn, ech, ok := ParseHTTPSRecord(rec)
	if !ok || !slices.Equal(alpn, []string{"h3", "h2"}) || ech != gen.ConfigListB64 {
		t.Fatalf("round-trip mismatch: ok=%v alpn=%v ech=%q rec=%q", ok, alpn, ech, rec)
	}
}
