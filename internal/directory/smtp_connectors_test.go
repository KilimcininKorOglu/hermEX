package directory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func makeTestCert(t *testing.T, dnsNames ...string) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, "generate ecdsa key", err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	mustNoErr(t, "create cert", err)
	cert, err := x509.ParseCertificate(der)
	mustNoErr(t, "parse cert", err)
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:])
}

func assertSMTPConnectorValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	empty, err := d.ListSMTPConnectors("")
	mustNoErr(t, "list empty connectors", err)
	raw, err := json.Marshal(empty)
	mustNoErr(t, "marshal empty connectors", err)
	wantEq(t, "empty json", string(raw), "[]")

	badCases := []SMTPConnectorInput{
		{Name: "nocert", ConnectorType: ConnectorOutboundPartner, MatchDomains: []string{"partner.test"}, RequireCert: true},
		{Name: "nocidr", ConnectorType: ConnectorDirectSend, RequireAuth: false, RequireTLS: true},
		{Name: "openext", ConnectorType: ConnectorDirectSend, SourceCIDRs: []string{"192.0.2.1"}, AllowExternalRelay: true},
		{Name: "badfp", ConnectorType: ConnectorInboundPartner, SourceCIDRs: []string{"192.0.2.0/24"}, RequireCert: true, CertFingerprints: []string{"deadbeef"}},
	}
	for _, bc := range badCases {
		if _, err := d.CreateSMTPConnector(bc); !errors.Is(err, ErrInvalidSMTPConnector) {
			t.Fatalf("case %s err = %v, want ErrInvalidSMTPConnector", bc.Name, err)
		}
	}
}

func assertSMTPConnectorCRUDAndQuota(t *testing.T, d *SQLDirectory, fp string) {
	t.Helper()
	created, err := d.CreateSMTPConnector(SMTPConnectorInput{
		Name: "PartnerTLS", ConnectorType: ConnectorOutboundPartner, Enabled: true, Priority: 10,
		MatchDomains: []string{"*.partner.test"}, SmarthostHost: "relay.partner.test", SmarthostPort: 587,
		SmarthostEncrypt: GatewaySTARTTLS, SmarthostUsername: "svc", SmarthostPassword: "SecretPassword!1",
		RequireTLS: true, RequireCert: true, CertFingerprints: []string{fp}, CertSANs: []string{"*.partner.test"},
	})
	mustNoErr(t, "create outbound partner connector", err)
	wantEq(t, "password_set", created.PasswordSet, true)
	raw, err := json.Marshal(created)
	mustNoErr(t, "marshal connector", err)
	if len(raw) == 0 || !json.Valid(raw) || strings.Contains(string(raw), "SecretPassword!1") {
		t.Fatalf("connector JSON leaked secret: %s", raw)
	}

	upd, ok, err := d.UpdateSMTPConnector(created.ID, SMTPConnectorInput{
		Name: "PartnerTLS", ConnectorType: ConnectorOutboundPartner, Enabled: true, Priority: 5,
		MatchDomains: []string{"*.partner.test"}, SmarthostHost: "relay.partner.test", SmarthostPort: 587,
		SmarthostEncrypt: GatewaySTARTTLS, SmarthostUsername: "svc", KeepExistingPassword: true,
		RequireTLS: true, RequireCert: true, CertFingerprints: []string{fp}, CertSANs: []string{"*.partner.test"},
		HourlyQuota: 2,
	})
	mustNoErr(t, "update keeping password", err)
	wantEq(t, "update ok", ok, true)
	wantEq(t, "kept password", upd.SmarthostPassword, "SecretPassword!1")

	now := time.Now().UTC()
	for range 2 {
		allowed, qErr := d.ConsumeSMTPConnectorQuota(created.ID, 2, now)
		mustNoErr(t, "quota consume", qErr)
		wantEq(t, "quota step allowed", allowed, true)
	}
	allowed, qErr := d.ConsumeSMTPConnectorQuota(created.ID, 2, now)
	mustNoErr(t, "quota third consume", qErr)
	wantEq(t, "quota third blocked", allowed, false)

	del, err := d.DeleteSMTPConnector(created.ID)
	mustNoErr(t, "delete connector", err)
	wantEq(t, "deleted", del, true)
}

func TestSMTPConnectorsCRUDPinningAndQuota(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)

	cert, fp := makeTestCert(t, "mx.partner.test")
	assertSMTPConnectorValidation(t, d)
	mustNoErr(t, "valid pin matches", VerifyPinnedCertificate([]*x509.Certificate{cert}, []string{fp}, []string{"*.partner.test"}, true))
	if err := VerifyPinnedCertificate([]*x509.Certificate{cert}, []string{"0000000000000000000000000000000000000000000000000000000000000000"}, nil, true); !errors.Is(err, ErrSMTPConnectorCertRejected) {
		t.Fatalf("bad fingerprint err = %v, want ErrSMTPConnectorCertRejected", err)
	}
	if err := VerifyPinnedCertificate(nil, []string{fp}, nil, true); !errors.Is(err, ErrSMTPConnectorCertRejected) {
		t.Fatalf("nil certs err = %v, want ErrSMTPConnectorCertRejected", err)
	}
	wantEq(t, "cidr match", MatchConnectorCIDR([]string{"192.0.2.0/24"}, "192.0.2.42"), true)
	wantEq(t, "cidr miss", MatchConnectorCIDR([]string{"192.0.2.0/24"}, "198.51.100.1"), false)
	assertSMTPConnectorCRUDAndQuota(t, d, fp)
}
