package mta

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/smtp"
	"hermex/internal/tlstest"
)

type fakeConnectorQuota struct {
	limit int
	used  int
}

func (f *fakeConnectorQuota) ConsumeSMTPConnectorQuota(_ int64, limit int, _ time.Time) (bool, error) {
	f.limit = limit
	if f.used >= limit {
		return false, nil
	}
	f.used++
	return true, nil
}

func loadMTATestLeafCert(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	certFile, keyFile, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	return leaf, hex.EncodeToString(sum[:])
}

func assertPartnerInboundChecks(t *testing.T, be *Backend, leaf *x509.Certificate) {
	t.Helper()
	pSessIface, err := be.NewSession("198.51.100.5:2525")
	if err != nil {
		t.Fatal(err)
	}
	pSess := pSessIface.(*session)
	if err := pSess.Mail("sender@partner.test", smtp.MailParams{}); err == nil {
		t.Fatal("expected plaintext partner mail refusal")
	}
	pSess.SetTLSState(tls.ConnectionState{Version: tls.VersionTLS13})
	if err := pSess.Mail("sender@partner.test", smtp.MailParams{}); err == nil {
		t.Fatal("expected missing client cert refusal")
	}
	pSess.SetTLSState(tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}})
	if err := pSess.Mail("sender@partner.test", smtp.MailParams{}); err != nil {
		t.Fatalf("pinned partner mail failed: %v", err)
	}
}

func assertDirectSendChecks(t *testing.T, be *Backend) {
	t.Helper()
	dSessIface, err := be.NewSession("192.0.2.15:2525")
	if err != nil {
		t.Fatal(err)
	}
	dSess := dSessIface.(*session)
	dSess.SetTLSState(tls.ConnectionState{Version: tls.VersionTLS13})
	if err := dSess.Mail("scanner@alpha.test", smtp.MailParams{}); err != nil {
		t.Fatalf("direct send mail failed: %v", err)
	}
	if err := dSess.Rcpt("ext@outside.test", smtp.RcptParams{}); err == nil {
		t.Fatal("expected external relay denied on direct send")
	}
	if err := dSess.Rcpt("bob@beta.test", smtp.RcptParams{}); err == nil {
		t.Fatal("expected cross-domain local recipient denied on scoped direct send")
	}
	if err := dSess.Rcpt("alice@alpha.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("local recipient in alpha.test failed: %v", err)
	}
	msg := "From: scanner@alpha.test\r\nTo: alice@alpha.test\r\nSubject: Scan\r\n\r\nOK\r\n"
	if err := dSess.Data(bytes.NewReader([]byte(msg))); err != nil {
		t.Fatalf("first direct send DATA failed: %v", err)
	}
	if err := dSess.Data(bytes.NewReader([]byte(msg))); err == nil {
		t.Fatal("expected second direct send DATA to hit hourly quota")
	}
}

func TestInboundPartnerAndDirectSendConnectors(t *testing.T) {
	t.Cleanup(func() { SetSMTPConnectors(nil) })
	leaf, fp := loadMTATestLeafCert(t)
	accts := directory.StaticAccounts{
		"alice@alpha.test": {MailboxPath: t.TempDir()},
		"bob@beta.test":    {MailboxPath: t.TempDir()},
	}
	be := &Backend{Accounts: accts, ConnectorQuota: &fakeConnectorQuota{}}
	SetSMTPConnectors([]directory.SMTPConnector{
		{
			ID: 1, Name: "partner-in", ConnectorType: directory.ConnectorInboundPartner, Enabled: true, Priority: 10,
			MatchDomains: []string{"partner.test"}, RequireTLS: true, RequireCert: true,
			CertFingerprints: []string{fp},
		},
		{
			ID: 2, Name: "mfp-direct", ConnectorType: directory.ConnectorDirectSend, Enabled: true, Priority: 20,
			DomainName: "alpha.test", SourceCIDRs: []string{"192.0.2.0/24"},
			AllowedSenders: []string{"@alpha.test"}, RequireTLS: true,
			AllowExternalRelay: false, HourlyQuota: 1,
		},
	})
	assertPartnerInboundChecks(t, be, leaf)
	assertDirectSendChecks(t, be)
}
