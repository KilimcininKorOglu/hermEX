package mta

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
	"hermex/internal/smime"
	"hermex/internal/smimelife"
)

type fakeSMIMEGatewayDir struct {
	domains []directory.DomainInfo
	rules   []directory.GatewayEncryptionRule
	keys    []directory.GatewayPartnerKey
	events  []directory.GatewayEncryptionEvent
}

func (f *fakeSMIMEGatewayDir) GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error) {
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (f *fakeSMIMEGatewayDir) ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error) {
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (f *fakeSMIMEGatewayDir) UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error) {
	return p, false, nil
}

func (f *fakeSMIMEGatewayDir) GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error) {
	return directory.SMIMEUserCert{}, false, nil
}

func (f *fakeSMIMEGatewayDir) UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error) {
	return c, nil
}

func (f *fakeSMIMEGatewayDir) FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error) {
	return directory.SMIMEUserCert{}, false, nil
}

func (f *fakeSMIMEGatewayDir) ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error) {
	return nil, nil
}

func (f *fakeSMIMEGatewayDir) ListDomains() ([]directory.DomainInfo, error) {
	return f.domains, nil
}

func (f *fakeSMIMEGatewayDir) MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (directory.GatewayEncryptionRule, bool, error) {
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	for _, r := range f.rules {
		if r.Enabled && (r.DomainID == 0 || r.DomainID == senderDomainID) && strings.HasSuffix(rcpt, "@"+r.PartnerDomain) {
			return r, true, nil
		}
	}
	return directory.GatewayEncryptionRule{}, false, nil
}

func (f *fakeSMIMEGatewayDir) ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) ([]directory.GatewayPartnerKey, error) {
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	var out []directory.GatewayPartnerKey
	for _, k := range f.keys {
		if k.Enabled && k.Kind == kind && k.PartnerEmail == rcpt {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeSMIMEGatewayDir) RecordGatewayEncryptionEvent(ev directory.GatewayEncryptionEvent) error {
	f.events = append(f.events, ev)
	return nil
}

func generatePartnerCertForMTA(t *testing.T, email string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: email}, EmailAddresses: []string{email},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestEnqueueRelayTargetsEncryptedIsolatesRecipients(t *testing.T) {
	pKey, pCert := generatePartnerCertForMTA(t, "sec@partner.example")
	dir := &fakeSMIMEGatewayDir{
		domains: []directory.DomainInfo{{ID: 1, Name: "corp.example"}},
		rules: []directory.GatewayEncryptionRule{{
			ID: 5, DomainID: 1, Name: "Partner Require", PartnerDomain: "partner.example",
			Enabled: true, Mode: directory.GatewayEncModeSMIME, Policy: directory.GatewayEncPolicyRequire,
			SMIMECipher: directory.SMIMECipherAES256GCM,
		}},
	}
	EnableSMIMELifecycle(dir, nil, nil, nil)
	t.Cleanup(func() { EnableSMIMELifecycle(nil, nil, nil, nil) })

	plain := []byte("From: alice@corp.example\r\nTo: sec@partner.example\r\nSubject: Secret\r\nContent-Type: text/plain\r\n\r\nclassified payload\r\n")
	targets := []relay.DSNRecipient{{Addr: "sec@partner.example"}, {Addr: "open@other.example"}}
	err := enqueueRelayTargetsEncrypted("alice@corp.example", targets, plain, func(batch []relay.DSNRecipient, body []byte) error {
		return nil
	})
	if !errors.Is(err, smimelife.ErrGatewayKeyMissing) {
		t.Fatalf("expected fail-closed ErrGatewayKeyMissing, got %v", err)
	}

	dir.keys = []directory.GatewayPartnerKey{{
		ID: 1, DomainID: 1, PartnerEmail: "sec@partner.example", Kind: directory.GatewayKeyKindSMIMECert,
		Fingerprint: smimelife.CertFingerprintSHA256(pCert), KeyData: smimelife.EncodeCertPEM(pCert), Enabled: true,
	}}
	sent := map[string][]byte{}
	err = enqueueRelayTargetsEncrypted("alice@corp.example", targets, plain, func(batch []relay.DSNRecipient, body []byte) error {
		for _, r := range batch {
			sent[r.Addr] = body
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected enqueue error: %v", err)
	}
	if !smime.IsEncrypted(sent["sec@partner.example"]) {
		t.Fatal("expected partner copy to be encrypted")
	}
	dec, derr := smime.Decrypt(sent["sec@partner.example"], pCert, pKey)
	if derr != nil || !bytes.Contains(dec, []byte("classified payload")) {
		t.Fatalf("partner copy failed decryption: %v", derr)
	}
	if !bytes.Equal(sent["open@other.example"], plain) {
		t.Fatal("unmatched recipient copy must remain plaintext")
	}
}
