package sso

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestSAMLSecurityHardeningRejectsXSWXXEReplayExpiredAndUnsigned(t *testing.T) {
	_, _, idpCert, idpKey, _, urls, prov := newTestSAMLFixture(t)
	mgr := NewManager(newMemSSOStore())

	assertSAMLXXEAndDupIDRejected(t, mgr, prov, urls)
	assertSAMLUnsignedAndXSWRejected(t, mgr, prov, urls, idpCert, idpKey)
	assertSAMLReplayRejected(t, mgr, prov, urls, idpCert, idpKey)
}

func assertSAMLXXEAndDupIDRejected(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet) {
	t.Helper()
	_, relay1 := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString([]byte(xxe)), relay1); err == nil {
		t.Fatal("expected XXE DOCTYPE rejection")
	}

	_, relay2 := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	dupID := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="same"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="same"/></samlp:Response>`
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString([]byte(dupID)), relay2); err == nil {
		t.Fatal("expected duplicate XML ID rejection")
	}
}

func assertSAMLUnsignedAndXSWRejected(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet, idpCert *x509.Certificate, idpKey *rsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	reqID, relay := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	unsignedA := buildSignedAssertion(t, "_a_unsig", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqID, "alice@sso.test", "email", now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, false)
	unsigBytes, err := buildSAMLResponseDoc("_r_unsig", prov.SAMLIdPEntityID, urls.ACSURL, reqID, samlOK, unsignedA).WriteToBytes()
	if err != nil {
		t.Fatalf("write unsig: %v", err)
	}
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(unsigBytes), relay); err == nil {
		t.Fatal("expected unsigned assertion rejection")
	}

	reqXSW, relayXSW := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	signedA := buildSignedAssertion(t, "_a_valid_xsw", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqXSW, "alice@sso.test", "email", now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, true)
	evilA := buildSignedAssertion(t, "_a_evil_xsw", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqXSW, "admin@sso.test", "email", now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, false)
	xswDoc := buildSAMLResponseDoc("_r_xsw", prov.SAMLIdPEntityID, urls.ACSURL, reqXSW, samlOK, evilA)
	xswDoc.Root().AddChild(signedA)
	xswBytes, err := xswDoc.WriteToBytes()
	if err != nil {
		t.Fatalf("write xsw: %v", err)
	}
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(xswBytes), relayXSW); err == nil {
		t.Fatal("expected XSW dual-Assertion rejection")
	}
}

func assertSAMLReplayRejected(t *testing.T, mgr *Manager, prov directory.SSOProvider, urls SPURLSet, idpCert *x509.Certificate, idpKey *rsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	reqID1, relay1 := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	validA := buildSignedAssertion(t, "_a_replay_1", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqID1, "alice@sso.test", "email", now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, true)
	okBytes, err := buildSAMLResponseDoc("_r_rep1", prov.SAMLIdPEntityID, urls.ACSURL, reqID1, samlOK, validA).WriteToBytes()
	if err != nil {
		t.Fatalf("write replay 1: %v", err)
	}
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(okBytes), relay1); err != nil {
		t.Fatalf("expected valid assertion first pass, got %v", err)
	}
	reqID2, relay2 := startSAMLFlowHelper(t, mgr, prov, urls, "/")
	replayA := buildSignedAssertion(t, "_a_replay_1", prov.SAMLIdPEntityID, urls.EntityID, urls.ACSURL, reqID2, "alice@sso.test", "email", now.Add(-time.Minute), now.Add(5*time.Minute), idpCert, idpKey, true)
	repBytes, err := buildSAMLResponseDoc("_r_rep2", prov.SAMLIdPEntityID, urls.ACSURL, reqID2, samlOK, replayA).WriteToBytes()
	if err != nil {
		t.Fatalf("write replay 2: %v", err)
	}
	if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(repBytes), relay2); err == nil {
		t.Fatal("expected duplicate Assertion ID replay rejection")
	}
}

func TestSAMLRejectsWrongAudienceExpiredAndUntrustedSignature(t *testing.T) {
	_, _, idpCert, idpKey, _, urls, prov := newTestSAMLFixture(t)
	store := newMemSSOStore()
	mgr := NewManager(store)
	now := time.Now().UTC()

	cases := []struct {
		name     string
		audience string
		noa      time.Time
		untrust  bool
	}{
		{"wrong_audience", "https://evil.test/sp", now.Add(5 * time.Minute), false},
		{"expired_condition", urls.EntityID, now.Add(-10 * time.Minute), false},
		{"untrusted_signer", urls.EntityID, now.Add(5 * time.Minute), true},
	}
	roguePEM, rogueKeyPEM, err := GenerateSAMLSPKeyPair("https://rogue.test")
	if err != nil {
		t.Fatalf("rogue keypair: %v", err)
	}
	rogueCert, rogueKey, err := parseSPKeyPair(roguePEM, rogueKeyPEM)
	if err != nil {
		t.Fatalf("parse rogue: %v", err)
	}

	for _, tc := range cases {
		reqID, relay := startSAMLFlowHelper(t, mgr, prov, urls, "/")
		signCert, signKey := idpCert, idpKey
		if tc.untrust {
			signCert, signKey = rogueCert, rogueKey
		}
		a := buildSignedAssertion(t, "_a_"+tc.name, prov.SAMLIdPEntityID, tc.audience, urls.ACSURL, reqID, "alice@sso.test", "email", now.Add(-15*time.Minute), tc.noa, signCert, signKey, true)
		raw, err := buildSAMLResponseDoc("_r_"+tc.name, prov.SAMLIdPEntityID, urls.ACSURL, reqID, samlOK, a).WriteToBytes()
		if err != nil {
			t.Fatalf("%s serialize: %v", tc.name, err)
		}
		if _, err := mgr.CompleteSAMLLogin(prov, directory.SSOTargetWebmail, urls, base64.StdEncoding.EncodeToString(raw), relay); err == nil {
			t.Fatalf("%s: expected rejection", tc.name)
		}
	}
}
