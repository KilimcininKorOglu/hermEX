package directory

import (
	"strings"
	"testing"
)

func TestSMIMELifecycleIssuerWrappingAndPendingLookup(t *testing.T) {
	d, db := freshDirectory(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	root := t.TempDir()
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "smime.test")
	if homedir == "" || maildir == "" {
		t.Fatalf("empty seeded domain paths: %q %q", homedir, maildir)
	}
	seedUser(t, d, root, "alice@smime.test", "pw-alice-123")

	prof, err := d.CreateSMIMEIssuerProfile(SMIMEIssuerProfile{
		DomainID:              domID,
		Name:                  "Internal EST",
		Protocol:              SMIMEProtocolEST,
		Enabled:               true,
		AutoRenew:             true,
		EndpointURL:           "https://ca.smime.test/.well-known/est",
		ESTAuthMode:           SMIMEESTAuthBasic,
		ESTUsername:           "est-user",
		ESTPassword:           "est-secret-value",
		SCEPChallengePassword: "scep-challenge-value",
	})
	mustNoErr(t, "create issuer profile", err)

	var rawPass string
	mustNoErr(t, "read stored password", db.QueryRow(
		`SELECT est_password FROM smime_issuer_profiles WHERE id = ?`, prof.ID,
	).Scan(&rawPass))
	if !strings.HasPrefix(rawPass, wrapPrefix) {
		t.Fatalf("expected wrapped est_password, got %q", rawPass)
	}
	redacted := prof.Redacted()
	wantEq(t, "redacted est password", redacted.ESTPassword, "")
	wantEq(t, "redacted presence flag", redacted.HasESTPassword, true)

	eff, found, err := d.ResolveEffectiveSMIMEIssuer(domID)
	mustNoErr(t, "resolve issuer", err)
	wantEq(t, "issuer found", found, true)
	wantEq(t, "issuer id", eff.ID, prof.ID)

	uc, err := d.UpsertSMIMEUserCert(SMIMEUserCert{
		DomainID:             domID,
		Username:             "alice@smime.test",
		ProfileID:            prof.ID,
		Status:               SMIMECertPendingACME,
		PendingChallengeFrom: "acme@ca.example",
		PendingTokenPart2:    "tok2-secret",
		PendingKeyPEM:        "unit-test-pending-key",
	})
	mustNoErr(t, "upsert pending cert", err)
	wantEq(t, "redacted pending key empty", uc.Redacted().PendingKeyPEM, "")

	pending, pFound, err := d.FindPendingACMEChallenge("alice@smime.test", "acme@ca.example")
	mustNoErr(t, "find pending acme", err)
	wantEq(t, "pending found", pFound, true)
	wantEq(t, "pending token part2", pending.PendingTokenPart2, "tok2-secret")
}

func TestGatewayEncryptionRulesPriorityPartnerKeysAndEvents(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil test db")
	}
	root := t.TempDir()
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "gw.test")
	if homedir == "" || maildir == "" {
		t.Fatalf("empty seeded domain paths: %q %q", homedir, maildir)
	}

	domRule, err := d.CreateGatewayEncryptionRule(GatewayEncryptionRule{
		DomainID:        domID,
		Name:            "Partner Domain",
		PartnerDomain:   "partner.example",
		Enabled:         true,
		Priority:        50,
		Mode:            GatewayEncModeAuto,
		Policy:          GatewayEncPolicyOpportunistic,
		EncryptSentCopy: true,
	})
	mustNoErr(t, "create domain rule", err)

	emailRule, err := d.CreateGatewayEncryptionRule(GatewayEncryptionRule{
		DomainID:     domID,
		Name:         "VIP Exact",
		PartnerEmail: "cfo@partner.example",
		Enabled:      true,
		Priority:     100,
		Mode:         GatewayEncModeSMIME,
		Policy:       GatewayEncPolicyRequire,
		AutoSign:     true,
		LookupWKD:    true,
		SMIMECipher:  SMIMECipherAES256GCM,
	})
	mustNoErr(t, "create email rule", err)

	matchedEmail, ok, err := d.MatchGatewayEncryptionRule(domID, "cfo@partner.example")
	mustNoErr(t, "match exact email", err)
	wantEq(t, "exact email matched", ok, true)
	wantEq(t, "exact email rule id", matchedEmail.ID, emailRule.ID)

	matchedDom, ok, err := d.MatchGatewayEncryptionRule(domID, "team@partner.example")
	mustNoErr(t, "match domain", err)
	wantEq(t, "domain matched", ok, true)
	wantEq(t, "domain rule id", matchedDom.ID, domRule.ID)

	pk, err := d.UpsertGatewayPartnerKey(GatewayPartnerKey{
		DomainID:      domID,
		PartnerDomain: "partner.example",
		PartnerEmail:  "cfo@partner.example",
		Kind:          GatewayKeyKindSMIMECert,
		Label:         "CFO Cert",
		Fingerprint:   "abcdef0123456789",
		KeyData:       "cert-data",
		Enabled:       true,
	})
	mustNoErr(t, "upsert partner key", err)
	resolved, err := d.ResolveGatewayPartnerKeys(domID, "cfo@partner.example", GatewayKeyKindSMIMECert)
	mustNoErr(t, "resolve partner keys", err)
	wantEq(t, "partner keys count", len(resolved), 1)
	wantEq(t, "partner key id", resolved[0].ID, pk.ID)

	mustNoErr(t, "record event", d.RecordGatewayEncryptionEvent(GatewayEncryptionEvent{
		DomainID: domID, RuleID: emailRule.ID, Sender: "alice@gw.test",
		Recipient: "cfo@partner.example", Protocol: GatewayEncModeSMIME,
		Signed: true, Outcome: GatewayEncOutcomeEncrypted, KeySource: "partner_store",
	}))
	evs, err := d.ListGatewayEncryptionEvents(domID, 10)
	mustNoErr(t, "list events", err)
	wantEq(t, "events count", len(evs), 1)
	wantEq(t, "event outcome", evs[0].Outcome, GatewayEncOutcomeEncrypted)
}
