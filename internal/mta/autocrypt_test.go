package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	hxpgp "hermex/internal/openpgp"
)

func seedOpenPGPAccount(t *testing.T, addr, prefer string, enabled bool) string {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	pub, priv, rev, _, err := hxpgp.GenerateKey("User", addr, hxpgp.AlgoCurve25519, "pass-1234", 365)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	en := enabled
	if err := st.SetOpenPGPIdentity(objectstore.OpenPGPIdentity{
		Mode: "server", PublicKey: pub, PrivateKey: priv, Revocation: rev,
		AutocryptEnabled: &en, PreferEncrypt: prefer,
	}); err != nil {
		t.Fatalf("set identity: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dir
}

func TestAutocryptOutboundInjectionAndDomainGate(t *testing.T) {
	// Source: Autocrypt Level 1.1 outbound emission and approved per-domain/per-user gating.
	aliceDir := seedOpenPGPAccount(t, "alice@ac.test", hxpgp.AutocryptPreferMutual, true)
	bobDir := seedOpenPGPAccount(t, "bob@ac.test", hxpgp.AutocryptPreferMutual, false)
	accs := directory.StaticAccounts{
		"alice@ac.test": {MailboxPath: aliceDir},
		"bob@ac.test":   {MailboxPath: bobDir},
	}
	raw := []byte("From: alice@ac.test\r\nTo: ext@far.test\r\nSubject: Hi\r\n\r\nhello\r\n")

	EnableSMIMELifecycle(&fakeSMIMEGatewayDir{domains: []directory.DomainInfo{{ID: 1, Name: "ac.test", Status: 0, AutocryptEnabled: false}}}, accs, nil, nil)
	t.Cleanup(func() { EnableSMIMELifecycle(nil, nil, nil, nil) })
	if got := injectOutboundAutocrypt(accs, "alice@ac.test", raw); hxpgp.HasHeader(got, "Autocrypt") {
		t.Fatal("Autocrypt header emitted when domain autocrypt_enabled=false")
	}

	EnableSMIMELifecycle(&fakeSMIMEGatewayDir{domains: []directory.DomainInfo{{ID: 1, Name: "ac.test", Status: 0, AutocryptEnabled: true}}}, accs, nil, nil)
	out := injectOutboundAutocrypt(accs, "alice@ac.test", raw)
	from, _, hdr, has, skip := hxpgp.ExtractValidAutocrypt(out, time.Now().UTC())
	if skip || !has || from != "alice@ac.test" || hdr.PreferEncrypt != hxpgp.AutocryptPreferMutual {
		t.Fatalf("injected Autocrypt invalid: from=%q has=%t skip=%t pref=%q", from, has, skip, hdr.PreferEncrypt)
	}
	if got := injectOutboundAutocrypt(accs, "bob@ac.test", []byte("From: bob@ac.test\r\n\r\nhi\r\n")); hxpgp.HasHeader(got, "Autocrypt") {
		t.Fatal("Autocrypt header emitted when user opted out")
	}
}

func TestAutocryptInboundPeerStateRules(t *testing.T) {
	// Source: Autocrypt Level 1.1 Updating Peer State (ordering, spam ignore, report ignore).
	aliceDir := seedOpenPGPAccount(t, "alice@ac.test", hxpgp.AutocryptPreferMutual, true)
	bobDir := seedOpenPGPAccount(t, "bob@ac.test", hxpgp.AutocryptPreferNone, true)
	accs := directory.StaticAccounts{"alice@ac.test": {MailboxPath: aliceDir}, "bob@ac.test": {MailboxPath: bobDir}}
	EnableSMIMELifecycle(&fakeSMIMEGatewayDir{domains: []directory.DomainInfo{{ID: 1, Name: "ac.test", Status: 0, AutocryptEnabled: true}}}, accs, nil, nil)
	t.Cleanup(func() { EnableSMIMELifecycle(nil, nil, nil, nil) })

	aliceRaw := injectOutboundAutocrypt(accs, "alice@ac.test", []byte("From: alice@ac.test\r\nTo: bob@ac.test\r\nDate: Thu, 24 Dec 2026 12:00:00 +0000\r\n\r\nhi\r\n"))
	tNew := time.Date(2026, 12, 24, 12, 5, 0, 0, time.UTC)
	// Spam delivery MUST be ignored.
	processInboundAutocrypt(accs, "bob@ac.test", bobDir, aliceRaw, tNew, true, nil)
	st, err := objectstore.OpenExisting(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	if _, ok, gErr := st.GetAutocryptPeer("alice@ac.test"); gErr != nil || ok {
		t.Fatalf("spam delivery must not record Autocrypt peer: ok=%t err=%v", ok, gErr)
	}
	assertInboundAutocryptUpdateAndOrder(t, accs, st, bobDir, aliceRaw, tNew)
}

func assertInboundAutocryptUpdateAndOrder(t *testing.T, accs directory.StaticAccounts, st *objectstore.Store, bobDir string, aliceRaw []byte, tNew time.Time) {
	t.Helper()
	// Accepted delivery records direct key and prefer-encrypt=mutual.
	processInboundAutocrypt(accs, "bob@ac.test", bobDir, aliceRaw, tNew, false, nil)
	peer, ok, err := st.GetAutocryptPeer("alice@ac.test")
	if err != nil || !ok || peer.PreferEncrypt != hxpgp.AutocryptPreferMutual || peer.PublicKey == "" {
		t.Fatalf("peer record unexpected: ok=%t err=%v peer=%+v", ok, err, peer)
	}
	// Older message without header MUST NOT overwrite timestamp or key.
	older := []byte("From: alice@ac.test\r\nTo: bob@ac.test\r\nDate: Wed, 23 Dec 2026 12:00:00 +0000\r\n\r\nold\r\n")
	processInboundAutocrypt(accs, "bob@ac.test", bobDir, older, tNew, false, nil)
	after, _, err := st.GetAutocryptPeer("alice@ac.test")
	if err != nil || after.AutocryptTimestamp != peer.AutocryptTimestamp || after.PublicKey != peer.PublicKey {
		t.Fatalf("older message altered peer state: %+v vs %+v", after, peer)
	}
}
