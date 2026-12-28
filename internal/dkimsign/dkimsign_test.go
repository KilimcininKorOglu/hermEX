package dkimsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"hermex/internal/logging"
)

// generated runs GenerateKey and consumes both results: the private key must
// parse, and the record's p= must be that key's public half (RFC 6376 section
// 3.6.1; the raw 32 bytes for Ed25519, RFC 8463 section 4), so a record that
// published another key would fail here rather than at every receiver.
func generated(t *testing.T, keyType string) (privPEM []byte, dnsTXT string) {
	t.Helper()
	privPEM, dnsTXT, err := GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := parsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("generated private key does not parse: %v", err)
	}
	var pub []byte
	if edPub, ok := signer.Public().(ed25519.PublicKey); ok {
		pub = edPub
	} else if pub, err = x509.MarshalPKIXPublicKey(signer.Public()); err != nil {
		t.Fatalf("marshal the public key: %v", err)
	}
	if got, want := PublicKeyPayload(dnsTXT), base64.StdEncoding.EncodeToString(pub); got != want {
		t.Fatalf("record p= = %q, want the generated key's public half %q", got, want)
	}
	return privPEM, dnsTXT
}

// generatedRecord is generated for a caller that needs only the DNS record.
func generatedRecord(t *testing.T, keyType string) string {
	t.Helper()
	privPEM, dnsTXT := generated(t, keyType)
	if len(privPEM) == 0 {
		t.Fatal("GenerateKey returned an empty private key beside its record")
	}
	return dnsTXT
}

// generatedKey is generated for a caller that needs only the private key.
func generatedKey(t *testing.T, keyType string) []byte {
	t.Helper()
	privPEM, dnsTXT := generated(t, keyType)
	if dnsTXT == "" {
		t.Fatal("GenerateKey returned an empty record beside its private key")
	}
	return privPEM
}

// fakeKeys serves one domain's key.
type fakeKeys struct {
	domain   string
	privPEM  []byte
	selector string
	err      error
}

func (f fakeKeys) DKIMKey(domain string) ([]byte, string, bool, error) {
	if f.err != nil {
		// A key and found=true beside the error, so only the error check stands
		// between a failed lookup and a signature: !found cannot hide its loss.
		return f.privPEM, f.selector, true, f.err
	}
	if domain == f.domain {
		return f.privPEM, f.selector, true, nil
	}
	return nil, "", false, nil
}

const testMsg = "From: Alice <alice@example.com>\r\n" +
	"To: bob@remote.test\r\n" +
	"Subject: hello there\r\n" +
	"Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n" +
	"Message-ID: <m1@example.com>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"BODYTOKEN this is the message body\r\n"

// TestSignVerifies is the load-bearing test: a signed message verifies against the
// generated public key, tampering the body breaks it, and d= is the From-header domain.
// The LookupTXT only answers for sel1._domainkey.example.com, so a wrong d= or selector
// would itself fail verification.
func TestSignVerifies(t *testing.T) {
	privPEM, dnsTXT, err := GenerateKey(KeyRSA)
	if err != nil {
		t.Fatal(err)
	}
	s := &Signer{Keys: fakeKeys{domain: "example.com", privPEM: privPEM, selector: "sel1"}}
	signed := s.Sign([]byte(testMsg))
	if bytes.Equal(signed, []byte(testMsg)) {
		t.Fatal("message was not signed")
	}

	lookup := func(name string) ([]string, error) {
		if name == "sel1._domainkey.example.com" {
			return []string{dnsTXT}, nil
		}
		return nil, fmt.Errorf("unexpected DKIM lookup %q (wrong d= or selector)", name)
	}
	verify := func(raw []byte) []*dkim.Verification {
		vs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{LookupTXT: lookup})
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return vs
	}

	vs := verify(signed)
	if len(vs) != 1 {
		t.Fatalf("got %d verifications, want 1", len(vs))
	}
	if vs[0].Err != nil {
		t.Errorf("signed message must verify, got %v", vs[0].Err)
	}
	if vs[0].Domain != "example.com" {
		t.Errorf("d= = %q, want the From-header domain example.com", vs[0].Domain)
	}

	// Tampering one body byte must break the body hash → verification fails.
	tampered := bytes.Replace(signed, []byte("BODYTOKEN"), []byte("TAMPERED!"), 1)
	if vt := verify(tampered); vt[0].Err == nil {
		t.Error("a tampered body must fail DKIM verification")
	}
}

// TestSignVerifiesEd25519 proves the Ed25519 option is a working signing key, not just a
// different record: the signer picks the algorithm from the stored key, and the published
// record verifies the signature it produced.
func TestSignVerifiesEd25519(t *testing.T) {
	privPEM, dnsTXT, err := GenerateKey(KeyEd25519)
	if err != nil {
		t.Fatal(err)
	}
	s := &Signer{Keys: fakeKeys{domain: "example.com", privPEM: privPEM, selector: "sel1"}}
	signed := s.Sign([]byte(testMsg))
	if bytes.Equal(signed, []byte(testMsg)) {
		t.Fatal("message was not signed")
	}
	lookup := func(name string) ([]string, error) {
		if name == "sel1._domainkey.example.com" {
			return []string{dnsTXT}, nil
		}
		return nil, fmt.Errorf("unexpected DKIM lookup %q (wrong d= or selector)", name)
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(signed), &dkim.VerifyOptions{LookupTXT: lookup})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(vs) != 1 {
		t.Fatalf("got %d verifications, want 1", len(vs))
	}
	if vs[0].Err != nil {
		t.Errorf("an Ed25519-signed message must verify, got %v", vs[0].Err)
	}
}

// TestGenerateKeyTagsRSA proves the RSA record names its own algorithm.
func TestGenerateKeyTagsRSA(t *testing.T) {
	dnsTXT := generatedRecord(t, KeyRSA)
	if !strings.Contains(dnsTXT, "k=rsa") {
		t.Errorf("record = %q, want a k=rsa tag", dnsTXT)
	}
}

// TestGenerateKeyDefaultsToRSA proves an empty key type is the interoperable default, so a
// form that omits the field keeps producing the key every receiver verifies.
func TestGenerateKeyDefaultsToRSA(t *testing.T) {
	dnsTXT := generatedRecord(t, "")
	if !strings.Contains(dnsTXT, "k=rsa") {
		t.Errorf("record = %q, want a k=rsa tag", dnsTXT)
	}
}

// TestGenerateKeyTagsEd25519 proves the Ed25519 record names its own algorithm.
func TestGenerateKeyTagsEd25519(t *testing.T) {
	dnsTXT := generatedRecord(t, KeyEd25519)
	if !strings.Contains(dnsTXT, "k=ed25519") {
		t.Errorf("record = %q, want a k=ed25519 tag", dnsTXT)
	}
}

// TestGenerateKeyEd25519PublishesRawKey is the shape that a verifier enforces: RFC 8463
// puts the raw 32-byte public key in p=, and a DER-wrapped one is rejected outright.
func TestGenerateKeyEd25519PublishesRawKey(t *testing.T) {
	dnsTXT := generatedRecord(t, KeyEd25519)
	raw, err := base64.StdEncoding.DecodeString(PublicKeyPayload(dnsTXT))
	if err != nil {
		t.Fatalf("p= is not base64: %v", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		t.Errorf("p= decodes to %d bytes, want the raw %d-byte public key", len(raw), ed25519.PublicKeySize)
	}
}

// TestGenerateKeyRejectsUnknownType proves an unknown algorithm is refused rather than
// silently answered with an RSA key the operator did not ask for.
func TestGenerateKeyRejectsUnknownType(t *testing.T) {
	privPEM, dnsTXT, err := GenerateKey("dsa")
	if err == nil {
		t.Error("an unknown key type must be an error")
	}
	if len(privPEM) != 0 || dnsTXT != "" {
		t.Errorf("a refused key type returned a key (%d bytes) or record %q; want neither", len(privPEM), dnsTXT)
	}
}

// TestPublicKeyPayload covers the p= extraction the panel copies as a bare key.
func TestPublicKeyPayload(t *testing.T) {
	if got := PublicKeyPayload("v=DKIM1; k=rsa; p=ABCDEF"); got != "ABCDEF" {
		t.Errorf("payload = %q, want ABCDEF", got)
	}
}

// TestPublicKeyPayloadWithoutTag proves a record carrying no p= yields an empty string
// instead of a wrong tag's value.
func TestPublicKeyPayloadWithoutTag(t *testing.T) {
	if got := PublicKeyPayload("v=DKIM1; k=rsa"); got != "" {
		t.Errorf("payload = %q, want an empty string", got)
	}
}

// TestSignFailsOpen proves signing never blocks delivery: a domain with no key, and a
// stored key that is malformed, both yield the original message unchanged.
func TestSignFailsOpen(t *testing.T) {
	privPEM := generatedKey(t, KeyRSA)

	t.Run("no key for domain", func(t *testing.T) {
		s := &Signer{Keys: fakeKeys{domain: "other.test", privPEM: privPEM, selector: "s"}}
		if got := s.Sign([]byte(testMsg)); !bytes.Equal(got, []byte(testMsg)) {
			t.Error("a message from a domain with no key must be returned unsigned")
		}
	})
	t.Run("malformed key", func(t *testing.T) {
		s := &Signer{Keys: fakeKeys{domain: "example.com", privPEM: []byte("not a pem key"), selector: "s"}}
		if got := s.Sign([]byte(testMsg)); !bytes.Equal(got, []byte(testMsg)) {
			t.Error("a malformed key must yield the original message, not a failed delivery")
		}
	})
	t.Run("lookup error", func(t *testing.T) {
		s := &Signer{Keys: fakeKeys{privPEM: privPEM, selector: "s", err: fmt.Errorf("db down")}}
		if got := s.Sign([]byte(testMsg)); !bytes.Equal(got, []byte(testMsg)) {
			t.Error("a key-lookup error must yield the original message")
		}
	})
}

// captureSink collects the events a Signer emits.
type captureSink struct{ events []logging.Event }

func (s *captureSink) Write(e logging.Event) { s.events = append(s.events, e) }

// TestSignRecordsASwallowedFailure proves a signing failure the mail path swallows
// still reaches the log with its domain and stage: mail leaves unsigned and fails
// DMARC at the receiver, and the record is the operator's only view of why. A
// domain with no key is not a failure and must stay silent.
func TestSignRecordsASwallowedFailure(t *testing.T) {
	for _, c := range []struct {
		name, stage string
		keys        fakeKeys
	}{
		{"malformed key", "key", fakeKeys{domain: "example.com", privPEM: []byte("not a pem key"), selector: "s"}},
		{"lookup error", "lookup", fakeKeys{err: fmt.Errorf("db down")}},
	} {
		sink := &captureSink{}
		(&Signer{Keys: c.keys, Logger: logging.New(sink)}).Sign([]byte(testMsg))
		if len(sink.events) != 1 {
			t.Fatalf("%s: %d events, want 1", c.name, len(sink.events))
		}
		e := sink.events[0]
		if e.Name != "dkim.sign.error" || e.Level != logging.LevelError || e.Fields["domain"] != "example.com" || e.Fields["stage"] != c.stage || e.Err == "" {
			t.Errorf("%s: event = %+v, want dkim.sign.error at error level for example.com, stage %s, with the error", c.name, e, c.stage)
		}
	}

	sink := &captureSink{}
	(&Signer{Keys: fakeKeys{domain: "other.test"}, Logger: logging.New(sink)}).Sign([]byte(testMsg))
	if len(sink.events) != 0 {
		t.Errorf("a domain with no key logged %d events, want none", len(sink.events))
	}
}

// TestFromHeaderDomain covers the d= source: the first From address's domain,
// lower-cased, and empty for a missing or unparseable header.
func TestFromHeaderDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"From: Alice <alice@example.com>\r\n\r\nbody", "example.com"},
		{"From: bob@MixedCase.COM\r\n\r\nbody", "mixedcase.com"},
		{"Subject: no from\r\n\r\nbody", ""},
		{"From: not-an-address\r\n\r\nbody", ""},
	}
	for _, c := range cases {
		if got := fromHeaderDomain([]byte(c.in)); got != c.want {
			t.Errorf("fromHeaderDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

type fakeMultiKeys struct {
	keys []SigningKeyMaterial
	err  error
}

func (f fakeMultiKeys) DKIMKey(string) ([]byte, string, bool, error) {
	if len(f.keys) == 0 {
		return nil, "", false, f.err
	}
	return f.keys[0].PrivPEM, f.keys[0].Selector, true, f.err
}

func (f fakeMultiKeys) DKIMKeys(string) ([]SigningKeyMaterial, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.keys, nil
}

func TestDualSignRFC8463OrderAndIndependentVerification(t *testing.T) {
	rsaPEM, rsaTXT := generated(t, KeyRSA)
	edPEM, edTXT := generated(t, KeyEd25519)
	keys := fakeMultiKeys{keys: []SigningKeyMaterial{
		{PrivPEM: rsaPEM, Selector: "rsa2026", KeyType: KeyRSA},
		{PrivPEM: edPEM, Selector: "ed2026", KeyType: KeyEd25519},
	}}
	signed := (&Signer{Keys: keys}).Sign([]byte(testMsg))
	assertDualSignaturesVerify(t, signed, rsaTXT, edTXT)
}

func assertDualSignaturesVerify(t *testing.T, signed []byte, rsaTXT, edTXT string) {
	t.Helper()
	raw := string(signed)
	edIdx := strings.Index(raw, "a=ed25519-sha256")
	rsaIdx := strings.Index(raw, "a=rsa-sha256")
	if edIdx < 0 || rsaIdx < 0 || edIdx > rsaIdx {
		t.Fatalf("expected ed25519 signature above rsa signature (RFC 8463 Appendix A.3), edIdx=%d rsaIdx=%d", edIdx, rsaIdx)
	}
	if !bytes.HasSuffix(signed, []byte(testMsg)) {
		t.Fatal("dual signing did not preserve original message body verbatim")
	}
	lookup := dualTestLookup(rsaTXT, edTXT)
	assertDualVerifyOK(t, signed, lookup)
	assertDualTamperedFails(t, signed, lookup)
}

func dualTestLookup(rsaTXT, edTXT string) func(string) ([]string, error) {
	return func(name string) ([]string, error) {
		switch name {
		case "rsa2026._domainkey.example.com":
			return []string{rsaTXT}, nil
		case "ed2026._domainkey.example.com":
			return []string{edTXT}, nil
		default:
			return nil, fmt.Errorf("unexpected lookup %q", name)
		}
	}
}

func assertDualVerifyOK(t *testing.T, signed []byte, lookup func(string) ([]string, error)) {
	t.Helper()
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(signed), &dkim.VerifyOptions{LookupTXT: lookup})
	if err != nil {
		t.Fatalf("verify dual signed message: %v", err)
	}
	if len(vs) != 2 || vs[0].Err != nil || vs[1].Err != nil {
		t.Fatalf("expected 2 valid signatures, got %+v", vs)
	}
}

func assertDualTamperedFails(t *testing.T, signed []byte, lookup func(string) ([]string, error)) {
	t.Helper()
	tampered := bytes.Replace(signed, []byte("BODYTOKEN"), []byte("TAMPERED!"), 1)
	tvs, err := dkim.VerifyWithOptions(bytes.NewReader(tampered), &dkim.VerifyOptions{LookupTXT: lookup})
	if err != nil || len(tvs) != 2 || tvs[0].Err == nil || tvs[1].Err == nil {
		t.Fatalf("expected both signatures to fail on tampered body, got %+v (err=%v)", tvs, err)
	}
}

func TestDualSignFailOpenPerSignature(t *testing.T) {
	rsaPEM, rsaTXT := generated(t, KeyRSA)
	sink := &captureSink{}
	keys := fakeMultiKeys{keys: []SigningKeyMaterial{
		{PrivPEM: []byte("corrupt-pem"), Selector: "ed2026", KeyType: KeyEd25519},
		{PrivPEM: rsaPEM, Selector: "rsa2026", KeyType: KeyRSA},
	}}
	signed := (&Signer{Keys: keys, Logger: logging.New(sink)}).Sign([]byte(testMsg))
	if len(sink.events) != 1 || sink.events[0].Fields["stage"] != "key" {
		t.Fatalf("expected 1 key error log event, got %+v", sink.events)
	}
	lookup := func(name string) ([]string, error) {
		if name == "rsa2026._domainkey.example.com" {
			return []string{rsaTXT}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %q", name)
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(signed), &dkim.VerifyOptions{LookupTXT: lookup})
	if err != nil || len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("expected valid RSA signature despite broken Ed25519 key, got %+v (err=%v)", vs, err)
	}
}

func TestSigningKeyARCSelectionPrefersRSA(t *testing.T) {
	rsaPEM, rsaTXT := generated(t, KeyRSA)
	edPEM, edTXT := generated(t, KeyEd25519)
	if rsaTXT == "" || edTXT == "" {
		t.Fatal("generated empty DNS TXT")
	}
	both := fakeMultiKeys{keys: []SigningKeyMaterial{
		{PrivPEM: edPEM, Selector: "ed2026", KeyType: KeyEd25519},
		{PrivPEM: rsaPEM, Selector: "rsa2026", KeyType: KeyRSA},
	}}
	assertARCKeySelected(t, both, "rsa2026")
	edOnly := fakeMultiKeys{keys: []SigningKeyMaterial{
		{PrivPEM: edPEM, Selector: "ed2026", KeyType: KeyEd25519},
	}}
	assertARCKeySelected(t, edOnly, "ed2026")
}

func assertARCKeySelected(t *testing.T, keys KeyProvider, wantSel string) {
	t.Helper()
	key, sel, found, err := SigningKey(keys, "example.com")
	if err != nil || !found || sel != wantSel || key == nil {
		t.Fatalf("ARC SigningKey = (sel=%q found=%v err=%v), want %s", sel, found, err, wantSel)
	}
}
