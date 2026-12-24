package openpgp

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
)

func genTestEntity(t *testing.T, name, email, algo string) (*openpgp.Entity, *openpgp.Entity) {
	t.Helper()
	pubArm, privArm, revArm, info, err := GenerateKey(name, email, algo, "test-pass-123", 365)
	if err != nil || info.Fingerprint == "" || revArm == "" {
		t.Fatalf("GenerateKey(%s) failed: %v", email, err)
	}
	pubEnt, _, err := ParsePublicKey(pubArm)
	if err != nil {
		t.Fatalf("ParsePublicKey failed: %v", err)
	}
	privEnt, _, err := ParsePrivateKey(privArm, "test-pass-123")
	if err != nil {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}
	return pubEnt, privEnt
}

func TestAutocryptHeaderBuildParseAndHostileInputs(t *testing.T) {
	// Source: Autocrypt Level 1.1 header syntax, 10 KiB limit, critical attrs, and UID match.
	alicePub, alicePriv := genTestEntity(t, "Alice", "alice@example.com", AlgoCurve25519)
	val, err := BuildAutocryptHeader("Alice@Example.COM", AutocryptPreferMutual, alicePub)
	if err != nil {
		t.Fatalf("BuildAutocryptHeader failed: %v", err)
	}
	if !strings.HasPrefix(val, "addr=alice@example.com; prefer-encrypt=mutual; keydata=") {
		t.Fatalf("unexpected header value: %q", val[:min(len(val), 90)])
	}
	parsed, ok := ParseAutocryptHeader("Autocrypt", val)
	if !ok || parsed.Addr != "alice@example.com" || parsed.PreferEncrypt != AutocryptPreferMutual {
		t.Fatalf("ParseAutocryptHeader failed: ok=%t parsed=%+v", ok, parsed)
	}
	if _, err := BuildAutocryptHeader("alice@example.com", AutocryptPreferMutual, alicePriv); err == nil {
		t.Fatal("expected private entity to be rejected in BuildAutocryptHeader")
	}
	bin, err := ExportPublicBinary(alicePub)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(bin)
	assertAutocryptAttrValidation(t, b64)
}

func assertAutocryptAttrValidation(t *testing.T, b64 string) {
	t.Helper()
	// Non-critical _foo attr must be ignored; unknown critical attr must fail.
	h, ok := ParseAutocryptHeader("Autocrypt", "addr=alice@example.com; _future=1; prefer-encrypt=invalid; keydata="+b64)
	if !ok || h.PreferEncrypt != AutocryptPreferNone {
		t.Fatalf("invalid prefer-encrypt should map to nopreference, got ok=%t pref=%q", ok, h.PreferEncrypt)
	}
	for _, bad := range []string{
		"addr=alice@example.com; future=1; keydata=" + b64,
		"addr=alice@example.com; keydata=" + b64 + "; prefer-encrypt=mutual",
		"addr=bob@example.com; keydata=" + b64,
		"addr=alice@example.com; keydata=" + strings.Repeat("A", MaxAutocryptHeaderBytes+1),
	} {
		if _, ok := ParseAutocryptHeader("Autocrypt", bad); ok {
			t.Fatalf("expected invalid header to be rejected: %.60s...", bad)
		}
	}
}

func mustTestPublicEntity(t *testing.T, name, email, algo string) *openpgp.Entity {
	t.Helper()
	pub, priv := genTestEntity(t, name, email, algo)
	if priv == nil {
		t.Fatalf("expected private entity for %s", email)
	}
	return pub
}

func TestAutocryptExtractRulesAndGossip(t *testing.T) {
	// Source: Autocrypt Level 1.1 Updating Peer State & Key Gossip.
	alicePub := mustTestPublicEntity(t, "Alice", "alice@example.com", AlgoCurve25519)
	aliceHdr, err := BuildAutocryptHeader("alice@example.com", AutocryptPreferMutual, alicePub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	msg := []byte("From: alice@example.com\r\nTo: bob@example.com\r\nDate: Thu, 24 Dec 2026 11:00:00 +0000\r\nAutocrypt: " + aliceHdr + "\r\n\r\nhi\r\n")
	from, eff, hdr, has, skip := ExtractValidAutocrypt(msg, now)
	if skip || !has || from != "alice@example.com" || hdr.PreferEncrypt != AutocryptPreferMutual || eff.Hour() != 11 {
		t.Fatalf("ExtractValidAutocrypt mismatch: from=%q eff=%v has=%t skip=%t", from, eff, has, skip)
	}
	assertAutocryptSkipRules(t, msg, aliceHdr, now)
	assertAutocryptGossipRules(t, msg)
}

func assertAutocryptSkipRules(t *testing.T, msg []byte, aliceHdr string, now time.Time) {
	t.Helper()
	// Multiple valid Autocrypt headers MUST be discarded.
	dup := InjectHeader(msg, "Autocrypt", aliceHdr)
	from, eff, hdr, hasDup, skip := ExtractValidAutocrypt(dup, now)
	if hasDup || skip {
		t.Fatal("multiple valid Autocrypt headers must be discarded")
	}
	if from == "" || eff.IsZero() || hdr.Addr != "" {
		t.Fatalf("unexpected duplicate result: from=%q eff=%v hdr=%+v", from, eff, hdr)
	}
	report := []byte("From: alice@example.com\r\nContent-Type: multipart/report; report-type=disposition-notification\r\nAutocrypt: " + aliceHdr + "\r\n\r\n")
	assertSkippedAutocrypt(t, "multipart/report", report, now)
	multiFrom := []byte("From: alice@example.com, carol@example.com\r\nAutocrypt: " + aliceHdr + "\r\n\r\n")
	assertSkippedAutocrypt(t, "multi-From", multiFrom, now)
	future := []byte("From: alice@example.com\r\nDate: Thu, 24 Dec 2030 11:00:00 +0000\r\n\r\n")
	assertFutureClampedAutocrypt(t, future, now)
}

func assertSkippedAutocrypt(t *testing.T, label string, raw []byte, now time.Time) {
	t.Helper()
	from, eff, hdr, has, skip := ExtractValidAutocrypt(raw, now)
	if !skip || has {
		t.Fatalf("%s must be skipped (skip=%t has=%t)", label, skip, has)
	}
	if from != "" || !eff.IsZero() || hdr.Addr != "" {
		t.Fatalf("%s skipped fields non-empty: from=%q eff=%v hdr=%+v", label, from, eff, hdr)
	}
}

func assertFutureClampedAutocrypt(t *testing.T, raw []byte, now time.Time) {
	t.Helper()
	from, effFut, hdr, has, skip := ExtractValidAutocrypt(raw, now)
	if skip || has || !effFut.Equal(now) {
		t.Fatalf("future date = %v (skip=%t has=%t), want clamped %v", effFut, skip, has, now)
	}
	if from == "" || hdr.Addr != "" {
		t.Fatalf("future message fields unexpected: from=%q hdr=%+v", from, hdr)
	}
}

func assertAutocryptGossipRules(t *testing.T, msg []byte) {
	t.Helper()
	bobPub := mustTestPublicEntity(t, "Bob", "bob@example.com", AlgoCurve25519)
	bobGossip, err := BuildAutocryptGossipHeader("bob@example.com", bobPub)
	if err != nil {
		t.Fatal(err)
	}
	carolPub := mustTestPublicEntity(t, "Carol", "carol@example.com", AlgoCurve25519)
	carolGossip, err := BuildAutocryptGossipHeader("carol@example.com", carolPub)
	if err != nil {
		t.Fatal(err)
	}
	inner := []byte("Autocrypt-Gossip: " + bobGossip + "\r\nAutocrypt-Gossip: " + carolGossip + "\r\nContent-Type: text/plain\r\n\r\nsecret\r\n")
	got := ExtractValidAutocryptGossip(msg, inner)
	if len(got) != 1 || got[0].Addr != "bob@example.com" {
		t.Fatalf("gossip extracted = %+v, want only bob@example.com", got)
	}
	if bytes.Contains([]byte(bobGossip), []byte("prefer-encrypt")) {
		t.Fatal("Autocrypt-Gossip must omit prefer-encrypt")
	}
}

func TestRecommendAutocrypt(t *testing.T) {
	// Source: Autocrypt Level 1.1 recommendations.
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if r := RecommendAutocrypt("mutual", []AutocryptPeerInfo{{Addr: "b@x.com", PreferEncrypt: "mutual", HasDirectKey: true}}, false, false, now); r != "encrypt" {
		t.Fatalf("mutual rec = %q, want encrypt", r)
	}
	if r := RecommendAutocrypt("nopreference", []AutocryptPeerInfo{{Addr: "b@x.com", PreferEncrypt: "mutual", HasDirectKey: true}}, false, false, now); r != "available" {
		t.Fatalf("nopref rec = %q, want available", r)
	}
	stale := AutocryptPeerInfo{Addr: "b@x.com", HasDirectKey: true, AutocryptTimestamp: now.Add(-40 * 24 * time.Hour).Unix(), LastSeen: now.Unix()}
	if r := RecommendAutocrypt("nopreference", []AutocryptPeerInfo{stale}, false, false, now); r != "discourage" {
		t.Fatalf("stale rec = %q, want discourage", r)
	}
	if r := RecommendAutocrypt("mutual", []AutocryptPeerInfo{{Addr: "b@x.com"}}, false, false, now); r != "disable" {
		t.Fatalf("missing key rec = %q, want disable", r)
	}
}

func TestHKPFormattingAndEscaping(t *testing.T) {
	// Source: draft-shaw-openpgp-hkp-00 §3.1.1 and §5.2.
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ent := mustTestPublicEntity(t, "Alice:Ops", "alice@example.com", AlgoCurve25519)
	arm, err := ExportPublicArmor(ent)
	if err != nil {
		t.Fatal(err)
	}
	info := InspectEntity(ent)
	if q := ParseHKPSearch("0x" + info.Fingerprint); q.Kind != HKPSearchHex || !MatchesHKPSearch(info, q, false) {
		t.Fatalf("fingerprint search failed: %+v", q)
	}
	if q := ParseHKPSearch("0x" + strings.Repeat("a", 32)); q.Kind != HKPSearchV3Unsupported || MatchesHKPSearch(info, q, false) {
		t.Fatalf("v3 fingerprint must be unsupported: %+v", q)
	}
	rec := BuildHKPRecord(ent, info, arm, now)
	mr := FormatHKPMachineIndex([]HKPKeyRecord{rec})
	if !strings.HasPrefix(mr, "info:1:1\npub:"+info.Fingerprint+":") || !strings.Contains(mr, "%3A") {
		t.Fatalf("unexpected MR index:\n%s", mr)
	}
	rec.Info.UserIDs = []string{"Alice:Ops <script>"}
	htmlOut := FormatHKPHumanIndex([]HKPKeyRecord{rec}, true)
	if strings.Contains(htmlOut, "<script>") || !strings.Contains(htmlOut, "&lt;script&gt;") {
		t.Fatalf("human HKP index did not escape HTML:\n%s", htmlOut)
	}
}
