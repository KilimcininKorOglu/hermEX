package antibec

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/idna"

	"hermex/internal/directory"
)

func baseTestPolicy() directory.AntiBECPolicy {
	return directory.AntiBECPolicy{
		ScopeType:             directory.AntiBECScopeGlobal,
		ExternalTagEnabled:    true,
		ExternalBannerEnabled: false,
		BECEnabled:            true,
		AutoProtectDirectory:  true,
		ProtectOwnDomains:     true,
		LookalikeMaxDistance:  1,
		VIPAction:             directory.AntiBECActionTag,
		LookalikeAction:       directory.AntiBECActionQuarantine,
	}
}

func TestEvaluateInternalAndAllowlist(t *testing.T) {
	pol := baseTestPolicy()
	pol.Allowlist = []string{"trusted@partner.example", "*.vendor.example", "exact.org"}

	internal := Evaluate(EvalInput{
		EnvelopeFrom:    "alice@acme.com",
		FromHeader:      `"Alice Kaya" <alice@acme.com>`,
		InternalDomains: []string{"acme.com"},
		Policy:          pol,
	})
	if internal.IsExternal || internal.StampExternal || internal.BECMatched {
		t.Fatalf("internal sender must not be flagged: %+v", internal)
	}
	assertAllowlistMatch(t, pol, "trusted@partner.example")
	assertAllowlistMatch(t, pol, "billing@sub.vendor.example")
	assertAllowlistMatch(t, pol, "ops@exact.org")

	spoofed := Evaluate(EvalInput{
		EnvelopeFrom:    "evil@outside.example",
		FromHeader:      `"Alice Kaya" <alice@acme.com>`,
		InternalDomains: []string{"acme.com"},
		Policy:          pol,
	})
	if !spoofed.IsExternal {
		t.Fatalf("mismatched envelope domain must be treated as external: %+v", spoofed)
	}
}

func assertAllowlistMatch(t *testing.T, pol directory.AntiBECPolicy, sender string) {
	t.Helper()
	res := Evaluate(EvalInput{
		EnvelopeFrom:    sender,
		FromHeader:      "Partner <" + sender + ">",
		InternalDomains: []string{"acme.com"},
		Policy:          pol,
	})
	if !res.IsExternal || !res.Allowlisted || res.StampExternal || res.BECMatched {
		t.Fatalf("allowlisted sender %s unexpected result: %+v", sender, res)
	}
}

func TestEvaluateDisplaySpoofAndVIPImpersonation(t *testing.T) {
	pol := baseTestPolicy()
	pol.VIPAction = directory.AntiBECActionJunk
	vips := []VIPCandidate{
		{DisplayName: "Ahmet Yılmaz", Email: "ahmet@acme.com", Aliases: []string{"CEO Office"}},
	}

	embedded := Evaluate(EvalInput{
		EnvelopeFrom:    "scam@evil.test",
		FromHeader:      `"ceo@acme.com" <scam@evil.test>`,
		InternalDomains: []string{"acme.com"},
		Policy:          pol,
	})
	if !embedded.BECMatched || embedded.MatchType != MatchDisplayEmailSpoof || embedded.Action != directory.AntiBECActionJunk {
		t.Fatalf("expected embedded display email spoof: %+v", embedded)
	}

	impersonated := Evaluate(EvalInput{
		EnvelopeFrom:    "attacker@gmail.test",
		FromHeader:      "\"Ahm\u0435t Y\u200bilmaz\" <attacker@gmail.test>",
		InternalDomains: []string{"acme.com"},
		Policy:          pol,
		VIPs:            vips,
	})
	if !impersonated.BECMatched || impersonated.MatchType != MatchVIPImpersonation || impersonated.MatchedTarget != "Ahmet Yılmaz" {
		t.Fatalf("expected confusable/zero-width VIP impersonation match: %+v", impersonated)
	}
}

func TestEvaluateHomographLookalikeAndBrandCombo(t *testing.T) {
	pol := baseTestPolicy()
	pol.LookalikeAction = directory.AntiBECActionQuarantine

	punyHost, pErr := idna.Lookup.ToASCII("\u0430cme-corp.com")
	if pErr != nil || !strings.HasPrefix(punyHost, "xn--") {
		t.Fatalf("failed to generate valid punycode homograph: %q err=%v", punyHost, pErr)
	}
	cases := []struct {
		name     string
		from     string
		replyTo  string
		wantType string
	}{
		{name: "cyrillic_unicode", from: "pay@\u0430cme-corp.com", wantType: MatchHomographDomain},
		{name: "punycode_xn", from: "pay@" + punyHost, wantType: MatchHomographDomain},
		{name: "ascii_confusable_rn", from: "hr@acrne-corp.com", wantType: MatchLookalikeDomain},
		{name: "damerau_typo", from: "hr@acem-corp.com", wantType: MatchLookalikeDomain},
		{name: "brand_combo_suffix", from: "hr@acme-corp-billing.com", wantType: MatchLookalikeDomain},
		{name: "reply_to_lookalike", from: "info@neutral.example", replyTo: "finance@acm3-corp.com", wantType: MatchLookalikeDomain},
	}
	for i := range cases {
		tc := cases[i]
		res := Evaluate(EvalInput{
			EnvelopeFrom:    tc.from,
			FromHeader:      tc.from,
			ReplyToHeader:   tc.replyTo,
			InternalDomains: []string{"acme-corp.com"},
			Policy:          pol,
		})
		if !res.BECMatched || res.MatchType != tc.wantType || res.Action != directory.AntiBECActionQuarantine {
			t.Fatalf("case %s: got %+v want match_type=%s action=quarantine", tc.name, res, tc.wantType)
		}
	}
}

func TestHeadersStripStampBannerAndSMIMEPreserve(t *testing.T) {
	spoofed := []byte("From: ext@evil.test\r\nX-Hermex-External: false\r\nX-Hermex-BEC-Alert: none\r\n folded\r\nSubject: Wire Transfer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello body\r\n")
	stripped := StripUntrustedHeaders(spoofed)
	if bytes.Contains(stripped, []byte("X-Hermex-External")) || bytes.Contains(stripped, []byte("X-Hermex-BEC-Alert")) || bytes.Contains(stripped, []byte("folded")) {
		t.Fatalf("untrusted headers were not stripped cleanly: %q", string(stripped))
	}

	res := EvalResult{
		IsExternal:    true,
		StampExternal: true,
		ApplyBanner:   true,
		BECMatched:    true,
		MatchType:     MatchVIPImpersonation,
		MatchedTarget: "Jane CEO",
		Reason:        "Display name mimics Jane CEO",
		Action:        directory.AntiBECActionTag,
	}
	stamped := StampHeaders(spoofed, res)
	hdrs := ExtractSecurityHeaders(stamped)
	if !hdrs.External || hdrs.BECAlert != MatchVIPImpersonation || hdrs.BECTarget != "Jane CEO" || hdrs.BECAction != directory.AntiBECActionTag {
		t.Fatalf("extracted security headers mismatch: %+v", hdrs)
	}

	bannered := ApplyBanners(stamped, "ext@evil.test", baseTestPolicy(), res)
	if !strings.Contains(string(bannered), "WARNING (Potential Impersonation / Spoofing)") {
		t.Fatalf("expected Anti-BEC warning banner in plain text body: %q", string(bannered))
	}

	signed := []byte("From: ext@evil.test\r\nSubject: Signed\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\n\r\nBINARYSIGDATA\r\n")
	signedOut := ApplyBanners(signed, "ext@evil.test", baseTestPolicy(), res)
	if !bytes.Equal(signedOut, signed) {
		t.Fatalf("S/MIME signed message must stay untouched on banner prepend")
	}
}

func TestPrependSubjectPrefixIdempotentRFC2047(t *testing.T) {
	raw := []byte("From: ext@evil.test\r\nSubject: =?utf-8?Q?Fatura_=C3=96deme?=\r\n\r\nBody\r\n")
	once := PrependSubjectPrefix(raw, "[DIŞ]")
	twice := PrependSubjectPrefix(once, "[DIŞ]")
	if !bytes.Equal(once, twice) {
		t.Fatalf("subject prefix must be idempotent: once=%q twice=%q", string(once), string(twice))
	}
	if !bytes.Contains(once, []byte("=?utf-8?")) {
		t.Fatalf("non-ASCII prefixed subject must be RFC 2047 encoded: %q", string(once))
	}
}
