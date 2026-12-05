package transportrule

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"golang.org/x/text/encoding/charmap"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
	pgplib "hermex/internal/openpgp"
)

func testDisclaimerItem(id int64, loc, fb, htmlTpl, textTpl string) directory.AppliedDisclaimer {
	return directory.AppliedDisclaimer{
		RuleID:   id,
		RuleName: "Corporate Footer",
		Op: directory.DisclaimerOp{
			Location:       loc,
			HTML:           htmlTpl,
			Text:           textTpl,
			FallbackAction: fb,
		},
	}
}

func testProfileFull() map[string]string {
	return map[string]string{
		"name":         `Alice <Kaya>`,
		"givenname":    "Alice",
		"surname":      "Kaya",
		"title":        "Lead & Architect",
		"company":      "HermesDNS",
		"department":   "Engineering",
		"office":       "Istanbul",
		"office_phone": "+90 212 555 0101",
		"mobile_phone": "+90 532 555 0102",
		"email":        "alice@acme.test",
		"domain":       "acme.test",
	}
}

func TestDisclaimerPlaceholdersEscapingAndPlainGeneration(t *testing.T) {
	raw := []byte("From: alice@acme.test\r\nTo: bob@ext.test\r\nSubject: Proposal\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello Bob.\r\n")
	disc := testDisclaimerItem(7, directory.DisclaimerAppend, directory.DisclaimerFallbackIgnore,
		`<p><strong>{name}</strong> ({givenname} {surname}) - {title} | {company} / {department} / {office} | Tel:{office_phone} Mob:{mobile_phone} &lt;{email} @ {domain}&gt;</p>`,
		"",
	)
	res := ApplyDisclaimers(raw, "alice@acme.test", testProfileFull(), []directory.AppliedDisclaimer{disc})
	if res.Outcome != DisclaimerApplied {
		t.Fatalf("Outcome = %s, want %s", res.Outcome, DisclaimerApplied)
	}
	p := hxmime.ParseStructure(res.Raw)
	txt, err := p.DecodedText()
	if err != nil {
		t.Fatalf("DecodedText: %v", err)
	}
	for _, want := range []string{
		"Hello Bob.",
		"Alice <Kaya> (Alice Kaya) - Lead & Architect | HermesDNS / Engineering / Istanbul",
		"Tel:+90 212 555 0101 Mob:+90 532 555 0102 <alice@acme.test @ acme.test>",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("plain body missing %q\nbody=%q", want, txt)
		}
	}

	htmlRaw := []byte("From: alice@acme.test\r\nTo: bob@ext.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Body</p></body></html>\r\n")
	hRes := ApplyDisclaimers(htmlRaw, "alice@acme.test", testProfileFull(), []directory.AppliedDisclaimer{disc})
	hp := hxmime.ParseStructure(hRes.Raw)
	hTxt, err := hp.DecodedText()
	if err != nil {
		t.Fatalf("HTML DecodedText: %v", err)
	}
	if !strings.Contains(hTxt, "Alice &lt;Kaya&gt;") || !strings.Contains(hTxt, "Lead &amp; Architect") {
		t.Errorf("HTML placeholders were not escaped: %q", hTxt)
	}
	if !strings.Contains(hTxt, `<div data-hermex-disclaimer="7">`) {
		t.Errorf("missing marker div: %q", hTxt)
	}
	if !strings.HasSuffix(strings.TrimSpace(hTxt), "</body></html>") {
		t.Errorf("disclaimer not inserted before </body>: %q", hTxt)
	}
}

func TestDisclaimerPrependHTMLAndISO88599Base64(t *testing.T) {
	isoBytes, err := charmap.ISO8859_9.NewEncoder().Bytes([]byte("Merhaba Dünya, ödeme onayı."))
	if err != nil {
		t.Fatalf("encode iso-8859-9: %v", err)
	}
	raw := []byte("From: ext@far.test\r\nTo: alice@acme.test\r\nSubject: External\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=iso-8859-9\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(isoBytes) + "\r\n")
	banner := testDisclaimerItem(3, directory.DisclaimerPrepend, directory.DisclaimerFallbackIgnore,
		`<p>EXTERNAL SENDER CAUTION</p>`, "[DIKKAT] Dis kaynakli ileti")
	res := ApplyDisclaimers(raw, "ext@far.test", map[string]string{"email": "ext@far.test"}, []directory.AppliedDisclaimer{banner})
	if res.Outcome != DisclaimerApplied {
		t.Fatalf("Outcome = %s", res.Outcome)
	}
	txt, err := hxmime.ParseStructure(res.Raw).DecodedText()
	if err != nil {
		t.Fatalf("DecodedText: %v", err)
	}
	if !strings.HasPrefix(txt, "[DIKKAT] Dis kaynakli ileti") || !strings.Contains(txt, "Merhaba Dünya, ödeme onayı.") {
		t.Fatalf("unexpected prepended iso-8859-9 text: %q", txt)
	}

	htmlRaw := []byte("From: ext@far.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body class=\"m\"><p>Hi</p></body></html>")
	hRes := ApplyDisclaimers(htmlRaw, "ext@far.test", nil, []directory.AppliedDisclaimer{banner})
	hTxt, err := hxmime.ParseStructure(hRes.Raw).DecodedText()
	if err != nil {
		t.Fatalf("HTML DecodedText: %v", err)
	}
	idxBanner := strings.Index(hTxt, "EXTERNAL SENDER CAUTION")
	idxHi := strings.Index(hTxt, "<p>Hi</p>")
	if idxBanner < 0 || idxHi < 0 || idxBanner > idxHi {
		t.Fatalf("prepend did not place banner before body content: %q", hTxt)
	}
}

func TestDisclaimerMultipartAlternativeRelatedAndMixed(t *testing.T) {
	cidBytes := "PNGDATA_CID_UNCHANGED"
	txtAttBytes := "Attachment text file must remain untouched"
	raw := []byte("From: alice@acme.test\r\nTo: bob@ext.test\r\nSubject: Multi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"MIX\"\r\n\r\n" +
		"--MIX\r\n" +
		"Content-Type: multipart/alternative; boundary=\"ALT\"\r\n\r\n" +
		"--ALT\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Plain hello\r\n" +
		"--ALT\r\n" +
		"Content-Type: multipart/related; boundary=\"REL\"; type=\"text/html\"\r\n\r\n" +
		"--REL\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<html><body><p>Rich hello</p><img src=\"cid:logo\"></body></html>\r\n" +
		"--REL\r\n" +
		"Content-Type: image/png\r\nContent-ID: <logo>\r\n\r\n" +
		cidBytes + "\r\n" +
		"--REL--\r\n" +
		"--ALT--\r\n" +
		"--MIX\r\n" +
		"Content-Type: text/plain; name=\"report.txt\"\r\n" +
		"Content-Disposition: attachment; filename=\"report.txt\"\r\n\r\n" +
		txtAttBytes + "\r\n" +
		"--MIX--\r\n")

	disc := testDisclaimerItem(11, directory.DisclaimerAppend, directory.DisclaimerFallbackIgnore,
		`<p>Legal Notice 2026</p>`, "Legal Notice 2026")
	res := ApplyDisclaimers(raw, "alice@acme.test", nil, []directory.AppliedDisclaimer{disc})
	if res.Outcome != DisclaimerApplied {
		t.Fatalf("Outcome = %s", res.Outcome)
	}
	root := hxmime.ParseStructure(res.Raw)
	if len(root.Children) != 2 {
		t.Fatalf("mixed children = %d, want 2", len(root.Children))
	}
	alt := root.Children[0]
	plainTxt, err := alt.Children[0].DecodedText()
	if err != nil || !strings.Contains(plainTxt, "Legal Notice 2026") {
		t.Errorf("alternative text/plain missing disclaimer: txt=%q err=%v", plainTxt, err)
	}
	htmlTxt, err := alt.Children[1].Children[0].DecodedText()
	if err != nil || !strings.Contains(htmlTxt, "Legal Notice 2026") {
		t.Errorf("related text/html missing disclaimer: html=%q err=%v", htmlTxt, err)
	}
	if string(alt.Children[1].Children[1].RawBody()) != cidBytes {
		t.Errorf("CID image corrupted: %q", string(alt.Children[1].Children[1].RawBody()))
	}
	if string(root.Children[1].RawBody()) != txtAttBytes {
		t.Errorf("text/plain attachment modified: %q", string(root.Children[1].RawBody()))
	}
}

func TestDisclaimerDeduplicationAndSystemBypass(t *testing.T) {
	disc := testDisclaimerItem(15, directory.DisclaimerAppend, directory.DisclaimerFallbackIgnore,
		`<p>Confidentiality Notice: Authorized recipients only.</p>`, "")

	// Quoted reply without marker attribute is detected via normalized text.
	replyRaw := []byte("From: bob@acme.test\r\nTo: alice@ext.test\r\nSubject: Re: Hi\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Thanks!\r\n\r\n> Confidentiality Notice:   Authorized\r\n> recipients only.\r\n")
	dupRes := ApplyDisclaimers(replyRaw, "bob@acme.test", nil, []directory.AppliedDisclaimer{disc})
	if dupRes.Outcome != DisclaimerSkippedDup || !bytes.Equal(dupRes.Raw, replyRaw) {
		t.Fatalf("expected duplicate skip, got outcome=%s raw=%q", dupRes.Outcome, string(dupRes.Raw))
	}

	// Marker attribute in HTML prevents re-adding even if text changed slightly.
	markedHTML := []byte("From: bob@acme.test\r\nTo: alice@ext.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		`<html><body><p>Reply</p><blockquote><div data-hermex-disclaimer="15">old</blockquote></body></html>`)
	htmlDup := ApplyDisclaimers(markedHTML, "bob@acme.test", nil, []directory.AppliedDisclaimer{disc})
	if htmlDup.Outcome != DisclaimerSkippedDup || !bytes.Equal(htmlDup.Raw, markedHTML) {
		t.Fatalf("expected HTML marker duplicate skip, got %s", htmlDup.Outcome)
	}

	// Different rule ID still applies once.
	otherDisc := testDisclaimerItem(16, directory.DisclaimerPrepend, directory.DisclaimerFallbackIgnore,
		`<p>Second Banner</p>`, "")
	secondRes := ApplyDisclaimers(markedHTML, "bob@acme.test", nil, []directory.AppliedDisclaimer{disc, otherDisc})
	if secondRes.Outcome != DisclaimerApplied {
		t.Fatalf("expected second distinct rule to apply, got %s", secondRes.Outcome)
	}

	// Auto-Submitted, multipart/report, and empty sender are skipped.
	autoMail := []byte("From: a@acme.test\r\nAuto-Submitted: auto-replied\r\nContent-Type: text/plain\r\n\r\nOOO\r\n")
	if r := ApplyDisclaimers(autoMail, "a@acme.test", nil, []directory.AppliedDisclaimer{disc}); r.Outcome != DisclaimerSkippedSystem {
		t.Errorf("Auto-Submitted outcome = %s, want skipped_system", r.Outcome)
	}
	reportMail := []byte("From: postmaster@acme.test\r\nContent-Type: multipart/report; boundary=\"R\"\r\n\r\n--R\r\nContent-Type: text/plain\r\n\r\nDSN\r\n--R--\r\n")
	if r := ApplyDisclaimers(reportMail, "postmaster@acme.test", nil, []directory.AppliedDisclaimer{disc}); r.Outcome != DisclaimerSkippedSystem {
		t.Errorf("multipart/report outcome = %s, want skipped_system", r.Outcome)
	}
	if r := ApplyDisclaimers(replyRaw, "", nil, []directory.AppliedDisclaimer{disc}); r.Outcome != DisclaimerSkippedSystem {
		t.Errorf("null sender outcome = %s, want skipped_system", r.Outcome)
	}
}

func TestDisclaimerSMIMEFallbacksIgnoreWrapAndReject(t *testing.T) {
	signedMsg := []byte("From: Alice <alice@acme.test>\r\n" +
		"To: partner@ext.test\r\n" +
		"Subject: Signed Contract\r\n" +
		"Date: Wed, 02 Dec 2026 12:00:00 +0000\r\n" +
		"DKIM-Signature: v=1; a=rsa-sha256; d=acme.test; s=s1; b=abc\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"SIG\"\r\n\r\n" +
		"--SIG\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Signed contract body.\r\n" +
		"--SIG\r\n" +
		"Content-Type: application/pkcs7-signature\r\n\r\n" +
		"PKCS7BYTES\r\n" +
		"--SIG--\r\n")

	assertSMIMEIgnore(t, signedMsg)
	assertSMIMEReject(t, signedMsg)
	assertSMIMEWrap(t, signedMsg)
}

func assertSMIMEIgnore(t *testing.T, signedMsg []byte) {
	t.Helper()
	encMsg := []byte("From: alice@acme.test\r\nTo: partner@ext.test\r\n" +
		"Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\n" +
		"CIPHERTEXT\r\n")
	pgpMsg := []byte("From: alice@acme.test\r\nTo: partner@ext.test\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"PGP\"\r\n\r\n" +
		"--PGP\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--PGP--\r\n")

	ignoreRule := testDisclaimerItem(20, directory.DisclaimerAppend, directory.DisclaimerFallbackIgnore, "<p>Legal</p>", "")
	if r := ApplyDisclaimers(signedMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{ignoreRule}); r.Outcome != DisclaimerIgnored || !bytes.Equal(r.Raw, signedMsg) {
		t.Errorf("ignore S/MIME signed failed: outcome=%s", r.Outcome)
	}
	if r := ApplyDisclaimers(encMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{ignoreRule}); r.Outcome != DisclaimerIgnored {
		t.Errorf("ignore S/MIME encrypted failed: outcome=%s", r.Outcome)
	}
	if r := ApplyDisclaimers(pgpMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{ignoreRule}); r.Outcome != DisclaimerIgnored {
		t.Errorf("ignore OpenPGP encrypted failed: outcome=%s", r.Outcome)
	}
}

func assertSMIMEReject(t *testing.T, signedMsg []byte) {
	t.Helper()
	rejectRule := testDisclaimerItem(21, directory.DisclaimerAppend, directory.DisclaimerFallbackReject, "<p>Must Apply</p>", "")
	rejRes := ApplyDisclaimers(signedMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{rejectRule})
	if rejRes.Outcome != DisclaimerRejected || rejRes.RuleID != 21 || rejRes.Reason == "" {
		t.Errorf("reject S/MIME failed: %+v", rejRes)
	}
}

func assertSMIMEWrap(t *testing.T, signedMsg []byte) {
	t.Helper()
	wrapRule := testDisclaimerItem(22, directory.DisclaimerAppend, directory.DisclaimerFallbackWrap, "<p>Wrapped Legal</p>", "")
	wrapRes := ApplyDisclaimers(signedMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{wrapRule})
	if wrapRes.Outcome != DisclaimerWrapped {
		t.Fatalf("wrap Outcome = %s, want wrapped", wrapRes.Outcome)
	}
	assertWrappedEnvelope(t, wrapRes.Raw, signedMsg)

	// Re-evaluating the wrapped message must skip duplication cleanly rather than double-wrapping.
	rewrap := ApplyDisclaimers(wrapRes.Raw, "alice@acme.test", nil, []directory.AppliedDisclaimer{wrapRule})
	if rewrap.Outcome != DisclaimerSkippedDup || !bytes.Equal(rewrap.Raw, wrapRes.Raw) {
		t.Errorf("expected wrapped message dedup skip, got %s", rewrap.Outcome)
	}
}

func assertWrappedEnvelope(t *testing.T, wrapped, signedMsg []byte) {
	t.Helper()
	wp := hxmime.ParseStructure(wrapped)
	if wp.Type != "multipart" || wp.Subtype != "mixed" || len(wp.Children) != 2 {
		t.Fatalf("wrapped structure invalid: %s/%s children=%d", wp.Type, wp.Subtype, len(wp.Children))
	}
	if wp.Header().Get("DKIM-Signature") != "" {
		t.Errorf("outer wrapper must not retain stale DKIM-Signature")
	}
	if wp.Children[0].Type != "multipart" || wp.Children[0].Subtype != "alternative" {
		t.Errorf("part 1 type = %s/%s, want multipart/alternative", wp.Children[0].Type, wp.Children[0].Subtype)
	}
	assertWrappedOriginalPart(t, wp.Children[1], signedMsg)
}

func assertWrappedOriginalPart(t *testing.T, origPart *hxmime.Part, signedMsg []byte) {
	t.Helper()
	if origPart.Type != "message" || origPart.Subtype != "rfc822" || origPart.Filename() != "original.eml" {
		t.Errorf("part 2 metadata = %s/%s filename=%q", origPart.Type, origPart.Subtype, origPart.Filename())
	}
	if !bytes.Equal(origPart.RawBody(), signedMsg) {
		t.Errorf("enclosed original.eml was altered!\ngot=%q\nwant=%q", string(origPart.RawBody()), string(signedMsg))
	}
}

func TestEvaluateCollectsDisclaimersForDeliveryAndModeration(t *testing.T) {
	rules := []directory.TransportRule{
		{
			ID: 5, Name: "Outbound Footer", ScopeType: directory.RuleScopeGlobal, Priority: 1,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Actions: directory.TransportRuleActions{
				Disclaimer: &directory.DisclaimerOp{Location: directory.DisclaimerAppend, HTML: "<p>Footer</p>"},
			},
		},
		{
			ID: 6, Name: "Hold Large", ScopeType: directory.RuleScopeGlobal, Priority: 2,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Conditions: directory.TransportRuleConditions{Recipients: []string{"held@ext.test"}},
			Actions:    directory.TransportRuleActions{Moderate: true},
		},
	}
	res, err := Evaluate(rules, EvalInput{
		Sender:     "alice@acme.test",
		Recipients: []string{"ok@ext.test", "held@ext.test"},
		Msg:        Extract([]byte("From: alice@acme.test\r\nSubject: Hi\r\n\r\nBody\r\n"), false),
		Resolver:   defaultResolver(),
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Deliveries) != 1 || len(res.Deliveries[0].Disclaimers) != 1 || res.Deliveries[0].Disclaimers[0].RuleID != 5 {
		t.Fatalf("Deliveries disclaimers = %+v", res.Deliveries)
	}
	if len(res.Moderated) != 1 || len(res.Moderated[0].Disclaimers) != 1 || res.Moderated[0].Disclaimers[0].RuleID != 5 {
		t.Fatalf("Moderated disclaimers = %+v", res.Moderated)
	}
}

func mustPGPNoErr(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func mustBuildSignedOpenPGPMessage(t *testing.T) (*openpgp.Entity, []byte) {
	t.Helper()
	aPub, aPriv, _, _, err := pgplib.GenerateKey("Alice", "alice@acme.test", pgplib.AlgoCurve25519, "apass", 0)
	mustPGPNoErr(t, "GenerateKey", err)
	aPubEnt, _, err := pgplib.ParsePublicKey(aPub)
	mustPGPNoErr(t, "ParsePublicKey", err)
	aSec, _, err := pgplib.ParsePrivateKey(aPriv, "apass")
	mustPGPNoErr(t, "ParsePrivateKey", err)
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nSigned OpenPGP body.\r\n")
	signedBody, err := pgplib.Sign(inner, aSec)
	mustPGPNoErr(t, "Sign", err)
	signedMsg := append([]byte("From: alice@acme.test\r\nTo: bob@ext.test\r\nSubject: Signed\r\nMIME-Version: 1.0\r\n"), signedBody...)
	return aPubEnt, signedMsg
}

func assertDisclaimerOpenPGPVerify(t *testing.T, raw []byte, pub *openpgp.Entity, ctx string) {
	t.Helper()
	vr, err := pgplib.Verify(raw, openpgp.EntityList{pub})
	if err != nil || !vr.Verified {
		t.Fatalf("%s Verify failed: vr=%+v err=%v", ctx, vr, err)
	}
}

func TestDisclaimerPreservesRealOpenPGPVerification(t *testing.T) {
	aPubEnt, signedMsg := mustBuildSignedOpenPGPMessage(t)

	ignoreRule := testDisclaimerItem(30, directory.DisclaimerAppend, directory.DisclaimerFallbackIgnore, "<p>Legal</p>", "")
	ignRes := ApplyDisclaimers(signedMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{ignoreRule})
	if ignRes.Outcome != DisclaimerIgnored || !bytes.Equal(ignRes.Raw, signedMsg) {
		t.Fatalf("ignore real OpenPGP signed failed: outcome=%s", ignRes.Outcome)
	}
	assertDisclaimerOpenPGPVerify(t, ignRes.Raw, aPubEnt, "DisclaimerFallbackIgnore")

	wrapRule := testDisclaimerItem(31, directory.DisclaimerAppend, directory.DisclaimerFallbackWrap, "<p>Wrapped Legal</p>", "")
	wrapRes := ApplyDisclaimers(signedMsg, "alice@acme.test", nil, []directory.AppliedDisclaimer{wrapRule})
	if wrapRes.Outcome != DisclaimerWrapped {
		t.Fatalf("wrap Outcome = %s, want wrapped", wrapRes.Outcome)
	}
	wp := hxmime.ParseStructure(wrapRes.Raw)
	if len(wp.Children) != 2 {
		t.Fatalf("wrapped children = %d, want 2", len(wp.Children))
	}
	assertDisclaimerOpenPGPVerify(t, wp.Children[1].RawBody(), aPubEnt, "DisclaimerFallbackWrap")
}
