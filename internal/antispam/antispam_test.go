package antispam

import (
	"net"
	"strings"
	"testing"
)

// TestTag proves the verdict is rendered into X-Spam headers prepended to the
// message, with the original body preserved.
func TestTag(t *testing.T) {
	orig := "Subject: hi\r\n\r\nbody"
	out := string(Tag([]byte(orig), Verdict{Score: 9, Spam: true}))
	if !strings.Contains(out, "X-Spam-Flag: YES") || !strings.Contains(out, "X-Spam-Score: 9") {
		t.Fatalf("missing spam headers: %q", out)
	}
	if !strings.HasSuffix(out, orig) {
		t.Errorf("original message not preserved: %q", out)
	}
}

// TestTagReplacesSenderSpamHeaders proves the verdict headers are the only X-Spam
// headers on the tagged message. A sender can write its own "X-Spam-Flag: NO";
// left in place beside the verdict, a client that reads the last occurrence filed
// the spam as clean. Folded continuation lines go with their field, any case of the
// name counts, and the other headers and the body are untouched.
func TestTagReplacesSenderSpamHeaders(t *testing.T) {
	orig := "x-spam-flag: NO\r\n" +
		"Subject: hi\r\n" +
		"X-Spam-Status: No,\r\n score=-50\r\n" +
		"X-Spammy-Other: kept\r\n" +
		"\r\n" +
		"X-Spam-Flag: NO in the body stays\r\n"
	out := string(Tag([]byte(orig), Verdict{Score: 9, Spam: true}))

	head, body, found := strings.Cut(out, "\r\n\r\n")
	if !found {
		t.Fatalf("tagged message missing header/body separator: %q", out)
	}
	if body != "X-Spam-Flag: NO in the body stays\r\n" {
		t.Errorf("body = %q, want it unchanged", body)
	}
	low := strings.ToLower(head)
	if n := strings.Count(low, "x-spam-flag:"); n != 1 || !strings.Contains(head, "X-Spam-Flag: YES") {
		t.Errorf("header block carries %d X-Spam-Flag fields, want only the verdict:\n%s", n, head)
	}
	if strings.Contains(head, "score=-50") || strings.Count(low, "x-spam-status:") != 1 {
		t.Errorf("the sender's X-Spam-Status survived:\n%s", head)
	}
	for _, kept := range []string{"Subject: hi\r\n", "X-Spammy-Other: kept"} {
		if !strings.Contains(head, kept) {
			t.Errorf("header %q was removed:\n%s", kept, head)
		}
	}
}

// TestTagStripsForgedSpamHeadersInEveryShape sends the forms a sender can use to
// slip a forged field past a line scanner. Each tagged message must carry exactly
// the verdict's X-Spam fields and keep the rest of the message byte for byte.
func TestTagStripsForgedSpamHeadersInEveryShape(t *testing.T) {
	for _, tc := range []struct {
		name, raw, rest string
		spam            bool
	}{
		{"bare LF", "X-Spam-Flag: NO\nSubject: s\n\nbody\n", "Subject: s\n\nbody\n", true},
		{"space before colon", "X-Spam-Flag : NO\r\nSubject: s\r\n\r\nbody", "Subject: s\r\n\r\nbody", true},
		{"tab fold", "X-Spam-Status: No,\r\n\tscore=-9\r\nSubject: s\r\n\r\nbody", "Subject: s\r\n\r\nbody", true},
		{"last before the blank line", "Subject: s\r\nX-Spam-Flag: NO\r\n\r\nbody", "Subject: s\r\n\r\nbody", true},
		{"no blank line", "Subject: s\r\nX-Spam-Flag: NO\r\n", "Subject: s\r\n", true},
		{"empty", "", "", true},
		{"reverse forgery", "X-Spam-Flag: YES\r\nSubject: s\r\n\r\nbody", "Subject: s\r\n\r\nbody", false},
	} {
		v := Verdict{Score: 1, Spam: tc.spam}
		want := string(Tag(nil, v)) + tc.rest
		if got := string(Tag([]byte(tc.raw), v)); got != want {
			t.Errorf("%s: Tag = %q, want %q", tc.name, got, want)
		}
	}
}

// newTestScorer builds a Scorer with injected deterministic checks so the scoring
// logic is exercised without live DNS.
func newTestScorer(spfResult AuthResult, dkimValid bool) *Scorer {
	s := &Scorer{
		checkSPF:  func(net.IP, string, string) AuthResult { return spfResult },
		checkDKIM: func([]byte) []DKIMResult { return []DKIMResult{{Domain: "d", Valid: dkimValid}} },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	return s
}

// TestScoreCleanMail proves an SPF-pass, DKIM-valid message scores zero and is ham.
func TestScoreCleanMail(t *testing.T) {
	v := newTestScorer(AuthPass, true).Score(Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x"})
	if v.Spam || v.Score != 0 {
		t.Fatalf("clean mail = %+v, want score 0 not spam", v)
	}
	if v.SPF != AuthPass || v.DKIM != AuthPass {
		t.Errorf("auth = SPF %s DKIM %s, want both pass", v.SPF, v.DKIM)
	}
}

// TestScoreSPFFailAndNoDKIM proves failing authentication accumulates score past
// the threshold, flags spam, and records a reason per failed check.
func TestScoreSPFFailAndNoDKIM(t *testing.T) {
	v := newTestScorer(AuthFail, false).Score(Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x"})
	want := DefaultWeights.SPFFail + DefaultWeights.DKIMFail
	if !v.Spam || v.Score != want {
		t.Fatalf("bad mail = %+v, want score %d and spam", v, want)
	}
	if len(v.Reasons) != 2 {
		t.Errorf("reasons = %v, want one for SPF and one for DKIM", v.Reasons)
	}
}

// TestVerdictNamesOnlyVerifiedSigners: DKIMDomains is who vouched for the
// message, so a signature that failed to verify must not appear in it.
func TestVerdictNamesOnlyVerifiedSigners(t *testing.T) {
	s := &Scorer{checkDKIM: func([]byte) []DKIMResult {
		return []DKIMResult{{Domain: "forged.test", Valid: false}, {Domain: "a.test", Valid: true}, {Domain: "b.test", Valid: true}}
	}}
	v := s.Score(Input{Raw: []byte("x")})
	if v.DKIM != AuthPass || strings.Join(v.DKIMDomains, ",") != "a.test,b.test" {
		t.Errorf("DKIM = %s %v, want pass [a.test b.test]", v.DKIM, v.DKIMDomains)
	}

	s.checkDKIM = func([]byte) []DKIMResult { return []DKIMResult{{Domain: "forged.test", Valid: false}} }
	if v := s.Score(Input{Raw: []byte("x")}); v.DKIM != AuthFail || v.DKIMDomains != nil {
		t.Errorf("DKIM = %s %v, want fail with no domains", v.DKIM, v.DKIMDomains)
	}
}

// TestScoreSoftFail proves a softfail contributes its (smaller) weight.
func TestScoreSoftFail(t *testing.T) {
	v := newTestScorer(AuthSoftFail, true).Score(Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x"})
	if v.Score != DefaultWeights.SPFSoftFail {
		t.Fatalf("softfail score = %d, want %d", v.Score, DefaultWeights.SPFSoftFail)
	}
}

// TestSetConfigHotSwap proves a settings swap takes effect on the next score:
// raising the threshold above the message's score flips it from spam to ham,
// without rebuilding the Scorer.
func TestSetConfigHotSwap(t *testing.T) {
	s := &Scorer{checkSPF: func(net.IP, string, string) AuthResult { return AuthFail }}
	in := Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x"}

	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 1}) // SPFFail (5) >= 1 -> spam
	if v := s.Score(in); !v.Spam {
		t.Fatalf("with threshold 1 an SPF fail should be spam: %+v", v)
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 100}) // 5 < 100 -> ham
	if v := s.Score(in); v.Spam {
		t.Errorf("after raising the threshold the same message should be ham: %+v", v)
	}
}

// TestScoreSkipsChecksWithoutInputs proves missing inputs skip the checks (so the
// real, DNS-hitting probes are never reached) and yield a clean, non-spam verdict.
func TestScoreSkipsChecksWithoutInputs(t *testing.T) {
	v := New(DefaultWeights, 5).Score(Input{})
	if v.Spam || v.Score != 0 || v.SPF != AuthNone || v.DKIM != AuthNone {
		t.Fatalf("empty input = %+v, want a clean none/none verdict", v)
	}
}

// TestNewWiresChecks proves the production constructor wires all real checks.
func TestNewWiresChecks(t *testing.T) {
	s := New(DefaultWeights, 5)
	if s.checkSPF == nil || s.checkDKIM == nil || s.lookupDMARC == nil {
		t.Fatal("New must wire the real SPF, DKIM, and DMARC checks")
	}
}

// TestScoreDMARCFailEnforced proves an unaligned message under an enforcing DMARC
// policy adds the DMARC weight and is flagged spam.
func TestScoreDMARCFailEnforced(t *testing.T) {
	s := &Scorer{
		checkSPF:    func(net.IP, string, string) AuthResult { return AuthFail },
		checkDKIM:   func([]byte) []DKIMResult { return nil },
		lookupDMARC: func(string) (DMARCPolicy, bool) { return DMARCPolicy{Policy: "reject"}, true },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	v := s.Score(Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@evil.example", FromDomain: "bank.example"})
	if v.DMARC != AuthFail {
		t.Errorf("DMARC = %s, want fail", v.DMARC)
	}
	want := DefaultWeights.SPFFail + DefaultWeights.DKIMFail + DefaultWeights.DMARCFail
	if v.Score != want || !v.Spam {
		t.Fatalf("verdict = %+v, want score %d and spam", v, want)
	}
}

// TestScoreDMARCAlignedPass proves a DKIM signature on a subdomain of the From
// domain aligns (relaxed, organizational-domain) and makes DMARC pass even with
// no SPF.
func TestScoreDMARCAlignedPass(t *testing.T) {
	s := &Scorer{
		checkDKIM:   func([]byte) []DKIMResult { return []DKIMResult{{Domain: "mail.bank.example", Valid: true}} },
		lookupDMARC: func(string) (DMARCPolicy, bool) { return DMARCPolicy{Policy: "reject"}, true },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 100})
	v := s.Score(Input{Raw: []byte("x"), FromDomain: "bank.example"})
	if v.DMARC != AuthPass {
		t.Errorf("DMARC = %s, want pass (DKIM aligned by organizational domain)", v.DMARC)
	}
}

// alignmentScorer returns a scorer whose checks answer with a verified subdomain
// signature, a failed foreign one, the given SPF result and the given policy.
func alignmentScorer(pol DMARCPolicy, spf AuthResult) *Scorer {
	s := &Scorer{
		checkSPF: func(net.IP, string, string) AuthResult { return spf },
		checkDKIM: func([]byte) []DKIMResult {
			return []DKIMResult{{Domain: "mail.bank.example", Valid: true}, {Domain: "other.example", Valid: false}}
		},
		lookupDMARC: func(string) (DMARCPolicy, bool) { return pol, true },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 100})
	return s
}

// alignmentInput is a message from bank.example whose envelope is in the same domain.
var alignmentInput = Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@bank.example", FromDomain: "bank.example"}

// TestScoreDMARCAlignmentRelaxed proves the verdict carries each alignment on its
// own, every checked signature, and whether the record asks for reports. An
// aggregate report is built from these fields, so a wrong one is a wrong report.
func TestScoreDMARCAlignmentRelaxed(t *testing.T) {
	v := alignmentScorer(DMARCPolicy{Policy: "none", Reports: true}, AuthPass).Score(alignmentInput)
	if !v.DMARCDKIMAligned || !v.DMARCSPFAligned || !v.DMARCReports || v.DMARC != AuthPass {
		t.Errorf("relaxed = %+v, want both aligned, reports requested, pass", v)
	}
	if len(v.DKIMResults) != 2 {
		t.Errorf("DKIMResults = %v, want both signatures, the failed one included", v.DKIMResults)
	}
}

// TestScoreDMARCAlignmentStrict proves adkim=s and aspf=s are honoured: a
// subdomain signature does not align under strict DKIM, and SPF on the exact From
// domain aligns under strict SPF.
func TestScoreDMARCAlignmentStrict(t *testing.T) {
	v := alignmentScorer(DMARCPolicy{Policy: "none", StrictDKIM: true}, AuthFail).Score(alignmentInput)
	if v.DMARCDKIMAligned || v.DMARCSPFAligned || v.DMARC != AuthFail || v.DMARCReports {
		t.Errorf("strict DKIM, SPF fail = %+v, want neither aligned and fail", v)
	}
	v = alignmentScorer(DMARCPolicy{Policy: "none", StrictSPF: true}, AuthPass).Score(alignmentInput)
	if !v.DMARCSPFAligned {
		t.Errorf("strict SPF on the exact From domain = %+v, want aligned", v)
	}
}

// TestScoreDMARCSubdomainPolicy proves sp= is evaluated for subdomains (RFC 7489 §6.3).
func TestScoreDMARCSubdomainPolicy(t *testing.T) {
	s := &Scorer{
		checkSPF:  func(net.IP, string, string) AuthResult { return AuthFail },
		checkDKIM: func([]byte) []DKIMResult { return nil },
		lookupDMARC: func(string) (DMARCPolicy, bool) {
			return DMARCPolicy{Policy: "reject", SubdomainPolicy: "none"}, true
		},
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	vSub := s.Score(Input{Raw: []byte("x"), MailFrom: "a@evil.example", FromDomain: "sub.bank.example"})
	if vSub.DMARC != AuthFail || vSub.DMARCReject {
		t.Errorf("subdomain under sp=none got DMARC=%s DMARCReject=%v, want fail with no reject", vSub.DMARC, vSub.DMARCReject)
	}

	// Root domain uses p=reject
	vRoot := s.Score(Input{Raw: []byte("x"), MailFrom: "a@evil.example", FromDomain: "bank.example"})
	if vRoot.DMARC != AuthFail || !vRoot.DMARCReject {
		t.Errorf("root domain under p=reject got DMARC=%s DMARCReject=%v, want fail with reject", vRoot.DMARC, vRoot.DMARCReject)
	}
}

// TestScoreDMARCPercentage proves pct= applies per RFC 7489 §6.6.4: outside the
// percentage, quarantine degrades to none, and reject degrades to quarantine.
func TestScoreDMARCPercentage(t *testing.T) {
	pctZero := 0
	sQuar := &Scorer{
		checkSPF:  func(net.IP, string, string) AuthResult { return AuthFail },
		checkDKIM: func([]byte) []DKIMResult { return nil },
		lookupDMARC: func(string) (DMARCPolicy, bool) {
			return DMARCPolicy{Policy: "quarantine", Percent: &pctZero}, true
		},
	}
	sQuar.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	vQuar := sQuar.Score(Input{Raw: []byte("test"), MailFrom: "a@evil.example", FromDomain: "bank.example"})
	if vQuar.DMARCReject {
		t.Errorf("quarantine at pct=0 must degrade to none, got DMARCReject=%v", vQuar.DMARCReject)
	}

	sRej := &Scorer{
		checkSPF:  func(net.IP, string, string) AuthResult { return AuthFail },
		checkDKIM: func([]byte) []DKIMResult { return nil },
		lookupDMARC: func(string) (DMARCPolicy, bool) {
			return DMARCPolicy{Policy: "reject", Percent: &pctZero}, true
		},
	}
	sRej.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	vRej := sRej.Score(Input{Raw: []byte("test"), MailFrom: "a@evil.example", FromDomain: "bank.example"})
	if !vRej.DMARCReject {
		t.Errorf("reject at pct=0 must degrade to quarantine (enforced), got DMARCReject=%v", vRej.DMARCReject)
	}
}

// TestScoreDNSBLHit proves each blocklist zone listing the client IP adds the
// DNSBL weight and is recorded.
func TestScoreDNSBLHit(t *testing.T) {
	s := &Scorer{
		checkDNSBL: func(ip net.IP, zone string) bool { return zone == "zen.example" },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold, Zones: []string{"zen.example", "bl.example"}})
	v := s.Score(Input{ClientIP: net.IPv4(10, 0, 0, 1)})
	if len(v.DNSBL) != 1 || v.DNSBL[0] != "zen.example" {
		t.Fatalf("DNSBL = %v, want [zen.example]", v.DNSBL)
	}
	if v.Score != DefaultWeights.DNSBLHit {
		t.Errorf("score = %d, want %d", v.Score, DefaultWeights.DNSBLHit)
	}
}

// TestScoreDNSBLDormantWithoutZones proves no DNSBL lookup runs when no zones are
// configured, so the real DNS-hitting probe is never reached.
func TestScoreDNSBLDormantWithoutZones(t *testing.T) {
	called := false
	s := &Scorer{
		checkDNSBL: func(net.IP, string) bool { called = true; return true },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	v := s.Score(Input{ClientIP: net.IPv4(10, 0, 0, 1)})
	if called {
		t.Error("DNSBL was checked with no zones configured")
	}
	if len(v.DNSBL) != 0 || v.Score != 0 {
		t.Errorf("verdict = %+v, want clean", v)
	}
}

// TestParseZones proves the comma-separated zone list parses and trims blanks.
func TestParseZones(t *testing.T) {
	got := ParseZones(" zen.example , , bl.example ")
	if len(got) != 2 || got[0] != "zen.example" || got[1] != "bl.example" {
		t.Errorf("ParseZones = %v, want [zen.example bl.example]", got)
	}
	if ParseZones("") != nil {
		t.Error(`ParseZones("") should be nil`)
	}
}

// TestDNSBLQuery proves the reversed-IP query name is built for IPv4 and IPv6.
func TestDNSBLQuery(t *testing.T) {
	if q := dnsblQuery(net.IPv4(1, 2, 3, 4), "zen.example"); q != "4.3.2.1.zen.example" {
		t.Errorf("IPv4 query = %q, want 4.3.2.1.zen.example", q)
	}
	want6 := "1.0." + strings.Repeat("0.0.", 15) + "z"
	if q := dnsblQuery(net.ParseIP("::1"), "z"); q != want6 {
		t.Errorf("IPv6 query = %q, want %q", q, want6)
	}
}

// saScoreRules is a tiny ruleset whose two rules together exceed saScoreThreshold
// (3.0 + 2.5 = 5.5) so a message hitting both makes the SA signal fire.
const saScoreRules = `
body   WIN_PRIZE  /win a prize/i
score  WIN_PRIZE  3.0
header SUBJ_URGENT  Subject =~ /urgent/i
score  SUBJ_URGENT  2.5
`

// TestScoreSARulesContributes proves that when the SpamAssassin rule subset's
// summed score crosses the threshold it adds one bounded weight (not the raw SA
// score) and records the score and the rules that fired.
func TestScoreSARulesContributes(t *testing.T) {
	s := &Scorer{}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	s.SetRules(ParseSARules(saScoreRules))
	raw := []byte("Subject: URGENT notice\r\n\r\nYou win a prize today!\r\n")

	v := s.Score(Input{Raw: raw})
	if v.SAScore < 5.49 || v.SAScore > 5.51 {
		t.Errorf("SAScore = %v, want 5.5", v.SAScore)
	}
	if v.Score != DefaultWeights.SARulesHit {
		t.Errorf("score = %d, want the single bounded SA weight %d (not the raw SA score)", v.Score, DefaultWeights.SARulesHit)
	}
	if len(v.SAHits) != 2 {
		t.Errorf("SAHits = %v, want both rules", v.SAHits)
	}
}

// TestScoreSARulesBelowThreshold proves a sub-threshold SA score records the score
// and hits for transparency but contributes no weight.
func TestScoreSARulesBelowThreshold(t *testing.T) {
	s := &Scorer{}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	s.SetRules(ParseSARules(saScoreRules))
	raw := []byte("Subject: hello\r\n\r\nYou win a prize today!\r\n") // only WIN_PRIZE (3.0)

	v := s.Score(Input{Raw: raw})
	if v.SAScore != 3.0 {
		t.Errorf("SAScore = %v, want 3.0", v.SAScore)
	}
	if v.Score != 0 {
		t.Errorf("score = %d, want 0 (3.0 is below the SA threshold)", v.Score)
	}
}

// TestScoreSAThresholdHonored proves the SpamAssassin score threshold is read from the
// hot-swappable Config, so an operator's edit (not the built-in default) decides when
// the SA signal fires: a threshold above a hit suppresses a weight the default would
// have added, and a lower one admits a weight the default would have missed.
func TestScoreSAThresholdHonored(t *testing.T) {
	s := &Scorer{}
	s.SetRules(ParseSARules(saScoreRules))
	over := []byte("Subject: URGENT notice\r\n\r\nYou win a prize today!\r\n") // SAScore 5.5
	under := []byte("Subject: hello\r\n\r\nYou win a prize today!\r\n")        // SAScore 3.0

	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold, SAThreshold: 6.0})
	if v := s.Score(Input{Raw: over}); v.Score != 0 {
		t.Errorf("score = %d, want 0 (SAScore 5.5 is below the configured 6.0 threshold)", v.Score)
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold, SAThreshold: 2.0})
	if v := s.Score(Input{Raw: under}); v.Score != DefaultWeights.SARulesHit {
		t.Errorf("score = %d, want %d (SAScore 3.0 crosses the configured 2.0 threshold)", v.Score, DefaultWeights.SARulesHit)
	}
}

// TestScoreBayesProbHonored proves the Bayes probability cutoff is read from the
// hot-swappable Config: under the default a confident model adds the Bayes weight,
// and a cutoff above any attainable probability suppresses the very same hit.
func TestScoreBayesProbHonored(t *testing.T) {
	m := NewBayesModel()
	for range 8 {
		m.Train("cheap pills viagra discount pharmacy buy now offer cialis", true)
		m.Train("project meeting schedule notes review report attached agenda", false)
	}
	s := &Scorer{extractText: func(raw []byte) string { return string(raw) }}
	s.SetModel(m)
	raw := []byte("cheap pills discount buy now viagra cialis offer")

	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	if v := s.Score(Input{Raw: raw}); v.Score != DefaultWeights.BayesSpam {
		t.Fatalf("score = %d, want %d under the default cutoff", v.Score, DefaultWeights.BayesSpam)
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold, BayesProb: 1.1})
	if v := s.Score(Input{Raw: raw}); v.Score != 0 {
		t.Errorf("score = %d, want 0 (no probability reaches the configured 1.1 cutoff)", v.Score)
	}
}

// TestScoreSARulesDormant proves no SA evaluation happens when no ruleset is set.
func TestScoreSARulesDormant(t *testing.T) {
	s := &Scorer{}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	v := s.Score(Input{Raw: []byte("Subject: URGENT\r\n\r\nwin a prize")})
	if v.SAScore != 0 || v.SAHits != nil {
		t.Errorf("verdict = SAScore %v SAHits %v, want a dormant SA signal", v.SAScore, v.SAHits)
	}
}

// TestDNSBLIsListed proves only a 127.0.0.0/8 answer counts as a listing: a
// public A record (a hijacked or wildcard resolver) must not condemn the sender.
func TestDNSBLIsListed(t *testing.T) {
	if !isListed([]net.IP{net.IPv4(127, 0, 0, 2)}) {
		t.Error("127.0.0.2 must count as listed")
	}
	if isListed([]net.IP{net.IPv4(93, 184, 216, 34)}) {
		t.Error("a public A record must not count as listed")
	}
	if isListed(nil) {
		t.Error("no answer is not a listing")
	}
}

// TestDNSBLHostileInputs verifies malformed IPs produce empty query names and
// non-127.0.0.0/8 answers (including IPv6 loopback and 126/128 boundaries) are
// refused as listings (RFC 5782).
func TestDNSBLHostileInputs(t *testing.T) {
	wantEq(t, dnsblQuery(nil, "zen.example"), "", "nil IP DNSBL query")
	wantEq(t, dnsblQuery(net.IP{1, 2}, "zen.example"), "", "malformed short IP DNSBL query")
	for _, ip := range []net.IP{net.ParseIP("::1"), net.IPv4(126, 255, 255, 255), net.IPv4(128, 0, 0, 1)} {
		if isListed([]net.IP{ip}) {
			t.Errorf("non-127/8 IP %v must not count as listed", ip)
		}
	}
}

// TestScoreDMARCQuarantineAndFailOpen checks quarantine enforcement, missing
// DMARC policy fail-open, SPF error fail-open, and Tag input immutability.
func TestScoreDMARCQuarantineAndFailOpen(t *testing.T) {
	raw := []byte("X-Spam-Flag: NO\r\nSubject: hi\r\n\r\nbody")
	origCopy := append([]byte(nil), raw...)
	if tagged := Tag(raw, Verdict{Score: 5, Spam: true}); !strings.Contains(string(tagged), "X-Spam-Flag: YES") {
		t.Errorf("Tag did not write the verdict: %q", tagged)
	}
	if string(raw) != string(origCopy) {
		t.Errorf("Tag mutated caller input slice: got %q, want %q", raw, origCopy)
	}

	s := &Scorer{
		checkSPF:    func(net.IP, string, string) AuthResult { return AuthError },
		lookupDMARC: func(string) (DMARCPolicy, bool) { return DMARCPolicy{}, false },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 5})
	v := s.Score(Input{ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x.example", FromDomain: "x.example"})
	wantEq(t, v.SPF, AuthError, "SPF error recorded")
	wantEq(t, v.DMARC, AuthNone, "missing DMARC policy")
	wantEq(t, v.Score, 0, "fail-open score on SPF error and missing DMARC")
}
