package journal

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	hermexmime "hermex/internal/mime"
)

type fakeDomainResolver map[string]struct {
	domainID int64
	orgID    int64
}

func (f fakeDomainResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	info, ok := f[strings.ToLower(domain)]
	if !ok {
		return 0, 0, false, nil
	}
	return info.domainID, info.orgID, true, nil
}

func TestBuildJournalReportPreservesOriginalAndAttributesBccExpandedForwarded(t *testing.T) {
	orig := []byte("From: Alice <alice@acme.test>\r\n" +
		"To: Bob <bob@acme.test>\r\n" +
		"Cc: Carol <carol@acme.test>\r\n" +
		"Subject: Board Review\r\n" +
		"Message-ID: <orig-123@acme.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n" +
		"Confidential quarter results.\r\n")

	when := time.Date(2026, 12, 2, 18, 30, 0, 0, time.UTC)
	report, err := BuildJournalReport(EnvelopeReportInput{
		EnvelopeSender: "alice@acme.test",
		Recipients: []JournalRecipient{
			{Address: "bob@acme.test"},
			{Address: "carol@acme.test"},
			{Address: "secret@partner.example"},
			{Address: "dave@acme.test", ExpandedFrom: "eng@acme.test"},
			{Address: "ext-backup@partner.example", ForwardedFrom: "bob@acme.test"},
		},
		JournalEmail: "archive@compliance.test",
		Hostname:     "mail.acme.test",
		OriginalRaw:  orig,
		ReceivedUTC:  when,
	})
	if err != nil {
		t.Fatalf("BuildJournalReport: %v", err)
	}
	root := mustParseJournalRoot(t, report)
	assertJournalHeaders(t, root)

	envPart, err := root.Children[0].DecodedText()
	if err != nil {
		t.Fatalf("decode envelope part: %v", err)
	}
	assertContainsAllLines(t, envPart, []string{
		"Sender: alice@acme.test",
		"Subject: Board Review",
		"Message-ID: <orig-123@acme.test>",
		"To: bob@acme.test",
		"Cc: carol@acme.test",
		"Bcc: secret@partner.example",
		"To: ext-backup@partner.example, Forwarded: bob@acme.test",
		"Bcc: dave@acme.test, Expanded: eng@acme.test",
		"ReceivedUtc: 2026-12-02T18:30:00Z",
	})
	assertOriginalPartUntouched(t, report, root.Children[1], orig)
}

func mustParseJournalRoot(t *testing.T, report []byte) *hermexmime.Part {
	t.Helper()
	if !IsJournalReport(report) {
		t.Fatalf("IsJournalReport(report) = false, want true")
	}
	root := hermexmime.ParseStructure(report)
	if root == nil || len(root.Children) != 2 {
		t.Fatalf("expected multipart/mixed with 2 children, got %+v", root)
	}
	return root
}

func assertJournalHeaders(t *testing.T, root *hermexmime.Part) {
	t.Helper()
	hdr := root.Header()
	if hdr.Get("Auto-Submitted") != "auto-generated" {
		t.Errorf("Auto-Submitted = %q", hdr.Get("Auto-Submitted"))
	}
	if hdr.Get(headerJournalHermEX) != "1" {
		t.Errorf("%s = %q, want 1", headerJournalHermEX, hdr.Get(headerJournalHermEX))
	}
}

func assertContainsAllLines(t *testing.T, body string, wants []string) {
	t.Helper()
	for i := range wants {
		if !strings.Contains(body, wants[i]) {
			t.Errorf("envelope part missing %q\ngot:\n%s", wants[i], body)
		}
	}
}

func assertOriginalPartUntouched(t *testing.T, report []byte, part *hermexmime.Part, orig []byte) {
	t.Helper()
	if !bytes.Contains(report, orig) && !bytes.Equal(part.RawBody(), orig) {
		t.Errorf("original message bytes altered in message/rfc822 part")
	}
}

func TestStripUntrustedJournalHeaders(t *testing.T) {
	spoofed := []byte("From: attacker@evil.test\r\n" +
		"X-MS-Journal-Report: spoofed\r\n" +
		"X-HermEX-Journal-Report: 1\r\n" +
		"\tcontinuation-line\r\n" +
		"Subject: Normal Mail\r\n\r\n" +
		"Body X-HermEX-Journal-Report: 1 should stay.\r\n")

	if !IsJournalReport(spoofed) {
		t.Fatalf("expected spoofed raw to be detected before stripping")
	}
	cleaned := StripUntrustedJournalHeaders(spoofed)
	if IsJournalReport(cleaned) {
		t.Fatalf("spoofed journal markers remained after stripping:\n%s", cleaned)
	}
	if !bytes.Contains(cleaned, []byte("Subject: Normal Mail")) {
		t.Errorf("Subject lost after stripping:\n%s", cleaned)
	}
	if !bytes.Contains(cleaned, []byte("Body X-HermEX-Journal-Report: 1 should stay.")) {
		t.Errorf("body was modified after stripping:\n%s", cleaned)
	}
}

func TestMatchJournalRulesScopingLoopAndDeduplication(t *testing.T) {
	resolver := fakeDomainResolver{
		"acme.test":  {domainID: 1, orgID: 10},
		"other.test": {domainID: 2, orgID: 20},
	}

	rules := []directory.JournalRule{
		{ID: 1, Name: "Global External", ScopeType: directory.RuleScopeGlobal, Enabled: true, JournalEmail: "ext-arch@acme.test", JournalScope: directory.JournalScopeExternal},
		{ID: 2, Name: "Org Internal", ScopeType: directory.RuleScopeOrg, ScopeID: 10, Enabled: true, JournalEmail: "org-arch@acme.test", JournalScope: directory.JournalScopeInternal},
		{ID: 3, Name: "Dom All Filtered", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Enabled: true, JournalEmail: "vip-arch@acme.test", RecipientFilter: "vip@acme.test", JournalScope: directory.JournalScopeAll},
		{ID: 4, Name: "Dup VIP Archive", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Enabled: true, JournalEmail: "vip-arch@acme.test", JournalScope: directory.JournalScopeAll},
		{ID: 5, Name: "Disabled Rule", ScopeType: directory.RuleScopeGlobal, Enabled: false, JournalEmail: "off@acme.test", JournalScope: directory.JournalScopeAll},
	}

	// Internal message to vip@acme.test triggers Org Internal + Dom All Filtered (deduped vip-arch), NOT Global External.
	matched := mustMatchRules(t, rules, resolver, EvalContext{
		Sender:     "alice@acme.test",
		Recipients: []string{"vip@acme.test"},
		Raw:        []byte("Subject: Internal\r\n\r\nhi"),
	})
	assertRuleIDs(t, "internal matched", matched, []int64{2, 3})

	// Message sent TO ext-arch@acme.test skips rule 1 (loop protection!).
	matchedLoop := mustMatchRules(t, rules, resolver, EvalContext{
		Sender:     "alice@acme.test",
		Recipients: []string{"ext-arch@acme.test", "bob@partner.example"},
		Raw:        []byte("Subject: External\r\n\r\nhi"),
	})
	assertRuleIDs(t, "loop-protected matched", matchedLoop, []int64{4})

	// Existing journal report never re-journals.
	reportBytes, err := BuildJournalReport(EnvelopeReportInput{
		EnvelopeSender: "alice@acme.test",
		Recipients:     []JournalRecipient{{Address: "bob@other.test"}},
		JournalEmail:   "ext-arch@acme.test",
		Hostname:       "mail.acme.test",
		OriginalRaw:    []byte("Subject: Test\r\n\r\nhi"),
	})
	if err != nil {
		t.Fatalf("BuildJournalReport: %v", err)
	}
	rejournaled := mustMatchRules(t, rules, resolver, EvalContext{
		Sender:     "postmaster@mail.acme.test",
		Recipients: []string{"ext-arch@acme.test"},
		Raw:        reportBytes,
	})
	assertRuleIDs(t, "report transit", rejournaled, nil)
}

func mustMatchRules(t *testing.T, rules []directory.JournalRule, resolver DomainResolver, ctx EvalContext) []directory.JournalRule {
	t.Helper()
	got, err := MatchJournalRules(rules, resolver, ctx)
	if err != nil {
		t.Fatalf("MatchJournalRules: %v", err)
	}
	return got
}

func assertRuleIDs(t *testing.T, label string, got []directory.JournalRule, wantIDs []int64) {
	t.Helper()
	if len(got) != len(wantIDs) {
		t.Fatalf("%s = %+v, want IDs %v", label, got, wantIDs)
	}
	for i := range wantIDs {
		if got[i].ID != wantIDs[i] {
			t.Fatalf("%s[%d].ID = %d, want %d", label, i, got[i].ID, wantIDs[i])
		}
	}
}
