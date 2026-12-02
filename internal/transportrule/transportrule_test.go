package transportrule

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type fakeResolver struct {
	domains map[string]struct{ domID, orgID int64 }
}

func (f fakeResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	if d, ok := f.domains[strings.ToLower(domain)]; ok {
		return d.domID, d.orgID, true, nil
	}
	return 0, 0, false, nil
}

func defaultResolver() fakeResolver {
	return fakeResolver{
		domains: map[string]struct{ domID, orgID int64 }{
			"acme.test":   {domID: 1, orgID: 10},
			"branch.test": {domID: 2, orgID: 10},
			"solo.test":   {domID: 3, orgID: 0},
		},
	}
}

func TestExtractAttachmentsAndRFC2047Subject(t *testing.T) {
	b64Body := base64.StdEncoding.EncodeToString([]byte("Confidential IBAN TR330006100519786457841326 inside"))
	raw := "From: sender@ext.test\r\n" +
		"To: alice@acme.test\r\n" +
		"Subject: =?utf-8?Q?Acil_=C3=96deme?=\r\n" +
		"Received: from mx1 by mx2\r\n" +
		"Received: from edge by mx1\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n" +
		"--B1\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		b64Body + "\r\n" +
		"--B1\r\n" +
		"Content-Type: application/x-msdownload; name=\"=?utf-8?Q?fatura.exe?=\"\r\n" +
		"Content-Disposition: attachment; filename*=utf-8''fatura%202026.exe\r\n\r\n" +
		"MZ\r\n" +
		"--B1--\r\n"

	msg := Extract([]byte(raw), true)
	if msg.Subject != "Acil Ödeme" {
		t.Fatalf("Subject = %q, want %q", msg.Subject, "Acil Ödeme")
	}
	if msg.ReceivedCount != 2 {
		t.Fatalf("ReceivedCount = %d, want 2", msg.ReceivedCount)
	}
	if !strings.Contains(msg.BodyText, "TR330006100519786457841326") {
		t.Fatalf("BodyText = %q, missing decoded IBAN", msg.BodyText)
	}
	if len(msg.Attachments) != 1 {
		t.Fatalf("Attachments len = %d, want 1", len(msg.Attachments))
	}
	if msg.Attachments[0].Extension != "exe" || msg.Attachments[0].Filename != "fatura 2026.exe" {
		t.Errorf("Attachment = %+v", msg.Attachments[0])
	}
}

func TestEvaluatePerRecipientScopesAndStopProcessing(t *testing.T) {
	rules := []directory.TransportRule{
		{
			ID: 1, Name: "Global Header", ScopeType: directory.RuleScopeGlobal, Priority: 10,
			Enabled: true, Direction: directory.RuleDirAny,
			Actions: directory.TransportRuleActions{
				AddHeaders: []directory.HeaderOp{{Name: "X-Global", Value: "1"}},
			},
		},
		{
			ID: 2, Name: "Org Moderate Outbound", ScopeType: directory.RuleScopeOrg, ScopeID: 10, Priority: 20,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Conditions: directory.TransportRuleConditions{SubjectContains: []string{"Secret"}},
			Actions:    directory.TransportRuleActions{Moderate: true, Moderators: []string{"sec@acme.test"}},
		},
		{
			ID: 3, Name: "Acme Drop", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 30,
			Enabled: true, Direction: directory.RuleDirInternal, StopProcessing: true,
			Exceptions: directory.TransportRuleConditions{Senders: []string{"alice@acme.test"}},
			Actions:    directory.TransportRuleActions{Drop: true},
		},
	}

	raw := "From: alice@acme.test\r\nSubject: Secret Plan\r\n\r\nhello\r\n"
	res, err := Evaluate(rules, EvalInput{
		Sender:     "alice@acme.test",
		Recipients: []string{"bob@branch.test", "partner@far.test"},
		AuthUser:   "alice@acme.test",
		Msg:        Extract([]byte(raw), false),
		Resolver:   defaultResolver(),
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	// bob@branch.test is internal -> rule 1 adds header, rule 2 (outbound) skips, rule 3 exception skips -> delivered!
	if len(res.Deliveries) != 1 || res.Deliveries[0].Target != "bob@branch.test" || len(res.Deliveries[0].AddHeaders) != 1 {
		t.Fatalf("Deliveries = %+v", res.Deliveries)
	}
	// partner@far.test is outbound -> rule 1 adds header, rule 2 holds for moderation with accumulated header!
	if len(res.Moderated) != 1 || len(res.Moderated[0].Recipients) != 1 || res.Moderated[0].Recipients[0] != "partner@far.test" {
		t.Fatalf("Moderated = %+v", res.Moderated)
	}
	if len(res.Moderated[0].AddHeaders) != 1 || res.Moderated[0].AddHeaders[0].Name != "X-Global" {
		t.Errorf("Moderated AddHeaders = %+v, want X-Global preserved", res.Moderated[0].AddHeaders)
	}
}

func TestEvaluateRedirectBccAndLoopProtection(t *testing.T) {
	rules := []directory.TransportRule{
		{
			ID: 10, Name: "Redirect+BCC", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 1,
			Enabled: true, Direction: directory.RuleDirInbound,
			Actions: directory.TransportRuleActions{
				RedirectTo: []string{"inbox-team@acme.test"},
				BccTo:      []string{"audit@acme.test"},
			},
		},
	}

	raw := "From: user@ext.test\r\nTo: support@acme.test\r\n\r\nhi\r\n"
	res, err := Evaluate(rules, EvalInput{
		Sender: "user@ext.test", Recipients: []string{"support@acme.test"},
		Msg: Extract([]byte(raw), false), Resolver: defaultResolver(),
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Deliveries) != 2 {
		t.Fatalf("Deliveries = %+v, want redirect + bcc (2)", res.Deliveries)
	}

	// Message carrying loop marker for audit@acme.test must not re-emit audit@acme.test.
	loopRaw := StampLoopHeader([]byte(raw), "audit@acme.test")
	res2, err := Evaluate(rules, EvalInput{
		Sender: "user@ext.test", Recipients: []string{"support@acme.test"},
		Msg: Extract(loopRaw, false), Resolver: defaultResolver(),
	})
	if err != nil {
		t.Fatalf("Evaluate loop guard: %v", err)
	}
	if len(res2.Deliveries) != 1 || res2.Deliveries[0].Target != "inbox-team@acme.test" {
		t.Errorf("loop guard Deliveries = %+v, want only inbox-team@acme.test", res2.Deliveries)
	}
}

func TestApplyHeadersPreservesBodyAndUsesRFC2047(t *testing.T) {
	raw := []byte("From: a@b.test\r\nSubject: Hi\r\n\r\nBody stays exact\r\n")
	out := ApplyHeaders(raw, []directory.HeaderOp{
		{Name: "X-Department", Value: "Mühendislik"},
		{Name: "X-Clean", Value: "ok\r\nInjected: bad"},
	})
	if !bytes.HasSuffix(out, []byte("\r\n\r\nBody stays exact\r\n")) {
		t.Fatalf("body modified: %q", string(out))
	}
	if !strings.Contains(string(out), "X-Department: =?utf-8?q?") {
		t.Errorf("expected RFC 2047 encoded header, got %q", string(out))
	}
	if strings.Contains(string(out), "\r\nInjected:") {
		t.Errorf("CRLF injection survived: %q", string(out))
	}
}

func TestStripInternalHeadersRemovesFoldedSpoofs(t *testing.T) {
	raw := []byte("From: a@ext.test\r\n" +
		"X-HermEX-Transport-Redirect: spoofed@acme.test\r\n" +
		"\tmore-line\r\n" +
		"Subject: Keep\r\n\r\nBody X-HermEX-Transport-Redirect: untouched\r\n")
	out := StripInternalHeaders(raw)
	s := string(out)
	if strings.Contains(s, "spoofed@acme.test") || strings.Contains(s, "more-line") {
		t.Fatalf("spoofed header survived: %q", s)
	}
	if !strings.Contains(s, "Subject: Keep\r\n\r\nBody X-HermEX-Transport-Redirect: untouched\r\n") {
		t.Fatalf("body or non-internal headers corrupted: %q", s)
	}
}
