package inboundroute

import (
	"encoding/json"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestRecipientAndRouteMatching(t *testing.T) {
	cases := []struct {
		pat, dom, rcpt string
		want           bool
	}{
		{"support+ticket@acme.test", "acme.test", "support+ticket@acme.test", true},
		{"support+*@acme.test", "acme.test", "support+billing@acme.test", true},
		{"support@acme.test", "acme.test", "support+vip@acme.test", true},
		{"*@acme.test", "acme.test", "invoices@acme.test", true},
		{"invoices", "acme.test", "invoices@acme.test", true},
		{"support+ticket@acme.test", "acme.test", "support+other@acme.test", false},
		{"support@acme.test", "acme.test", "support@other.test", false},
		{"*@*.acme.test", "acme.test", "alerts@eu.acme.test", true},
		{"*@*.acme.test", "acme.test", "alerts@a.b.acme.test", false},
		{"*@**.acme.test", "acme.test", "alerts@a.b.acme.test", true},
		{"*@*.other.test", "acme.test", "alerts@eu.other.test", false},
		{"re:^inv-[0-9]+$@acme.test", "acme.test", "inv-2026@acme.test", true},
		{"re:^inv-[0-9]+$@acme.test", "acme.test", "inv-abc@acme.test", false},
		{"re:^ops-.*$@*.acme.test", "acme.test", "ops-eu@prod.acme.test", true},
	}
	for i := range cases {
		tc := cases[i]
		if got := MatchRecipientPattern(tc.pat, tc.dom, tc.rcpt); got != tc.want {
			t.Errorf("MatchRecipientPattern(%q,%q,%q)=%t want %t", tc.pat, tc.dom, tc.rcpt, got, tc.want)
		}
	}
	assertRouteFilteringRules(t)
}

func assertRouteFilteringRules(t *testing.T) {
	t.Helper()
	routes := []directory.InboundRoute{
		{ID: 1, DomainName: "acme.test", RecipientPattern: "support+*@acme.test", SenderPattern: "*@vip.test", SubjectPattern: "re:urgent|p1", SkipSpam: true, Enabled: true, StopProcessing: true},
		{ID: 2, DomainName: "acme.test", RecipientPattern: "support+*@acme.test", RequireAttachment: true, SkipSpam: true, Enabled: true},
	}
	parsed := ParsedMessage{
		Recipient:    "support+ticket@acme.test",
		EnvelopeFrom: "ceo@vip.test",
		Subject:      "P1 outage",
		Attachments:  []ParsedAttachment{{Filename: "log.txt"}},
	}
	matched := MatchRoutes(routes, parsed, false)
	if len(matched) != 1 || matched[0].ID != 1 {
		t.Fatalf("matched = %+v, want route 1 only due to stop_processing", matched)
	}
	if len(MatchRoutes(routes, parsed, true)) != 0 {
		t.Fatal("expected skip_spam=true to exclude spam message")
	}
	if MatchesConsumeRecipient(routes, parsed.Recipient) {
		t.Fatal("copy routes must not match consume check")
	}
	routes[0].DeliveryMode = directory.InboundDeliveryModeConsume
	if !MatchesConsumeRecipient(routes, parsed.Recipient) {
		t.Fatal("expected consume route to match")
	}
}

func TestRenderTemplatesAndValidation(t *testing.T) {
	parsed := ParsedMessage{
		Recipient: "invoices@acme.test", EnvelopeFrom: "vendor@supply.test",
		From: "Vendor <vendor@supply.test>", Subject: "Invoice INV-2026-99",
		MessageID: "<inv99@supply.test>", CleanText: "Please pay INV-2026-99.",
	}
	atts := []RenderedAttachment{{ID: "iatt_1", Filename: "inv.pdf", ContentType: "application/pdf", SizeBytes: 12, SHA256: "abc", DownloadURL: "https://mail.acme.test/inbound-attachments/iatt_1?exp=1&sig=2"}}
	assertJiraAndLinearTemplates(t, parsed, atts)
	assertGitHubAndERPTemplates(t, parsed, atts)
	assertRouteConfigValidation(t)
}

func assertJiraAndLinearTemplates(t *testing.T, parsed ParsedMessage, atts []RenderedAttachment) {
	t.Helper()
	jiraRaw, err := RenderPayload(directory.InboundRoute{
		Template: directory.InboundTemplateJiraIssue, TemplateConfig: `{"project_key":"SUP","issue_type":"Bug","labels":["mail"]}`,
	}, "inb_1", parsed, atts, 0, false, 100)
	if err != nil {
		t.Fatalf("jira render: %v", err)
	}
	var jira map[string]any
	if err = json.Unmarshal(jiraRaw, &jira); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jiraRaw), `"type":"doc"`) || !strings.Contains(string(jiraRaw), `"key":"SUP"`) {
		t.Fatalf("unexpected jira payload: %s", jiraRaw)
	}
	linRaw, err := RenderPayload(directory.InboundRoute{
		Template: directory.InboundTemplateLinearIssue, TemplateConfig: `{"team_id":"team-1","priority":2}`,
	}, "inb_1", parsed, atts, 0, false, 100)
	if err != nil {
		t.Fatalf("linear render: %v", err)
	}
	if !strings.Contains(string(linRaw), "issueCreate") || !strings.Contains(string(linRaw), `"teamId":"team-1"`) {
		t.Fatalf("unexpected linear payload: %s", linRaw)
	}
}

func assertGitHubAndERPTemplates(t *testing.T, parsed ParsedMessage, atts []RenderedAttachment) {
	t.Helper()
	ghRaw, err := RenderPayload(directory.InboundRoute{
		Template: directory.InboundTemplateGitHubIssue, TemplateConfig: `{"labels":["inbox"]}`,
	}, "inb_1", parsed, atts, 0, false, 100)
	if err != nil || !strings.Contains(string(ghRaw), `"labels":["inbox"]`) {
		t.Fatalf("github render = (%s, %v)", ghRaw, err)
	}
	erpRaw, err := RenderPayload(directory.InboundRoute{
		ID: 7, Template: directory.InboundTemplateERPInvoice, TemplateConfig: `{"currency_hint":"TRY"}`,
	}, "inb_7", parsed, atts, 0, false, 100)
	if err != nil || !strings.Contains(string(erpRaw), "INV-2026-99") || !strings.Contains(string(erpRaw), `"currency_hint":"TRY"`) {
		t.Fatalf("erp render = (%s, %v)", erpRaw, err)
	}
}

func assertRouteConfigValidation(t *testing.T) {
	t.Helper()
	bad := []directory.InboundRoute{
		{Name: "HTTP", RecipientPattern: "a@b.test", DeliveryMode: "copy", Template: "generic", AttachmentMode: "metadata_only", TargetURL: "http://127.0.0.1/hook"},
		{Name: "JiraNoKey", RecipientPattern: "a@b.test", DeliveryMode: "copy", Template: "jira_issue", AttachmentMode: "metadata_only", TargetURL: "https://hooks.example.com"},
		{Name: "BadRegex", RecipientPattern: "a@b.test", SubjectPattern: "re:[unclosed", DeliveryMode: "copy", Template: "generic", AttachmentMode: "metadata_only", TargetURL: "https://hooks.example.com"},
		{Name: "BadHdr", RecipientPattern: "a@b.test", AuthHeader: "webhook-signature: spoof", DeliveryMode: "copy", Template: "generic", AttachmentMode: "metadata_only", TargetURL: "https://hooks.example.com"},
	}
	for i := range bad {
		if err := ValidateRouteConfig(bad[i]); err == nil {
			t.Fatalf("expected validation error for %s", bad[i].Name)
		}
	}
}
