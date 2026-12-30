package browserreport

import (
	"errors"
	"strings"
	"testing"
)

func TestParseCSPAndScrubsTokensAndIP(t *testing.T) {
	// Source: W3C CSP Reporting API + privacy requirement (strip query/fragment and mask IP).
	body := `{"csp-report":{"document-uri":"https://mail.example.test/inbox?token=secret123#msg","blocked-uri":"https://evil.test/x.js?k=v","effective-directive":"script-src","disposition":"enforce","status-code":200}}`
	reports, err := Parse(KindCSP, "application/csp-report", []byte(body), "MAIL.example.test:443", "TestAgent/1.0", "203.0.113.42:54321")
	if err != nil {
		t.Fatalf("Parse CSP: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("got %d reports, want 1", len(reports))
	}
	r := reports[0]
	if r.Kind != KindCSP || r.Host != "mail.example.test" || r.ClientPrefix != "203.0.113.0/24" {
		t.Fatalf("unexpected metadata: %+v", r)
	}
	if strings.Contains(r.DocumentURI, "secret123") || strings.Contains(r.BlockedURI, "k=v") || strings.Contains(r.RawJSON, "secret123") {
		t.Fatalf("query/fragment secret leaked: %+v", r)
	}
}

func TestParseNELBatchAndLimits(t *testing.T) {
	// Source: W3C Reporting API application/reports+json batch + NEL network-error.
	var items []string
	for range 25 {
		items = append(items, `{"type":"network-error","url":"https://mail.example.test/api/v1/messages?q=private","body":{"type":"tcp.timed_out","phase":"connection","status_code":0,"protocol":"h3"}}`)
	}
	body := "[" + strings.Join(items, ",") + "]"
	reports, err := Parse(KindNEL, "application/reports+json; charset=utf-8", []byte(body), "mail.example.test", "UA", "[2001:db8:abcd:1234::1]:443")
	if err != nil {
		t.Fatalf("Parse NEL batch: %v", err)
	}
	if len(reports) != MaxBatchReports {
		t.Fatalf("got %d reports, want cap %d", len(reports), MaxBatchReports)
	}
	if reports[0].NELType != "tcp.timed_out" || reports[0].ClientPrefix != "2001:db8:abcd::/48" {
		t.Fatalf("unexpected NEL report: %+v", reports[0])
	}
	if strings.Contains(reports[0].DocumentURI, "private") {
		t.Fatalf("NEL query leaked: %s", reports[0].DocumentURI)
	}
}

func TestParseRejectsHostileInput(t *testing.T) {
	if _, err := Parse(KindCSP, "text/plain", []byte(`{}`), "mail.test", "UA", "1.2.3.4"); !errors.Is(err, ErrUnsupportedContentType) {
		t.Fatalf("bad content-type err = %v, want ErrUnsupportedContentType", err)
	}
	if _, err := Parse(KindCSP, "application/json", []byte(`not-json`), "mail.test", "UA", "1.2.3.4"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("bad json err = %v, want ErrInvalidPayload", err)
	}
	oversized := strings.Repeat("a", MaxBodyBytes+1)
	if _, err := Parse(KindCSP, "application/json", []byte(oversized), "mail.test", "UA", "1.2.3.4"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("oversized err = %v, want ErrInvalidPayload", err)
	}
}
