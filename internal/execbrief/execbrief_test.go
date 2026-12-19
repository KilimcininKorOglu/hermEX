package execbrief

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubDNS struct {
	txts map[string][]string
}

func (s stubDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	return s.txts[name], nil
}

func TestComputeDomainComplianceHybridAndNormalization(t *testing.T) {
	tr := directory.BriefDomainAuthTraffic{
		DomainName: "acme.test", HasActiveDKIM: true, DKIMSelector: "hermex",
		DMARCMessages: 100, SPFPass: 95, DKIMPass: 98, DMARCPass: 99,
		TLSSuccess: 80, TLSFailure: 20,
	}
	dns := DNSSnapshot{Checked: true, SPFOK: true, DKIMOK: true, DMARCPolicy: "reject", BIMIOK: true}
	full := ComputeDomainCompliance(tr, dns)
	if !full.TrafficUsed || full.PostureScore != 60 || full.TrafficScore != 37 || full.Score != 97 || full.Grade != "A" {
		t.Fatalf("unexpected hybrid score: %+v", full)
	}
	noTraffic := ComputeDomainCompliance(directory.BriefDomainAuthTraffic{DomainName: "new.test", HasActiveDKIM: true}, DNSSnapshot{Checked: true, SPFOK: true, DKIMOK: true, DMARCPolicy: "none"})
	if noTraffic.TrafficUsed || noTraffic.PostureScore != 38 || noTraffic.Score != 63 {
		t.Fatalf("unexpected posture-only normalized score: %+v", noTraffic)
	}
}

func TestRenderHTMLXSSEscapeAndTurkishPDFAndMIME(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	rep := Report{
		Title:       "Haftalık Güvenlik <script>alert(1)</script> Özeti",
		ScopeType:   "domain",
		ScopeLabel:  "hermesdns.com",
		DomainCount: 1,
		PeriodStart: now.Add(-7 * 24 * time.Hour).Unix(),
		PeriodEnd:   now.Unix(),
		GeneratedAt: now.Unix(),
		Threats: ThreatSummary{
			TotalMessages: 100, DeliveredMessages: 85, SpamBlocked: 10, AVQuarantined: 2,
			AntiBECEvents: 1, ZAPRemediated: 2, TotalBlocked: 15, PrevTotalBlocked: 10,
			BlockedDeltaPct: 50, DeliveryRatePct: 85,
		},
		TopTargets: []directory.BriefTargetStat{{Recipient: "çağrı@şirket.test", SpamBlocked: 5, AntiBECHits: 1, Total: 6}},
		DLP:        DLPSummary{Total: 3, Block: 2, Warn: 1},
		Compliance: ComplianceSummary{AverageScore: 92, Grade: "A", Domains: []DomainCompliance{{Domain: "hermesdns.com", Score: 92, Grade: "A", DNSChecked: true, SPFRecordOK: true, DKIMRecordOK: true, DMARCPolicy: "reject"}}},
		Quota:      QuotaSummary{TotalUsedBytes: 512 << 20, TotalQuotaBytes: 1 << 30, UsagePct: 50, MailboxCount: 4, Trend: []QuotaTrendPoint{{Date: "2026-12-12", UsedBytes: 400 << 20, QuotaBytes: 1 << 30, UsagePct: 39, MailboxCount: 4}}},
	}
	htmlBody, err := RenderHTML(rep, "tr")
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if strings.Contains(htmlBody, "<script>alert(1)</script>") || !strings.Contains(htmlBody, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("RenderHTML did not escape untrusted title")
	}
	pdfBytes, pErr := RenderPDF(rep, "tr")
	if pErr != nil {
		t.Fatalf("RenderPDF: %v", pErr)
	}
	assertValidTurkishPDF(t, pdfBytes)
	assertMIMECarriesHTMLAndPDF(t, rep, htmlBody, pdfBytes, now)
}

func assertValidTurkishPDF(t *testing.T, pdfBytes []byte) {
	t.Helper()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4\n")) || !bytes.Contains(pdfBytes, []byte("%%EOF")) {
		t.Fatalf("invalid PDF envelope")
	}
	if !bytes.Contains(pdfBytes, []byte("/Gbreve /gbreve /Idotaccent /dotlessi /Scedilla /scedilla")) {
		t.Fatalf("PDF missing Turkish /Differences encoding")
	}
	if !bytes.Contains(pdfBytes, []byte("xref\n")) || !bytes.Contains(pdfBytes, []byte("startxref\n")) {
		t.Fatalf("PDF missing xref table")
	}
}

func assertMIMECarriesHTMLAndPDF(t *testing.T, rep Report, htmlBody string, pdfBytes []byte, now time.Time) {
	t.Helper()
	raw, err := BuildRFC5322("security-brief@hermesdns.com", "admin@hermesdns.com", rep, htmlBody, pdfBytes, "tr", true, now)
	if err != nil {
		t.Fatalf("BuildRFC5322: %v", err)
	}
	if _, hErr := BuildRFC5322("bad\r\n@x.test", "admin@hermesdns.com", rep, htmlBody, nil, "en", false, now); hErr == nil {
		t.Fatalf("expected CRLF rejection on From address")
	}
	msg, mErr := mail.ReadMessage(bytes.NewReader(raw))
	if mErr != nil {
		t.Fatalf("mail.ReadMessage: %v", mErr)
	}
	mediaType, params, pErr := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if pErr != nil || mediaType != "multipart/mixed" {
		t.Fatalf("unexpected MIME Content-Type: %q err=%v", mediaType, pErr)
	}
	if !multipartContainsPDF(t, msg.Body, params["boundary"]) {
		t.Fatalf("MIME message missing application/pdf attachment")
	}
}

func multipartContainsPDF(t *testing.T, body io.Reader, boundary string) bool {
	t.Helper()
	mr := multipart.NewReader(body, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return false
		}
		if err != nil {
			t.Fatalf("NextPart: %v", err)
		}
		if strings.HasPrefix(part.Header.Get("Content-Type"), "application/pdf") {
			return true
		}
	}
}

func TestProbeDomainDNS(t *testing.T) {
	r := stubDNS{txts: map[string][]string{
		"acme.test":                   {"v=spf1 mx -all"},
		"hermex._domainkey.acme.test": {"v=DKIM1; k=rsa; p=ABC"},
		"_dmarc.acme.test":            {"v=DMARC1; p=quarantine"},
		"default._bimi.acme.test":     {"v=BIMI1; l=https://acme.test/logo.svg"},
	}}
	snap := ProbeDomainDNS(context.Background(), r, "acme.test", "hermex")
	if !snap.Checked || !snap.SPFOK || !snap.DKIMOK || snap.DMARCPolicy != "quarantine" || !snap.BIMIOK {
		t.Fatalf("unexpected DNS snapshot: %+v", snap)
	}
}
