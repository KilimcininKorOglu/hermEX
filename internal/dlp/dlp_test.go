package dlp

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type stubDomainResolver struct {
	domains map[string]struct {
		domID int64
		orgID int64
	}
}

func (s stubDomainResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	info, ok := s.domains[strings.ToLower(domain)]
	if !ok {
		return 0, 0, false, nil
	}
	return info.domID, info.orgID, true, nil
}

func buildTestZipAttachment(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestBuiltinDetectorsAndMasking(t *testing.T) {
	validTCKN := "10000000146"
	invalidTCKN := "10000000145"
	validVKNFound := deriveValidVKNForTest(t)

	raw := strings.Join([]string{
		"Subject: Quarterly Finance",
		"Content-Type: text/html; charset=utf-8",
		"",
		"<p>Card: <b>4111 1111</b> 1111 1111</p>",
		"<p>Fake card: 4111-1111-1111-1112</p>",
		"<p>IBAN: TR330006100519786457841326</p>",
		"<p>Bad IBAN: TR330006100519786457841327</p>",
		"<p>TCKN: " + validTCKN + " bad " + invalidTCKN + "</p>",
		"<p>VKN: " + validVKNFound + " phone 0532123456</p>",
		"<p>SSN: 123-45-6789 bad 666-12-3456</p>",
		"<p>Project Orion budget is confidential.</p>",
	}, "\r\n")

	segs := Extract([]byte(raw), false)
	matches, total := ScanSegments(directory.DLPDetectors{
		Builtin: []string{
			directory.DLPDetectorCreditCard,
			directory.DLPDetectorIBAN,
			directory.DLPDetectorTRTCKN,
			directory.DLPDetectorTRVKN,
			directory.DLPDetectorUSSSN,
		},
		Keywords: []string{"Project Orion"},
		Regexes:  []string{`Quarterly\s+Finance`},
	}, segs)
	if total != 7 {
		t.Fatalf("expected 7 matches (one per detector + keyword + regex), got %d: %+v", total, matches)
	}
	assertMatchesHideRawSecrets(t, matches, []string{"4111111111111111", "TR330006100519786457841326", validTCKN, validVKNFound, "123-45-6789"})
}

func deriveValidVKNForTest(t *testing.T) string {
	t.Helper()
	if IsValidTRVKN("0532123456") {
		t.Fatal("mobile phone prefix 05 must not match VKN")
	}
	for d := 0; d <= 9; d++ {
		cand := fmt.Sprintf("123456789%d", d)
		if IsValidTRVKN(cand) {
			return cand
		}
	}
	t.Fatal("could not derive valid VKN test vector")
	return ""
}

func assertMatchesHideRawSecrets(t *testing.T, matches []directory.DLPIncidentMatch, secrets []string) {
	t.Helper()
	for i := range matches {
		for j := range secrets {
			if strings.Contains(matches[i].MaskedPreview, secrets[j]) {
				t.Fatalf("raw secret %q leaked in masked preview: %+v", secrets[j], matches[i])
			}
		}
	}
}

func TestAttachmentExtractionCSVAndOOXMLAndODT(t *testing.T) {
	docxB64 := buildTestZipAttachment(t, map[string]string{
		"word/document.xml": `<w:document><w:body><w:p><w:r><w:t>Card 5500 0000 0000 0004</w:t></w:r></w:p></w:body></w:document>`,
	})
	xlsxB64 := buildTestZipAttachment(t, map[string]string{
		"xl/sharedStrings.xml": `<sst><si><t>IBAN TR330006100519786457841326</t></si></sst>`,
	})
	pptxB64 := buildTestZipAttachment(t, map[string]string{
		"ppt/slides/slide1.xml": `<p:sld><a:t>SSN 123-45-6789</a:t></p:sld>`,
	})
	odtB64 := buildTestZipAttachment(t, map[string]string{
		"content.xml": `<office:document-content><text:p>Secret Keyword Alpha</text:p></office:document-content>`,
	})

	csvPart := base64.StdEncoding.EncodeToString([]byte("name,tckn\nAlice,10000000146\n"))
	mimeMsg := strings.Join([]string{
		"From: alice@acme.test",
		"To: partner@ext.test",
		"Subject: Reports",
		"MIME-Version: 1.0",
		"Content-Type: multipart/mixed; boundary=\"bnd\"",
		"",
		"--bnd",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Please see attachments.",
		"--bnd",
		"Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name=\"report.docx\"",
		"Content-Disposition: attachment; filename=\"report.docx\"",
		"Content-Transfer-Encoding: base64",
		"",
		docxB64,
		"--bnd",
		"Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet; name=\"bank.xlsx\"",
		"Content-Disposition: attachment; filename=\"bank.xlsx\"",
		"Content-Transfer-Encoding: base64",
		"",
		xlsxB64,
		"--bnd",
		"Content-Type: application/vnd.openxmlformats-officedocument.presentationml.presentation; name=\"deck.pptx\"",
		"Content-Disposition: attachment; filename=\"deck.pptx\"",
		"Content-Transfer-Encoding: base64",
		"",
		pptxB64,
		"--bnd",
		"Content-Type: application/vnd.oasis.opendocument.text; name=\"memo.odt\"",
		"Content-Disposition: attachment; filename=\"memo.odt\"",
		"Content-Transfer-Encoding: base64",
		"",
		odtB64,
		"--bnd",
		"Content-Type: text/csv; name=\"ids.csv\"",
		"Content-Disposition: attachment; filename=\"ids.csv\"",
		"Content-Transfer-Encoding: base64",
		"",
		csvPart,
		"--bnd--",
		"",
	}, "\r\n")

	segsNoAtt := Extract([]byte(mimeMsg), false)
	noAttMatches, hitsNoAtt := ScanSegments(directory.DLPDetectors{
		Builtin:  []string{directory.DLPDetectorCreditCard, directory.DLPDetectorIBAN, directory.DLPDetectorTRTCKN, directory.DLPDetectorUSSSN},
		Keywords: []string{"Keyword Alpha"},
	}, segsNoAtt)
	if hitsNoAtt != 0 || len(noAttMatches) != 0 {
		t.Fatalf("expected 0 hits when ScanAttachments=false, got %d (%+v)", hitsNoAtt, noAttMatches)
	}

	segsWithAtt := Extract([]byte(mimeMsg), true)
	matches, hitsWithAtt := ScanSegments(directory.DLPDetectors{
		Builtin:         []string{directory.DLPDetectorCreditCard, directory.DLPDetectorIBAN, directory.DLPDetectorTRTCKN, directory.DLPDetectorUSSSN},
		Keywords:        []string{"Keyword Alpha"},
		ScanAttachments: true,
	}, segsWithAtt)
	if hitsWithAtt != 5 {
		t.Fatalf("expected 5 hits across docx/xlsx/pptx/odt/csv attachments, got %d (%+v)", hitsWithAtt, matches)
	}
}

func TestEvaluateDirectionExceptionsAndPrecedence(t *testing.T) {
	resolver := stubDomainResolver{
		domains: map[string]struct {
			domID int64
			orgID int64
		}{
			"acme.test": {domID: 1, orgID: 10},
		},
	}
	rules := []directory.DLPRule{
		{
			ID:            1,
			Name:          "Warn IBAN",
			ScopeType:     directory.RuleScopeGlobal,
			Priority:      10,
			Enabled:       true,
			Direction:     directory.RuleDirOutbound,
			Detectors:     directory.DLPDetectors{Builtin: []string{directory.DLPDetectorIBAN}},
			Action:        directory.DLPActionWarn,
			AllowOverride: true,
		},
		{
			ID:        2,
			Name:      "Block Card Except Payroll",
			ScopeType: directory.RuleScopeDomain,
			ScopeID:   1,
			Priority:  20,
			Enabled:   true,
			Direction: directory.RuleDirOutbound,
			Detectors: directory.DLPDetectors{Builtin: []string{directory.DLPDetectorCreditCard}},
			Exceptions: directory.DLPExceptions{
				RecipientDomains: []string{"trusted.partner"},
			},
			Action: directory.DLPActionBlock,
		},
	}

	raw := []byte("Subject: Pay\r\n\r\nCard 4111111111111111 and IBAN TR330006100519786457841326")
	assertEvalDecision(t, rules, resolver, "alice@acme.test", []string{"bob@acme.test"}, raw, "", false, 0)
	resExc := assertEvalDecision(t, rules, resolver, "alice@acme.test", []string{"pay@trusted.partner"}, raw, directory.DLPActionWarn, true, 1)
	assertEvalDecision(t, rules, resolver, "alice@acme.test", []string{"ext@other.test"}, raw, directory.DLPActionBlock, false, 2)

	stamped := ApplyAlertHeaders([]byte("From: a@b\r\nSubject: Hi\r\n\r\nBody"), resExc.Matched, "Emergency vendor transfer")
	if !bytes.Contains(stamped, []byte(AlertHeaderName+": ")) || !bytes.Contains(stamped, []byte(OverrideHeaderName+": Emergency vendor transfer")) {
		t.Fatalf("expected alert headers stamped, got:\n%s", stamped)
	}
	if !bytes.Equal(StripUntrustedDLPHeaders(stamped), []byte("From: a@b\r\nSubject: Hi\r\n\r\nBody")) {
		t.Fatalf("expected forged DLP headers stripped clean")
	}
}

func assertEvalDecision(t *testing.T, rules []directory.DLPRule, resolver DomainResolver, sender string, rcpts []string, raw []byte, wantDec string, wantOverride bool, wantCount int) EvalResult {
	t.Helper()
	res, err := Evaluate(rules, EvalInput{Sender: sender, Recipients: rcpts, Raw: raw, Resolver: resolver})
	if err != nil {
		t.Fatalf("evaluate (%s -> %v): %v", sender, rcpts, err)
	}
	if res.Decision != wantDec || res.AllowOverride != wantOverride || len(res.Matched) != wantCount {
		t.Fatalf("got decision=%q override=%v matched=%d, want %q/%v/%d",
			res.Decision, res.AllowOverride, len(res.Matched), wantDec, wantOverride, wantCount)
	}
	return res
}
