package docpreview

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func buildZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func sampleDocx(t *testing.T) []byte {
	t.Helper()
	pngBytes, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
	if err != nil {
		t.Fatalf("decode png: %v", err)
	}
	return buildZip(t, map[string][]byte{
		"word/document.xml":            []byte(`<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Project Brief</w:t></w:r></w:p><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Summary</w:t></w:r><w:r><w:t> &lt;script&gt;alert(1)&lt;/script&gt;</w:t></w:r></w:p><w:p><w:hyperlink r:id="rId1"><w:r><w:t>Docs</w:t></w:r></w:hyperlink></w:p><w:p><w:r><w:blip r:embed="rId2"/></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>CellA</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:body></w:document>`),
		"word/_rels/document.xml.rels": []byte(`<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="javascript:alert(2)" TargetMode="External"/><Relationship Id="rId2" Target="media/dot.png"/></Relationships>`),
		"word/media/dot.png":           pngBytes,
	})
}

func sampleXlsx(t *testing.T) []byte {
	t.Helper()
	return buildZip(t, map[string][]byte{
		"xl/workbook.xml":          []byte(`<?xml version="1.0"?><workbook><sheets><sheet name="Revenue"/></sheets></workbook>`),
		"xl/sharedStrings.xml":     []byte(`<?xml version="1.0"?><sst><si><t>Quarter</t></si><si><t>Q4</t></si></sst>`),
		"xl/worksheets/sheet1.xml": []byte(`<?xml version="1.0"?><worksheet><sheetData><row><c t="s"><v>0</v></c></row><row><c t="s"><v>1</v></c><c><v>4200</v></c></row></sheetData></worksheet>`),
	})
}

func samplePptx(t *testing.T) []byte {
	t.Helper()
	return buildZip(t, map[string][]byte{
		"ppt/slides/slide1.xml":           []byte(`<?xml version="1.0"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>Roadmap 2027</a:t></a:r></a:p></p:sld>`),
		"ppt/notesSlides/notesSlide1.xml": []byte(`<?xml version="1.0"?><p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>Speaker note here</a:t></a:r></a:p></p:notes>`),
	})
}

func TestRenderAllSupportedFormatsAndSanitization(t *testing.T) {
	opts := DefaultOptions()
	assertOfficePreviews(t, opts)
	assertEMLandPIMPreviews(t, opts)
	assertCodeAndPDFPreviews(t, opts)
}

func assertOfficePreviews(t *testing.T, opts Options) {
	t.Helper()
	assertDocxPreview(t, opts)
	assertXlsxPreview(t, opts)
	assertPptxPreview(t, opts)
}

func assertDocxPreview(t *testing.T, opts Options) {
	t.Helper()
	docx := Render("brief.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", sampleDocx(t), opts)
	if !docx.Previewable || docx.Kind != KindDocx || !strings.Contains(docx.SandboxHTML, "<h1>Project Brief</h1>") || !strings.Contains(docx.SandboxHTML, "data:image/png;base64,") {
		t.Fatalf("unexpected docx preview: ok=%t kind=%s", docx.Previewable, docx.Kind)
	}
	if strings.Contains(docx.SandboxHTML, "javascript:alert(2)") || strings.Contains(docx.SandboxHTML, "<script>alert(1)</script>") {
		t.Fatalf("docx preview leaked unsafe script or javascript URI")
	}
}

func assertXlsxPreview(t *testing.T, opts Options) {
	t.Helper()
	xlsx := Render("report.xlsx", "application/octet-stream", sampleXlsx(t), opts)
	if !xlsx.Previewable || xlsx.Kind != KindXlsx || len(xlsx.Sheets) != 1 || xlsx.Sheets[0] != "Revenue" || !strings.Contains(xlsx.SandboxHTML, "<td>4200</td>") {
		t.Fatalf("unexpected xlsx preview: ok=%t sheets=%v", xlsx.Previewable, xlsx.Sheets)
	}
}

func assertPptxPreview(t *testing.T, opts Options) {
	t.Helper()
	pptx := Render("deck.pptx", "application/octet-stream", samplePptx(t), opts)
	if !pptx.Previewable || pptx.Kind != KindPptx || pptx.SlideCount != 1 || !strings.Contains(pptx.SandboxHTML, "Roadmap 2027") || !strings.Contains(pptx.SandboxHTML, "Speaker note here") {
		t.Fatalf("unexpected pptx preview: ok=%t slides=%d", pptx.Previewable, pptx.SlideCount)
	}
}

func assertEMLandPIMPreviews(t *testing.T, opts Options) {
	t.Helper()
	assertEMLPreview(t, opts)
	assertICSPreview(t, opts)
	assertVCFPreview(t, opts)
}

func assertEMLPreview(t *testing.T, opts Options) {
	t.Helper()
	emlRaw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Forwarded\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n<p onclick=\"evil()\">Safe</p><script>steal()</script><img src=\"https://track.evil/p.gif\"><a href=\"javascript:boom()\">link</a>\r\n")
	eml := Render("fwd.eml", "message/rfc822", emlRaw, opts)
	if !eml.Previewable || eml.Kind != KindEML || eml.EML == nil || eml.EML.Subject != "Forwarded" {
		t.Fatalf("unexpected eml preview: %+v", eml)
	}
	if strings.Contains(eml.SandboxHTML, "steal()") || strings.Contains(eml.SandboxHTML, "onclick=") || strings.Contains(eml.SandboxHTML, "track.evil") || strings.Contains(eml.SandboxHTML, "javascript:boom") {
		t.Fatalf("eml sanitization failed: %s", eml.SandboxHTML)
	}
}

func assertICSPreview(t *testing.T, opts Options) {
	t.Helper()
	icsRaw := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ev-1@acme.test\r\nSUMMARY:Design Review\r\nDTSTART:20261220T100000Z\r\nDTEND:20261220T110000Z\r\nLOCATION:Room A\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	ics := Render("invite.ics", "text/calendar", icsRaw, opts)
	if !ics.Previewable || ics.Kind != KindICS || len(ics.Events) != 1 || ics.Events[0].Summary != "Design Review" {
		t.Fatalf("unexpected ics preview: %+v", ics.Events)
	}
}

func assertVCFPreview(t *testing.T, opts Options) {
	t.Helper()
	vcfRaw := []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Alice Lead\r\nEMAIL:alice@acme.test\r\nTEL:+905551112233\r\nEND:VCARD\r\n")
	vcf := Render("alice.vcf", "text/vcard", vcfRaw, opts)
	if !vcf.Previewable || vcf.Kind != KindVCF || len(vcf.Contacts) != 1 || vcf.Contacts[0].Name != "Alice Lead" {
		t.Fatalf("unexpected vcf preview: %+v", vcf.Contacts)
	}
}

func assertCodeAndPDFPreviews(t *testing.T, opts Options) {
	t.Helper()
	codeRaw := []byte("package main\n// comment\nfunc main() { return }\n")
	code := Render("main.go", "text/plain", codeRaw, opts)
	if !code.Previewable || code.Kind != KindCode || code.Language != "go" || code.LineCount != 4 || !strings.Contains(code.SandboxHTML, "tok-kw") {
		t.Fatalf("unexpected code preview: ok=%t lang=%s lines=%d", code.Previewable, code.Language, code.LineCount)
	}

	pdfRaw := []byte("%PDF-1.4\n1 0 obj\n<< /Length 30 >>\nstream\nBT (Invoice 2026) Tj ET\nendstream\nendobj\n%%EOF\n")
	pdf := Render("invoice.pdf", "application/pdf", pdfRaw, opts)
	if !pdf.Previewable || pdf.Kind != KindPDF || !strings.Contains(pdf.PlainText, "Invoice 2026") {
		t.Fatalf("unexpected pdf preview: ok=%t text=%q", pdf.Previewable, pdf.PlainText)
	}
}

func TestRenderRejectsSpoofedBinaryOversizeAndPolicy(t *testing.T) {
	opts := DefaultOptions()
	assertRejectsUnsafeInputs(t, opts)
	assertPolicyLimits(t, opts)
}

func assertRejectsUnsafeInputs(t *testing.T, opts Options) {
	t.Helper()
	spoofDocx := Render("fake.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", []byte("not-a-zip"), opts)
	if spoofDocx.Previewable || spoofDocx.Kind != KindUnsupported {
		t.Fatalf("expected spoofed docx unsupported, got %+v", spoofDocx)
	}
	svg := Render("xss.svg", "image/svg+xml", []byte(`<svg onload="alert(1)"></svg>`), opts)
	if svg.Previewable || svg.Kind != KindUnsupported {
		t.Fatalf("expected svg blocked, got %+v", svg)
	}
	binCode := Render("evil.go", "text/plain", []byte{'a', 0x00, 'b'}, opts)
	if binCode.Previewable || binCode.Kind != KindUnsupported {
		t.Fatalf("expected binary with NUL rejected, got %+v", binCode)
	}
}

func assertPolicyLimits(t *testing.T, opts Options) {
	t.Helper()
	smallOpts := opts
	smallOpts.MaxFileBytes = 5
	big := Render("a.go", "text/plain", []byte("package main"), smallOpts)
	if big.Previewable || !strings.Contains(big.Reason, "size") {
		t.Fatalf("expected oversize refusal, got %+v", big)
	}
	noCode := opts
	noCode.AllowCode = false
	denied := Render("a.go", "text/plain", []byte("package main"), noCode)
	if denied.Previewable || !strings.Contains(denied.Reason, "policy") {
		t.Fatalf("expected policy refusal, got %+v", denied)
	}
	truncOpts := opts
	truncOpts.MaxCodeLines = 2
	trunc := Render("long.go", "text/plain", []byte("a\nb\nc\nd\n"), truncOpts)
	if !trunc.Previewable || !trunc.Truncated || trunc.LineCount != 2 {
		t.Fatalf("expected truncated code preview, got truncated=%t lines=%d", trunc.Truncated, trunc.LineCount)
	}
}
