package textextract

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestStripHTMLAndExtractTextAttachment(t *testing.T) {
	rawHTML := `<html><head><style>.x{color:red}</style><script>alert(1)</script></head><body><h1>Başlık</h1><p>Merhaba &amp; Hoşgeldiniz</p></body></html>`
	got := StripHTML(rawHTML)
	if !strings.Contains(got, "Başlık") || !strings.Contains(got, "Merhaba & Hoşgeldiniz") {
		t.Fatalf("StripHTML = %q", got)
	}
	if strings.Contains(got, "alert(1)") || strings.Contains(got, "color:red") {
		t.Fatalf("StripHTML leaked script/style: %q", got)
	}

	txt := ExtractAttachment("notes.txt", "text/plain", []byte("Q4 bütçe raporu"), nil)
	if txt != "Q4 bütçe raporu" {
		t.Fatalf("txt extract = %q", txt)
	}
	csv := ExtractAttachment("data.csv", "text/csv", []byte("kolon1,kolon2\n100,onaylandı"), nil)
	if !strings.Contains(csv, "onaylandı") {
		t.Fatalf("csv extract = %q", csv)
	}
}

func makeZipBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractOfficeDocuments(t *testing.T) {
	docx := makeZipBytes(t, map[string]string{
		"word/document.xml": `<w:document><w:body><w:p><w:r><w:t>Sözleşme Taslağı</w:t></w:r></w:p></w:body></w:document>`,
		"word/header1.xml":  `<w:hdr><w:p><w:r><w:t>Gizli Başlık</w:t></w:r></w:p></w:hdr>`,
	})
	got := ExtractAttachment("sozlesme.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docx, nil)
	if !strings.Contains(got, "Sözleşme Taslağı") || !strings.Contains(got, "Gizli Başlık") {
		t.Fatalf("docx extract = %q", got)
	}

	xlsx := makeZipBytes(t, map[string]string{
		"xl/sharedStrings.xml": `<sst><si><t>Fatura-2026</t></si></sst>`,
	})
	gotX := ExtractAttachment("tablo.xlsx", "application/octet-stream", xlsx, nil)
	if !strings.Contains(gotX, "Fatura-2026") {
		t.Fatalf("xlsx extract = %q", gotX)
	}

	odt := makeZipBytes(t, map[string]string{
		"content.xml": `<office:document-content><text:p>Açık Ofis Metni</text:p></office:document-content>`,
	})
	gotO := ExtractAttachment("belge.odt", "application/vnd.oasis.opendocument.text", odt, nil)
	if !strings.Contains(gotO, "Açık Ofis Metni") {
		t.Fatalf("odt extract = %q", gotO)
	}
}

func TestExtractHostileZipBombAndBinary(t *testing.T) {
	hugeXML := "<doc>" + strings.Repeat("A", MaxTotalZipBytes+100000) + "</doc>"
	bomb := makeZipBytes(t, map[string]string{
		"word/document.xml": hugeXML,
	})
	budget := NewBudget()
	got := ExtractAttachment("bomb.docx", "application/zip", bomb, budget)
	if len(got) > MaxAttachmentTextBytes {
		t.Fatalf("exceeded MaxAttachmentTextBytes: %d", len(got))
	}
	if budget.RemainingZipBytes < 0 {
		t.Fatalf("budget went negative: %d", budget.RemainingZipBytes)
	}
	if bin := ExtractAttachment("image.png", "image/png", []byte{0x89, 'P', 'N', 'G', 0, 1, 2}, nil); bin != "" {
		t.Fatalf("binary png should yield empty text, got %q", bin)
	}
	if empty := ExtractAttachment("huge.txt", "text/plain", bytes.Repeat([]byte("x"), MaxRawAttachmentBytes+1), nil); empty != "" {
		t.Fatalf("oversized attachment should yield empty text")
	}
}
