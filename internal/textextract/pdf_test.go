package textextract

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

func buildFlatePDF(t *testing.T, contentStream, cmapStream string) []byte {
	t.Helper()
	var buf []byte
	buf = append(buf, "%PDF-1.4\n"...)
	writeFlateObj := func(objNum int, raw []byte) {
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		buf = fmt.Appendf(buf, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", objNum, zbuf.Len())
		buf = append(buf, zbuf.Bytes()...)
		buf = append(buf, "\nendstream\nendobj\n"...)
	}
	writeFlateObj(1, []byte(contentStream))
	if cmapStream != "" {
		writeFlateObj(2, []byte(cmapStream))
	}
	buf = append(buf, "%%EOF\n"...)
	return buf
}

func TestExtractPDFPlainAndFlate(t *testing.T) {
	plainPDF := []byte("%PDF-1.4\n1 0 obj\n<< /Length 48 >>\nstream\nBT /F1 12 Tf (Merhaba \\(PDF\\) Fatura) Tj ET\nendstream\nendobj\n%%EOF\n")
	gotPlain := ExtractAttachment("invoice.pdf", "application/pdf", plainPDF, nil)
	if !strings.Contains(gotPlain, "Merhaba (PDF) Fatura") {
		t.Fatalf("plain PDF extract = %q", gotPlain)
	}

	flatePDF := buildFlatePDF(t, "BT /F1 12 Tf [(Quarterly) -20 (Report 2026)] TJ ET", "")
	gotFlate := ExtractAttachment("report.pdf", "application/pdf", flatePDF, nil)
	if !strings.Contains(gotFlate, "QuarterlyReport 2026") && !strings.Contains(gotFlate, "Quarterly Report 2026") {
		t.Fatalf("flate PDF extract = %q", gotFlate)
	}
}

func TestExtractPDFUTF16HexAndCMap(t *testing.T) {
	// UTF-16BE BOM FEFF + "Şubat" (015E 0075 0062 0061 0074)
	pdf := []byte("%PDF-1.4\n1 0 obj\n<< /Length 40 >>\nstream\nBT <FEFF015E0075006200610074> Tj ET\nendstream\nendobj\n%%EOF\n")
	got := ExtractAttachment("turkish.pdf", "application/pdf", pdf, nil)
	if !strings.Contains(got, "Şubat") {
		t.Fatalf("UTF-16BE PDF extract = %q", got)
	}

	cmap := "/CIDInit begin\nbeginbfchar\n<0001> <011F>\n<0002> <0061>\nendbfchar\nend\n"
	cmapPDF := buildFlatePDF(t, "BT <00010002> Tj ET", cmap)
	gotCMap := ExtractAttachment("cmap.pdf", "application/pdf", cmapPDF, nil)
	if !strings.Contains(gotCMap, "ğa") {
		t.Fatalf("CMap PDF extract = %q", gotCMap)
	}
}

func TestExtractPDFHostileAndEncrypted(t *testing.T) {
	corrupt := []byte("%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\nnot-valid-zlib\nendstream\n")
	if got := ExtractAttachment("corrupt.pdf", "application/pdf", corrupt, nil); got != "" {
		t.Fatalf("corrupt PDF = %q, want empty", got)
	}
	encrypted := []byte("%PDF-1.4\n1 0 obj\n<< /Encrypt 2 0 R >>\nstream\nBT (secret) Tj ET\nendstream\n")
	if got := ExtractAttachment("enc.pdf", "application/pdf", encrypted, nil); got != "" {
		t.Fatalf("encrypted PDF = %q, want empty", got)
	}
}
