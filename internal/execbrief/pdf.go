package execbrief

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	pdfPageW = 595.0
	pdfPageH = 842.0
	pdfMargX = 42.0
	pdfTopY  = 800.0
	pdfBotY  = 48.0
)

// RenderPDF builds a pure-Go multi-page PDF 1.4 report with Turkish glyph support
// using WinAnsiEncoding plus custom /Differences entries (0x80..0x85) and /ToUnicode.
func RenderPDF(rep Report, lang string) ([]byte, error) {
	l := labelsFor(lang)
	w := newPDFBuilder()
	w.drawHeaderBanner(rep, l)
	w.drawKPIRow(rep, l)
	w.drawBarSection(l.ThreatsTitle, buildThreatBars(rep.Threats, l))
	w.drawBarSection(l.DLPTitle+fmt.Sprintf(" (%d)", rep.DLP.Total), buildDLPBars(rep.DLP, l))
	w.drawTargetsTable(rep, l)
	w.drawComplianceTable(rep, l)
	w.drawQuotaSection(rep, l)
	w.drawNotesSection(rep, l)
	return w.finish(l.Footer)
}

type pdfBuilder struct {
	pages   []bytes.Buffer
	cur     bytes.Buffer
	y       float64
	hasPage bool
}

func newPDFBuilder() *pdfBuilder {
	b := &pdfBuilder{}
	b.newPage()
	return b
}

func (b *pdfBuilder) newPage() {
	if b.hasPage {
		b.pages = append(b.pages, b.cur)
	}
	b.cur = bytes.Buffer{}
	b.y = pdfTopY
	b.hasPage = true
}

func (b *pdfBuilder) ensureSpace(need float64) {
	if b.y-need < pdfBotY {
		b.newPage()
	}
}

func (b *pdfBuilder) rectFill(x, y, w, h, r, g, bl float64) {
	writeBufFmt(&b.cur, "q %.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f Q\n", r, g, bl, x, y, w, h)
}

func (b *pdfBuilder) text(font string, size, x, y, r, g, bl float64, s string) {
	encoded := encodePDFText(s)
	writeBufFmt(&b.cur, "BT /%s %.1f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n",
		font, size, r, g, bl, x, y, encoded)
}

func (b *pdfBuilder) drawHeaderBanner(rep Report, l labels) {
	b.rectFill(0, 742, pdfPageW, 100, 0.059, 0.090, 0.165)
	b.text("F2", 9, pdfMargX, 814, 0.220, 0.741, 0.973, l.Badge)
	b.text("F2", 18, pdfMargX, 790, 1, 1, 1, truncateRunes(rep.Title, 52))
	b.text("F1", 10, pdfMargX, 770, 0.796, 0.835, 0.882, l.Subtitle)
	meta := fmt.Sprintf("%s: %s   |   %s: %s - %s", l.Scope, rep.ScopeLabel, l.Period, formatDate(rep.PeriodStart), formatDate(rep.PeriodEnd))
	b.text("F1", 9, pdfMargX, 753, 0.580, 0.639, 0.722, truncateRunes(meta, 88))
	b.y = 720
}

func (b *pdfBuilder) drawKPIRow(rep Report, l labels) {
	b.ensureSpace(72)
	cards := []struct {
		label, val, sub string
		bgR, bgG, bgB   float64
		txR, txG, txB   float64
	}{
		{l.BlockedKPI, fmt.Sprintf("%d", rep.Threats.TotalBlocked), fmt.Sprintf("%+d%%", rep.Threats.BlockedDeltaPct), 0.996, 0.949, 0.949, 0.600, 0.106, 0.106},
		{l.DeliveryKPI, fmt.Sprintf("%d%%", rep.Threats.DeliveryRatePct), fmt.Sprintf("%d/%d", rep.Threats.DeliveredMessages, rep.Threats.TotalMessages), 0.941, 0.992, 0.957, 0.086, 0.396, 0.204},
		{l.ComplianceKPI, fmt.Sprintf("%d (%s)", rep.Compliance.AverageScore, rep.Compliance.Grade), fmt.Sprintf("%d domain", rep.DomainCount), 0.937, 0.965, 1.0, 0.118, 0.251, 0.686},
		{l.QuotaKPI, formatBytes(rep.Quota.TotalUsedBytes), fmt.Sprintf("%d%% / %s", rep.Quota.UsagePct, formatBytes(rep.Quota.TotalQuotaBytes)), 1.0, 0.984, 0.922, 0.573, 0.251, 0.055},
	}
	gap := 9.0
	cardW := (pdfPageW - 2*pdfMargX - 3*gap) / 4.0
	for i := range cards {
		c := cards[i]
		x := pdfMargX + float64(i)*(cardW+gap)
		b.rectFill(x, b.y-58, cardW, 58, c.bgR, c.bgG, c.bgB)
		b.text("F2", 8, x+8, b.y-16, c.txR, c.txG, c.txB, truncateRunes(c.label, 20))
		b.text("F2", 16, x+8, b.y-36, c.txR, c.txG, c.txB, truncateRunes(c.val, 14))
		b.text("F1", 8, x+8, b.y-50, c.txR, c.txG, c.txB, truncateRunes(c.sub, 20))
	}
	b.y -= 78
}

func (b *pdfBuilder) drawSectionTitle(title string) {
	b.ensureSpace(28)
	b.text("F2", 12, pdfMargX, b.y, 0.059, 0.090, 0.165, truncateRunes(title, 70))
	b.rectFill(pdfMargX, b.y-5, pdfPageW-2*pdfMargX, 0.7, 0.82, 0.84, 0.87)
	b.y -= 20
}

func (b *pdfBuilder) drawBarSection(title string, rows []namedBarRow) {
	b.drawSectionTitle(title)
	barMaxW := 290.0
	for i := range rows {
		b.ensureSpace(18)
		r := rows[i]
		b.text("F1", 9, pdfMargX, b.y, 0.216, 0.255, 0.318, truncateRunes(r.Label, 24))
		b.rectFill(pdfMargX+140, b.y-1, barMaxW, 8, 0.90, 0.91, 0.93)
		fillW := (barMaxW * float64(r.Pct)) / 100.0
		if fillW > 0 {
			cr, cg, cb := hexToRGB(r.Color)
			b.rectFill(pdfMargX+140, b.y-1, fillW, 8, cr, cg, cb)
		}
		b.text("F2", 9, pdfMargX+140+barMaxW+12, b.y, 0.067, 0.094, 0.153, fmt.Sprintf("%d", r.Count))
		b.y -= 16
	}
	b.y -= 8
}

func (b *pdfBuilder) drawTargetsTable(rep Report, l labels) {
	b.drawSectionTitle(l.TargetsTitle)
	if len(rep.TopTargets) == 0 {
		b.text("F1", 9, pdfMargX, b.y, 0.42, 0.45, 0.50, l.NoData)
		b.y -= 20
		return
	}
	b.drawTargetRow(true, l.ColRecipient, l.ColSpam, l.ColAV, l.ColBEC, l.ColZAP, l.ColTotal)
	for i := range rep.TopTargets {
		t := rep.TopTargets[i]
		b.drawTargetRow(false, t.Recipient, fmt.Sprintf("%d", t.SpamBlocked), fmt.Sprintf("%d", t.AVBlocked),
			fmt.Sprintf("%d", t.AntiBECHits), fmt.Sprintf("%d", t.ZAPRemediated), fmt.Sprintf("%d", t.Total))
	}
	b.y -= 10
}

func (b *pdfBuilder) drawTargetRow(hdr bool, c1, c2, c3, c4, c5, c6 string) {
	b.ensureSpace(16)
	font := "F1"
	if hdr {
		font = "F2"
		b.rectFill(pdfMargX, b.y-4, pdfPageW-2*pdfMargX, 15, 0.95, 0.96, 0.97)
	}
	b.text(font, 8.5, pdfMargX+4, b.y, 0.12, 0.16, 0.22, truncateRunes(c1, 44))
	b.text(font, 8.5, pdfMargX+260, b.y, 0.12, 0.16, 0.22, c2)
	b.text(font, 8.5, pdfMargX+310, b.y, 0.12, 0.16, 0.22, c3)
	b.text(font, 8.5, pdfMargX+355, b.y, 0.12, 0.16, 0.22, c4)
	b.text(font, 8.5, pdfMargX+415, b.y, 0.12, 0.16, 0.22, c5)
	b.text("F2", 8.5, pdfMargX+465, b.y, 0.06, 0.09, 0.15, c6)
	b.y -= 15
}

func (b *pdfBuilder) drawComplianceTable(rep Report, l labels) {
	b.drawSectionTitle(l.AuthTitle)
	if len(rep.Compliance.Domains) == 0 {
		b.text("F1", 9, pdfMargX, b.y, 0.42, 0.45, 0.50, l.NoData)
		b.y -= 20
		return
	}
	b.drawAuthRow(true, l.ColDomain, l.ColScore, l.ColSPF, l.ColDKIM, l.ColDMARC, l.ColBIMI, l.ColTLS)
	rows := buildDomainRows(rep, l)
	for i := range rows {
		r := rows[i]
		b.drawAuthRow(false, r.Domain, fmt.Sprintf("%d (%s)", r.Score, r.Grade), r.SPF, r.DKIM, r.DMARC, r.BIMI, r.TLS)
	}
	b.y -= 10
}

func (b *pdfBuilder) drawAuthRow(hdr bool, c1, c2, c3, c4, c5, c6, c7 string) {
	b.ensureSpace(16)
	font := "F1"
	if hdr {
		font = "F2"
		b.rectFill(pdfMargX, b.y-4, pdfPageW-2*pdfMargX, 15, 0.95, 0.96, 0.97)
	}
	b.text(font, 8.5, pdfMargX+4, b.y, 0.12, 0.16, 0.22, truncateRunes(c1, 30))
	b.text("F2", 8.5, pdfMargX+195, b.y, 0.06, 0.09, 0.15, c2)
	b.text(font, 8.5, pdfMargX+260, b.y, 0.12, 0.16, 0.22, c3)
	b.text(font, 8.5, pdfMargX+305, b.y, 0.12, 0.16, 0.22, c4)
	b.text(font, 8.5, pdfMargX+350, b.y, 0.12, 0.16, 0.22, truncateRunes(c5, 11))
	b.text(font, 8.5, pdfMargX+415, b.y, 0.12, 0.16, 0.22, c6)
	b.text(font, 8.5, pdfMargX+460, b.y, 0.12, 0.16, 0.22, c7)
	b.y -= 15
}

func (b *pdfBuilder) drawQuotaSection(rep Report, l labels) {
	b.drawSectionTitle(l.QuotaTitle)
	summary := fmt.Sprintf("%s: %s / %s (%d%%)   |   %s: %d   |   %s: %d",
		l.QuotaKPI, formatBytes(rep.Quota.TotalUsedBytes), formatBytes(rep.Quota.TotalQuotaBytes), rep.Quota.UsagePct,
		l.ColMailboxes, rep.Quota.MailboxCount, l.ColOver80, rep.Quota.Over80PctCount)
	b.ensureSpace(18)
	b.text("F1", 9, pdfMargX, b.y, 0.22, 0.25, 0.32, summary)
	b.y -= 18
	for i := range rep.Quota.TopMailboxes {
		a := rep.Quota.TopMailboxes[i]
		b.ensureSpace(14)
		line := fmt.Sprintf("%s   %s / %s (%d%%)", truncateRunes(a.Username, 42), formatBytes(a.UsedBytes), formatBytes(a.QuotaBytes), a.UsagePct)
		b.text("F1", 8.5, pdfMargX+6, b.y, 0.15, 0.18, 0.24, line)
		b.y -= 13
	}
	b.y -= 6
}

func (b *pdfBuilder) drawNotesSection(rep Report, l labels) {
	if len(rep.Notes) == 0 {
		return
	}
	b.drawSectionTitle(l.NotesTitle)
	for i := range rep.Notes {
		b.ensureSpace(14)
		b.text("F1", 8.5, pdfMargX, b.y, 0.35, 0.39, 0.45, "- "+truncateRunes(rep.Notes[i], 96))
		b.y -= 13
	}
}

func (b *pdfBuilder) finish(footer string) ([]byte, error) {
	if b.hasPage {
		b.pages = append(b.pages, b.cur)
		b.hasPage = false
	}
	totalPages := len(b.pages)
	for i := range b.pages {
		writeBufFmt(&b.pages[i], "BT /F1 8 Tf 0.45 0.49 0.55 rg 1 0 0 1 %.2f 26 Tm (%s - %d/%d) Tj ET\n",
			pdfMargX, encodePDFText(footer), i+1, totalPages)
	}
	return assemblePDF14(b.pages), nil
}

func assemblePDF14(pages []bytes.Buffer) []byte {
	// Object IDs:
	// 1: Catalog, 2: Pages, 3: Encoding, 4: ToUnicode, 5: Font F1 (Helvetica), 6: Font F2 (Helvetica-Bold)
	// Then per page: content stream obj, page obj.
	objs := make([]string, 0, 6+len(pages)*2)
	pageIDs := make([]string, 0, len(pages))
	for i := range pages {
		pageIDs = append(pageIDs, fmt.Sprintf("%d 0 R", 8+i*2))
	}
	objs = append(objs,
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(pageIDs, " "), len(pages)),
		"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [ 128 /Gbreve /gbreve /Idotaccent /dotlessi /Scedilla /scedilla ] >>",
		pdfToUnicodeObj(),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding 3 0 R /ToUnicode 4 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding 3 0 R /ToUnicode 4 0 R >>",
	)
	for i := range pages {
		stream := pages[i].String()
		contentID := 7 + i*2
		objs = append(objs,
			fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream),
			fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents %d 0 R >>",
				pdfPageW, pdfPageH, contentID),
		)
	}
	return writePDFObjects(objs)
}

func pdfToUnicodeObj() string {
	cmap := `/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<00> <FF>
endcodespacerange
6 beginbfchar
<80> <011E>
<81> <011F>
<82> <0130>
<83> <0131>
<84> <015E>
<85> <015F>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end
`
	return fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(cmap), cmap)
}

func writePDFObjects(objs []string) []byte {
	var out bytes.Buffer
	writeBufStr(&out, "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, len(objs)+1)
	for i := range objs {
		offsets[i+1] = out.Len()
		writeBufFmt(&out, "%d 0 obj\n%s\nendobj\n", i+1, objs[i])
	}
	xrefOffset := out.Len()
	writeBufFmt(&out, "xref\n0 %d\n", len(objs)+1)
	writeBufStr(&out, "0000000000 65535 f \n")
	for i := 1; i <= len(objs); i++ {
		writeBufFmt(&out, "%010d 00000 n \n", offsets[i])
	}
	writeBufFmt(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefOffset)
	return out.Bytes()
}

func encodePDFText(s string) string {
	var out bytes.Buffer
	for _, r := range s {
		b := mapRuneToPDFByte(r)
		switch b {
		case '\\', '(', ')':
			writeBufByte(&out, '\\')
			writeBufByte(&out, b)
		default:
			writeBufByte(&out, b)
		}
	}
	return out.String()
}

func writeBufByte(buf *bytes.Buffer, b byte) {
	if err := buf.WriteByte(b); err != nil {
		return
	}
}

var turkishPDFMap = map[rune]byte{
	'Ğ': 0x80, 'ğ': 0x81, 'İ': 0x82, 'ı': 0x83, 'Ş': 0x84, 'ş': 0x85,
	'Ç': byte('Ç'), 'ç': byte('ç'), 'Ö': byte('Ö'), 'ö': byte('ö'),
	'Ü': byte('Ü'), 'ü': byte('ü'), '·': 0xB7,
	'\r': ' ', '\n': ' ', '\t': ' ',
}

func mapRuneToPDFByte(r rune) byte {
	if b, ok := turkishPDFMap[r]; ok {
		return b
	}
	if (r >= 0x20 && r <= 0x7E) || (r >= 0xA0 && r <= 0xFF) {
		// #nosec G115 -- rune is bounded to single-byte PDF WinAnsi range above
		return byte(r)
	}
	return '?'
}

func hexToRGB(hex string) (float64, float64, float64) {
	trimmed := strings.TrimPrefix(hex, "#")
	if len(trimmed) != 6 {
		return 0.2, 0.4, 0.8
	}
	var r, g, b int
	if n, err := fmt.Sscanf(trimmed, "%02x%02x%02x", &r, &g, &b); err != nil || n != 3 {
		return 0.2, 0.4, 0.8
	}
	return float64(r) / 255.0, float64(g) / 255.0, float64(b) / 255.0
}

func truncateRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}
