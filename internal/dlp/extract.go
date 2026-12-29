package dlp

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"html"
	"io"
	stdmime "mime"
	"path/filepath"
	"regexp"
	"strings"

	"hermex/internal/antivirus"
	hxmime "hermex/internal/mime"
	"hermex/internal/textextract"
)

// AttachmentMeta captures filename and MIME content type of an attachment part.
type AttachmentMeta struct {
	Filename    string
	ContentType string
}

const (
	maxExtractDepth       = 16
	maxSegmentBytes       = 256 * 1024
	maxRawAttachmentBytes = 10 * 1024 * 1024
	maxZipEntries         = 64
	maxZipEntryBytes      = 512 * 1024
	maxTotalZipBytes      = 2 * 1024 * 1024
)

var (
	reHTMLScriptOrStyle = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)>`)
	reHTMLBlockEnd      = regexp.MustCompile(`(?i)</?(p|div|br|tr|li|td|th|h[1-6])[^>]*>`)
	reHTMLTag           = regexp.MustCompile(`<[^>]*>`)
)

// Extract parses raw RFC 5322 bytes into normalized TextSegments covering the
// Subject, text/plain + HTML-stripped text/html bodies, and optionally text and
// OOXML/ODF attachment contents.
func Extract(raw []byte, scanAttachments bool) []TextSegment {
	root := hxmime.ParseStructure(raw)
	hdrs := root.Header()
	var segs []TextSegment
	if subj := decodeHeaderValue(hdrs.Get("Subject")); subj != "" {
		segs = append(segs, TextSegment{Source: "subject", Text: subj})
	}
	var bodyBuf []byte
	budget := maxTotalZipBytes
	walkExtractPart(root, 0, scanAttachments, &bodyBuf, &segs, &budget)
	if len(bodyBuf) > 0 {
		segs = append(segs, TextSegment{Source: "body", Text: string(bodyBuf)})
	}
	return segs
}

func walkExtractPart(p *hxmime.Part, depth int, scanAtt bool, bodyBuf *[]byte, segs *[]TextSegment, zipBudget *int) {
	if p == nil || depth > maxExtractDepth {
		return
	}
	if len(p.Children) == 0 && p.MsgBody == nil {
		extractLeafPart(p, scanAtt, bodyBuf, segs, zipBudget)
	}
	for i := range p.Children {
		walkExtractPart(p.Children[i], depth+1, scanAtt, bodyBuf, segs, zipBudget)
	}
	if p.MsgBody != nil {
		walkExtractPart(p.MsgBody, depth+1, scanAtt, bodyBuf, segs, zipBudget)
	}
}

func extractLeafPart(p *hxmime.Part, scanAtt bool, bodyBuf *[]byte, segs *[]TextSegment, zipBudget *int) {
	name := decodeHeaderValue(p.Filename())
	isAtt := p.Disposition == "attachment" || name != ""
	if p.Type == "text" && !isAtt {
		appendInlineText(p, bodyBuf)
		return
	}
	if !scanAtt || !isAtt {
		return
	}
	txt := extractAttachmentText(p, name, zipBudget)
	if txt != "" {
		src := "attachment"
		if name != "" {
			src = "attachment:" + name
		}
		*segs = append(*segs, TextSegment{Source: src, Text: txt})
	}
	extractArchiveAttachmentSegments(p, name, zipBudget, segs)
}

func appendInlineText(p *hxmime.Part, bodyBuf *[]byte) {
	if len(*bodyBuf) >= maxSegmentBytes {
		return
	}
	txt, err := p.DecodedText()
	if err != nil || txt == "" {
		return
	}
	if p.Subtype == "html" {
		txt = stripHTMLText(txt)
	}
	if strings.TrimSpace(txt) == "" {
		return
	}
	if len(*bodyBuf) > 0 {
		*bodyBuf = append(*bodyBuf, '\n')
	}
	rem := maxSegmentBytes - len(*bodyBuf)
	if len(txt) > rem {
		txt = strings.ToValidUTF8(txt[:rem], "")
	}
	*bodyBuf = append(*bodyBuf, txt...)
}

func stripHTMLText(rawHTML string) string {
	s := reHTMLScriptOrStyle.ReplaceAllString(rawHTML, " ")
	s = reHTMLBlockEnd.ReplaceAllString(s, "\n")
	s = reHTMLTag.ReplaceAllString(s, "")
	return html.UnescapeString(s)
}

func extractAttachmentText(p *hxmime.Part, name string, zipBudget *int) string {
	if p.Size > maxRawAttachmentBytes {
		return ""
	}
	raw, err := p.DecodedContent()
	if err != nil || len(raw) == 0 || len(raw) > maxRawAttachmentBytes {
		return ""
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	return extractAttachmentByKind(p, name, ext, raw, zipBudget)
}

func extractAttachmentByKind(p *hxmime.Part, name, ext string, raw []byte, zipBudget *int) string {
	switch {
	case isPDFAttachment(p, ext, raw):
		return extractPDFAttachmentText(p, name, raw, zipBudget)
	case isOOXMLOrODFExt(ext):
		return extractZipXMLText(raw, ext, zipBudget)
	case isTextAttachment(p, ext):
		s := hxmime.DecodeCharset(raw, p.Params["charset"])
		if ext == "html" || ext == "htm" || p.Subtype == "html" {
			s = stripHTMLText(s)
		}
		return capSegmentString(s)
	default:
		return ""
	}
}

func extractArchiveAttachmentSegments(p *hxmime.Part, name string, zipBudget *int, segs *[]TextSegment) {
	if *zipBudget <= 0 || p.Size > maxRawAttachmentBytes {
		return
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	if isOOXMLOrODFExt(ext) || isPDFAttachment(p, ext, nil) {
		return
	}
	raw, err := p.DecodedContent()
	if err != nil || len(raw) == 0 || len(raw) > maxRawAttachmentBytes {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(p.Type + "/" + p.Subtype))
	entries := antivirus.ExtractSafeArchiveEntries(name, ct, raw, int64(*zipBudget))
	for i := range entries {
		if *zipBudget <= 0 {
			break
		}
		appendArchiveEntrySegment(entries[i], zipBudget, segs)
	}
}

func appendArchiveEntrySegment(entry antivirus.ArchiveExtractedEntry, zipBudget *int, segs *[]TextSegment) {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(entry.Name), "."))
	txt := extractInnerBytesText(entry.Name, ext, entry.Data, zipBudget)
	if txt == "" {
		return
	}
	*segs = append(*segs, TextSegment{Source: "attachment:" + entry.Name, Text: txt})
}

func extractInnerBytesText(name, ext string, raw []byte, zipBudget *int) string {
	switch {
	case ext == "pdf" || bytes.HasPrefix(raw, []byte("%PDF-")):
		budget := &textextract.Budget{RemainingZipBytes: *zipBudget}
		txt := textextract.ExtractAttachment(name, "application/pdf", raw, budget)
		*zipBudget = budget.RemainingZipBytes
		return capSegmentString(txt)
	case isOOXMLOrODFExt(ext):
		return extractZipXMLText(raw, ext, zipBudget)
	case isPlainTextExt(ext):
		s := hxmime.DecodeCharset(raw, "")
		if ext == "html" || ext == "htm" {
			s = stripHTMLText(s)
		}
		rem := min(len(s), *zipBudget)
		*zipBudget -= rem
		return capSegmentString(s[:rem])
	default:
		return ""
	}
}

func isPlainTextExt(ext string) bool {
	switch ext {
	case "txt", "csv", "tsv", "json", "xml", "log", "md", "yaml", "yml", "html", "htm":
		return true
	default:
		return false
	}
}

func isPDFAttachment(p *hxmime.Part, ext string, raw []byte) bool {
	if ext == "pdf" || (p.Type == "application" && p.Subtype == "pdf") {
		return true
	}
	return bytes.HasPrefix(raw, []byte("%PDF-"))
}

func extractPDFAttachmentText(p *hxmime.Part, name string, raw []byte, zipBudget *int) string {
	ct := strings.ToLower(strings.TrimSpace(p.Type + "/" + p.Subtype))
	budget := &textextract.Budget{RemainingZipBytes: *zipBudget}
	txt := textextract.ExtractAttachment(name, ct, raw, budget)
	*zipBudget = budget.RemainingZipBytes
	return capSegmentString(txt)
}

// ExtractAttachmentsMeta collects filename and normalized MIME type for every
// attachment part in raw RFC 5322 bytes without decompressing bodies.
func ExtractAttachmentsMeta(raw []byte) []AttachmentMeta {
	root := hxmime.ParseStructure(raw)
	out := []AttachmentMeta{}
	walkAttachmentsMeta(root, 0, &out)
	return out
}

func walkAttachmentsMeta(p *hxmime.Part, depth int, out *[]AttachmentMeta) {
	if p == nil || depth > maxExtractDepth {
		return
	}
	if len(p.Children) == 0 && p.MsgBody == nil {
		name := decodeHeaderValue(p.Filename())
		if p.Disposition == "attachment" || name != "" {
			ct := strings.ToLower(strings.TrimSpace(p.Type + "/" + p.Subtype))
			*out = append(*out, AttachmentMeta{Filename: name, ContentType: ct})
		}
		return
	}
	for i := range p.Children {
		walkAttachmentsMeta(p.Children[i], depth+1, out)
	}
	if p.MsgBody != nil {
		walkAttachmentsMeta(p.MsgBody, depth+1, out)
	}
}

func isTextAttachment(p *hxmime.Part, ext string) bool {
	if p.Type == "text" {
		return true
	}
	if p.Type == "application" && (p.Subtype == "json" || p.Subtype == "xml" || p.Subtype == "csv") {
		return true
	}
	switch ext {
	case "txt", "csv", "tsv", "json", "xml", "log", "md", "yaml", "yml", "html", "htm":
		return true
	default:
		return false
	}
}

func isOOXMLOrODFExt(ext string) bool {
	switch ext {
	case "docx", "xlsx", "pptx", "odt", "ods", "odp":
		return true
	default:
		return false
	}
}

func extractZipXMLText(raw []byte, ext string, budget *int) string {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return ""
	}
	var out []byte
	entriesRead := 0
	for _, f := range zr.File {
		if entriesRead >= maxZipEntries || *budget <= 0 || len(out) >= maxSegmentBytes {
			break
		}
		if !wantZipEntry(ext, f.Name) {
			continue
		}
		entriesRead++
		if chunk := readZipXMLChars(f, budget); chunk != "" {
			if len(out) > 0 {
				out = append(out, '\n')
			}
			out = append(out, chunk...)
		}
	}
	return capSegmentString(string(out))
}

func wantZipEntry(ext, entry string) bool {
	name := strings.ToLower(entry)
	if !strings.HasSuffix(name, ".xml") {
		return false
	}
	switch ext {
	case "docx":
		return name == "word/document.xml" || strings.HasPrefix(name, "word/header") || strings.HasPrefix(name, "word/footer")
	case "xlsx":
		return name == "xl/sharedstrings.xml" || strings.HasPrefix(name, "xl/worksheets/sheet")
	case "pptx":
		return strings.HasPrefix(name, "ppt/slides/slide")
	case "odt", "ods", "odp":
		return name == "content.xml" || name == "styles.xml"
	default:
		return false
	}
}

func readZipXMLChars(f *zip.File, budget *int) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	limit := min(maxZipEntryBytes, *budget)
	data, err := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
	if cErr := rc.Close(); cErr != nil && len(data) == 0 {
		return ""
	}
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > limit {
		data = data[:limit]
	}
	*budget -= len(data)
	return extractXMLTextTokens(data)
}

func extractXMLTextTokens(xmlBytes []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var out []byte
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			txt := strings.TrimSpace(string(cd))
			if txt != "" {
				if len(out) > 0 {
					out = append(out, ' ')
				}
				out = append(out, txt...)
			}
		}
	}
	return string(out)
}

func capSegmentString(s string) string {
	if len(s) <= maxSegmentBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxSegmentBytes], "")
}

func decodeHeaderValue(raw string) string {
	if raw == "" {
		return ""
	}
	dec := stdmime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			b, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			return strings.NewReader(hxmime.DecodeCharset(b, charset)), nil
		},
	}
	decoded, err := dec.DecodeHeader(raw)
	if err != nil {
		return strings.Join(strings.Fields(raw), " ")
	}
	return strings.Join(strings.Fields(decoded), " ")
}
