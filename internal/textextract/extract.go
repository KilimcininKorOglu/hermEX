// Package textextract extracts bounded plain text from email bodies, HTML,
// Office documents (OOXML/ODF), structured text formats, and basic PDF files
// for search indexing without external native dependencies.
package textextract

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"html"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	hxmime "hermex/internal/mime"
)

const (
	// MaxRawAttachmentBytes caps raw attachment payload size considered for extraction.
	MaxRawAttachmentBytes = 10 * 1024 * 1024
	// MaxAttachmentTextBytes caps extracted text returned per attachment.
	MaxAttachmentTextBytes = 128 * 1024
	// MaxTotalMessageTextBytes caps combined body or attachment text per message.
	MaxTotalMessageTextBytes = 256 * 1024
	// MaxZipEntries caps XML entries scanned inside OOXML/ODF archives.
	MaxZipEntries = 64
	// MaxZipEntryBytes caps decompressed bytes read from one zip entry.
	MaxZipEntryBytes = 512 * 1024
	// MaxTotalZipBytes caps total decompressed bytes across archive attachments per message.
	MaxTotalZipBytes = 2 * 1024 * 1024
	// MaxPDFStreams caps PDF streams inspected per PDF attachment.
	MaxPDFStreams = 64
	// MaxPDFStreamBytes caps decompressed bytes per PDF stream.
	MaxPDFStreamBytes = 2 * 1024 * 1024
	// MaxPDFTextBytes caps extracted text bytes per PDF attachment.
	MaxPDFTextBytes = 128 * 1024
)

var (
	reHTMLScriptOrStyle = regexp.MustCompile(`(?is)<(script|style|head)\b[^>]*>.*?</(script|style|head)>`)
	reHTMLBlockEnd      = regexp.MustCompile(`(?i)</?(p|div|br|tr|li|td|th|h[1-6])[^>]*>`)
	reHTMLTag           = regexp.MustCompile(`<[^>]*>`)
)

// Budget tracks remaining decompression bytes across multiple attachments of a message.
type Budget struct {
	RemainingZipBytes int
}

// NewBudget returns a default per-message extraction budget.
func NewBudget() *Budget {
	return &Budget{RemainingZipBytes: MaxTotalZipBytes}
}

// StripHTML removes script, style, and head blocks, replaces block tags with
// newlines, strips remaining HTML tags, and unescapes entities.
func StripHTML(rawHTML string) string {
	if rawHTML == "" {
		return ""
	}
	s := reHTMLScriptOrStyle.ReplaceAllString(rawHTML, " ")
	s = reHTMLBlockEnd.ReplaceAllString(s, "\n")
	s = reHTMLTag.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(html.UnescapeString(s)), " ")
}

// CapUTF8 truncates s at limit bytes while keeping valid UTF-8 boundaries.
func CapUTF8(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

// ExtractAttachment extracts bounded search text from an attachment payload.
// Binary, encrypted, or malformed files safely return an empty string.
func ExtractAttachment(name, contentType string, data []byte, budget *Budget) string {
	if len(data) == 0 || len(data) > MaxRawAttachmentBytes {
		return ""
	}
	if budget == nil {
		budget = NewBudget()
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	ct := strings.ToLower(strings.TrimSpace(contentType))
	switch {
	case isOOXMLOrODFExt(ext):
		return extractZipXMLText(data, ext, budget)
	case ext == "pdf" || ct == "application/pdf" || bytes.HasPrefix(data, []byte("%PDF-")):
		return extractPDFText(data)
	case isTextFormat(ct, ext):
		return extractTextAttachment(data, ct, ext)
	default:
		return ""
	}
}

func extractTextAttachment(data []byte, ct, ext string) string {
	s := hxmime.DecodeCharset(data, "")
	if ext == "html" || ext == "htm" || ct == "text/html" {
		s = StripHTML(s)
	}
	s = strings.Join(strings.Fields(s), " ")
	return CapUTF8(s, MaxAttachmentTextBytes)
}

func isTextFormat(ct, ext string) bool {
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	if ct == "application/json" || ct == "application/xml" || ct == "application/csv" {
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

func extractZipXMLText(raw []byte, ext string, budget *Budget) string {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return ""
	}
	var out []byte
	entriesRead := 0
	for _, f := range zr.File {
		if entriesRead >= MaxZipEntries || budget.RemainingZipBytes <= 0 || len(out) >= MaxAttachmentTextBytes {
			break
		}
		if !wantZipEntry(ext, f.Name) {
			continue
		}
		entriesRead++
		if chunk := readZipXMLChars(f, budget); chunk != "" {
			if len(out) > 0 {
				out = append(out, ' ')
			}
			out = append(out, chunk...)
		}
	}
	return CapUTF8(string(out), MaxAttachmentTextBytes)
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

func readZipXMLChars(f *zip.File, budget *Budget) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	limit := min(MaxZipEntryBytes, budget.RemainingZipBytes)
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
	budget.RemainingZipBytes -= len(data)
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
