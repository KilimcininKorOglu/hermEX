package docpreview

import (
	"archive/zip"
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Classify returns the canonical preview kind and gallery category using both
// filename extension and lightweight content sniffing.
func Classify(filename, declaredCT string, data []byte) (kind, category string) {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	ct := normalizeMediaType(declaredCT)
	if isPDFPayload(ext, ct, data) {
		return KindPDF, CategoryDocument
	}
	if officeKind := detectOOXMLKind(ext, data); officeKind != "" {
		return officeKind, CategoryDocument
	}
	if kind, cat := detectMailOrPIM(ext, ct, data); kind != "" {
		return kind, cat
	}
	if isSafeRasterImage(ct, ext, data) {
		return KindImage, CategoryImage
	}
	if isCodeOrText(ext, ct, data) {
		return KindCode, CategoryCode
	}
	return KindUnsupported, CategoryOther
}

// ClassifyMeta categorizes an attachment from filename and declared Content-Type
// without decoding the full payload (used by gallery listings).
func ClassifyMeta(filename, declaredCT string) (kind, category string) {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	ct := normalizeMediaType(declaredCT)
	switch ext {
	case "pdf":
		return KindPDF, CategoryDocument
	case "docx":
		return KindDocx, CategoryDocument
	case "xlsx":
		return KindXlsx, CategoryDocument
	case "pptx":
		return KindPptx, CategoryDocument
	case "eml":
		return KindEML, CategoryMailPIM
	case "ics", "ical":
		return KindICS, CategoryMailPIM
	case "vcf", "vcard":
		return KindVCF, CategoryMailPIM
	}
	return classifyMetaFallback(ext, ct)
}

func classifyMetaFallback(ext, ct string) (string, string) {
	switch {
	case ct == "application/pdf":
		return KindPDF, CategoryDocument
	case ct == "message/rfc822":
		return KindEML, CategoryMailPIM
	case ct == "text/calendar":
		return KindICS, CategoryMailPIM
	case ct == "text/vcard" || ct == "text/x-vcard":
		return KindVCF, CategoryMailPIM
	case isRasterImageExtOrCT(ext, ct):
		return KindImage, CategoryImage
	case codeLanguageFor(ext, filenamePlaceholder(ext), ct) != "":
		return KindCode, CategoryCode
	default:
		return KindUnsupported, CategoryOther
	}
}

func filenamePlaceholder(ext string) string {
	if ext == "" {
		return ""
	}
	return "file." + ext
}

// IsKindAllowed reports whether opts enables the given preview kind.
func IsKindAllowed(kind string, opts Options) bool {
	switch kind {
	case KindPDF:
		return opts.AllowPDF
	case KindDocx, KindXlsx, KindPptx:
		return opts.AllowOffice
	case KindEML:
		return opts.AllowEML
	case KindICS, KindVCF:
		return opts.AllowCalendarContact
	case KindCode:
		return opts.AllowCode
	case KindImage:
		return opts.AllowImages
	default:
		return false
	}
}

// Render inspects data, enforces opts, and builds a sandboxed preview payload.
func Render(filename, declaredCT string, data []byte, opts Options) Result {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = DefaultMaxFileBytes
	}
	if opts.MaxCodeLines <= 0 {
		opts.MaxCodeLines = DefaultMaxCodeLines
	}
	kind, category := Classify(filename, declaredCT, data)
	res := Result{
		Kind:        kind,
		Category:    category,
		Filename:    filename,
		ContentType: normalizeMediaType(declaredCT),
		Size:        len(data),
	}
	if len(data) == 0 {
		res.Reason = "empty attachment"
		return res
	}
	if len(data) > opts.MaxFileBytes {
		res.Reason = "file exceeds preview size limit"
		return res
	}
	if kind == KindUnsupported {
		res.Reason = "unsupported or invalid file format"
		return res
	}
	if !IsKindAllowed(kind, opts) {
		res.Reason = "preview disabled by policy"
		return res
	}
	return dispatchRender(res, filename, declaredCT, data, opts)
}

func dispatchRender(res Result, filename, declaredCT string, data []byte, opts Options) Result {
	switch res.Kind {
	case KindPDF:
		return renderPDFPreview(res, filename, declaredCT, data)
	case KindDocx:
		return renderDocxPreview(res, data)
	case KindXlsx:
		return renderXlsxPreview(res, data)
	case KindPptx:
		return renderPptxPreview(res, data)
	case KindEML:
		return renderEMLPreview(res, data)
	case KindICS:
		return renderICSPreview(res, data)
	case KindVCF:
		return renderVCFPreview(res, data)
	case KindCode:
		return renderCodePreview(res, filename, declaredCT, data, opts.MaxCodeLines)
	case KindImage:
		res.Previewable = true
		return res
	default:
		res.Reason = "unsupported file format"
		return res
	}
}

func normalizeMediaType(raw string) string {
	return strings.ToLower(strings.TrimSpace(stripMediaParams(raw)))
}

func stripMediaParams(raw string) string {
	if idx := strings.IndexByte(raw, ';'); idx >= 0 {
		return raw[:idx]
	}
	return raw
}

func isPDFPayload(ext, ct string, data []byte) bool {
	if ext != "pdf" && ct != "application/pdf" {
		return false
	}
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("%PDF-"))
}

func detectOOXMLKind(ext string, data []byte) string {
	if ext != "docx" && ext != "xlsx" && ext != "pptx" {
		return ""
	}
	if len(data) < 4 || !bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return ""
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return ""
	}
	return matchOOXMLMarker(ext, zr)
}

func matchOOXMLMarker(ext string, zr *zip.Reader) string {
	marker := map[string]string{
		"docx": "word/document.xml",
		"xlsx": "xl/workbook.xml",
		"pptx": "ppt/slides/",
	}[ext]
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.HasPrefix(name, marker) || name == marker {
			return ext
		}
	}
	return ""
}

func detectMailOrPIM(ext, ct string, data []byte) (string, string) {
	if isICSFormat(ext, ct) {
		if bytes.Contains(bytes.ToUpper(data), []byte("BEGIN:VCALENDAR")) {
			return KindICS, CategoryMailPIM
		}
		return "", ""
	}
	if isVCFFormat(ext, ct) {
		if bytes.Contains(bytes.ToUpper(data), []byte("BEGIN:VCARD")) {
			return KindVCF, CategoryMailPIM
		}
		return "", ""
	}
	if (ext == "eml" || ct == "message/rfc822") && looksLikeRFC5322(data) {
		return KindEML, CategoryMailPIM
	}
	return "", ""
}

func isICSFormat(ext, ct string) bool {
	return ext == "ics" || ext == "ical" || ct == "text/calendar"
}

func isVCFFormat(ext, ct string) bool {
	return ext == "vcf" || ext == "vcard" || ct == "text/vcard" || ct == "text/x-vcard"
}

func looksLikeRFC5322(data []byte) bool {
	if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	head := data
	if len(head) > 2048 {
		head = head[:2048]
	}
	s := string(head)
	return strings.Contains(s, ":") && (strings.Contains(s, "\n") || strings.Contains(s, "\r"))
}

func isSafeRasterImage(ct, ext string, data []byte) bool {
	if ext == "svg" || ext == "svgz" || ct == "image/svg+xml" {
		return false
	}
	if len(data) == 0 {
		return false
	}
	sniffed := stripMediaParams(http.DetectContentType(data))
	return strings.HasPrefix(sniffed, "image/") && (strings.HasPrefix(ct, "image/") || isRasterImageExtOrCT(ext, ct))
}

func isRasterImageExtOrCT(ext, ct string) bool {
	if ct == "image/svg+xml" || ext == "svg" || ext == "svgz" {
		return false
	}
	if strings.HasPrefix(ct, "image/") {
		return true
	}
	switch ext {
	case "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico":
		return true
	default:
		return false
	}
}

func isCodeOrText(ext, ct string, data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return false
	}
	return codeLanguageFor(ext, filenamePlaceholder(ext), ct) != ""
}
