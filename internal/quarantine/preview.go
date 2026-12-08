package quarantine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	hermexmime "hermex/internal/mime"
	"hermex/internal/textextract"
)

const (
	maxPreviewBodyRunes = 16 * 1024
	maxPreviewHeaders   = 64
	maxPreviewAtts      = 64
)

// PreviewHeader represents one sanitized transport header line for safe review.
type PreviewHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// PreviewAttachment describes one non-inline or named attachment metadata entry.
type PreviewAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int    `json:"size_bytes"`
}

// Preview is a script-free, bounded inspection summary of raw MIME bytes.
type Preview struct {
	SizeBytes   int64               `json:"size_bytes"`
	SHA256      string              `json:"sha256"`
	MessageID   string              `json:"message_id"`
	Headers     []PreviewHeader     `json:"headers"`
	Attachments []PreviewAttachment `json:"attachments"`
	BodyText    string              `json:"body_text"`
	Truncated   bool                `json:"truncated"`
}

// InspectRaw safely extracts headers, attachment metadata, cryptographic hash,
// and an HTML-stripped plain-text excerpt from untrusted quarantined bytes.
func InspectRaw(raw []byte) Preview {
	sum := sha256.Sum256(raw)
	out := Preview{
		SizeBytes: int64(len(raw)),
		SHA256:    hex.EncodeToString(sum[:]),
	}
	root := hermexmime.ParseStructure(normalizeCRLF(raw))
	if root == nil {
		return out
	}
	out.Headers, out.MessageID = extractHeaders(root.RawHeader())
	var plain, html string
	walkPreviewPart(root, &plain, &html, &out.Attachments)
	body := plain
	if body == "" && html != "" {
		body = textextract.StripHTML(html)
	}
	out.BodyText, out.Truncated = trimPreviewText(body, maxPreviewBodyRunes)
	return out
}

type headerAccumulator struct {
	headers []PreviewHeader
	msgID   string
	curName string
	curVal  string
}

func (a *headerAccumulator) flush() {
	if a.curName == "" || len(a.headers) >= maxPreviewHeaders {
		a.curName, a.curVal = "", ""
		return
	}
	cleanVal := strings.TrimSpace(a.curVal)
	a.headers = append(a.headers, PreviewHeader{Name: a.curName, Value: cleanVal})
	if strings.EqualFold(a.curName, "Message-ID") && a.msgID == "" {
		a.msgID = cleanVal
	}
	a.curName, a.curVal = "", ""
}

func (a *headerAccumulator) feed(line string) {
	if line == "" {
		return
	}
	if line[0] == ' ' || line[0] == '\t' {
		if a.curName != "" {
			a.curVal += " " + strings.TrimSpace(line)
		}
		return
	}
	a.flush()
	name, val, found := strings.Cut(line, ":")
	if found {
		a.curName = strings.TrimSpace(name)
		a.curVal = strings.TrimSpace(val)
	}
}

func extractHeaders(rawHeader []byte) (headers []PreviewHeader, msgID string) {
	lines := strings.Split(strings.ReplaceAll(string(rawHeader), "\r\n", "\n"), "\n")
	var acc headerAccumulator
	for _, line := range lines {
		acc.feed(line)
	}
	acc.flush()
	return acc.headers, acc.msgID
}

func walkPreviewPart(p *hermexmime.Part, plain, html *string, atts *[]PreviewAttachment) {
	if p == nil {
		return
	}
	collectPreviewLeaf(p, plain, html, atts)
	for _, ch := range p.Children {
		walkPreviewPart(ch, plain, html, atts)
	}
}

func collectPreviewLeaf(p *hermexmime.Part, plain, html *string, atts *[]PreviewAttachment) {
	if collectTextLeaf(p, plain, html) {
		return
	}
	if len(p.Children) > 0 && p.Type == "multipart" {
		return
	}
	collectAttachmentLeaf(p, atts)
}

func collectTextLeaf(p *hermexmime.Part, plain, html *string) bool {
	if p.Type != "text" || p.Disposition == "attachment" || p.Filename() != "" {
		return false
	}
	txt, err := p.DecodedText()
	if err != nil {
		return true
	}
	if p.Subtype == "plain" && *plain == "" {
		*plain = txt
	} else if p.Subtype == "html" && *html == "" {
		*html = txt
	}
	return true
}

func collectAttachmentLeaf(p *hermexmime.Part, atts *[]PreviewAttachment) {
	if p.Filename() == "" && p.Disposition != "attachment" {
		return
	}
	if len(*atts) >= maxPreviewAtts {
		return
	}
	*atts = append(*atts, PreviewAttachment{
		Filename:    SanitizeZipEntryName(p.Filename()),
		ContentType: p.Type + "/" + p.Subtype,
		SizeBytes:   decodedPartSize(p),
	})
}

func decodedPartSize(p *hermexmime.Part) int {
	b, err := p.DecodedContent()
	if err != nil {
		return len(p.RawBody())
	}
	return len(b)
}

func trimPreviewText(s string, maxRunes int) (string, bool) {
	clean := strings.TrimSpace(strings.ToValidUTF8(s, ""))
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean, false
	}
	return string(runes[:maxRunes]), true
}

func normalizeCRLF(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw) + bytes.Count(raw, []byte{'\n'}))
	for i, b := range raw {
		if b == '\n' && (i == 0 || raw[i-1] != '\r') {
			out.WriteByte('\r')
		}
		out.WriteByte(b)
	}
	return out.Bytes()
}

// PrimaryAttachmentName returns the first sanitized attachment filename found in
// raw MIME bytes (or "" when none exists), for ClamAV quarantine records.
func PrimaryAttachmentName(raw []byte) string {
	p := InspectRaw(raw)
	if len(p.Attachments) == 0 {
		return ""
	}
	return p.Attachments[0].Filename
}
