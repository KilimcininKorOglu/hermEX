// Package transportrule evaluates admin-defined mail flow (transport) rules
// against MIME messages in global -> org -> domain order.
package transportrule

import (
	"io"
	stdmime "mime"
	"net/textproto"
	"path/filepath"
	"strings"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
)

const (
	// maxBodyExtractBytes caps the decoded text extracted for body_regex so a
	// huge message cannot exhaust memory during rule evaluation.
	maxBodyExtractBytes = 256 * 1024
	// maxExtractDepth caps recursive traversal into nested multipart / rfc822 parts.
	maxExtractDepth = 16
)

// AttachmentInfo describes one MIME attachment or embedded message part found
// anywhere in a message tree.
type AttachmentInfo struct {
	Filename  string
	Extension string // lowercased extension without leading dot
	MediaType string // lowercased "type/subtype"
}

// ExtractedMessage holds the normalized headers, attachment inventory, trace hop
// count, and optional text body inspected by rule conditions.
type ExtractedMessage struct {
	RawSize       int64
	Subject       string
	Headers       textproto.MIMEHeader
	Attachments   []AttachmentInfo
	ReceivedCount int
	BodyText      string
}

// RulesNeedBody reports whether any enabled rule in rules inspects body_regex in
// either conditions or exceptions, letting callers skip body decoding otherwise.
func RulesNeedBody(rules []directory.TransportRule) bool {
	for i := range rules {
		r := rules[i]
		if !r.Enabled {
			continue
		}
		if r.Conditions.BodyRegex != "" || r.Exceptions.BodyRegex != "" {
			return true
		}
	}
	return false
}

// Extract parses headers, attachments (including nested message/rfc822 parts),
// Received hop count, and optionally UTF-8 text body from a raw RFC 5322 message.
func Extract(raw []byte, includeBody bool) ExtractedMessage {
	root := hxmime.ParseStructure(raw)
	hdrs := root.Header()
	out := ExtractedMessage{
		RawSize:       int64(len(raw)),
		Headers:       hdrs,
		Subject:       DecodeHeaderValue(hdrs.Get("Subject")),
		ReceivedCount: len(hdrs.Values("Received")),
	}
	var bodyBuf []byte
	walkPart(root, 0, includeBody, &out.Attachments, &bodyBuf)
	if includeBody {
		out.BodyText = string(bodyBuf)
	}
	return out
}

// DecodeHeaderValue decodes RFC 2047 encoded words (using the charset tables in
// internal/mime) and normalizes folded header whitespace to single spaces.
func DecodeHeaderValue(raw string) string {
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
		return collapseWS(raw)
	}
	return collapseWS(decoded)
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func walkPart(p *hxmime.Part, depth int, includeBody bool, atts *[]AttachmentInfo, bodyBuf *[]byte) {
	if p == nil || depth > maxExtractDepth {
		return
	}
	collectAttachment(p, atts)
	if includeBody && p.Type == "text" && len(p.Children) == 0 && len(*bodyBuf) < maxBodyExtractBytes {
		appendDecodedTextPart(p, bodyBuf)
	}
	for i := range p.Children {
		walkPart(p.Children[i], depth+1, includeBody, atts, bodyBuf)
	}
	if p.MsgBody != nil {
		walkPart(p.MsgBody, depth+1, includeBody, atts, bodyBuf)
	}
}

func collectAttachment(p *hxmime.Part, atts *[]AttachmentInfo) {
	name := partFilename(p)
	isAtt := p.Disposition == "attachment" || name != "" || (p.Type == "message" && p.Subtype == "rfc822")
	if !isAtt {
		return
	}
	mt := p.Type
	if p.Subtype != "" {
		mt += "/" + p.Subtype
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), ".")
	*atts = append(*atts, AttachmentInfo{
		Filename:  name,
		Extension: ext,
		MediaType: mt,
	})
}

func partFilename(p *hxmime.Part) string {
	if name := p.Filename(); name != "" {
		return DecodeHeaderValue(name)
	}
	return ""
}

func appendDecodedTextPart(p *hxmime.Part, bodyBuf *[]byte) {
	txt, err := p.DecodedText()
	if err != nil || txt == "" {
		return
	}
	if len(*bodyBuf) > 0 {
		*bodyBuf = append(*bodyBuf, '\n')
	}
	rem := maxBodyExtractBytes - len(*bodyBuf)
	if len(txt) > rem {
		txt = strings.ToValidUTF8(txt[:rem], "")
	}
	*bodyBuf = append(*bodyBuf, txt...)
}
