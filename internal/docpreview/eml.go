package docpreview

import (
	"html"
	"regexp"
	"strings"

	hxmime "hermex/internal/mime"
)

var (
	reDangerousBlock = regexp.MustCompile(`(?is)<(script|style|iframe|object|embed|form|svg|math|applet|meta|link|base)\b[^>]*>.*?</(script|style|iframe|object|embed|form|svg|math|applet|meta|link|base)>`)
	reSelfClosingBad = regexp.MustCompile(`(?is)<(script|iframe|object|embed|form|input|button|meta|link|base|img)\b[^>]*/?>`)
	reEventAttr      = regexp.MustCompile(`(?is)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	reDangerousHref  = regexp.MustCompile(`(?is)\s+(href|src)\s*=\s*(?:"\s*(?:javascript|vbscript|data):[^"]*"|'\s*(?:javascript|vbscript|data):[^']*')`)
)

func renderEMLPreview(res Result, data []byte) Result {
	root := hxmime.ParseStructure(data)
	meta := &EMLPreview{
		From:    root.Header().Get("From"),
		To:      root.Header().Get("To"),
		Cc:      root.Header().Get("Cc"),
		Date:    root.Header().Get("Date"),
		Subject: root.Header().Get("Subject"),
	}
	for _, key := range []string{"From", "To", "Cc", "Date", "Subject", "Message-ID"} {
		if v := strings.TrimSpace(root.Header().Get(key)); v != "" {
			meta.Headers = append(meta.Headers, EMLHeader{Name: key, Value: v})
		}
	}
	bodyText, isHTML := extractEMLBody(root, 0)
	meta.Attachments = collectEMLAttachments(root)
	var b strings.Builder
	writeStr(&b, `<div class="meta-head">`)
	for _, h := range meta.Headers {
		writeStr(&b, `<div class="meta-row"><span class="meta-key">`)
		writeStr(&b, html.EscapeString(h.Name))
		writeStr(&b, `</span><span>`)
		writeStr(&b, html.EscapeString(h.Value))
		writeStr(&b, `</span></div>`)
	}
	writeStr(&b, `</div>`)
	if isHTML {
		writeStr(&b, `<div class="card">`)
		writeStr(&b, sanitizeEMLHTML(bodyText))
		writeStr(&b, `</div>`)
	} else {
		writeStr(&b, `<div class="card"><pre class="pdf-text">`)
		writeStr(&b, html.EscapeString(bodyText))
		writeStr(&b, `</pre></div>`)
	}
	writeEMLAttachmentFooter(&b, meta.Attachments)
	res.Previewable = true
	res.EML = meta
	res.PlainText = bodyText
	res.SandboxHTML = wrapSandboxDocument(meta.Subject, b.String())
	return res
}

func writeEMLAttachmentFooter(b *strings.Builder, atts []EMLAttachmentMeta) {
	if len(atts) == 0 {
		return
	}
	writeStr(b, `<div class="meta-head"><strong>Attachments:</strong> `)
	for _, a := range atts {
		writeStr(b, `<span class="badge">`)
		writeStr(b, html.EscapeString(a.Filename))
		writeStr(b, `</span>`)
	}
	writeStr(b, `</div>`)
}

func extractEMLBody(p *hxmime.Part, depth int) (string, bool) {
	if p == nil || depth > MaxEMLDepth {
		return "", false
	}
	if p.Type != "multipart" {
		return extractEMLLeafBody(p)
	}
	plain := ""
	for _, ch := range p.Children {
		txt, isHTML := extractEMLBody(ch, depth+1)
		if isHTML && txt != "" {
			return txt, true
		}
		if plain == "" && txt != "" {
			plain = txt
		}
	}
	return plain, false
}

func extractEMLLeafBody(p *hxmime.Part) (string, bool) {
	if p.Type != "text" || (p.Subtype != "html" && p.Subtype != "plain") {
		return "", false
	}
	txt, err := p.DecodedText()
	if err != nil {
		return "", false
	}
	return txt, p.Subtype == "html"
}

func collectEMLAttachments(root *hxmime.Part) []EMLAttachmentMeta {
	var out []EMLAttachmentMeta
	var walk func(p *hxmime.Part, depth int)
	walk = func(p *hxmime.Part, depth int) {
		if p == nil || depth > MaxEMLDepth {
			return
		}
		if p.Type != "multipart" && (p.Disposition == "attachment" || p.Filename() != "") {
			out = append(out, EMLAttachmentMeta{
				Filename:    p.Filename(),
				ContentType: p.Type + "/" + p.Subtype,
				Size:        len(p.RawBody()),
			})
		}
		for _, ch := range p.Children {
			walk(ch, depth+1)
		}
	}
	walk(root, 0)
	return out
}

func sanitizeEMLHTML(raw string) string {
	s := reDangerousBlock.ReplaceAllString(raw, "")
	s = reSelfClosingBad.ReplaceAllString(s, "")
	s = reEventAttr.ReplaceAllString(s, "")
	s = reDangerousHref.ReplaceAllString(s, "")
	return s
}
