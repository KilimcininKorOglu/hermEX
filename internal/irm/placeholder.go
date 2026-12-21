package irm

import (
	"bytes"
	"fmt"
	"html"
	"mime"
	"net/mail"
	"strings"
)

// BuildProtectedPlaceholderMIME preserves envelope and thread headers from raw
// and replaces body and attachments with a safe notice directing the recipient
// to an IRM-capable client (Webmail, EWS, ActiveSync, or MAPI).
func BuildProtectedPlaceholderMIME(raw []byte, lic License) []byte {
	var b []byte
	copyEnvelopeHeaders(raw, &b)
	tplName := sanitizeWatermarkToken(lic.TemplateName)
	if tplName == "" {
		tplName = "IRM"
	}
	writeHeader(&b, HeaderTemplate, sanitizeWatermarkToken(lic.TemplateID), "\r\n")
	if lic.ContentOwner != "" {
		writeHeader(&b, HeaderOwner, sanitizeWatermarkToken(lic.ContentOwner), "\r\n")
	}
	if lic.ContentExpiryDate != "" {
		writeHeader(&b, HeaderExpires, sanitizeWatermarkToken(lic.ContentExpiryDate), "\r\n")
	}
	boundary := "hermex-irm-notice-boundary"
	writeHeader(&b, "MIME-Version", "1.0", "\r\n")
	writeHeader(&b, "Content-Type", `multipart/alternative; boundary="`+boundary+`"`, "\r\n")
	b = append(b, "\r\n"...)
	plainMsg, htmlMsg := placeholderBodies(tplName, lic.Expired)
	b = append(b, "--"+boundary+"\r\n"...)
	b = append(b, "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"...)
	b = append(b, plainMsg+"\r\n"...)
	b = append(b, "--"+boundary+"\r\n"...)
	b = append(b, "Content-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"...)
	b = append(b, htmlMsg+"\r\n"...)
	b = append(b, "--"+boundary+"--\r\n"...)
	return b
}

func copyEnvelopeHeaders(raw []byte, b *[]byte) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return
	}
	keep := []string{"From", "To", "Cc", "Reply-To", "Date", "Subject", "Message-ID", "In-Reply-To", "References"}
	for i := range keep {
		vals := msg.Header[keep[i]]
		for j := range vals {
			val := strings.ReplaceAll(strings.ReplaceAll(vals[j], "\r", ""), "\n", " ")
			writeHeader(b, keep[i], encodeIfNonASCII(val), "\r\n")
		}
	}
}

func encodeIfNonASCII(v string) string {
	for i := range len(v) {
		if v[i] > 0x7f {
			return mime.QEncoding.Encode("UTF-8", v)
		}
	}
	return v
}

func placeholderBodies(tplName string, expired bool) (plainText, htmlText string) {
	reason := "This message is protected by Information Rights Management."
	if expired {
		reason = "This IRM-protected message has expired and can no longer be viewed."
	}
	plainText = fmt.Sprintf(
		"%s\r\nPolicy: %s\r\nOpen this message in Webmail, Outlook (MAPI/EWS), or Exchange ActiveSync to verify your rights.",
		reason, tplName,
	)
	htmlText = fmt.Sprintf(
		`<div style="font-family:sans-serif;border:1px solid #cbd5e1;padding:16px;border-radius:8px;background:#f8fafc;">`+
			`<strong>%s</strong><br><br>`+
			`Policy: <code>%s</code><br>`+
			`Open this message in Webmail, Outlook (MAPI/EWS), or Exchange ActiveSync to verify your rights.</div>`,
		html.EscapeString(reason), html.EscapeString(tplName),
	)
	return plainText, htmlText
}
