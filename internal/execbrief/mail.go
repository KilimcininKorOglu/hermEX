package execbrief

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"time"
)

// BuildRFC5322 constructs a MIME email carrying plain-text, HTML, and optional PDF attachment.
func BuildRFC5322(from, to string, rep Report, htmlBody string, pdfBytes []byte, lang string, includePDF bool, now time.Time) ([]byte, error) {
	cleanFrom, err := sanitizeAddr(from)
	if err != nil {
		return nil, fmt.Errorf("execbrief: invalid from address: %w", err)
	}
	cleanTo, err := sanitizeAddr(to)
	if err != nil {
		return nil, fmt.Errorf("execbrief: invalid to address: %w", err)
	}
	subj := cleanHeader(rep.Title + " (" + formatDate(rep.PeriodEnd) + ")")
	host := addrDomainPart(cleanFrom)
	if host == "" {
		host = "localhost"
	}
	plain := RenderText(rep, lang)
	mixedBoundary := fmt.Sprintf("hermex-eb-mix-%d", now.UnixNano())
	altBoundary := fmt.Sprintf("hermex-eb-alt-%d", now.UnixNano()+1)

	var buf bytes.Buffer
	writeHeaders(&buf, cleanFrom, cleanTo, subj, host, mixedBoundary, altBoundary, includePDF && len(pdfBytes) > 0, now)
	if includePDF && len(pdfBytes) > 0 {
		writeMixedMessage(&buf, mixedBoundary, altBoundary, plain, htmlBody, pdfBytes, formatDate(rep.PeriodEnd))
	} else {
		writeAlternativeParts(&buf, altBoundary, plain, htmlBody)
	}
	return buf.Bytes(), nil
}

func writeBufStr(buf *bytes.Buffer, s string) {
	if n, err := buf.WriteString(s); err != nil || n != len(s) {
		return
	}
}

func writeBufFmt(buf *bytes.Buffer, f string, a ...any) {
	if n, err := fmt.Fprintf(buf, f, a...); err != nil || n < 0 {
		return
	}
}

func writeHeaders(buf *bytes.Buffer, from, to, subj, host, mixB, altB string, hasPDF bool, now time.Time) {
	writeBufFmt(buf, "From: %s\r\n", from)
	writeBufFmt(buf, "To: %s\r\n", to)
	writeBufFmt(buf, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subj))
	writeBufFmt(buf, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	writeBufFmt(buf, "Message-ID: <execbrief-%d@%s>\r\n", now.UnixNano(), host)
	writeBufStr(buf, "MIME-Version: 1.0\r\n")
	if hasPDF {
		writeBufFmt(buf, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", mixB)
		return
	}
	writeBufFmt(buf, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altB)
}

func writeMixedMessage(buf *bytes.Buffer, mixB, altB, plain, htmlBody string, pdfBytes []byte, dateTag string) {
	writeBufFmt(buf, "--%s\r\n", mixB)
	writeBufFmt(buf, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altB)
	writeAlternativeParts(buf, altB, plain, htmlBody)
	writeBufFmt(buf, "\r\n--%s\r\n", mixB)
	filename := "executive-security-brief-" + dateTag + ".pdf"
	writeBufFmt(buf, "Content-Type: application/pdf; name=%q\r\n", filename)
	writeBufStr(buf, "Content-Transfer-Encoding: base64\r\n")
	writeBufFmt(buf, "Content-Disposition: attachment; filename=%q\r\n\r\n", filename)
	writeBase64Lines(buf, pdfBytes)
	writeBufFmt(buf, "--%s--\r\n", mixB)
}

func writeAlternativeParts(buf *bytes.Buffer, altB, plain, htmlBody string) {
	writeBufFmt(buf, "--%s\r\n", altB)
	writeBufStr(buf, "Content-Type: text/plain; charset=utf-8\r\n")
	writeBufStr(buf, "Content-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Lines(buf, []byte(plain))

	writeBufFmt(buf, "--%s\r\n", altB)
	writeBufStr(buf, "Content-Type: text/html; charset=utf-8\r\n")
	writeBufStr(buf, "Content-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Lines(buf, []byte(htmlBody))
	writeBufFmt(buf, "--%s--\r\n", altB)
}

func writeBase64Lines(buf *bytes.Buffer, data []byte) {
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		writeBufStr(buf, enc[:76])
		writeBufStr(buf, "\r\n")
		enc = enc[76:]
	}
	if len(enc) > 0 {
		writeBufStr(buf, enc)
		writeBufStr(buf, "\r\n")
	}
}

func sanitizeAddr(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("line break in address")
	}
	parsed, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || parsed.Address == "" {
		return "", errors.New("malformed email address")
	}
	return parsed.Address, nil
}

func cleanHeader(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", " ").Replace(s))
}

func addrDomainPart(addr string) string {
	if idx := strings.LastIndexByte(addr, '@'); idx >= 0 && idx+1 < len(addr) {
		return addr[idx+1:]
	}
	return ""
}
