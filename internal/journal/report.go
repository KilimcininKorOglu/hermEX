package journal

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	stdmime "mime"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	hermexmime "hermex/internal/mime"
)

// JournalRecipient describes one SMTP P1 recipient for MS-XJRNL Envelope-Part
// attribution, including P2 header role and expansion/forwarding lineage.
type JournalRecipient struct {
	Address       string
	P2Type        string // "To", "Cc", "Bcc", or "Recipient"
	ExpandedFrom  string
	ForwardedFrom string
}

// EnvelopeReportInput supplies everything required to construct an MS-XJRNL
// multipart/mixed journal report message.
type EnvelopeReportInput struct {
	EnvelopeSender string
	Recipients     []JournalRecipient
	JournalEmail   string
	Hostname       string
	OriginalRaw    []byte
	ReceivedUTC    time.Time
}

const (
	headerJournalMS     = "X-MS-Journal-Report"
	headerJournalHermEX = "X-HermEX-Journal-Report"
)

// IsJournalReport reports whether raw carries MS-XJRNL or HermEX journal marker
// headers indicating the message is already a compliance journal report.
func IsJournalReport(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	part := hermexmime.ParseStructure(raw)
	if part == nil {
		return false
	}
	hdr := part.Header()
	if len(hdr[textproto.CanonicalMIMEHeaderKey(headerJournalMS)]) > 0 {
		return true
	}
	return strings.TrimSpace(hdr.Get(headerJournalHermEX)) != ""
}

// StripUntrustedJournalHeaders removes any spoofed X-MS-Journal-Report or
// X-HermEX-Journal-Report headers from untrusted external input without altering
// the remaining headers or body bytes.
func StripUntrustedJournalHeaders(raw []byte) []byte {
	hdrEnd := splitHeaderBody(raw)
	if hdrEnd < 0 {
		return raw
	}
	hdrBytes := raw[:hdrEnd]
	lines := splitHeaderFields(hdrBytes)
	out := make([]byte, 0, len(raw))
	removed := false
	for i := range lines {
		name := headerFieldName(lines[i])
		if strings.EqualFold(name, headerJournalMS) || strings.EqualFold(name, headerJournalHermEX) {
			removed = true
			continue
		}
		out = append(out, lines[i]...)
	}
	if !removed {
		return raw
	}
	return append(out, raw[hdrEnd:]...)
}

func splitHeaderBody(raw []byte) int {
	for i := range len(raw) {
		if i+3 < len(raw) && raw[i] == '\r' && raw[i+1] == '\n' && raw[i+2] == '\r' && raw[i+3] == '\n' {
			return i + 2
		}
		if i+1 < len(raw) && raw[i] == '\n' && raw[i+1] == '\n' {
			return i + 1
		}
	}
	return -1
}

func splitHeaderFields(hdr []byte) [][]byte {
	var fields [][]byte
	start := 0
	for i := range len(hdr) {
		if hdr[i] != '\n' {
			continue
		}
		next := i + 1
		if next < len(hdr) && (hdr[next] == ' ' || hdr[next] == '\t') {
			continue
		}
		fields = append(fields, hdr[start:next])
		start = next
	}
	if start < len(hdr) {
		fields = append(fields, hdr[start:])
	}
	return fields
}

func headerFieldName(field []byte) string {
	idx := bytes.IndexByte(field, ':')
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(string(field[:idx]))
}

// InferRecipientP2Types classifies each recipient against P2 To/Cc/Bcc headers
// using MS-XJRNL section 2.1.2 rules. Recipients omitted from To and Cc become
// Bcc when P2 headers parse cleanly, or Recipient when headers are unparseable.
func InferRecipientP2Types(raw []byte, rcpts []JournalRecipient) []JournalRecipient {
	out := make([]JournalRecipient, len(rcpts))
	copy(out, rcpts)

	env, err := hermexmime.ParseEnvelope(raw)
	if err != nil || env == nil {
		for i := range out {
			if out[i].P2Type == "" {
				out[i].P2Type = "Recipient"
			}
		}
		return out
	}

	toSet := addrSet(env.To)
	ccSet := addrSet(env.Cc)
	for i := range out {
		if out[i].P2Type != "" {
			continue
		}
		out[i].P2Type = classifyRecipient(out[i], toSet, ccSet)
	}
	return out
}

func addrSet(addrs []hermexmime.Address) map[string]bool {
	set := make(map[string]bool, len(addrs))
	for i := range addrs {
		addr := strings.ToLower(strings.TrimSpace(addrs[i].Mailbox))
		if addrs[i].Host != "" {
			addr += "@" + strings.ToLower(strings.TrimSpace(addrs[i].Host))
		}
		if addr != "" {
			set[addr] = true
		}
	}
	return set
}

func classifyRecipient(r JournalRecipient, toSet, ccSet map[string]bool) string {
	candidates := []string{
		strings.ToLower(strings.TrimSpace(r.Address)),
		strings.ToLower(strings.TrimSpace(r.ExpandedFrom)),
		strings.ToLower(strings.TrimSpace(r.ForwardedFrom)),
	}
	for i := range candidates {
		if candidates[i] == "" {
			continue
		}
		if toSet[candidates[i]] {
			return "To"
		}
		if ccSet[candidates[i]] {
			return "Cc"
		}
	}
	return "Bcc"
}

// BuildJournalReport wraps OriginalRaw into an MS-XJRNL multipart/mixed journal
// report message preserving OriginalRaw bytes untouched in part 2.
func BuildJournalReport(in EnvelopeReportInput) ([]byte, error) {
	if strings.TrimSpace(in.JournalEmail) == "" {
		return nil, errors.New("journal: empty journal_email")
	}
	if _, err := mail.ParseAddress(in.JournalEmail); err != nil {
		return nil, fmt.Errorf("journal: invalid journal_email %q: %w", in.JournalEmail, err)
	}
	now := in.ReceivedUTC.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	host := reportHostname(in.Hostname, in.JournalEmail)
	boundary, err := generateBoundary(in.OriginalRaw)
	if err != nil {
		return nil, err
	}
	msgID, err := generateMessageID(host)
	if err != nil {
		return nil, err
	}

	origSubject, origMsgID := extractOriginalMeta(in.OriginalRaw)
	classified := InferRecipientP2Types(in.OriginalRaw, in.Recipients)

	out := make([]byte, 0, len(in.OriginalRaw)+1024)
	out = appendReportHeaders(out, reportHeaderSpec{
		from:         "postmaster@" + host,
		to:           strings.ToLower(strings.TrimSpace(in.JournalEmail)),
		subject:      origSubject,
		messageID:    msgID,
		boundary:     boundary,
		receivedTime: now,
	})
	out = append(out, "\r\n--"...)
	out = append(out, boundary...)
	out = append(out, "\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"...)
	out = appendEnvelopePart(out, in.EnvelopeSender, origSubject, origMsgID, classified, now)
	out = append(out, "\r\n--"...)
	out = append(out, boundary...)
	out = append(out, "\r\nContent-Type: message/rfc822; name=\"message.eml\"\r\nContent-Transfer-Encoding: 8bit\r\nContent-Disposition: attachment; filename=\"message.eml\"\r\n\r\n"...)
	out = append(out, in.OriginalRaw...)
	if !bytes.HasSuffix(out, []byte("\r\n")) {
		out = append(out, "\r\n"...)
	}
	out = append(out, "--"...)
	out = append(out, boundary...)
	out = append(out, "--\r\n"...)
	return out, nil
}

type reportHeaderSpec struct {
	from         string
	to           string
	subject      string
	messageID    string
	boundary     string
	receivedTime time.Time
}

func appendReportHeaders(dst []byte, spec reportHeaderSpec) []byte {
	subjHeader := sanitizeHeaderValue(spec.subject)
	if subjHeader == "" {
		subjHeader = "(no subject)"
	} else {
		subjHeader = stdmime.QEncoding.Encode("utf-8", subjHeader)
	}
	dst = appendHeaderLine(dst, "From", sanitizeHeaderValue(spec.from))
	dst = appendHeaderLine(dst, "To", sanitizeHeaderValue(spec.to))
	dst = appendHeaderLine(dst, "Date", spec.receivedTime.Format(time.RFC1123Z))
	dst = appendHeaderLine(dst, "Subject", subjHeader)
	dst = appendHeaderLine(dst, "Message-ID", spec.messageID)
	dst = appendHeaderLine(dst, "MIME-Version", "1.0")
	dst = appendHeaderLine(dst, "Content-Type", "multipart/mixed; boundary=\""+spec.boundary+"\"")
	dst = appendHeaderLine(dst, headerJournalMS, "")
	dst = appendHeaderLine(dst, headerJournalHermEX, "1")
	dst = appendHeaderLine(dst, "Auto-Submitted", "auto-generated")
	return dst
}

func appendHeaderLine(dst []byte, name, value string) []byte {
	dst = append(dst, name...)
	dst = append(dst, ':')
	if value != "" {
		dst = append(dst, ' ')
		dst = append(dst, value...)
	}
	return append(dst, "\r\n"...)
}

func appendEnvelopePart(dst []byte, sender, subject, messageID string, rcpts []JournalRecipient, now time.Time) []byte {
	cleanSender := sanitizeHeaderValue(strings.TrimSpace(sender))
	if cleanSender == "" {
		cleanSender = "<>"
	}
	dst = append(dst, "Sender: "...)
	dst = append(dst, cleanSender...)
	dst = append(dst, "\r\n"...)
	if s := sanitizeHeaderValue(subject); s != "" {
		dst = append(dst, "Subject: "...)
		dst = append(dst, s...)
		dst = append(dst, "\r\n"...)
	}
	if id := sanitizeHeaderValue(messageID); id != "" {
		dst = append(dst, "Message-ID: "...)
		dst = append(dst, id...)
		dst = append(dst, "\r\n"...)
	}
	for i := range rcpts {
		dst = appendRecipientLine(dst, rcpts[i])
	}
	dst = append(dst, "ReceivedUtc: "...)
	dst = append(dst, now.Format(time.RFC3339)...)
	return append(dst, "\r\n"...)
}

func appendRecipientLine(dst []byte, r JournalRecipient) []byte {
	role := normalizeP2Type(r.P2Type)
	addr := sanitizeHeaderValue(strings.ToLower(strings.TrimSpace(r.Address)))
	dst = append(dst, role...)
	dst = append(dst, ": "...)
	dst = append(dst, addr...)
	if r.ExpandedFrom != "" {
		dst = append(dst, ", Expanded: "...)
		dst = append(dst, sanitizeHeaderValue(strings.ToLower(strings.TrimSpace(r.ExpandedFrom)))...)
	}
	if r.ForwardedFrom != "" {
		dst = append(dst, ", Forwarded: "...)
		dst = append(dst, sanitizeHeaderValue(strings.ToLower(strings.TrimSpace(r.ForwardedFrom)))...)
	}
	return append(dst, "\r\n"...)
}

func normalizeP2Type(p2 string) string {
	switch strings.ToLower(strings.TrimSpace(p2)) {
	case "to":
		return "To"
	case "cc":
		return "Cc"
	case "bcc":
		return "Bcc"
	default:
		return "Recipient"
	}
}

func extractOriginalMeta(raw []byte) (subject, messageID string) {
	env, err := hermexmime.ParseEnvelope(raw)
	if err == nil && env != nil {
		return strings.TrimSpace(env.Subject), strings.TrimSpace(env.MessageID)
	}
	part := hermexmime.ParseStructure(raw)
	if part == nil {
		return "", ""
	}
	hdr := part.Header()
	return strings.TrimSpace(hdr.Get("Subject")), strings.TrimSpace(hdr.Get("Message-ID"))
}

func sanitizeHeaderValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", " ", "\x00", "").Replace(strings.TrimSpace(v))
}

func reportHostname(hostname, journalEmail string) string {
	h := sanitizeHeaderValue(strings.ToLower(strings.TrimSpace(hostname)))
	if h != "" {
		return h
	}
	if at := strings.LastIndexByte(journalEmail, '@'); at >= 0 && at+1 < len(journalEmail) {
		return strings.ToLower(strings.TrimSpace(journalEmail[at+1:]))
	}
	return "localhost"
}

func generateBoundary(originalRaw []byte) (string, error) {
	var buf [12]byte
	for range 4 {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("journal: random boundary: %w", err)
		}
		candidate := "=_HermEX_Journal_" + hex.EncodeToString(buf[:])
		if !bytes.Contains(originalRaw, []byte(candidate)) {
			return candidate, nil
		}
	}
	return "", errors.New("journal: failed to select unique MIME boundary")
}

func generateMessageID(host string) (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("journal: random message-id: %w", err)
	}
	return "<journal-" + hex.EncodeToString(buf[:]) + "@" + host + ">", nil
}
