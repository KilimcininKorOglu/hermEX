package quarantine

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"strings"
	"time"
)

// ARFInput carries fields for building an RFC 5965 / RFC 6650 / RFC 6430
// feedback-report message delivered to an operator reporting mailbox.
type ARFInput struct {
	ReportID      int64
	ReportType    string // "phishing" | "spam" | "not_spam"
	Reporter      string
	TargetMailbox string
	Hostname      string
	OriginalFrom  string
	OriginalTo    string
	Subject       string
	MessageIDHdr  string
	SHA256        string
	Comment       string
	OriginalRaw   []byte
	ReportedAt    time.Time
}

// BuildARF formats a multipart/report (report-type=feedback-report) RFC 5965
// complaint/feedback message carrying human summary, machine-readable
// message/feedback-report, and the full reported message/rfc822 part.
func BuildARF(in ARFInput) ([]byte, error) {
	target := oneHeaderLine(in.TargetMailbox)
	if target == "" {
		return nil, errors.New("quarantine: ARF target mailbox is required")
	}
	host := oneHeaderLine(in.Hostname)
	if host == "" {
		host = "localhost"
	}
	when := in.ReportedAt.UTC()
	if when.IsZero() {
		when = time.Now().UTC()
	}
	boundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	msgID, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	feedbackType := mapARFFeedbackType(in.ReportType)
	var b []byte
	b = appendARFEnvelopeHeaders(b, in, target, host, boundary, msgID, when)
	b = appendARFHumanPart(b, in, feedbackType, boundary, when)
	b = appendARFMachinePart(b, in, feedbackType, host, boundary, when)
	b = appendARFOriginalPart(b, in.OriginalRaw, boundary)
	return append(b, "--"+boundary+"--\r\n"...), nil
}

func mapARFFeedbackType(reportType string) string {
	switch reportType {
	case "phishing":
		return "fraud"
	case "not_spam":
		return "not-spam"
	default:
		return "abuse"
	}
}

func appendARFEnvelopeHeaders(b []byte, in ARFInput, target, host, boundary, msgID string, when time.Time) []byte {
	subjPrefix := "[Phishing Report] "
	switch in.ReportType {
	case "spam":
		subjPrefix = "[Spam Report] "
	case "not_spam":
		subjPrefix = "[Not Spam Report] "
	}
	subj := subjPrefix + oneHeaderLine(in.Subject)
	b = fmt.Appendf(b, "From: hermEX Security Reporting <postmaster@%s>\r\n", host)
	b = fmt.Appendf(b, "To: %s\r\n", target)
	b = fmt.Appendf(b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subj))
	b = fmt.Appendf(b, "Date: %s\r\n", when.Format(time.RFC1123Z))
	b = fmt.Appendf(b, "Message-ID: <%s@%s>\r\n", msgID, host)
	b = append(b, "Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n"...)
	return fmt.Appendf(b, "Content-Type: multipart/report; report-type=feedback-report; boundary=\"%s\"\r\n\r\n", boundary)
}

func appendARFHumanPart(b []byte, in ARFInput, feedbackType, boundary string, when time.Time) []byte {
	b = fmt.Appendf(b, "--%s\r\n", boundary)
	b = append(b, "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nUser security report received by hermEX.\r\n\r\n"...)
	b = fmt.Appendf(b, "Report-ID: %d\r\n", in.ReportID)
	b = fmt.Appendf(b, "Feedback-Type: %s\r\n", feedbackType)
	b = fmt.Appendf(b, "Reporter: %s\r\n", oneHeaderLine(in.Reporter))
	b = fmt.Appendf(b, "Original-From: %s\r\n", oneHeaderLine(in.OriginalFrom))
	b = fmt.Appendf(b, "Subject: %s\r\n", oneHeaderLine(in.Subject))
	b = fmt.Appendf(b, "SHA-256: %s\r\n", oneHeaderLine(in.SHA256))
	b = fmt.Appendf(b, "Reported-At: %s\r\n", when.Format(time.RFC3339))
	if c := oneHeaderLine(in.Comment); c != "" {
		b = fmt.Appendf(b, "Comment: %s\r\n", c)
	}
	return append(b, "\r\n"...)
}

func appendARFMachinePart(b []byte, in ARFInput, feedbackType, host, boundary string, when time.Time) []byte {
	b = fmt.Appendf(b, "--%s\r\n", boundary)
	b = append(b, "Content-Type: message/feedback-report\r\n\r\n"...)
	b = fmt.Appendf(b, "Feedback-Type: %s\r\n", feedbackType)
	b = append(b, "User-Agent: hermEX-Webmail/1.0\r\nVersion: 1\r\n"...)
	if from := oneHeaderLine(in.OriginalFrom); from != "" {
		b = fmt.Appendf(b, "Original-Mail-From: %s\r\n", from)
	}
	if rcpt := oneHeaderLine(in.OriginalTo); rcpt != "" {
		b = fmt.Appendf(b, "Original-Rcpt-To: %s\r\n", rcpt)
	}
	b = fmt.Appendf(b, "Arrival-Date: %s\r\n", when.Format(time.RFC1123Z))
	b = fmt.Appendf(b, "Reporting-MTA: dns; %s\r\n", host)
	if dom := domainPartOf(in.OriginalFrom); dom != "" {
		b = fmt.Appendf(b, "Reported-Domain: %s\r\n", dom)
	}
	return append(b, "\r\n"...)
}

func appendARFOriginalPart(b, raw []byte, boundary string) []byte {
	b = fmt.Appendf(b, "--%s\r\n", boundary)
	if len(raw) == 0 {
		return append(b, "Content-Type: text/rfc822-headers\r\nContent-Disposition: inline\r\n\r\nSubject: (empty)\r\n\r\n"...)
	}
	b = append(b, "Content-Type: message/rfc822\r\nContent-Disposition: inline\r\n\r\n"...)
	b = append(b, raw...)
	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		b = append(b, "\r\n"...)
	}
	return b
}

func domainPartOf(addr string) string {
	clean := oneHeaderLine(addr)
	_, dom, ok := strings.Cut(clean, "@")
	if !ok {
		return ""
	}
	return strings.Trim(dom, "> ")
}

func oneHeaderLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func randomBoundary() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "hermex-arf-" + hex.EncodeToString(raw[:]), nil
}
