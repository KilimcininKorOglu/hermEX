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
	var b bytes.Buffer
	writeARFEnvelopeHeaders(&b, in, target, host, boundary, msgID, when)
	writeARFHumanPart(&b, in, feedbackType, boundary, when)
	writeARFMachinePart(&b, in, feedbackType, host, boundary, when)
	writeARFOriginalPart(&b, in.OriginalRaw, boundary)
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes(), nil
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

func writeARFEnvelopeHeaders(b *bytes.Buffer, in ARFInput, target, host, boundary, msgID string, when time.Time) {
	subjPrefix := "[Phishing Report] "
	switch in.ReportType {
	case "spam":
		subjPrefix = "[Spam Report] "
	case "not_spam":
		subjPrefix = "[Not Spam Report] "
	}
	subj := subjPrefix + oneHeaderLine(in.Subject)
	fmt.Fprintf(b, "From: hermEX Security Reporting <postmaster@%s>\r\n", host)
	fmt.Fprintf(b, "To: %s\r\n", target)
	fmt.Fprintf(b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subj))
	fmt.Fprintf(b, "Date: %s\r\n", when.Format(time.RFC1123Z))
	fmt.Fprintf(b, "Message-ID: <%s@%s>\r\n", msgID, host)
	b.WriteString("Auto-Submitted: auto-generated\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(b, "Content-Type: multipart/report; report-type=feedback-report; boundary=\"%s\"\r\n\r\n", boundary)
}

func writeARFHumanPart(b *bytes.Buffer, in ARFInput, feedbackType, boundary string, when time.Time) {
	fmt.Fprintf(b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	fmt.Fprintf(b, "User security report received by hermEX.\r\n\r\n")
	fmt.Fprintf(b, "Report-ID: %d\r\n", in.ReportID)
	fmt.Fprintf(b, "Feedback-Type: %s\r\n", feedbackType)
	fmt.Fprintf(b, "Reporter: %s\r\n", oneHeaderLine(in.Reporter))
	fmt.Fprintf(b, "Original-From: %s\r\n", oneHeaderLine(in.OriginalFrom))
	fmt.Fprintf(b, "Subject: %s\r\n", oneHeaderLine(in.Subject))
	fmt.Fprintf(b, "SHA-256: %s\r\n", oneHeaderLine(in.SHA256))
	fmt.Fprintf(b, "Reported-At: %s\r\n", when.Format(time.RFC3339))
	if c := oneHeaderLine(in.Comment); c != "" {
		fmt.Fprintf(b, "Comment: %s\r\n", c)
	}
	b.WriteString("\r\n")
}

func writeARFMachinePart(b *bytes.Buffer, in ARFInput, feedbackType, host, boundary string, when time.Time) {
	fmt.Fprintf(b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: message/feedback-report\r\n\r\n")
	fmt.Fprintf(b, "Feedback-Type: %s\r\n", feedbackType)
	b.WriteString("User-Agent: hermEX-Webmail/1.0\r\n")
	b.WriteString("Version: 1\r\n")
	if from := oneHeaderLine(in.OriginalFrom); from != "" {
		fmt.Fprintf(b, "Original-Mail-From: %s\r\n", from)
	}
	if rcpt := oneHeaderLine(in.OriginalTo); rcpt != "" {
		fmt.Fprintf(b, "Original-Rcpt-To: %s\r\n", rcpt)
	}
	fmt.Fprintf(b, "Arrival-Date: %s\r\n", when.Format(time.RFC1123Z))
	fmt.Fprintf(b, "Reporting-MTA: dns; %s\r\n", host)
	if dom := domainPartOf(in.OriginalFrom); dom != "" {
		fmt.Fprintf(b, "Reported-Domain: %s\r\n", dom)
	}
	b.WriteString("\r\n")
}

func writeARFOriginalPart(b *bytes.Buffer, raw []byte, boundary string) {
	fmt.Fprintf(b, "--%s\r\n", boundary)
	if len(raw) == 0 {
		b.WriteString("Content-Type: text/rfc822-headers\r\n")
		b.WriteString("Content-Disposition: inline\r\n\r\n")
		b.WriteString("Subject: (empty)\r\n\r\n")
		return
	}
	b.WriteString("Content-Type: message/rfc822\r\n")
	b.WriteString("Content-Disposition: inline\r\n\r\n")
	b.Write(raw)
	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		b.WriteString("\r\n")
	}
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
