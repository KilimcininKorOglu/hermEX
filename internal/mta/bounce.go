package mta

import (
	"bytes"
	"fmt"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"
)

// Bounce builds a non-delivery report (RFC 3464) telling sender that their
// message could not be delivered to failed, with reason. It is a
// multipart/report; report-type=delivery-status: a human-readable text/plain part
// plus a machine-readable message/delivery-status part that a mail client parses
// to surface the structured failure. reportingMTA is the host that gave up on the
// recipient (this server's announced hostname). The report is marked
// auto-generated (RFC 3834) so its arrival in the sender's mailbox triggers no
// auto-reply and cannot loop, and its mailer-daemon origin is a role mailbox the
// auto-reply pass already skips.
//
// The outbound relay calls this when it abandons a recipient, then files the
// result into the sender's mailbox through the local delivery path, so a user
// whose external mail fails learns of it rather than the failure being silent.
func Bounce(reportingMTA, sender, failed, reason string, when time.Time) ([]byte, error) {
	return BounceWithStatus(reportingMTA, sender, failed, reason, "5.0.0", when)
}

// BounceWithStatus builds an RFC 3464 non-delivery report using status as the
// machine-readable enhanced status code (for example "5.7.1" for policy rejections).
func BounceWithStatus(reportingMTA, sender, failed, reason, status string, when time.Time) ([]byte, error) {
	return BounceWithMeta(reportingMTA, sender, failed, reason, status, "", time.Time{}, when)
}

// BounceWithMeta builds an RFC 3464 non-delivery report carrying optional
// RFC 4865 Future-Release-Request and RFC 2852 Deliver-By-Date fields.
func BounceWithMeta(reportingMTA, sender, failed, reason, status, futureReq string, deliverBy time.Time, when time.Time) ([]byte, error) {
	if status == "" {
		status = "5.0.0"
	}
	return buildReport(reportParams{
		ReportingMTA:         reportingMTA,
		Sender:               sender,
		Recipient:            failed,
		Reason:               reason,
		Subject:              "Undelivered Mail Returned to Sender",
		HumanText:            bounceText(failed, reason),
		Action:               "failed",
		Status:               status,
		FutureReleaseRequest: futureReq,
		DeliverByDate:        deliverBy,
		When:                 when,
	})
}

// BounceRequireTLS builds an RFC 8689 §5 non-delivery report using enhanced status
// code 5.7.30 when a REQUIRETLS-marked message cannot traverse an authorized TLS path.
func BounceRequireTLS(reportingMTA, sender, failed, reason string, when time.Time) ([]byte, error) {
	return BounceWithStatus(reportingMTA, sender, failed, reason, "5.7.30", when)
}

// SuccessDSN builds an RFC 3464 positive delivery status notification for
// recipients requesting NOTIFY=SUCCESS.
func SuccessDSN(reportingMTA, sender, recipient, reason, envid, orcpt string, when time.Time) ([]byte, error) {
	return buildReport(reportParams{
		ReportingMTA: reportingMTA,
		Sender:       sender,
		Recipient:    recipient,
		Reason:       reason,
		Subject:      "Successful Mail Delivery Report",
		HumanText:    successText(recipient, reason),
		Action:       "delivered",
		Status:       "2.1.5",
		ENVID:        envid,
		ORCPT:        orcpt,
		When:         when,
	})
}

// DelayDSN builds an RFC 3464 delayed delivery status notification for recipients
// requesting NOTIFY=DELAY after crossing the operator's delay threshold.
func DelayDSN(reportingMTA, sender, recipient, reason, envid, orcpt string, when time.Time) ([]byte, error) {
	return DelayDSNWithMeta(reportingMTA, sender, recipient, reason, "4.0.0", envid, orcpt, "", time.Time{}, when)
}

// DelayDSNWithMeta builds a delayed DSN carrying optional RFC 3463 status,
// RFC 4865 Future-Release-Request, and RFC 2852 Deliver-By-Date fields.
func DelayDSNWithMeta(reportingMTA, sender, recipient, reason, status, envid, orcpt, futureReq string, deliverBy time.Time, when time.Time) ([]byte, error) {
	if status == "" {
		status = "4.0.0"
	}
	return buildReport(reportParams{
		ReportingMTA:         reportingMTA,
		Sender:               sender,
		Recipient:            recipient,
		Reason:               reason,
		Subject:              "Delayed Mail (still being retried)",
		HumanText:            delayText(recipient, reason),
		Action:               "delayed",
		Status:               status,
		ENVID:                envid,
		ORCPT:                orcpt,
		FutureReleaseRequest: futureReq,
		DeliverByDate:        deliverBy,
		When:                 when,
	})
}

// RelayedDSN builds an RFC 2852 §4.1.4 "relayed" DSN when by-trace="T" or when
// a mode-N message is relayed to a server without DELIVERBY support.
func RelayedDSN(reportingMTA, sender, recipient, reason, envid, orcpt, futureReq string, deliverBy time.Time, when time.Time) ([]byte, error) {
	return buildReport(reportParams{
		ReportingMTA:         reportingMTA,
		Sender:               sender,
		Recipient:            recipient,
		Reason:               reason,
		Subject:              "Relayed Mail Status Report",
		HumanText:            successText(recipient, reason),
		Action:               "relayed",
		Status:               "2.0.0",
		ENVID:                envid,
		ORCPT:                orcpt,
		FutureReleaseRequest: futureReq,
		DeliverByDate:        deliverBy,
		When:                 when,
	})
}

type reportParams struct {
	ReportingMTA         string
	Sender               string
	Recipient            string
	Reason               string
	Subject              string
	HumanText            string
	Action               string
	Status               string
	ENVID                string
	ORCPT                string
	FutureReleaseRequest string
	DeliverByDate        time.Time
	When                 time.Time
}

func buildReport(p reportParams) ([]byte, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	if err := writeReportPart(mw, "text/plain; charset=utf-8", []byte(p.HumanText)); err != nil {
		return nil, err
	}
	if err := writeReportPart(mw, "message/delivery-status", []byte(formatDeliveryStatus(p))); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	var b []byte
	daemon := "mailer-daemon@" + domainOf(p.Sender)
	b = appendReplyField(b, "From", "Mail Delivery System <"+daemon+">")
	b = appendReplyField(b, "To", p.Sender)
	b = appendReplyField(b, "Subject", mime.QEncoding.Encode("utf-8", p.Subject))
	b = appendReplyField(b, "Date", p.When.UTC().Format(dateLayout))
	b = appendReplyField(b, "Message-ID", "<"+newToken()+"@"+domainOf(p.Sender)+">")
	// RFC 3834 §5: a DSN is auto-generated; the marker stops downstream
	// responders (including our own auto-reply) from answering it.
	b = appendReplyField(b, "Auto-Submitted", "auto-generated")
	b = appendReplyField(b, "MIME-Version", "1.0")
	b = appendReplyField(b, "Content-Type",
		`multipart/report; report-type="delivery-status"; boundary="`+mw.Boundary()+`"`)
	b = append(b, "\r\n"...)
	return append(b, parts.Bytes()...), nil
}

// writeReportPart writes one multipart/report body part with the given
// Content-Type and payload, propagating any part-creation or write error.
func writeReportPart(mw *multipart.Writer, contentType string, data []byte) error {
	p, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {contentType}})
	if err != nil {
		return err
	}
	_, err = p.Write(data)
	return err
}

// bounceText is the human-readable part of the report.
func bounceText(failed, reason string) string {
	return fmt.Sprintf(
		"Your message could not be delivered to one or more recipients.\r\n\r\n"+
			"    %s\r\n\r\n"+
			"The mail system reported:\r\n\r\n"+
			"    %s\r\n",
		failed, reason,
	)
}

func successText(recipient, reason string) string {
	return fmt.Sprintf(
		"Your message was successfully delivered to the recipient below.\r\n\r\n"+
			"    %s\r\n\r\n"+
			"Delivery status:\r\n\r\n"+
			"    %s\r\n",
		recipient, reason,
	)
}

func delayText(recipient, reason string) string {
	return fmt.Sprintf(
		"Delivery of your message has been delayed and will continue to be retried.\r\n\r\n"+
			"    %s\r\n\r\n"+
			"Latest status:\r\n\r\n"+
			"    %s\r\n",
		recipient, reason,
	)
}

func formatDeliveryStatus(p reportParams) string {
	reportingMTA := p.ReportingMTA
	if reportingMTA == "" {
		reportingMTA = "localhost"
	}
	date := p.When.UTC().Format(dateLayout)
	var lines []string
	if p.ENVID != "" {
		lines = append(lines, fmt.Sprintf("Original-Envelope-Id: %s\r\n", oneLine(p.ENVID)))
	}
	lines = append(lines,
		fmt.Sprintf("Reporting-MTA: dns;%s\r\n", oneLine(reportingMTA)),
		fmt.Sprintf("Arrival-Date: %s\r\n", date),
	)
	if p.FutureReleaseRequest != "" {
		lines = append(lines, fmt.Sprintf("Future-Release-Request: %s\r\n", oneLine(p.FutureReleaseRequest)))
	}
	if !p.DeliverByDate.IsZero() {
		lines = append(lines, fmt.Sprintf("Deliver-by-date: %s\r\n", p.DeliverByDate.UTC().Format(dateLayout)))
	}
	lines = append(lines, "\r\n")
	if p.ORCPT != "" {
		lines = append(lines, fmt.Sprintf("Original-Recipient: %s\r\n", oneLine(p.ORCPT)))
	}
	lines = append(lines,
		fmt.Sprintf("Final-Recipient: rfc822;%s\r\n", oneLine(p.Recipient)),
		fmt.Sprintf("Action: %s\r\n", oneLine(p.Action)),
		fmt.Sprintf("Status: %s\r\n", oneLine(p.Status)),
	)
	if p.Reason != "" {
		lines = append(lines, fmt.Sprintf("Diagnostic-Code: smtp; %s\r\n", oneLine(p.Reason)))
	}
	lines = append(lines, fmt.Sprintf("Last-Attempt-Date: %s\r\n", date))
	return strings.Join(lines, "")
}

// oneLine flattens whitespace runs (including CR/LF) to single spaces so an
// untrusted diagnostic string cannot inject extra delivery-status header fields.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
