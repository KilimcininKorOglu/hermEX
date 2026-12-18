package mta

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"net/mail"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

// readReceiptSubject is the subject of a read-receipt MDN: the original subject
// after "Read: ", the form Outlook and Exchange give a read notification, so the
// sender sees which message was read. RFC 8098 leaves the MDN subject open.
func readReceiptSubject(orig string) string {
	return strings.TrimSpace("Read: " + orig)
}

// ReadReceiptInfo carries the fields a read-receipt MDN needs, extracted by the
// caller from the message being marked read. Reader is the mailbox owner who read
// the message (the MDN From and Final-Recipient); To is the destination the
// request names (receiptDestination). The Orig* fields decorate the human-readable
// part and correlate the notification to the original message, OrigFrom being its
// From address.
type ReadReceiptInfo struct {
	Reader      string
	To          string
	OrigFrom    string
	OrigSubject string
	OrigMsgID   string
	SubmitTime  time.Time
	// Manual marks a receipt the reader chose to send when asked, which RFC 8098
	// reports as a manual action rather than an automatic one.
	Manual bool
}

// SendReadReceipt builds an Exchange-style disposition-notification (MDN) for a
// just-read message and delivers it to info.To. It is best-effort like the
// out-of-office pass, the caller logs the error and never fails the read that
// triggered it.
//
// The MDN is hand-built rather than routed through oxcmail.Export for the same
// reason buildAutoReply is: Export emits a fixed single-part header set and
// cannot produce the multipart/report; report-type=disposition-notification
// structure by which a receiving client recognizes a message as a read receipt.
//
// A destination without a mailbox here is reached through spool, like any mail
// the reader sends; with a nil spool the receipt is delivered locally only.
func SendReadReceipt(accounts directory.Accounts, spool *relay.Spool, info ReadReceiptInfo, when time.Time) error {
	raw, err := buildReadReceipt(info, when)
	if err != nil {
		return err
	}
	unresolved, err := SendReport(accounts, spool, info.Reader, []string{info.To}, raw, when)
	if err != nil {
		return err
	}
	if len(unresolved) > 0 {
		logPassFailure("read-receipt", info.Reader, logging.Fields{"unresolved": strings.Join(unresolved, ",")}, "unresolved recipient")
	}
	return nil
}

// ReceiptError reports which step of sending a requested read receipt failed:
// "read" (the message's request), "send", or "clear" (consuming the request after
// the send). A failed clear is the one that repeats, since the request still stands
// and the next read sends the receipt again.
type ReceiptError struct {
	Stage string
	Err   error
}

func (e *ReceiptError) Error() string { return "read receipt " + e.Stage + ": " + e.Err.Error() }

func (e *ReceiptError) Unwrap() error { return e.Err }

// ReceiptMode says who decided that a read receipt goes out.
type ReceiptMode int

const (
	// ReceiptAutomatic is a receipt the server sends for the reader by a standing
	// setting, without asking them.
	ReceiptAutomatic ReceiptMode = iota
	// ReceiptClient is a receipt a client asked for when it marked the message read
	// without suppressing it, having applied its own setting or prompt.
	ReceiptClient
	// ReceiptManual is a receipt the reader chose to send when asked.
	ReceiptManual
)

// receiptAddressTags are the addresses a read receipt can go to, in the order
// receiptDestination prefers them.
var receiptAddressTags = []mapi.PropTag{
	mapi.PrReadReceiptSmtpAddress,
	mapi.PrSenderSmtpAddress,
	mapi.PrSentRepresentingSmtpAddress,
}

// receiptDestinationTags are the properties that say whether a message asks for a
// read receipt and where it goes.
var receiptDestinationTags = append([]mapi.PropTag{mapi.PrReadReceiptRequested, mapi.PrTransportMessageHeaders}, receiptAddressTags...)

// receiptRequestTags are the properties a read-receipt request is read from.
var receiptRequestTags = append([]mapi.PropTag{
	mapi.PrSubject,
	mapi.PrInternetMessageID,
	mapi.PrClientSubmitTime,
}, receiptDestinationTags...)

// SendRequestedReceipt sends the read receipt a stored message asks for
// ([MS-OXOMSG] 3.3.4.3) and then consumes the request, so the receipt is sent once
// whichever protocol reads the message next. A message with no pending request, or
// with nobody to tell, sends nothing and returns nil, and so does an automatic
// receipt RFC 8098 does not allow, which leaves the request for the reader to
// answer. reader is the address of the mailbox that read the message. Every
// surface that marks a message read calls this one function, so they cannot drift.
func SendRequestedReceipt(accounts directory.Accounts, spool *relay.Spool, st *objectstore.Store, messageID int64, reader string, mode ReceiptMode, when time.Time) error {
	props, err := st.GetMessageProperties(messageID, receiptRequestTags...)
	if err != nil {
		return &ReceiptError{Stage: "read", Err: err}
	}
	dest := receiptDestination(props)
	if dest == "" || (mode == ReceiptAutomatic && !automaticReceiptAllowed(props, dest)) {
		return nil
	}
	info := ReadReceiptInfo{
		Reader:      reader,
		To:          dest,
		OrigFrom:    stringValue(props, mapi.PrSentRepresentingSmtpAddress),
		OrigSubject: stringValue(props, mapi.PrSubject),
		OrigMsgID:   stringValue(props, mapi.PrInternetMessageID),
		Manual:      mode == ReceiptManual,
	}
	if v, ok := props.Get(mapi.PrClientSubmitTime); ok {
		if nt, ok := v.(uint64); ok {
			info.SubmitTime = mapi.NTTimeToUnix(nt)
		}
	}
	if err := SendReadReceipt(accounts, spool, info, when); err != nil {
		return &ReceiptError{Stage: "send", Err: err}
	}
	if err := ConsumeReceiptRequest(st, messageID); err != nil {
		return &ReceiptError{Stage: "clear", Err: err}
	}
	return nil
}

// ConsumeReceiptRequest clears a message's read-receipt and non-read notification
// requests without sending anything, for a reader who declined, so no later read on
// any protocol sends the receipt.
func ConsumeReceiptRequest(st *objectstore.Store, messageID int64) error {
	return st.SetMessageProperties(messageID, mapi.PropertyValues{
		{Tag: mapi.PrReadReceiptRequested, Value: false},
		{Tag: mapi.PrNonReceiptNotificationRequested, Value: false},
	})
}

// ReceiptPending reports whether a stored message still asks for a read receipt
// that can be sent: the request is set and it names somebody to tell.
func ReceiptPending(st *objectstore.Store, messageID int64) (bool, error) {
	props, err := st.GetMessageProperties(messageID, receiptDestinationTags...)
	if err != nil {
		return false, err
	}
	return receiptDestination(props) != "", nil
}

// receiptDestination is the address a message's read receipt goes to, empty when
// it asks for none or names nobody. [MS-OXOMSG] sends the receipt to the read
// receipt address the request names, else to the sender, so a receipt asked for
// with a Disposition-Notification-To goes there, not to the From address. The
// represented sender is the last resort for a message that names no sender.
func receiptDestination(props mapi.PropertyValues) string {
	req, ok := props.Get(mapi.PrReadReceiptRequested)
	if !ok || req != true || isMDN(props) {
		return ""
	}
	for _, tag := range receiptAddressTags {
		if addr := stringValue(props, tag); addr != "" {
			return addr
		}
	}
	return ""
}

// isMDN reports whether the message is itself a disposition notification, which
// RFC 8098 section 2.1 forbids answering with another, whatever it asks for.
func isMDN(props mapi.PropertyValues) bool {
	hdr, err := mail.ReadMessage(strings.NewReader(stringValue(props, mapi.PrTransportMessageHeaders) + "\r\n"))
	if err != nil {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(hdr.Header.Get("Content-Type"))
	return err == nil && mediaType == "multipart/report" &&
		strings.EqualFold(params["report-type"], "disposition-notification")
}

// automaticReceiptAllowed applies RFC 8098 section 2.1 to a receipt sent without
// asking the reader: it goes out only when the request names one address and that
// address is the Return-Path the final delivery wrote. The request can name anyone
// the sender chose, and an automatic receipt to such an address would let a sender
// have this server mail a third party on every read; the reader has to agree to
// that one. A message with no Return-Path, such as one never delivered, sends no
// automatic receipt either.
func automaticReceiptAllowed(props mapi.PropertyValues, dest string) bool {
	hdr, err := mail.ReadMessage(strings.NewReader(stringValue(props, mapi.PrTransportMessageHeaders) + "\r\n"))
	if err != nil || !singleNotificationAddress(hdr.Header) {
		return false
	}
	// The final delivery writes its Return-Path first and removes every other.
	rp, err := mail.ParseAddress(hdr.Header.Get("Return-Path"))
	return err == nil && isSameMailbox(rp.Address, dest)
}

// singleNotificationAddress reports whether the Disposition-Notification-To fields
// name no more than one distinct address, and parse. RFC 8098 section 2.1 has a
// reader confirm a request that names more than one.
func singleNotificationAddress(h mail.Header) bool {
	fields := h["Disposition-Notification-To"]
	if len(fields) == 0 {
		return true
	}
	list, err := mail.ParseAddressList(strings.Join(fields, ", "))
	if err != nil {
		return false
	}
	for _, a := range list[1:] {
		if !strings.EqualFold(a.Address, list[0].Address) {
			return false
		}
	}
	return true
}

// stringValue reads a string property, empty when it is absent.
func stringValue(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.GetAnyCharset(tag)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// buildReadReceipt assembles the multipart/report MDN: a human-readable
// text/plain part followed by a message/disposition-notification part, wrapped in
// the RFC 5322 envelope addressed from the reader to the represented sender. The
// loop guard is X-Auto-Response-Suppress: All, the header Exchange uses to stop
// an auto-responder replying to the receipt (distinct from buildAutoReply's
// Auto-Submitted, which the reference does not set on a receipt).
func buildReadReceipt(info ReadReceiptInfo, when time.Time) ([]byte, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	if err := writeReportPart(mw, "text/plain; charset=utf-8", []byte(readReceiptText(info))); err != nil {
		return nil, err
	}
	if err := writeReportPart(mw, "message/disposition-notification", []byte(dispositionNotification(info))); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	var msg []byte
	msg = appendReplyField(msg, "From", info.Reader)
	msg = appendReplyField(msg, "To", info.To)
	msg = appendReplyField(msg, "Subject", mime.QEncoding.Encode("utf-8", readReceiptSubject(info.OrigSubject)))
	msg = appendReplyField(msg, "Date", when.UTC().Format(dateLayout))
	msg = appendReplyField(msg, "Message-ID", "<"+newToken()+"@"+domainOf(info.Reader)+">")
	msg = appendReplyField(msg, "X-Auto-Response-Suppress", "All")
	msg = appendReplyField(msg, "MIME-Version", "1.0")
	msg = appendReplyField(msg, "Content-Type",
		`multipart/report; report-type="disposition-notification"; boundary="`+mw.Boundary()+`"`)
	msg = append(msg, "\r\n"...)
	return append(msg, parts.Bytes()...), nil
}

// readReceiptText is the human-readable part, modeled on the reference's
// read-notification template: it states the message was displayed to the reader
// and echoes the original sender and subject. The reference's optional recipient
// and length lines, which need the original recipient table and size, are omitted
// as non-load-bearing.
func readReceiptText(info ReadReceiptInfo) string {
	b := fmt.Appendf(nil, "Your message has been displayed to %q.\r\n\r\nBelow is the original mail information:\r\n", info.Reader)
	if !info.SubmitTime.IsZero() {
		b = fmt.Appendf(b, "   Time:    %s\r\n", info.SubmitTime.UTC().Format(dateLayout))
	}
	if info.OrigFrom != "" {
		b = fmt.Appendf(b, "   From:    %s\r\n", info.OrigFrom)
	}
	if info.OrigSubject != "" {
		b = fmt.Appendf(b, "   Subject: %s\r\n", info.OrigSubject)
	}
	return string(b)
}

// dispositionNotification is the machine-readable message/disposition-notification
// part ([RFC 8098] / [MS-OXOMSG]): the reader is the Final-Recipient and the
// disposition is a "displayed" (read) notification, sent automatically or, when
// the reader agreed to a prompt, manually.
func dispositionNotification(info ReadReceiptInfo) string {
	b := fmt.Appendf(nil, "Final-Recipient: rfc822;%s\r\n", info.Reader)
	if info.Manual {
		b = append(b, "Disposition: manual-action/MDN-sent-manually; displayed\r\n"...)
	} else {
		b = append(b, "Disposition: automatic-action/MDN-sent-automatically; displayed\r\n"...)
	}
	if info.OrigMsgID != "" {
		b = fmt.Appendf(b, "Original-Message-ID: %s\r\n", info.OrigMsgID)
	}
	return string(b)
}

// CustomMDNParams holds fields for sending an explicit RFC 8098 / RFC 9007 MDN.
type CustomMDNParams struct {
	From              string
	To                string
	Subject           string
	TextBody          string
	ReportingUA       string
	FinalRecipient    string
	OriginalRecipient string
	OriginalMessageID string
	ActionMode        string
	SendingMode       string
	DispositionType   string
	ExtensionFields   map[string]string
	OriginalMessage   []byte
}

// BuildCustomMDN constructs a multipart/report MDN message per RFC 8098 / RFC 9007.
func BuildCustomMDN(p CustomMDNParams, when time.Time) ([]byte, error) {
	if strings.TrimSpace(p.From) == "" || strings.TrimSpace(p.To) == "" {
		return nil, errors.New("mta: MDN requires non-empty From and To")
	}
	partsBytes, boundary, err := buildCustomMDNBody(p)
	if err != nil {
		return nil, err
	}
	subj := strings.TrimSpace(p.Subject)
	if subj == "" {
		subj = "Read Notification"
	}
	var msg []byte
	msg = appendReplyField(msg, "From", stripMDNCRLF(p.From))
	msg = appendReplyField(msg, "To", stripMDNCRLF(p.To))
	msg = appendReplyField(msg, "Subject", mime.QEncoding.Encode("utf-8", stripMDNCRLF(subj)))
	msg = appendReplyField(msg, "Date", when.UTC().Format(dateLayout))
	msg = appendReplyField(msg, "Message-ID", "<"+newToken()+"@"+domainOf(p.From)+">")
	msg = appendReplyField(msg, "X-Auto-Response-Suppress", "All")
	msg = appendReplyField(msg, "MIME-Version", "1.0")
	msg = appendReplyField(msg, "Content-Type",
		`multipart/report; report-type="disposition-notification"; boundary="`+boundary+`"`)
	msg = append(msg, "\r\n"...)
	return append(msg, partsBytes...), nil
}

func buildCustomMDNBody(p CustomMDNParams) ([]byte, string, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	text := p.TextBody
	if text == "" {
		text = fmt.Sprintf("Your message was displayed to %s.", p.From)
	}
	if err := writeReportPart(mw, "text/plain; charset=utf-8", []byte(text)); err != nil {
		return nil, "", err
	}
	if err := writeReportPart(mw, "message/disposition-notification", []byte(formatCustomMDNFields(p))); err != nil {
		return nil, "", err
	}
	if len(p.OriginalMessage) > 0 {
		if err := writeReportPart(mw, "message/rfc822", p.OriginalMessage); err != nil {
			return nil, "", err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return parts.Bytes(), mw.Boundary(), nil
}

func formatCustomMDNFields(p CustomMDNParams) string {
	var lines []string
	if p.ReportingUA != "" {
		lines = append(lines, fmt.Sprintf("Reporting-UA: %s\r\n", stripMDNCRLF(p.ReportingUA)))
	}
	if p.OriginalRecipient != "" {
		lines = append(lines, fmt.Sprintf("Original-Recipient: rfc822;%s\r\n", stripMDNCRLF(p.OriginalRecipient)))
	}
	finalRcpt := p.FinalRecipient
	if finalRcpt == "" {
		finalRcpt = p.From
	}
	lines = append(lines, fmt.Sprintf("Final-Recipient: rfc822;%s\r\n", stripMDNCRLF(finalRcpt)))
	if p.OriginalMessageID != "" {
		lines = append(lines, fmt.Sprintf("Original-Message-ID: %s\r\n", stripMDNCRLF(p.OriginalMessageID)))
	}
	lines = append(lines, fmt.Sprintf("Disposition: %s/%s; %s\r\n",
		orDefaultMDN(p.ActionMode, "manual-action"),
		orDefaultMDN(p.SendingMode, "MDN-sent-manually"),
		orDefaultMDN(p.DispositionType, "displayed"),
	))
	lines = appendMDNExtensions(lines, p.ExtensionFields)
	return strings.Join(lines, "")
}

func appendMDNExtensions(lines []string, ext map[string]string) []string {
	if len(ext) == 0 {
		return lines
	}
	keys := make([]string, 0, len(ext))
	for k := range ext {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ck := stripMDNCRLF(k)
		if ck != "" {
			lines = append(lines, fmt.Sprintf("%s: %s\r\n", ck, stripMDNCRLF(ext[k])))
		}
	}
	return lines
}

func orDefaultMDN(val, def string) string {
	s := stripMDNCRLF(strings.TrimSpace(val))
	if s == "" {
		return def
	}
	return s
}

func stripMDNCRLF(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}

// SendCustomMDN builds and delivers an explicit RFC 9007 / RFC 8098 MDN message.
func SendCustomMDN(accounts directory.Accounts, spool *relay.Spool, p CustomMDNParams, when time.Time) error {
	raw, err := BuildCustomMDN(p, when)
	if err != nil {
		return err
	}
	_, err = SendReport(accounts, spool, p.From, []string{p.To}, raw, when)
	return err
}
