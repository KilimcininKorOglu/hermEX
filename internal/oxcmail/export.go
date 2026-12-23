package oxcmail

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	stdmime "mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"

	"hermex/internal/mapi"
)

// dateLayout is the RFC 5322 date format Export synthesizes (the wire form of
// strftime "%a, %d %b %Y %H:%M:%S %z").
const dateLayout = "Mon, 02 Jan 2006 15:04:05 -0700"

// Export renders a MAPI Message into a wire-format RFC 5322 / MIME message,
// implementing the MS-OXCMAIL MAPI-to-internet export path. It synthesizes fresh
// headers, MIME structure, and transfer encodings; it does not reproduce any
// original bytes (the Date and the chosen encodings are generated afresh, so the
// output is a valid message but not byte-identical to what was imported).
//
// Body skeletons: text/plain, text/html, or multipart/alternative; when the
// message has attachments the body is wrapped, with the attachments, in a
// multipart/mixed. An S/MIME message object is rendered from the one attachment
// that holds its signed or encrypted content ([MS-OXOSMIME]). opt.Resolver is read
// for the named properties that shape carries.
func Export(msg *Message, opt Options) ([]byte, error) {
	extra, err := collectExportHeaders(msg.Props, opt)
	if err != nil {
		return nil, err
	}
	var b mimeWriter
	writeMailHead(&b, msg, extra)
	if isSMIME, clearSigned := smimeShape(msg); isSMIME {
		writeSMIMEBody(&b, msg, opt, clearSigned)
		return b.Bytes(), nil
	}
	if msg, err = withContactCards(msg, opt); err != nil {
		return nil, err
	}
	if kind := reportKind(msg); kind != "" {
		if err := writeReportBody(&b, msg, opt, kind); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	if sendsTNEF(msg, opt) {
		if err := writeTNEFBody(&b, msg, opt); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	if err := writeContentBody(&b, msg, opt); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func collectExportHeaders(props mapi.PropertyValues, opt Options) ([]headerField, error) {
	extra, err := internetHeaderFields(props, opt)
	if err != nil {
		return nil, err
	}
	irmExtra, err := irmHeaderFields(props, opt)
	if err != nil {
		return nil, err
	}
	sensExtra, err := sensitivityHeaderFields(props, opt)
	if err != nil {
		return nil, err
	}
	extra = append(extra, irmExtra...)
	return append(extra, sensExtra...), nil
}

// writeContentBody writes the body of an ordinary message: the body itself,
// wrapped in multipart/related when it has inline images and then in
// multipart/mixed when regular attachments follow.
func writeContentBody(b *mimeWriter, msg *Message, opt Options) error {
	inline, regular := splitAttachments(msg.Attachments)

	innerHdr, innerBytes, err := renderBody(msg, opt)
	if err != nil {
		return err
	}
	if len(inline) > 0 {
		innerHdr, innerBytes, err = wrapMultipart("related", innerHdr, innerBytes, inline)
		if err != nil {
			return err
		}
	}
	if len(regular) > 0 {
		innerHdr, innerBytes, err = wrapMultipart("mixed", innerHdr, innerBytes, regular)
		if err != nil {
			return err
		}
	}
	writeHeaderFields(b, innerHdr)
	b.str("\r\n")
	b.raw(innerBytes)
	return nil
}

// splitAttachments separates inline (HTML-referenced) attachments from regular
// ones: inline images join the HTML body in a multipart/related, regular
// attachments wrap everything in a multipart/mixed.
func splitAttachments(atts []Attachment) (inline, regular []Attachment) {
	for _, att := range atts {
		if isInlineAttachment(att) {
			inline = append(inline, att)
			continue
		}
		regular = append(regular, att)
	}
	return inline, regular
}

// wrapMultipart wraps a rendered part and a list of attachments in a multipart of
// the given subtype, returning the wrapper's header and body.
func wrapMultipart(subtype string, innerHdr textproto.MIMEHeader, innerBytes []byte, atts []Attachment) (textproto.MIMEHeader, []byte, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	iw, err := mw.CreatePart(innerHdr)
	if err != nil {
		return nil, nil, err
	}
	if _, err := iw.Write(innerBytes); err != nil {
		return nil, nil, err
	}
	for _, att := range atts {
		if err := writeAttachmentPart(mw, att); err != nil {
			return nil, nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, nil, err
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "multipart/"+subtype+"; boundary=\""+mw.Boundary()+"\"")
	return h, parts.Bytes(), nil
}

// writeAttachmentPart renders one attachment into an open multipart writer.
func writeAttachmentPart(mw *multipart.Writer, att Attachment) error {
	ah, adata, err := renderAttachment(att)
	if err != nil {
		return err
	}
	aw, err := mw.CreatePart(ah)
	if err != nil {
		return err
	}
	_, err = aw.Write(adata)
	return err
}

// isInlineAttachment reports whether an attachment is an HTML-referenced inline
// image (PR_ATTACH_FLAGS carries ATT_MHTML_REF).
func isInlineAttachment(att Attachment) bool {
	return int32Val(att.Props, mapi.PrAttachFlags)&mapi.AttMhtmlRef != 0
}

// renderBody renders the message body as a MIME part: its header fields and its
// transfer-encoded content. The shape is multipart/alternative when both plain
// and HTML bodies are present, text/html when only HTML, text/plain otherwise.
// When opt carries a calendar body (an iTIP message), the body becomes a
// multipart/alternative whose final alternative is that text/calendar part.
func renderBody(msg *Message, opt Options) (textproto.MIMEHeader, []byte, error) {
	plain := propString(msg.Props, mapi.PrBody)
	html, hasHTML := bytesProp(msg.Props, mapi.PrHTML)
	if len(opt.CalendarBody) > 0 {
		return renderCalendarAlternative(plain, html, hasHTML, htmlCharset(msg.Props), opt.CalendarBody, opt.CalendarMethod)
	}
	switch {
	case hasHTML && plain != "":
		return renderAlternative(plain, html, htmlCharset(msg.Props))
	case hasHTML:
		return renderLeaf("text/html; charset="+htmlCharset(msg.Props), html)
	default:
		return renderLeaf("text/plain; charset=utf-8", []byte(plain))
	}
}

// renderCalendarAlternative builds a multipart/alternative whose alternatives are
// the text body (plain, and HTML when present) and the iTIP calendar part. A
// receiving client renders the text it understands or processes the calendar
// part; the method on the part's Content-Type must match the METHOD inside the
// iCalendar, so it is carried through rather than re-parsed.
// isCalendarMethod reports whether s is an iCalendar METHOD value: an iana-token
// or x-name (RFC 5545 3.7.2), letters, digits and '-' only. The value goes into a
// Content-Type parameter unquoted, so anything else could end the header field.
func isCalendarMethod(s string) bool {
	for _, r := range s {
		if r != '-' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return s != ""
}

func renderCalendarAlternative(plain string, html []byte, hasHTML bool, htmlCset string, ical []byte, method string) (textproto.MIMEHeader, []byte, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	if err := writeAlternativePart(mw, "text/plain; charset=utf-8", []byte(plain)); err != nil {
		return nil, nil, err
	}
	if hasHTML {
		if err := writeAlternativePart(mw, "text/html; charset="+htmlCset, html); err != nil {
			return nil, nil, err
		}
	}
	ct := "text/calendar; charset=utf-8"
	if method != "" {
		if !isCalendarMethod(method) {
			return nil, nil, fmt.Errorf("oxcmail: calendar method %q is not an iCalendar token", method)
		}
		ct += "; method=" + method
	}
	if err := writeAlternativePart(mw, ct, ical); err != nil {
		return nil, nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, nil, err
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "multipart/alternative; boundary=\""+mw.Boundary()+"\"")
	return h, parts.Bytes(), nil
}

// writeAlternativePart renders one alternative body part and writes it into the
// multipart writer, propagating any encode or write error.
func writeAlternativePart(mw *multipart.Writer, contentType string, raw []byte) error {
	hdr, enc, err := renderLeaf(contentType, raw)
	if err != nil {
		return err
	}
	pw, err := mw.CreatePart(hdr)
	if err != nil {
		return err
	}
	_, err = pw.Write(enc)
	return err
}

// renderLeaf renders a single content part: a Content-Type and the
// transfer-encoded body with its Content-Transfer-Encoding.
func renderLeaf(contentType string, raw []byte) (textproto.MIMEHeader, []byte, error) {
	cte, enc, err := encodeForTransfer(raw)
	if err != nil {
		return nil, nil, err
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", contentType)
	h.Set("Content-Transfer-Encoding", cte)
	return h, enc, nil
}

// renderAlternative renders a multipart/alternative part with a text/plain and a
// text/html alternative. The boundary is generated by the multipart writer.
func renderAlternative(plain string, html []byte, htmlCset string) (textproto.MIMEHeader, []byte, error) {
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	if err := writeAlternativePart(mw, "text/plain; charset=utf-8", []byte(plain)); err != nil {
		return nil, nil, err
	}
	if err := writeAlternativePart(mw, "text/html; charset="+htmlCset, html); err != nil {
		return nil, nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, nil, err
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "multipart/alternative; boundary=\""+mw.Boundary()+"\"")
	return h, parts.Bytes(), nil
}

// renderAttachment renders one attachment as a by-value MIME part: its content
// type and filename, disposition (inline for an HTML-referenced image), an
// optional content id, and base64-encoded data.
func renderAttachment(att Attachment) (textproto.MIMEHeader, []byte, error) {
	data := bytesVal(att.Props, mapi.PrAttachDataBin)
	// These are client-written on every protocol and go straight into part header
	// lines, which the multipart writer emits verbatim without validating them. A
	// line break would start a header of the sender's choosing, or end the part
	// header block and push the rest into the part body.
	mimeType := headerLineBreaks.Replace(propString(att.Props, mapi.PrAttachMimeTag))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	filename := headerParam(propString(att.Props, mapi.PrAttachLongFilename))

	h := textproto.MIMEHeader{}
	h.Set("Content-Type", mimeType+nameParam(filename))
	// [MS-OXCMAIL] 2.1.3.4.1: the display name travels as the Content-Description,
	// RFC 2047 encoded when it is not ASCII.
	if desc := headerLineBreaks.Replace(propString(att.Props, mapi.PrDisplayName)); desc != "" {
		h.Set("Content-Description", encodeText(desc))
	}

	// RFC 2046 §5.2.1: an encapsulated message (message/*) must use a 7bit,
	// 8bit, or binary transfer encoding, never base64 or quoted-printable, so
	// its bytes are emitted verbatim. Every other attachment is base64-encoded.
	cte, body := "base64", encodeBase64(data)
	switch {
	case strings.HasPrefix(mimeType, "text/directory"):
		// [MS-OXCMAIL] 2.1.3.4.6: a vCard attachment is quoted-printable.
		qp, err := quotedPrintable(data)
		if err != nil {
			return nil, nil, err
		}
		cte, body = "quoted-printable", qp
	case strings.HasPrefix(mimeType, "message/"):
		if is7bitClean(data) {
			cte = "7bit"
		} else {
			cte = "8bit"
		}
		body = data
	}
	h.Set("Content-Transfer-Encoding", cte)

	disposition := "attachment"
	if int32Val(att.Props, mapi.PrAttachFlags)&mapi.AttMhtmlRef != 0 {
		disposition = "inline"
	}
	h.Set("Content-Disposition", disposition+filenameParam(filename))
	if cid := headerParam(propString(att.Props, mapi.PrAttachContentID)); cid != "" {
		h.Set("Content-ID", "<"+cid+">")
	}
	return h, body, nil
}

// writeHeaderFields writes a part's header fields in a fixed order; used for the
// top-level body when the message has no attachments.
func writeHeaderFields(b *mimeWriter, h textproto.MIMEHeader) {
	for _, k := range []string{"Content-Type", "Content-Description", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID"} {
		if v := h.Get(k); v != "" {
			writeField(b, k, v)
		}
	}
}

// encodeBase64 base64-encodes data, wrapped at 76 columns with CRLF.
func encodeBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	buf := make([]byte, 0, len(enc)+2*(len(enc)/76+1))
	for len(enc) > 76 {
		buf = append(buf, enc[:76]...)
		buf = append(buf, "\r\n"...)
		enc = enc[76:]
	}
	buf = append(buf, enc...)
	return append(buf, "\r\n"...)
}

// writeMailHead synthesizes the message header block (no trailing blank line;
// the body writer appends the content headers and the separator), following the
// header order of the MS-OXCMAIL export path.
func writeMailHead(b *mimeWriter, msg *Message, extra []headerField) {
	writeField(b, "MIME-Version", "1.0")
	writeOriginatorFields(b, msg)
	writeRecipientFields(b, msg)
	writeHandlingFields(b, msg)
	if v, ok := propUint64(msg.Props, mapi.PrClientSubmitTime); ok {
		writeField(b, "Date", mapi.NTTimeToUnix(v).UTC().Format(dateLayout))
	}
	writeField(b, "Subject", encodeText(subjectText(msg.Props)))
	writeThreadFields(b, msg)
	writePreservedHeaders(b, msg)
	for _, f := range extra {
		writeField(b, f.name, encodeText(f.value))
	}
}

// writeOriginatorFields emits From, which carries the sent-representing identity,
// and Sender, which is emitted only when it differs from the representing address.
func writeOriginatorFields(b *mimeWriter, msg *Message) {
	// The representing identity is who the message is from; a message that stores
	// only a sender is from that sender. Without this fallback such a message went
	// out with no From header at all, which the CalDAV scheduling path produced for
	// every iTIP mail it built.
	from := identityAddress(msg.Props, representingTags)
	if from == "" {
		from = identityAddress(msg.Props, senderTags)
	}
	if from != "" {
		writeField(b, "From", from)
	}
	senderSMTP := propString(msg.Props, mapi.PrSenderSmtpAddress)
	reprSMTP := propString(msg.Props, mapi.PrSentRepresentingSmtpAddress)
	if senderSMTP == "" || strings.EqualFold(senderSMTP, reprSMTP) {
		return
	}
	if s := identityAddress(msg.Props, senderTags); s != "" {
		writeField(b, "Sender", s)
	}
}

// writeRecipientFields emits the three address lists from the stored recipients.
func writeRecipientFields(b *mimeWriter, msg *Message) {
	for _, r := range []struct {
		field string
		kind  int32
	}{
		{"To", mapi.RecipTo},
		{"Cc", mapi.RecipCc},
		{"Bcc", mapi.RecipBcc},
	} {
		if list := recipientList(msg, r.kind); list != "" {
			writeField(b, r.field, list)
		}
	}
}

// writeHandlingFields emits how the message asks to be handled: its importance,
// its sensitivity, and any read receipt. A requested read receipt re-emits
// Disposition-Notification-To from the read-receipt identity, falling back to the
// sender then the representing identity, as the export path does.
func writeHandlingFields(b *mimeWriter, msg *Message) {
	if v, ok := propInt32(msg.Props, mapi.PrImportance); ok {
		writeField(b, "Importance", importanceText(v))
	}
	if v, ok := propInt32(msg.Props, mapi.PrSensitivity); ok {
		writeField(b, "Sensitivity", sensitivityText(v))
	}
	if !boolVal(msg.Props, mapi.PrReadReceiptRequested) {
		return
	}
	for _, t := range []addrTags{readReceiptTags, senderTags, representingTags} {
		if addr := identityAddress(msg.Props, t); addr != "" {
			writeField(b, "Disposition-Notification-To", addr)
			return
		}
	}
}

// writeThreadFields emits the conversation and threading identity.
func writeThreadFields(b *mimeWriter, msg *Message) {
	if topic := propString(msg.Props, mapi.PrConversationTopic); topic != "" {
		writeField(b, "Thread-Topic", encodeText(topic))
	}
	if idx, ok := msg.Props.Get(mapi.PrConversationIndex); ok {
		if raw, ok := idx.([]byte); ok && len(raw) >= 22 {
			writeField(b, "Thread-Index", base64.StdEncoding.EncodeToString(raw))
		}
	}
	for _, f := range []struct {
		field string
		tag   mapi.PropTag
	}{
		{"Message-ID", mapi.PrInternetMessageID},
		{"References", mapi.PrInternetReferences},
		{"In-Reply-To", mapi.PrInReplyToID},
	} {
		if v := propString(msg.Props, f.tag); v != "" {
			writeField(b, f.field, v)
		}
	}
}

// preservedHeaderPrefixes are the inbound header families Export re-emits verbatim
// from the stored arrival headers, because the structured export reconstructs the
// message from MAPI properties and does not otherwise reproduce them. X-Spam-*
// carries the anti-spam verdict, which a client filters on. Delivered-To names the
// envelope recipient, which for a message filed into a catch-all mailbox appears in no
// other header, so losing it would leave the reader unable to tell which address the
// message reached.
var preservedHeaderPrefixes = []string{"x-spam-", "delivered-to", "x-original-to", "x-hermex-external", "x-hermex-bec-"}

// isPreservedHeader reports whether a header name belongs to a preserved family.
func isPreservedHeader(name string) bool {
	low := strings.ToLower(name)
	for _, p := range preservedHeaderPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// writePreservedHeaders re-emits preserved inbound headers (e.g. X-Spam-*) from
// the stored arrival header block (PR_TRANSPORT_MESSAGE_HEADERS), which the
// structured export above does not reconstruct. Outbound messages carry no stored
// arrival headers, so nothing is emitted for them. Names are emitted in a stable
// order so the output is reproducible.
func writePreservedHeaders(b *mimeWriter, msg *Message) {
	raw := propString(msg.Props, mapi.PrTransportMessageHeaders)
	if raw == "" {
		return
	}
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(raw + "\r\n\r\n")))
	// The stored block is the sender's header as it arrived, so it can hold a
	// malformed line, which ends the read. The fields read before it are kept:
	// the server's own X-Spam-* fields are prepended at delivery (antispam.Tag),
	// so they always come first, and failing here would leave the message
	// unservable over a line the sender wrote.
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return
	}
	names := make([]string, 0, len(hdr))
	for name := range hdr {
		if isPreservedHeader(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range hdr[name] {
			writeField(b, name, v)
		}
	}
}

// EnsureMessageID assigns PR_INTERNET_MESSAGE_ID to an originating message that
// has none, so the transmitted message carries an RFC 5322 Message-ID. A
// submission path calls it before Export, the way the reference assigns the id on
// the message rather than synthesizing it during serialization, Export itself
// only emits a present id. A message that already has one is left unchanged.
func EnsureMessageID(props *mapi.PropertyValues) {
	if propString(*props, mapi.PrInternetMessageID) != "" {
		return
	}
	if id := newMessageID(*props); id != "" {
		props.Set(mapi.PrInternetMessageID, id)
	}
}

// newMessageID mints an RFC 5322 Message-ID for an originating message that lacks
// one: a 128-bit random token at the sender's domain (sender, then representing
// identity, falling back to "localhost"). An empty result (the random source
// failed) tells the caller to leave the id unset rather than use a predictable one.
func newMessageID(props mapi.PropertyValues) string {
	host := "localhost"
	for _, t := range []addrTags{senderTags, representingTags} {
		if addr := identityAddress(props, t); addr != "" {
			// identityAddress may return a header-formatted value (e.g.
			// "<alice@example.com>"); strip the brackets before taking the domain.
			addr = strings.Trim(addr, "<> ")
			if i := strings.LastIndexByte(addr, '@'); i >= 0 && i < len(addr)-1 {
				host = addr[i+1:]
			}
			break
		}
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	return "<" + hex.EncodeToString(buf[:]) + "@" + host + ">"
}

// encodeForTransfer picks a content-transfer-encoding for raw and returns the
// encoding name and the encoded bytes: 7bit when the content is 7-bit-clean,
// quoted-printable otherwise.
func encodeForTransfer(raw []byte) (string, []byte, error) {
	if is7bitClean(raw) {
		return "7bit", raw, nil
	}
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		return "", nil, err
	}
	if err := w.Close(); err != nil {
		return "", nil, err
	}
	return "quoted-printable", buf.Bytes(), nil
}

// htmlCharset returns the charset name for the HTML body from PR_INTERNET_CPID,
// defaulting to UTF-8.
func htmlCharset(props mapi.PropertyValues) string {
	if v, ok := propInt32(props, mapi.PrInternetCodepage); ok {
		return cpidToCset(v)
	}
	return "utf-8"
}

// bytesProp returns a []byte-typed property and whether it was present.
func bytesProp(props mapi.PropertyValues, tag mapi.PropTag) ([]byte, bool) {
	if v, ok := props.Get(tag); ok {
		if b, ok := v.([]byte); ok {
			return b, true
		}
	}
	return nil, false
}

// identityAddress formats one identity (sender or sent-representing) as an
// address-list element ("Name <addr>"), or "" when no address is present.
func identityAddress(props mapi.PropertyValues, t addrTags) string {
	addr := propString(props, t.smtp)
	if addr == "" {
		addr = propString(props, t.email)
	}
	if addr == "" {
		return ""
	}
	a := mail.Address{Name: propString(props, t.name), Address: addr}
	return a.String()
}

// recipientList formats all recipients of one type as a comma-separated address
// list, or "" when there are none.
func recipientList(msg *Message, rcptType int32) string {
	var addrs []string
	for _, r := range msg.Recipients {
		if v, ok := propInt32(r, mapi.PrRecipientType); !ok || v != rcptType || isReportedRecipient(r) {
			continue
		}
		addr := propString(r, mapi.PrSmtpAddress)
		if addr == "" {
			addr = propString(r, mapi.PrEmailAddress)
		}
		if addr == "" {
			continue
		}
		// mail.Address.String() escapes the local part but concatenates the domain
		// verbatim, so an "address" carrying CR/LF would end the header and start
		// attacker-chosen ones. Such a value is not an addr-spec at all: drop it.
		if strings.ContainsAny(addr, "\r\n") {
			continue
		}
		a := mail.Address{Name: propString(r, mapi.PrDisplayName), Address: addr}
		addrs = append(addrs, a.String())
	}
	return strings.Join(addrs, ", ")
}

// subjectText reconstructs the Subject from the prefix and normalized subject
// (both are set on import), falling back to PR_SUBJECT.
func subjectText(props mapi.PropertyValues) string {
	prefix, hasPrefix := props.Get(mapi.PrSubjectPrefix)
	normalized, hasNorm := props.Get(mapi.PrNormalizedSubject)
	if hasPrefix && hasNorm {
		p, okPrefix := prefix.(string)
		n, okNorm := normalized.(string)
		if okPrefix && okNorm {
			return p + n
		}
	}
	return propString(props, mapi.PrSubject)
}

// importanceText maps PR_IMPORTANCE to its header value (always emitted).
func importanceText(v int32) string {
	switch v {
	case mapi.ImportanceLow:
		return "Low"
	case mapi.ImportanceHigh:
		return "High"
	}
	return "Normal"
}

// sensitivityText maps PR_SENSITIVITY to its header value (always emitted).
func sensitivityText(v int32) string {
	switch v {
	case mapi.SensitivityPersonal:
		return "Personal"
	case mapi.SensitivityPrivate:
		return "Private"
	case mapi.SensitivityConfidential:
		return "Company-Confidential"
	}
	return "Normal"
}

// encodeText returns the RFC 2047 encoded-word form of s when it contains
// non-ASCII or control characters, and s unchanged otherwise.
func encodeText(s string) string {
	return stdmime.QEncoding.Encode("utf-8", s)
}

// is7bitClean reports whether b is safe to emit as 7bit: only printable ASCII
// plus tab, CR, and LF.
func is7bitClean(b []byte) bool {
	for _, c := range b {
		if c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// mimeWriter accumulates the bytes of an exported message. It appends to a
// slice, which cannot fail, so the export path has no write error to carry.
type mimeWriter struct {
	buf []byte
}

// str appends s.
func (w *mimeWriter) str(s string) { w.buf = append(w.buf, s...) }

// raw appends p.
func (w *mimeWriter) raw(p []byte) { w.buf = append(w.buf, p...) }

// Bytes returns what was written.
func (w *mimeWriter) Bytes() []byte { return w.buf }

// writeField writes one "Name: value" header line, CRLF-terminated.
func writeField(b *mimeWriter, name, value string) {
	// A stored property is client-written on every protocol, so a value carrying a
	// line break would splice headers of the client's choosing into the message (or
	// end the header block early and push the rest into the body). Folding it back
	// onto one line keeps the field's content and removes the ability to inject.
	b.str(name + ": " + headerLineBreaks.Replace(value) + "\r\n")
}

// headerLineBreaks flattens the two characters that can end a header line.
var headerLineBreaks = strings.NewReplacer("\r", " ", "\n", " ")

// headerParamUnsafe prepares a client-written value for a quoted or bracketed MIME
// header parameter. Line breaks are flattened for the same reason writeField
// flattens them, and the quote, backslash and angle brackets are dropped so the
// value cannot escape the delimiters it sits inside and add parameters of its own.
var headerParamUnsafe = strings.NewReplacer("\r", " ", "\n", " ", `"`, "", `\`, "", "<", "", ">", "")

// headerParam is headerParamUnsafe applied to one value.
func headerParam(s string) string { return headerParamUnsafe.Replace(s) }

// nameParam renders a filename as the Content-Type name parameter, "" for no
// name. A header carries 7-bit text only, so a name outside ASCII is written as
// an RFC 2047 encoded word, the form mail clients read in this parameter; raw
// UTF-8 there is shown as mojibake or dropped by a strict reader.
func nameParam(filename string) string {
	if filename == "" {
		return ""
	}
	if isASCII(filename) {
		return `; name="` + filename + `"`
	}
	return `; name="` + stdmime.BEncoding.Encode("utf-8", filename) + `"`
}

// filenameParam renders a filename as the Content-Disposition filename
// parameter, "" for no name, as RFC 2231 requires for a name outside ASCII.
func filenameParam(filename string) string {
	if filename == "" {
		return ""
	}
	if isASCII(filename) {
		return `; filename="` + filename + `"`
	}
	formatted := stdmime.FormatMediaType("x", map[string]string{"filename": filename})
	return strings.TrimPrefix(formatted, "x")
}

// isASCII reports whether s holds only 7-bit characters.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// propString returns a string-typed property, or "" when absent or not a string.
func propString(props mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := props.Get(tag); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// propInt32 returns an int32-typed property and whether it was present.
func propInt32(props mapi.PropertyValues, tag mapi.PropTag) (int32, bool) {
	if v, ok := props.Get(tag); ok {
		if n, ok := v.(int32); ok {
			return n, true
		}
	}
	return 0, false
}

// propUint64 returns a uint64-typed property and whether it was present.
func propUint64(props mapi.PropertyValues, tag mapi.PropTag) (uint64, bool) {
	if v, ok := props.Get(tag); ok {
		if n, ok := v.(uint64); ok {
			return n, true
		}
	}
	return 0, false
}

// propBool returns a bool-typed property and whether it was present.
func propBool(props mapi.PropertyValues, tag mapi.PropTag) (bool, bool) {
	if v, ok := props.Get(tag); ok {
		if b, ok := v.(bool); ok {
			return b, true
		}
	}
	return false, false
}

// int32Val returns an int32-typed property, 0 when it is absent or of another type.
func int32Val(props mapi.PropertyValues, tag mapi.PropTag) int32 {
	if n, ok := propInt32(props, tag); ok {
		return n
	}
	return 0
}

// boolVal returns a bool-typed property, false when it is absent or of another type.
func boolVal(props mapi.PropertyValues, tag mapi.PropTag) bool {
	if b, ok := propBool(props, tag); ok {
		return b
	}
	return false
}

// bytesVal returns a binary property, nil when it is absent or of another type.
func bytesVal(props mapi.PropertyValues, tag mapi.PropTag) []byte {
	if b, ok := bytesProp(props, tag); ok {
		return b
	}
	return nil
}
