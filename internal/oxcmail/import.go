package oxcmail

import (
	"encoding/base64"
	stdmime "mime"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
	"hermex/internal/mime"
)

// Import parses a raw RFC 5322 / MIME message into a MAPI Message: the
// header-derived envelope properties, the recipient table, and the body. It
// implements the MS-OXCMAIL internet-to-MAPI import path for the core property
// set, an S/MIME message in the shape [MS-OXOSMIME] gives it, and a calendar
// part through opt.CalendarImporter, and a delivery or disposition report; TNEF
// is not yet handled.
//
// opt.Resolver allocates the named property an opaque S/MIME message keeps its
// Content-Type in, and the PS_INTERNET_HEADERS properties unmapped header fields
// are promoted to.
func Import(raw []byte, opt Options) (*Message, error) {
	root := mime.ParseStructure(raw)
	msg := &Message{}

	// Default message class; the core header set never reclassifies plain mail.
	msg.Props.Set(mapi.PrMessageClass, "IPM.Note")

	hdr := root.Header()
	enumMailHead(hdr, msg)

	// Sender and sent-representing fill one from the other when a message names
	// only one identity.
	fillSenderRepresenting(msg)

	// The original header block, captured verbatim.
	msg.Props.Set(mapi.PrTransportMessageHeaders, string(root.RawHeader()))

	// Submit time: the parsed Date, else the time the message arrived, else the
	// current time. Creation time mirrors it.
	var stamp uint64
	if v, ok := msg.Props.Get(mapi.PrClientSubmitTime); ok {
		stamp = v.(uint64)
	} else {
		stamp = mapi.UnixToNTTime(arrivalOrNow(opt.ArrivalTime))
		msg.Props.Set(mapi.PrClientSubmitTime, stamp)
	}
	msg.Props.Set(mapi.PrCreationTime, stamp)

	if err := promoteInternetHeaders(hdr, msg, opt); err != nil {
		return nil, err
	}
	if err := promoteIRMHeaders(hdr, msg, opt); err != nil {
		return nil, err
	}
	if err := promoteSensitivityHeaders(hdr, msg, opt); err != nil {
		return nil, err
	}
	if err := parseContent(root, msg, stamp, opt); err != nil {
		return nil, err
	}
	// Importance and sensitivity default only after a TNEF part had its say, since a
	// header-less value is one it may carry.
	if !msg.Props.Has(mapi.PrImportance) {
		msg.Props.Set(mapi.PrImportance, int32(mapi.ImportanceNormal))
	}
	if !msg.Props.Has(mapi.PrSensitivity) {
		msg.Props.Set(mapi.PrSensitivity, int32(mapi.SensitivityNone))
	}
	importReport(root, msg, stamp)
	if err := importSMIME(root, msg, stamp, opt); err != nil {
		return nil, err
	}
	fillPlainBody(msg)
	return msg, nil
}

// arrivalOrNow is the arrival time a caller named, or the current time.
func arrivalOrNow(arrival time.Time) time.Time {
	if arrival.IsZero() {
		return time.Now()
	}
	return arrival
}

// senderTags and representingTags name the two parallel identity property sets
// the From and Sender headers populate.
type addrTags struct {
	name, addrType, email, smtp, searchKey, entryID mapi.PropTag
}

var (
	senderTags = addrTags{
		name:      mapi.PrSenderName,
		addrType:  mapi.PrSenderAddrType,
		email:     mapi.PrSenderEmailAddress,
		smtp:      mapi.PrSenderSmtpAddress,
		searchKey: mapi.PrSenderSearchKey,
		entryID:   mapi.PrSenderEntryID,
	}
	representingTags = addrTags{
		name:      mapi.PrSentRepresentingName,
		addrType:  mapi.PrSentRepresentingAddrType,
		email:     mapi.PrSentRepresentingEmailAddress,
		smtp:      mapi.PrSentRepresentingSmtpAddress,
		searchKey: mapi.PrSentRepresentingSearchKey,
		entryID:   mapi.PrSentRepresentingEntryID,
	}
	readReceiptTags = addrTags{
		name:      mapi.PrReadReceiptName,
		addrType:  mapi.PrReadReceiptAddrType,
		email:     mapi.PrReadReceiptEmailAddress,
		smtp:      mapi.PrReadReceiptSmtpAddress,
		searchKey: mapi.PrReadReceiptSearchKey,
		entryID:   mapi.PrReadReceiptEntryID,
	}
)

// enumMailHead dispatches the core header fields onto message properties per the
// MS-OXCMAIL header-to-property mapping. The From header populates the
// sent-representing identity (not the sender), and Sender populates the sender.
func enumMailHead(hdr textproto.MIMEHeader, msg *Message) {
	importOriginators(hdr, msg)
	importRecipients(hdr, msg)
	importThreadFields(hdr, msg)
	importHandlingFields(hdr, msg)
	importImportance(hdr, msg)
	if v := hdr.Get("Subject"); v != "" {
		parseSubject(v, &msg.Props)
	}
	importConversation(hdr, msg)
}

// importConversation fills the conversation a message belongs to. Without a
// Thread-Topic header the topic is the normalized subject, as Exchange derives it,
// so a client grouping by topic puts a reply beside its original. The id is the
// one every protocol's conversation view derives, so a reply and a second delivery
// of the same message join one conversation rather than each starting a new one.
func importConversation(hdr textproto.MIMEHeader, msg *Message) {
	if !msg.Props.Has(mapi.PrConversationTopic) {
		if n, ok := msg.Props.Get(mapi.PrNormalizedSubject); ok && n != "" {
			msg.Props.Set(mapi.PrConversationTopic, n)
		}
	}
	idx := threadIndex(hdr.Get("Thread-Index"))
	if idx == nil {
		id := conversation.IDFromParts(hdr.Get("References"), hdr.Get("In-Reply-To"), hdr.Get("Message-Id"), hdr.Get("Subject"))
		idx = conversation.Index(id, conversationTime(msg.Props))
	}
	msg.Props.Set(mapi.PrConversationIndex, idx)
	// [MS-OXOMSG] 2.2.1.2: the conversation id is the GUID the index header carries,
	// so a reply whose sender continued the original's index joins its conversation.
	msg.Props.Set(mapi.PrConversationId, slices.Clone(idx[6:22]))
}

// threadIndex decodes a Thread-Index header into a conversation index: a 22-byte
// header and any number of 5-byte child blocks. A value of any other shape is not
// an index and is ignored.
func threadIndex(v string) []byte {
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
	if err != nil || len(b) < 22 || (len(b)-22)%5 != 0 {
		return nil
	}
	return b
}

// conversationTime is the time a new conversation index is stamped with: the
// message's submit time, or now for a message without a Date.
func conversationTime(props mapi.PropertyValues) time.Time {
	if v, ok := props.Get(mapi.PrClientSubmitTime); ok {
		if nt, ok := v.(uint64); ok {
			return mapi.NTTimeToUnix(nt)
		}
	}
	return time.Now()
}

// importOriginators fills the two originator identities.
func importOriginators(hdr textproto.MIMEHeader, msg *Message) {
	if v := hdr.Get("From"); v != "" {
		parseAddress(v, representingTags, &msg.Props)
	}
	if v := hdr.Get("Sender"); v != "" {
		parseAddress(v, senderTags, &msg.Props)
	}
}

// importRecipients fills the recipient bags and the message-level address lists.
// PR_DISPLAY_TO/CC carry those lists as strings (the raw header, names and
// addresses), so a rule's "to"/"cc" condition can match them: restrictions
// evaluate the message property bag, not the recipient sub-objects.
func importRecipients(hdr textproto.MIMEHeader, msg *Message) {
	if to := strings.Join(hdr.Values("To"), ", "); to != "" {
		msg.Props.Set(mapi.PrDisplayTo, to)
	}
	for _, v := range hdr.Values("To") {
		parseAddresses(v, mapi.RecipTo, msg)
	}
	if cc := strings.Join(hdr.Values("Cc"), ", "); cc != "" {
		msg.Props.Set(mapi.PrDisplayCc, cc)
	}
	for _, v := range hdr.Values("Cc") {
		parseAddresses(v, mapi.RecipCc, msg)
	}
	for _, v := range hdr.Values("Bcc") {
		parseAddresses(v, mapi.RecipBcc, msg)
	}
}

// importThreadFields fills the message identity and threading properties.
func importThreadFields(hdr textproto.MIMEHeader, msg *Message) {
	for _, f := range []struct {
		field string
		tag   mapi.PropTag
	}{
		{"Message-ID", mapi.PrInternetMessageID},
		{"References", mapi.PrInternetReferences},
		{"In-Reply-To", mapi.PrInReplyToID},
	} {
		if v := hdr.Get(f.field); v != "" {
			msg.Props.Set(f.tag, v)
		}
	}
	if v := hdr.Get("Date"); v != "" {
		if t, err := mail.ParseDate(v); err == nil {
			msg.Props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(t))
		}
	}
	// A topic that decodes to nothing is no topic: importConversation then takes
	// the subject, so the message does not land in an unnamed conversation.
	if v := strings.TrimSpace(decodeHeaderWord(hdr.Get("Thread-Topic"))); v != "" {
		msg.Props.Set(mapi.PrConversationTopic, v)
	}
}

// importHandlingFields fills how the message asks to be handled. A read-receipt
// request (Disposition-Notification-To) sets the request flags and parses the
// notification address into the read-receipt identity, which export re-emits.
func importHandlingFields(hdr textproto.MIMEHeader, msg *Message) {
	if v := hdr.Get("Sensitivity"); v != "" {
		msg.Props.Set(mapi.PrSensitivity, parseSensitivity(v))
	}
	if strings.Contains(strings.ToLower(hdr.Get("Auto-Submitted")), "auto-forwarded") {
		msg.Props.Set(mapi.PrAutoForwarded, true)
	}
	if v := hdr.Get("Disposition-Notification-To"); v != "" {
		msg.Props.Set(mapi.PrReadReceiptRequested, true)
		msg.Props.Set(mapi.PrNonReceiptNotificationRequested, true)
		parseAddress(v, readReceiptTags, &msg.Props)
	}
}

// importanceHeaders are the priority headers a message may carry, weakest source
// first: a later one overwrites an earlier one, so the MAPI-native Importance
// header wins a conflict.
var importanceHeaders = []struct {
	field string
	parse func(string) int32
}{
	{"X-Priority", parseXPriority},
	{"Priority", parsePriority},
	{"X-MSMail-Priority", parseImportance},
	{"Importance", parseImportance},
}

// importImportance fills PR_IMPORTANCE from whichever priority headers are present.
func importImportance(hdr textproto.MIMEHeader, msg *Message) {
	for _, h := range importanceHeaders {
		if v := hdr.Get(h.field); v != "" {
			msg.Props.Set(mapi.PrImportance, h.parse(v))
		}
	}
}

// parseAddress fills a single identity (sender or sent-representing) from one
// address header (From or Sender) per MS-OXCMAIL. The one-off ENTRYID and
// associated record key are not yet emitted: they require a one-off ENTRYID
// encoder, and the mail path reads only name and address, not the entryid.
func parseAddress(field string, t addrTags, props *mapi.PropertyValues) {
	addr, err := mail.ParseAddress(field)
	if err != nil {
		return
	}
	if addr.Name != "" {
		props.Set(t.name, addr.Name)
	} else if addr.Address != "" {
		props.Set(t.name, addr.Address)
	}
	if addr.Address == "" {
		return
	}
	props.Set(t.addrType, "SMTP")
	props.Set(t.email, addr.Address)
	props.Set(t.smtp, addr.Address)
	props.Set(t.searchKey, addressSearchKey(addr.Address))
}

// parseAddresses appends one recipient bag per address in a To/Cc/Bcc header,
// per MS-OXCMAIL for SMTP recipients. The one-off ENTRYID, recipient entryid,
// and record key are deferred (see parseAddress).
func parseAddresses(field string, rcptType int32, msg *Message) {
	list, err := mail.ParseAddressList(field)
	if err != nil {
		return
	}
	for _, addr := range list {
		if addr.Address == "" {
			continue
		}
		name := addr.Name
		if name == "" {
			name = addr.Address
		}
		r := mapi.PropertyValues{}
		r.Set(mapi.PrDisplayName, name)
		r.Set(mapi.PrTransmitableDisplayName, name)
		r.Set(mapi.PrAddrType, "SMTP")
		r.Set(mapi.PrEmailAddress, addr.Address)
		r.Set(mapi.PrSmtpAddress, addr.Address)
		r.Set(mapi.PrSearchKey, addressSearchKey(addr.Address))
		r.Set(mapi.PrObjectType, int32(mapi.ObjectTypeMailUser))
		r.Set(mapi.PrDisplayType, int32(mapi.DisplayTypeMailUser))
		r.Set(mapi.PrResponsibility, true)
		r.Set(mapi.PrRecipientFlags, int32(mapi.RecipientSendable))
		r.Set(mapi.PrRecipientType, rcptType)
		msg.Recipients = append(msg.Recipients, r)
	}
}

// addressSearchKey builds PR_SEARCH_KEY for an SMTP address: "SMTP:" followed by
// the uppercased address and a trailing NUL (the NUL is part of the value, as in
// the reference encoding).
func addressSearchKey(addr string) []byte {
	s := "SMTP:" + strings.ToUpper(addr)
	return append([]byte(s), 0)
}

// fillSenderRepresenting copies one identity set to the other when a message
// names only one, mirroring the import driver's fallback fill.
func fillSenderRepresenting(msg *Message) {
	hasSender := msg.Props.Has(mapi.PrSenderName) || msg.Props.Has(mapi.PrSenderSmtpAddress)
	hasRepr := msg.Props.Has(mapi.PrSentRepresentingName) || msg.Props.Has(mapi.PrSentRepresentingSmtpAddress)
	switch {
	case !hasSender:
		copyProp(msg, mapi.PrSenderName, mapi.PrSentRepresentingName)
		copyProp(msg, mapi.PrSenderSmtpAddress, mapi.PrSentRepresentingSmtpAddress)
		copyProp(msg, mapi.PrSenderAddrType, mapi.PrSentRepresentingAddrType)
		copyProp(msg, mapi.PrSenderEmailAddress, mapi.PrSentRepresentingEmailAddress)
		copyProp(msg, mapi.PrSenderSearchKey, mapi.PrSentRepresentingSearchKey)
		copyProp(msg, mapi.PrSenderEntryID, mapi.PrSentRepresentingEntryID)
	case !hasRepr:
		copyProp(msg, mapi.PrSentRepresentingName, mapi.PrSenderName)
		copyProp(msg, mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress)
		copyProp(msg, mapi.PrSentRepresentingAddrType, mapi.PrSenderAddrType)
		copyProp(msg, mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress)
		copyProp(msg, mapi.PrSentRepresentingSearchKey, mapi.PrSenderSearchKey)
		copyProp(msg, mapi.PrSentRepresentingEntryID, mapi.PrSenderEntryID)
	}
}

// copyProp sets dst from src when dst is absent and src is present (the import
// fallback fill of one identity set from the other).
func copyProp(msg *Message, dst, src mapi.PropTag) {
	if msg.Props.Has(dst) {
		return
	}
	if v, ok := msg.Props.Get(src); ok {
		msg.Props.Set(dst, v)
	}
}

// SetSubject writes a subject onto a stored message the way an imported one
// carries it: PR_SUBJECT plus the prefix/normalized pair Export reads back.
// Setting PR_SUBJECT alone does NOT change the exported Subject, because Export
// prefers the pair when it is present, so every writer goes through here.
func SetSubject(props *mapi.PropertyValues, subject string) {
	subject = strings.TrimSpace(subject)
	props.Set(mapi.PrSubject, subject)
	if prefix, normalized, ok := splitSubjectPrefix(subject); ok {
		props.Set(mapi.PrSubjectPrefix, prefix)
		props.Set(mapi.PrNormalizedSubject, normalized)
		return
	}
	props.Set(mapi.PrSubjectPrefix, "")
	props.Set(mapi.PrNormalizedSubject, subject)
}

// parseSubject sets PR_SUBJECT and splits a leading prefix ("RE: ", "FW: ")
// into PR_SUBJECT_PREFIX and PR_NORMALIZED_SUBJECT, per MS-OXCMAIL subject
// parsing plus the no-prefix defaults: both the prefix and the normalized
// subject are always set.
func parseSubject(field string, props *mapi.PropertyValues) {
	SetSubject(props, decodeHeaderWord(field))
}

// splitSubjectPrefix detects a "<label>: " prefix where label is 1-3 characters,
// contains no ':' or ' ', and does not start with a digit (the MS-OXCMAIL
// subject prefix rules). The returned prefix includes the ": " separator.
func splitSubjectPrefix(subject string) (prefix, normalized string, ok bool) {
	idx := strings.Index(subject, ": ")
	if idx <= 0 {
		return "", "", false
	}
	label := subject[:idx]
	if n := len([]rune(label)); n < 1 || n > 3 {
		return "", "", false
	}
	for i, r := range label {
		if r == ':' || r == ' ' {
			return "", "", false
		}
		if i == 0 && r >= '0' && r <= '9' {
			return "", "", false
		}
	}
	return subject[:idx+2], subject[idx+2:], true
}

// parseSensitivity maps a Sensitivity header to PR_SENSITIVITY per MS-OXCMAIL.
func parseSensitivity(s string) int32 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "personal":
		return mapi.SensitivityPersonal
	case "private":
		return mapi.SensitivityPrivate
	case "company-confidential":
		return mapi.SensitivityConfidential
	}
	return mapi.SensitivityNone
}

// parseImportance maps an Importance / X-MSMail-Priority header to PR_IMPORTANCE
// per MS-OXCMAIL.
func parseImportance(s string) int32 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return mapi.ImportanceLow
	case "high":
		return mapi.ImportanceHigh
	}
	return mapi.ImportanceNormal
}

// parsePriority maps a Priority header to PR_IMPORTANCE per MS-OXCMAIL.
func parsePriority(s string) int32 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "non-urgent":
		return mapi.ImportanceLow
	case "urgent":
		return mapi.ImportanceHigh
	}
	return mapi.ImportanceNormal
}

// parseXPriority maps an X-Priority header to PR_IMPORTANCE per MS-OXCMAIL:
// 4-5 are low, 1-2 high, everything else normal.
func parseXPriority(s string) int32 {
	s = strings.TrimSpace(s)
	if s == "" {
		return mapi.ImportanceNormal
	}
	switch s[0] {
	case '4', '5':
		return mapi.ImportanceLow
	case '1', '2':
		return mapi.ImportanceHigh
	}
	return mapi.ImportanceNormal
}

// maxBodyDepth bounds how deep the body-part search recurses into nested
// multiparts.
const maxBodyDepth = 10

// bodyParts holds the parts selected for the body representations. Multiple HTML
// parts (joined related bodies) and the calendar/enriched tail are recorded but
// only the single-HTML and plain cases are consumed by the core path.
type bodyParts struct {
	plain    *mime.Part
	htmls    []*mime.Part
	enriched *mime.Part
	calendar *mime.Part
}

// parseContent selects the message's body parts and attachments. It fills the
// body properties, PR_BODY from the plain part (charset-decoded to UTF-8) and
// PR_HTML + PR_INTERNET_CPID from a single HTML part (raw bytes in its original
// charset), then turns every non-body leaf part into an attachment.
// Multiple-HTML joining, enriched, and calendar bodies are deferred.
func parseContent(root *mime.Part, msg *Message, stamp uint64, opt Options) error {
	calImport := opt.CalendarImporter
	var bp bodyParts
	selectParts(root, &bp, 0)
	if bp.plain != nil {
		if text, err := bp.plain.DecodedText(); err == nil {
			msg.Props.Set(mapi.PrBody, text)
		}
	}
	switch {
	case len(bp.htmls) == 1:
		setHTMLBody(msg, bp.htmls[0])
	case len(bp.htmls) > 1:
		setJoinedHTMLBody(msg, bp.htmls)
	}
	if bp.calendar != nil && calImport != nil {
		mergeCalendar(msg, bp.calendar, calImport)
	}

	bodySet := bp.consumed()
	decoded := claimTNEF(root, bodySet)
	walkAttachments(root, bodySet, msg, stamp, opt.ContactFromCard)
	if decoded == nil {
		return nil
	}
	return applyTNEF(msg, decoded, opt, stamp)
}

// consumed returns the parts the body took, which are no attachments.
func (bp bodyParts) consumed() map[*mime.Part]bool {
	set := map[*mime.Part]bool{}
	for _, p := range append([]*mime.Part{bp.plain, bp.enriched}, bp.htmls...) {
		if p != nil {
			set[p] = true
		}
	}
	return set
}

// mergeCalendar parses a text/calendar part through the injected importer and, when
// it yields a scheduling object (one carrying a message class, a meeting request,
// response, or cancellation), overlays that object's message class and named
// appointment properties onto the message. Only the scheduling properties the header
// parse cannot carry are added; the email's own body, subject, and envelope are left
// intact, and the part stays in place to be enumerated as an attachment (as an
// unparsed calendar part already is). A non-scheduling calendar object (no message
// class) is left untouched.
func mergeCalendar(msg *Message, part *mime.Part, calImport CalendarImporter) {
	ical, err := part.DecodedText()
	if err != nil {
		return
	}
	calProps, err := calImport([]byte(ical))
	if err != nil || !calProps.Has(mapi.PrMessageClass) {
		return
	}
	for _, pv := range calProps {
		if calendarPropCarried(pv.Tag) {
			msg.Props.Set(pv.Tag, pv.Value)
		}
	}
}

// calendarPropCarried reports whether a property the calendar importer produced is
// overlaid onto the delivered message: the message class, every named appointment
// property, and the verbatim iCalendar of a recurring object.
//
// The verbatim body is not optional. A recurring event is preserved as bytes rather
// than synthesized, so a delivered series that dropped it would be stored as its
// first instance alone, and every reader that serves the stored body would show one
// event where the series is.
func calendarPropCarried(tag mapi.PropTag) bool {
	return tag == mapi.PrMessageClass || tag == mapi.PrIcalOriginal || tag.ID() >= 0x8000
}

// walkAttachments turns every non-body leaf part into an attachment, mirroring
// the MS-OXCMAIL attachment enumeration: multipart containers are descended into
// (not themselves attachments), and the parts chosen for the body are skipped.
func walkAttachments(part *mime.Part, bodySet map[*mime.Part]bool, msg *Message, stamp uint64, fromCard ContactFromCard) {
	if len(part.Children) > 0 {
		for _, child := range part.Children {
			walkAttachments(child, bodySet, msg, stamp, fromCard)
		}
		return
	}
	if bodySet[part] {
		return
	}
	att := buildAttachment(part, stamp)
	if isVCardPart(part) {
		promoteContact(&att, part, fromCard)
	}
	msg.Attachments = append(msg.Attachments, att)
}

// setAttachmentNames sets an attachment's file name, extension and display name.
// [MS-OXCMAIL] 2.2.3.4.1: a part that names no file is named by its
// Content-Description, and the description is always the display name.
func setAttachmentNames(props *mapi.PropertyValues, part *mime.Part, cttype string) {
	desc := decodeHeaderWord(part.Description)
	filename := part.Filename()
	if filename == "" {
		filename = desc
	}
	if filename == "" {
		filename = "attachment" + attachmentExtension(cttype)
	}
	props.Set(mapi.PrAttachLongFilename, filename)
	if ext := filenameExtension(filename); ext != "" {
		props.Set(mapi.PrAttachExtension, ext)
	}
	if desc != "" {
		props.Set(mapi.PrDisplayName, desc)
	}
}

// buildAttachment constructs one attachment property bag from a leaf MIME part,
// mirroring the MS-OXCMAIL attachment property set for a by-value attachment:
// MIME type, filename, optional display name / content id, timestamps, the
// inline flag for referenced images, the method, and the decoded data.
func buildAttachment(part *mime.Part, stamp uint64) Attachment {
	var a Attachment
	cttype := strings.ToLower(part.Type + "/" + part.Subtype)
	// A TNEF part reaches here only when it did not decode, and is then kept as
	// opaque data ([MS-OXCMAIL] 2.2.3.8).
	if isTNEFPart(part) {
		cttype = "application/octet-stream"
	}
	a.Props.Set(mapi.PrAttachMimeTag, cttype)

	setAttachmentNames(&a.Props, part, cttype)

	inline := part.Disposition == "inline"
	if cid := strings.Trim(part.ID, "<>"); cid != "" {
		a.Props.Set(mapi.PrAttachContentID, cid)
	}
	// An inline image referenced by the HTML body is flagged.
	if inline && part.Type == "image" {
		a.Props.Set(mapi.PrAttachFlags, int32(mapi.AttMhtmlRef))
	}

	a.Props.Set(mapi.PrCreationTime, stamp)
	a.Props.Set(mapi.PrLastModificationTime, stamp)
	// A message/rfc822 part is an embedded message: report it as method-5
	// (afEmbeddedMessage) so a MAPI/ROP client opens it with RopOpenEmbeddedMessage
	// rather than streaming the raw bytes. The encapsulated message stays as the raw
	// RFC822 bytes in PR_ATTACH_DATA_BIN (re-parsed by oxcmail.Import when the client
	// opens it); export still emits it verbatim by its message/rfc822 MIME tag.
	method := mapi.AttachByValue
	if cttype == "message/rfc822" {
		method = mapi.AttachEmbeddedMsg
	}
	a.Props.Set(mapi.PrAttachMethod, int32(method))
	if data, err := part.DecodedContent(); err == nil {
		a.Props.Set(mapi.PrAttachDataBin, data)
	}
	return a
}

// filenameExtension returns the dotted extension of a filename (".pdf"), or ""
// when there is none within the last 16 characters.
func filenameExtension(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 && len(name)-i < 16 {
		return name[i:]
	}
	return ""
}

// attachmentExtension proposes a dotted extension for a generated filename from
// the MIME type, defaulting to ".dat".
func attachmentExtension(cttype string) string {
	if exts, err := stdmime.ExtensionsByType(cttype); err == nil && len(exts) > 0 {
		return exts[0]
	}
	return ".dat"
}

// selectParts walks the MIME tree and selects the parts used for the body,
// porting the MS-OXCMAIL body-part selection. level 0 is the root; a part with a
// Content-Disposition of attachment is never a body part. A multipart/alternative
// takes the best of each body type among its children; other multiparts take the
// first plain part and (when the first child is HTML) join the HTML parts.
func selectParts(part *mime.Part, info *bodyParts, level int) {
	if strings.HasPrefix(part.Disposition, "attachment") {
		return
	}
	if len(part.Children) == 0 {
		selectLeafPart(part, info)
		return
	}
	if level >= maxBodyDepth {
		return
	}
	selectChildParts(part, info, level+1)
}

// selectLeafPart files a leaf part under the body type it carries. A non-text part
// is an attachment candidate, not a body part.
func selectLeafPart(part *mime.Part, info *bodyParts) {
	if part.Type != "text" {
		return
	}
	switch part.Subtype {
	case "plain":
		info.plain = part
	case "html":
		info.htmls = append(info.htmls, part)
	case "enriched":
		info.enriched = part
	case "calendar":
		info.calendar = part
	}
}

// selectChildParts walks a multipart's children. An alternative takes the best of
// each body type among them; any other multipart takes the first of each, joining
// the HTML parts only when the first child was itself HTML.
func selectChildParts(part *mime.Part, info *bodyParts, level int) {
	alt := part.Type == "multipart" && part.Subtype == "alternative"
	hjoinEnabled := false
	for idx, child := range part.Children {
		var cld bodyParts
		selectParts(child, &cld, level)
		if alt {
			takeBestBody(info, cld)
			continue
		}
		if idx == 0 && len(cld.htmls) > 0 {
			hjoinEnabled = true
		}
		takeFirstBody(info, cld, hjoinEnabled)
	}
}

// takeBestBody lets a later alternative replace what an earlier one offered.
func takeBestBody(info *bodyParts, cld bodyParts) {
	if cld.plain != nil {
		info.plain = cld.plain
	}
	if len(cld.htmls) > 0 {
		info.htmls = cld.htmls
	}
	if cld.enriched != nil {
		info.enriched = cld.enriched
	}
	if cld.calendar != nil {
		info.calendar = cld.calendar
	}
}

// takeFirstBody keeps the first part of each body type, appending HTML parts when
// HTML joining is in effect.
//
// Joining is what hjoinEnabled selects, and it is not what decides whether the
// message has an HTML body at all: the HTML does not have to sit in the first
// subpart, so an attachment, a plain part or an inline image can precede it.
// Without the second branch such a message loses its HTML, the reader falls back
// to the plain body wrapped in <pre>, and a message with no plain part is left
// with no body at all.
func takeFirstBody(info *bodyParts, cld bodyParts, hjoinEnabled bool) {
	if cld.plain != nil && info.plain == nil {
		info.plain = cld.plain
	}
	switch {
	case hjoinEnabled:
		info.htmls = append(info.htmls, cld.htmls...)
	case len(info.htmls) == 0:
		info.htmls = cld.htmls
	}
	if cld.enriched != nil && info.enriched == nil {
		info.enriched = cld.enriched
	}
	if cld.calendar != nil && info.calendar == nil {
		info.calendar = cld.calendar
	}
}

// setHTMLBody stores an HTML part as PR_HTML (transfer-decoded raw bytes in the
// part's own charset) and PR_INTERNET_CPID (that charset's code page). Unlike
// the plain body, the HTML is not converted to UTF-8.
//
// The exception is a charset with no code page of its own: labeling those bytes
// UTF-8 and storing them unchanged, which is what this used to do, produces a
// message whose label contradicts its content, and Export copies that false
// label into the outgoing Content-Type. Such a part is transcoded to UTF-8
// instead, so the label is true. (An in-body <meta charset> then names the
// original, but nothing in the pipeline reads it: the code page reaches MAPI and
// EWS clients directly, the sanitizer drops meta before the web UI renders, and
// an explicit Content-Type charset outranks meta for a text/html part.)
func setHTMLBody(msg *Message, part *mime.Part) {
	raw, err := part.DecodedContent()
	if err != nil {
		return
	}
	charset := part.Params["charset"]
	if charset == "" {
		charset = "us-ascii"
	}
	cpid, known := csetToCPID(charset)
	if !known {
		cpid = cpUTF8
		if !utf8.Valid(raw) {
			raw = []byte(mime.DecodeCharset(raw, charset))
		}
	}
	msg.Props.Set(mapi.PrInternetCodepage, cpid)
	msg.Props.Set(mapi.PrHTML, raw)
}

// setJoinedHTMLBody stores several HTML parts as one body, in the order the
// message carries them. A message whose HTML arrives in more than one part used
// to get no body at all, and its parts were listed as no attachment either,
// because they count as body parts.
//
// Each part is transcoded to UTF-8 and the joined body is labelled UTF-8, since
// two parts may carry different charsets and one code page cannot label both.
func setJoinedHTMLBody(msg *Message, parts []*mime.Part) {
	var joined []byte
	for _, p := range parts {
		raw, err := p.DecodedContent()
		if err != nil {
			continue
		}
		charset := p.Params["charset"]
		if charset == "" {
			charset = "us-ascii"
		}
		if !utf8.Valid(raw) {
			raw = []byte(mime.DecodeCharset(raw, charset))
		}
		joined = append(joined, raw...)
	}
	if len(joined) == 0 {
		return
	}
	// The value is written as int32 because the property is a PtLong: an untyped
	// constant would be stored as an int and read back as an absent code page.
	msg.Props.Set(mapi.PrInternetCodepage, int32(cpUTF8))
	msg.Props.Set(mapi.PrHTML, joined)
}

// decodeHeaderWord decodes RFC 2047 encoded-words in a header value, leaving
// plain text unchanged.
func decodeHeaderWord(s string) string {
	if d, err := (&stdmime.WordDecoder{}).DecodeHeader(s); err == nil {
		return d
	}
	return s
}
