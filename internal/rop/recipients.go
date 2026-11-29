package rop

import (
	"slices"
	"strings"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

// writeRecipientTable emits the inline recipient table shared by the RopOpenMessage
// and RopReloadCachedInformation responses ([MS-OXCMSG] 2.2.3.1.2 / 2.2.3.6):
// RecipientCount, an (empty) RecipientColumns array, RowCount, then one
// OPENRECIPIENT_ROW per recipient. The essential recipient fields travel in each
// row's flag-driven section; the other stored recipient properties travel as the
// RecipientColumns. RowCount is a single byte; any recipients beyond 255 are not
// inlined, and a client reads them with RopReadRecipients.
func writeRecipientTable(out *ext.Push, recipients []mapi.PropertyValues) error {
	// RecipientCount is a 16-bit field, so it saturates the way RowCount below
	// saturates its byte: a stored message can hold more recipients than the field
	// can name (an ICS import or a list expansion is not bound by the 16-bit count
	// RopModifyRecipients uses), and wrapping would misstate the table's size.
	out.Uint16(uint16(min(len(recipients), 0xFFFF))) // RecipientCount (total, not just inlined)
	cols := recipientColumns(recipients)
	if err := out.PropTags(cols); err != nil { // RecipientColumns
		return err
	}
	n := min(len(recipients), 0xFF)
	out.Uint8(uint8(n)) // RowCount
	for _, r := range recipients[:n] {
		if err := writeOpenRecipientRow(out, cols, r); err != nil {
			return err
		}
	}
	return nil
}

// recipientRowFields are the recipient properties a RECIPIENT_ROW carries in its
// flag-driven section, so they never travel as recipient columns.
var recipientRowFields = []mapi.PropTag{
	mapi.PrResponsibility, mapi.PrAddrType, mapi.PrDisplayName, mapi.PrEmailAddress,
	mapi.PrEntryID, mapi.PrInstanceKey, mapi.PrRecipientType, mapi.PrRowid,
	mapi.PrSearchKey, mapi.PrSendRichInfo, mapi.PrTransmitableDisplayName,
}

// recipientColumns lists the columns every recipient row carries after its
// flag-driven section: each tag some recipient stores that the section does not
// already carry, once each and in ascending order.
func recipientColumns(recipients []mapi.PropertyValues) []mapi.PropTag {
	cols := []mapi.PropTag{}
	for _, tag := range bagTags(recipients) {
		if !slices.Contains(recipientRowFields, tag) {
			cols = append(cols, tag)
		}
	}
	slices.Sort(cols)
	return slices.Compact(cols)
}

// writeOpenRecipientRow emits one OpenRecipientRow ([MS-OXCMSG] 2.2.3.1.2): the
// recipient type, a code page id and reserved field, then the RECIPIENT_ROW
// prefixed by its size.
func writeOpenRecipientRow(out *ext.Push, cols []mapi.PropTag, r mapi.PropertyValues) error {
	rcptType := mapi.RecipTo
	if v, ok := r.Get(mapi.PrRecipientType); ok {
		if n, ok := v.(int32); ok {
			rcptType = int(n)
		}
	}
	out.Uint8(uint8(rcptType)) // RecipientType (1 To, 2 Cc, 3 Bcc)
	out.Uint16(0)              // CodePageId (Unicode rows carry their own encoding)
	out.Uint16(0)              // Reserved
	row := ext.NewPush(ext.FlagUTF16)
	if err := pushRecipientRow(row, cols, r); err != nil {
		return err
	}
	if row.Len() > 0xFFFF {
		return ext.ErrFormat
	}
	// #nosec G115 -- row.Len() is bounded above by 0xFFFF check
	out.Uint16(uint16(row.Len())) // RecipientRowSize
	out.Raw(row.Bytes())
	return nil
}

// pushRecipientRow encodes a RECIPIENT_ROW ([MS-OXCDATA] 2.8.3.2) for a stored
// recipient. It is the inverse of pullRecipientRow: Unicode display and email,
// the SMTP/EX/other address kind derived from PR_ADDRTYPE, and a trailing
// PROPERTY_ROW over the recipient columns.
func pushRecipientRow(out *ext.Push, cols []mapi.PropTag, r mapi.PropertyValues) error {
	display, addrType, email := recipientAddress(r)
	flags := recipientRowFlags(r, display, addrType, email)
	out.Uint16(flags)

	switch flags & 0x0007 {
	case addrKindX500DN:
		out.Uint8(0)       // PrefixUsed
		out.Uint8(0)       // DisplayType
		out.String8(email) // X500DN (the EX address; always ASCII)
	case addrKindNoType:
		if flags&recipientRowOutOfStandard != 0 {
			out.String8(addrType) // AddressType (always ASCII)
		}
	}
	if flags&recipientRowEmail != 0 {
		out.Unicode(email)
	}
	if flags&recipientRowDisplay != 0 {
		out.Unicode(display)
	}
	// #nosec G115 -- column count fits in 16-bit unsigned integer per MS-OXCDATA 2.8.3.2
	out.Uint16(uint16(len(cols)))         // RecipientColumnCount
	return buildPropertyRow(out, cols, r) // PROPERTY_ROW; a column this recipient lacks is flagged unavailable
}

// recipientAddress picks the address this row goes out with. A stored SMTP
// address wins over the generic e-mail slot when the address type agrees, so a
// recipient carrying both is written as SMTP rather than by whatever the
// e-mail slot happened to hold.
func recipientAddress(r mapi.PropertyValues) (display, addrType, email string) {
	display = stringProp(r, mapi.PrDisplayName)
	addrType = stringProp(r, mapi.PrAddrType)
	email = stringProp(r, mapi.PrEmailAddress)
	if smtp := stringProp(r, mapi.PrSmtpAddress); smtp != "" && (addrType == "" || strings.EqualFold(addrType, "SMTP")) {
		return display, "SMTP", smtp
	}
	return display, addrType, email
}

// recipientRowFlags builds the flag word: the encoding, which optional members
// follow, and the address kind the type string selects.
func recipientRowFlags(r mapi.PropertyValues, display, addrType, email string) uint16 {
	flags := recipientRowUnicode
	if display != "" {
		flags |= recipientRowDisplay
	}
	if boolProp(r, mapi.PrResponsibility) {
		flags |= recipientRowResponsible
	}
	if boolProp(r, mapi.PrSendRichInfo) {
		flags |= recipientRowNonRich
	}
	switch {
	case strings.EqualFold(addrType, "EX"):
		return flags | addrKindX500DN // the DN carries the address; no e-mail member
	case addrType == "" || strings.EqualFold(addrType, "SMTP"):
		flags |= addrKindSMTP
	default:
		flags |= addrKindNoType | recipientRowOutOfStandard
	}
	if email != "" {
		flags |= recipientRowEmail
	}
	return flags
}

// boolProp reads a PtBoolean property, defaulting to false when absent.
func boolProp(pv mapi.PropertyValues, tag mapi.PropTag) bool {
	if v, ok := pv.Get(tag); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// messageRecipientBags returns a message object's recipient property bags, covering
// a stored message, an embedded message, and an in-progress compose. It mirrors
// messageAttachmentBags.
func messageRecipientBags(o *object) ([]mapi.PropertyValues, error) {
	switch {
	case o.kind == kindEmbedded:
		if o.embedded == nil || o.embedded.msg == nil {
			return nil, nil
		}
		return o.embedded.msg.Recipients, nil
	case o.kind == kindNewMessage:
		if o.newMsg == nil {
			return nil, nil
		}
		return o.newMsg.recipients, nil
	case o.store != nil && o.messageID != 0:
		msg, err := o.store.OpenMessage(o.messageID)
		if err != nil {
			return nil, err
		}
		return msg.Recipients, nil
	default:
		return nil, nil
	}
}
