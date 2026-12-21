package oxews

import (
	"encoding/xml"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// ewsTime is the EWS xs:dateTime format: ISO 8601 in UTC with a literal Z.
const ewsTime = "2006-01-02T15:04:05Z"

// Message is the EWS <t:Message> element (the ItemType/MessageType subset v1
// emits). It declares the types namespace once; children inherit it.
type Message struct {
	XMLName     xml.Name     `xml:"http://schemas.microsoft.com/exchange/services/2006/types Message"`
	MimeContent *MimeContent `xml:"MimeContent,omitempty"`
	ItemID      ItemIDElem   `xml:"ItemId"`
	// ItemClass is the stored PidTagMessageClass. It sits between ItemId and Subject
	// because the ItemType schema is a sequence, and it is how a client tells an
	// actionable message (a meeting request, a response, a cancellation) from ordinary
	// mail when the item is served as a plain <t:Message>.
	ItemClass        string          `xml:"ItemClass,omitempty"`
	Subject          string          `xml:"Subject,omitempty"`
	Sensitivity      string          `xml:"Sensitivity,omitempty"`
	Body             *Body           `xml:"Body,omitempty"`
	Attachments      *AttachmentList `xml:"Attachments,omitempty"`
	DateTimeReceived string          `xml:"DateTimeReceived,omitempty"`
	Size             int             `xml:"Size,omitempty"`
	Categories       *Categories     `xml:"Categories,omitempty"`
	Importance       string          `xml:"Importance,omitempty"`
	// InternetMessageHeaders is served only when the shape asks for it; ItemType
	// places it after Importance and before DateTimeSent.
	InternetMessageHeaders     *HeaderList `xml:"InternetMessageHeaders,omitempty"`
	DateTimeSent               string      `xml:"DateTimeSent,omitempty"`
	ReminderDueBy              string      `xml:"ReminderDueBy,omitempty"`
	ReminderIsSet              *bool       `xml:"ReminderIsSet,omitempty"`
	ReminderNextTime           string      `xml:"ReminderNextTime,omitempty"`
	ReminderMinutesBeforeStart *int32      `xml:"ReminderMinutesBeforeStart,omitempty"`
	HasAttachments             bool        `xml:"HasAttachments"`
	// ExtendedProperties are the MAPI properties the request's shape asked for by
	// field URI. ItemType places them after HasAttachments and before the
	// MessageType fields.
	ExtendedProperties         []ExtendedProperty           `xml:"ExtendedProperty"`
	Flag                       *Flag                        `xml:"Flag,omitempty"`
	Sender                     *Recipient                   `xml:"Sender,omitempty"`
	From                       *Recipient                   `xml:"From,omitempty"`
	ToRecipients               *RecipientList               `xml:"ToRecipients,omitempty"`
	CcRecipients               *RecipientList               `xml:"CcRecipients,omitempty"`
	IsReadReceiptRequested     *bool                        `xml:"IsReadReceiptRequested,omitempty"`
	IsDeliveryReceiptRequested *bool                        `xml:"IsDeliveryReceiptRequested,omitempty"`
	IsRead                     bool                         `xml:"IsRead"`
	PolicyTag                  *RetentionTagType            `xml:"PolicyTag,omitempty"`
	ArchiveTag                 *RetentionTagType            `xml:"ArchiveTag,omitempty"`
	RetentionDate              string                       `xml:"RetentionDate,omitempty"`
	RightsManagementLicense    *RightsManagementLicenseData `xml:"RightsManagementLicenseData,omitempty"`
}

// RightsManagementLicenseData is [MS-OXWSCORE] section 2.2.4.42
// t:RightsManagementLicenseDataType.
type RightsManagementLicenseData struct {
	RightsManagedMessageDecryptionStatus int    `xml:"RightsManagedMessageDecryptionStatus"`
	RmsTemplateId                        string `xml:"RmsTemplateId,omitempty"`
	TemplateName                         string `xml:"TemplateName,omitempty"`
	TemplateDescription                  string `xml:"TemplateDescription,omitempty"`
	EditAllowed                          bool   `xml:"EditAllowed"`
	ReplyAllowed                         bool   `xml:"ReplyAllowed"`
	ReplyAllAllowed                      bool   `xml:"ReplyAllAllowed"`
	ForwardAllowed                       bool   `xml:"ForwardAllowed"`
	ModifyRecipientsAllowed              bool   `xml:"ModifyRecipientsAllowed"`
	ExtractAllowed                       bool   `xml:"ExtractAllowed"`
	PrintAllowed                         bool   `xml:"PrintAllowed"`
	ExportAllowed                        bool   `xml:"ExportAllowed"`
	ProgrammaticAccessAllowed            bool   `xml:"ProgrammaticAccessAllowed"`
	IsOwner                              bool   `xml:"IsOwner"`
	ContentOwner                         string `xml:"ContentOwner,omitempty"`
	ContentExpiryDate                    string `xml:"ContentExpiryDate,omitempty"`
}

// Flag is the EWS <t:Flag> element ([MS-OXWSCORE] 2.2.4.23 FlagType).
type Flag struct {
	FlagStatus   string `xml:"FlagStatus"`
	StartDate    string `xml:"StartDate,omitempty"`
	DueDate      string `xml:"DueDate,omitempty"`
	CompleteDate string `xml:"CompleteDate,omitempty"`
}

// ItemIDElem is the EWS <t:ItemId> element.
type ItemIDElem struct {
	ID        string `xml:"Id,attr"`
	ChangeKey string `xml:"ChangeKey,attr,omitempty"`
}

// Body is the EWS <t:Body> element; the content is escaped chardata.
type Body struct {
	BodyType string `xml:"BodyType,attr"`
	Content  string `xml:",chardata"`
}

// Recipient is a single-mailbox recipient element (From/Sender).
type Recipient struct {
	Mailbox Mailbox `xml:"Mailbox"`
}

// RecipientList is a multi-mailbox recipient element (ToRecipients/CcRecipients).
type RecipientList struct {
	Mailboxes []Mailbox `xml:"Mailbox"`
}

// Mailbox is the EWS <t:Mailbox> element.
type Mailbox struct {
	Name         string `xml:"Name,omitempty"`
	EmailAddress string `xml:"EmailAddress,omitempty"`
}

// ItemMeta carries the per-item facts that do not come from the MAPI property
// bag: the opaque id, the index flags, the wire size, and the MIME-extracted
// body (the store keeps no HTML body property, so the body is read from the
// message's RFC822 form).
type ItemMeta struct {
	ItemID                     string
	FolderID                   int64 // parent folder, encoded into attachment ids for read enforcement
	MessageID                  int64
	Mailbox                    string // target mailbox SMTP when the item lives in another mailbox; empty for own
	ChangeKey                  string
	ItemClass                  string // stored PidTagMessageClass; omitted from the wire when empty
	IsRead                     bool
	HasAttachments             bool
	Received                   time.Time
	Size                       int
	Body                       string
	BodyType                   string // "Text" or "HTML"
	Categories                 []string
	Flag                       *Flag
	ReminderIsSet              *bool
	ReminderDueBy              time.Time
	ReminderNextTime           time.Time
	ReminderMinutesBeforeStart *int32
	IsReadReceiptRequested     *bool
	IsDeliveryReceiptRequested *bool
	PolicyTag                  *RetentionTagType
	ArchiveTag                 *RetentionTagType
	RetentionDate              string
}

// BuildItem renders a full <t:Message> from an opened MAPI message plus the
// item metadata (GetItem). Subject, importance, sensitivity, sender, and
// recipients come from the property bag; the body and flags from ItemMeta.
func BuildItem(msg *oxcmail.Message, meta ItemMeta) Message {
	m := Message{
		ItemID:         ItemIDElem{ID: meta.ItemID, ChangeKey: meta.ChangeKey},
		ItemClass:      meta.ItemClass,
		Subject:        stringProp(msg.Props, mapi.PrSubject),
		Sensitivity:    sensitivityName(longProp(msg.Props, mapi.PrSensitivity, 0)),
		Importance:     importanceName(longProp(msg.Props, mapi.PrImportance, 1)),
		HasAttachments: meta.HasAttachments,
		IsRead:         meta.IsRead,
		Size:           meta.Size,
		PolicyTag:      meta.PolicyTag,
		ArchiveTag:     meta.ArchiveTag,
		RetentionDate:  meta.RetentionDate,
	}
	if !meta.Received.IsZero() {
		m.DateTimeReceived = meta.Received.UTC().Format(ewsTime)
	}
	if t, ok := timeProp(msg.Props, mapi.PrClientSubmitTime); ok {
		m.DateTimeSent = t.UTC().Format(ewsTime)
	}
	if meta.Body != "" {
		m.Body = &Body{BodyType: meta.BodyType, Content: meta.Body}
	}
	m.Attachments = BuildAttachments(meta.FolderID, meta.MessageID, msg.Attachments, meta.Mailbox)
	if mb := senderMailbox(msg.Props); mb != nil {
		// EWS exposes both Sender (the submitting mailbox) and From (the author);
		// without a delegate/send-on-behalf identity they are the same mailbox.
		m.From = &Recipient{Mailbox: *mb}
		m.Sender = &Recipient{Mailbox: *mb}
	}
	to, cc := recipientMailboxes(msg.Recipients)
	if len(to) > 0 {
		m.ToRecipients = &RecipientList{Mailboxes: to}
	}
	if len(cc) > 0 {
		m.CcRecipients = &RecipientList{Mailboxes: cc}
	}
	applyMessageMetaExtras(&m, meta)
	return m
}

func applyMessageMetaExtras(m *Message, meta ItemMeta) {
	if len(meta.Categories) > 0 {
		m.Categories = &Categories{String: meta.Categories}
	}
	if meta.Flag != nil {
		m.Flag = meta.Flag
	}
	m.ReminderIsSet = meta.ReminderIsSet
	if !meta.ReminderDueBy.IsZero() {
		m.ReminderDueBy = meta.ReminderDueBy.UTC().Format(ewsTime)
	}
	if !meta.ReminderNextTime.IsZero() {
		m.ReminderNextTime = meta.ReminderNextTime.UTC().Format(ewsTime)
	}
	m.ReminderMinutesBeforeStart = meta.ReminderMinutesBeforeStart
	m.IsReadReceiptRequested = meta.IsReadReceiptRequested
	m.IsDeliveryReceiptRequested = meta.IsDeliveryReceiptRequested
}

// SummaryMeta carries the FindItem summary fields, projected from the folder
// index (no per-item property read).
type SummaryMeta struct {
	ItemID         string
	ChangeKey      string
	ItemClass      string
	Subject        string
	SenderName     string
	SenderEmail    string
	Received       time.Time
	Size           int
	IsRead         bool
	HasAttachments bool
}

// BuildSummary renders a summary <t:Message> for FindItem from index-projected
// fields (no body, no full recipient list).
func BuildSummary(meta SummaryMeta) Message {
	m := Message{
		ItemID:         ItemIDElem{ID: meta.ItemID, ChangeKey: meta.ChangeKey},
		ItemClass:      meta.ItemClass,
		Subject:        meta.Subject,
		HasAttachments: meta.HasAttachments,
		IsRead:         meta.IsRead,
		Size:           meta.Size,
	}
	if !meta.Received.IsZero() {
		m.DateTimeReceived = meta.Received.UTC().Format(ewsTime)
	}
	if meta.SenderName != "" || meta.SenderEmail != "" {
		m.From = &Recipient{Mailbox: Mailbox{Name: meta.SenderName, EmailAddress: meta.SenderEmail}}
	}
	return m
}

// senderMailbox builds the From mailbox, preferring the sent-representing
// identity and falling back to the sender.
func senderMailbox(props mapi.PropertyValues) *Mailbox {
	name := stringProp(props, mapi.PrSentRepresentingName)
	addr := stringProp(props, mapi.PrSentRepresentingSmtpAddress)
	if name == "" && addr == "" {
		name = stringProp(props, mapi.PrSenderName)
		addr = stringProp(props, mapi.PrSenderSmtpAddress)
	}
	if name == "" && addr == "" {
		return nil
	}
	return &Mailbox{Name: name, EmailAddress: addr}
}

// recipientMailboxes splits the recipient bags into To and Cc mailboxes (Bcc is
// not exposed on a read item).
func recipientMailboxes(bags []mapi.PropertyValues) (to, cc []Mailbox) {
	for _, bag := range bags {
		mb := Mailbox{
			Name:         stringProp(bag, mapi.PrDisplayName),
			EmailAddress: recipientAddr(bag),
		}
		switch longProp(bag, mapi.PrRecipientType, mapi.RecipTo) {
		case mapi.RecipCc:
			cc = append(cc, mb)
		case mapi.RecipBcc:
			// not exposed
		default:
			to = append(to, mb)
		}
	}
	return to, cc
}

// recipientAddr returns a recipient's SMTP address, preferring PR_SMTP_ADDRESS.
func recipientAddr(bag mapi.PropertyValues) string {
	if a := stringProp(bag, mapi.PrSmtpAddress); a != "" {
		return a
	}
	return stringProp(bag, mapi.PrEmailAddress)
}

// importanceName maps PR_IMPORTANCE (0 low, 1 normal, 2 high) to the EWS value.
func importanceName(v int32) string {
	switch v {
	case 0:
		return "Low"
	case 2:
		return "High"
	default:
		return "Normal"
	}
}

// sensitivityName maps PR_SENSITIVITY (0..3) to the EWS value.
func sensitivityName(v int32) string {
	switch v {
	case 1:
		return "Personal"
	case 2:
		return "Private"
	case 3:
		return "Confidential"
	default:
		return "Normal"
	}
}

// stringProp reads a PtUnicode property as a string, or "" if absent.
func stringProp(props mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := props.Get(tag); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// longProp reads a PtLong property as an int32, or def if absent.
func longProp(props mapi.PropertyValues, tag mapi.PropTag, def int32) int32 {
	if v, ok := props.Get(tag); ok {
		switch n := v.(type) {
		case int32:
			return n
		case int64:
			// #nosec G115 -- the property was stored as a PtLong
			return int32(n)
		case int:
			// #nosec G115 -- the property was stored as a PtLong
			return int32(n)
		case uint32:
			// #nosec G115 -- the signed and unsigned views of the same 32 bits
			return int32(n)
		}
	}
	return def
}

// timeProp reads a PtSysTime property as a time.Time.
func timeProp(props mapi.PropertyValues, tag mapi.PropTag) (time.Time, bool) {
	if v, ok := props.Get(tag); ok {
		if t, ok := v.(time.Time); ok {
			return t, true
		}
	}
	return time.Time{}, false
}
