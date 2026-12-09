package ews

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxtask"
	"hermex/internal/oxvcard"
)

// createAttachmentRequest is the MS-OXWSATT CreateAttachment request: a parent
// item id (with optional ChangeKey) plus FileAttachment and ItemAttachment entries.
type createAttachmentRequest struct {
	ParentItemID refID `xml:"ParentItemId"`
	Attachments  struct {
		Files []reqFileAttachment `xml:"FileAttachment"`
		Items []reqItemAttachment `xml:"ItemAttachment"`
	} `xml:"Attachments"`
}

type reqFileAttachment struct {
	Name           string `xml:"Name"`
	ContentType    string `xml:"ContentType"`
	ContentID      string `xml:"ContentId"`
	IsInline       bool   `xml:"IsInline"`
	IsContactPhoto bool   `xml:"IsContactPhoto"`
	Content        string `xml:"Content"` // base64
}

type reqItemAttachment struct {
	Name                string              `xml:"Name"`
	ContentType         string              `xml:"ContentType"`
	ContentID           string              `xml:"ContentId"`
	IsInline            bool                `xml:"IsInline"`
	Message             *createMessage      `xml:"Message"`
	CalendarItem        *createCalendarItem `xml:"CalendarItem"`
	Contact             *createContact      `xml:"Contact"`
	Task                *createTask         `xml:"Task"`
	Item                *noteItem           `xml:"Item"`
	MeetingMessage      *struct{}           `xml:"MeetingMessage"`
	MeetingRequest      *struct{}           `xml:"MeetingRequest"`
	MeetingResponse     *struct{}           `xml:"MeetingResponse"`
	MeetingCancellation *struct{}           `xml:"MeetingCancellation"`
}

type embeddedTaskMeta struct {
	Subject    string   `json:"subject,omitempty"`
	Body       string   `json:"body,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Importance string   `json:"importance,omitempty"`
	Status     string   `json:"status,omitempty"`
	DueDate    string   `json:"due_date,omitempty"`
	StartDate  string   `json:"start_date,omitempty"`
}

type createAttachmentResponse struct {
	XMLName  xml.Name                          `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CreateAttachmentResponse"`
	Messages []createAttachmentResponseMessage `xml:"ResponseMessages>CreateAttachmentResponseMessage"`
}

type createAttachmentResponseMessage struct {
	ResponseClass string           `xml:"ResponseClass,attr"`
	ResponseCode  string           `xml:"ResponseCode"`
	Attachments   *attachmentsWrap `xml:"Attachments,omitempty"`
}

// handleCreateAttachment answers CreateAttachment ([MS-OXWSATT] 3.1.4.1).
func (s *Server) handleCreateAttachment(w http.ResponseWriter, inner []byte, sess *session) {
	var req createAttachmentRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateAttachment: invalid request", err)
		return
	}
	total := len(req.Attachments.Files) + len(req.Attachments.Items)
	if total == 0 {
		writeResponse(w, createAttachmentResponse{})
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	parent, st, baseCount, code := s.openAttachmentParent(cache, sess, req.ParentItemID)
	if code != "" {
		writeResponse(w, createAttachmentResponse{Messages: uniformAttachmentErrors(code, total)})
		return
	}
	msgs, created := s.applyCreateAttachments(st, sess, parent, req, baseCount)
	if created > 0 {
		if err := st.ModifyMessageProperties(parent.MessageID, mapi.PropertyValues{
			{Tag: mapi.PrLastModificationTime, Value: mapi.UnixToNTTime(time.Now())},
		}); err != nil {
			s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
			return
		}
		stampRootChangeKey(msgs, req.ParentItemID.ID, changeKey(st, parent.MessageID))
	}
	writeResponse(w, createAttachmentResponse{Messages: msgs})
}

func uniformAttachmentErrors(code string, n int) []createAttachmentResponseMessage {
	msgs := make([]createAttachmentResponseMessage, n)
	for i := range msgs {
		msgs[i] = attachmentError(code)
	}
	return msgs
}

func (s *Server) applyCreateAttachments(st *objectstore.Store, sess *session, parent oxews.ItemID, req createAttachmentRequest, baseCount int) ([]createAttachmentResponseMessage, int) {
	var msgs []createAttachmentResponseMessage
	created := 0
	for i := range req.Attachments.Files {
		resp, ok := s.createOneAttachment(st, sess, parent, req.Attachments.Files[i], baseCount+created)
		if ok {
			created++
		}
		msgs = append(msgs, resp)
	}
	for i := range req.Attachments.Items {
		resp, ok := s.createOneItemAttachment(st, sess, parent, req.Attachments.Items[i], baseCount+created)
		if ok {
			created++
		}
		msgs = append(msgs, resp)
	}
	return msgs, created
}

func stampRootChangeKey(msgs []createAttachmentResponseMessage, rootID, rootKey string) {
	for i := range msgs {
		atts := msgs[i].Attachments
		if atts == nil {
			continue
		}
		for j := range atts.Files {
			atts.Files[j].AttachmentID.RootItemID = rootID
			atts.Files[j].AttachmentID.RootItemChangeKey = rootKey
		}
		for j := range atts.Items {
			atts.Items[j].AttachmentID.RootItemID = rootID
			atts.Items[j].AttachmentID.RootItemChangeKey = rootKey
		}
	}
}

func (s *Server) openAttachmentParent(cache *storeCache, sess *session, ref refID) (oxews.ItemID, *objectstore.Store, int, string) {
	parent, err := oxews.DecodeItemID(ref.ID)
	if err != nil {
		return oxews.ItemID{}, nil, 0, "ErrorInvalidId"
	}
	st, code := cache.openForItem(sess, parent, mapi.FrightsEditAny)
	if code != "" {
		return oxews.ItemID{}, nil, 0, code
	}
	if code := quotaCode(st); code != "" {
		return oxews.ItemID{}, nil, 0, code
	}
	msg, err := st.OpenMessage(parent.MessageID)
	if err != nil {
		return oxews.ItemID{}, nil, 0, "ErrorItemNotFound"
	}
	if ref.ChangeKey != "" {
		if ckCode := checkChangeKey(st, parent.MessageID, ref.ChangeKey, conflictNeverOverwrite); ckCode != "" {
			return oxews.ItemID{}, nil, 0, ckCode
		}
	}
	return parent, st, len(msg.Attachments), ""
}

func (s *Server) createOneAttachment(st *objectstore.Store, sess *session, parent oxews.ItemID,
	fa reqFileAttachment, index int) (createAttachmentResponseMessage, bool) {
	content, err := base64.StdEncoding.DecodeString(fa.Content)
	if err != nil {
		return attachmentError("ErrorInvalidRequest"), false
	}
	if mta.ScanStored(s.accounts, sess.user, fa.Name, content, time.Now()) {
		return attachmentError("ErrorItemSave"), false
	}
	attID, attNum, err := st.CreateAttachment(parent.MessageID, attachmentProps(fa, content))
	if err != nil || attID == 0 || attNum == ^uint32(0) {
		return attachmentError("ErrorItemSave"), false
	}
	if fa.IsContactPhoto {
		markHasContactPhoto(st, parent.MessageID)
	}
	id := oxews.EncodeAttachmentID(parent.FolderID, parent.MessageID, index, parent.Mailbox)
	return createAttachmentResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Attachments: &attachmentsWrap{Files: []oxews.FileAttachment{{AttachmentID: oxews.AttachmentIDElem{ID: id}}}},
	}, true
}

func markHasContactPhoto(st *objectstore.Store, messageID int64) {
	var hasPic mapi.PropertyValues
	if err := setNamedContactValue(st, &hasPic, mapi.NameHasPicture, mapi.PtBoolean, true); err != nil {
		st.LogSwallowedError("ews.contact_photo_flag", err)
		return
	}
	if err := st.ModifyMessageProperties(messageID, hasPic); err != nil {
		st.LogSwallowedError("ews.contact_photo_save", err)
	}
}

func (s *Server) createOneItemAttachment(st *objectstore.Store, sess *session, parent oxews.ItemID,
	ia reqItemAttachment, index int) (createAttachmentResponseMessage, bool) {
	raw, name, code := s.renderEmbeddedItemAttachment(st, sess, ia)
	if code != "" {
		return attachmentError(code), false
	}
	if mta.ScanStored(s.accounts, sess.user, name, raw, time.Now()) {
		return attachmentError("ErrorItemSave"), false
	}
	props := embeddedAttachmentProps(ia, name, raw)
	attID, attNum, err := st.CreateAttachment(parent.MessageID, props)
	if err != nil || attID == 0 || attNum == ^uint32(0) {
		return attachmentError("ErrorItemSave"), false
	}
	id := oxews.EncodeAttachmentID(parent.FolderID, parent.MessageID, index, parent.Mailbox)
	return createAttachmentResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Attachments: &attachmentsWrap{Items: []oxews.ItemAttachment{{AttachmentID: oxews.AttachmentIDElem{ID: id}}}},
	}, true
}

func hasMeetingEmbeddedItem(ia reqItemAttachment) bool {
	return ia.MeetingMessage != nil || ia.MeetingRequest != nil || ia.MeetingResponse != nil || ia.MeetingCancellation != nil
}

func (s *Server) renderEmbeddedItemAttachment(st *objectstore.Store, sess *session, ia reqItemAttachment) (raw []byte, name, code string) {
	if hasMeetingEmbeddedItem(ia) {
		return nil, "", "ErrorInvalidItemForOperationCreateItemAttachment"
	}
	switch embeddedItemKindCount(ia) {
	case 0:
		return nil, "", "ErrorMissingItemForCreateItemAttachment"
	case 1:
	default:
		return nil, "", "ErrorInvalidRequest"
	}
	switch {
	case ia.Message != nil:
		return s.renderEmbeddedMessage(sess, ia)
	case ia.CalendarItem != nil:
		return renderEmbeddedCalendar(sess.user, ia)
	case ia.Contact != nil:
		return renderEmbeddedContact(st, sess.user, ia)
	case ia.Task != nil:
		return renderEmbeddedTask(sess.user, ia)
	case ia.Item != nil:
		return renderEmbeddedNote(sess.user, ia)
	}
	return nil, "", "ErrorMissingItemForCreateItemAttachment"
}

func embeddedItemKindCount(ia reqItemAttachment) int {
	count := 0
	flags := []bool{
		ia.Message != nil,
		ia.CalendarItem != nil,
		ia.Contact != nil,
		ia.Task != nil,
		ia.Item != nil,
	}
	for i := range flags {
		if flags[i] {
			count++
		}
	}
	return count
}

func (s *Server) renderEmbeddedMessage(sess *session, ia reqItemAttachment) ([]byte, string, string) {
	m := *ia.Message
	name := firstNonEmpty(strings.TrimSpace(ia.Name), m.Subject, "Attached Message")
	if m.MimeContent != nil {
		raw, code := decodeMimeContent(m.MimeContent)
		if code != "" {
			return nil, "", code
		}
		fromHdr, recipsHdr, err := parseMimeHeaders(raw)
		if err != nil {
			return nil, "", "ErrorMimeContentConversionFailed"
		}
		if name == "" && fromHdr != "" {
			name = fromHdr
		} else if name == "" && len(recipsHdr) > 0 {
			name = recipsHdr[0]
		}
		return raw, name, ""
	}
	raw, err := s.renderCreated(m, sess.user, sess.user, nil)
	if err != nil {
		return nil, "", "ErrorInternalServerError"
	}
	return raw, name, ""
}

func renderEmbeddedCalendar(user string, ia reqItemAttachment) ([]byte, string, string) {
	cal := *ia.CalendarItem
	ical, code := cal.iCalendar(user)
	if code != "" {
		return nil, "", code
	}
	name := firstNonEmpty(strings.TrimSpace(ia.Name), cal.Subject, "Attached Event")
	raw := wrapRFC822Embedded(user, name, oxews.AppointmentClass, "text/calendar; charset=\"utf-8\"", "", ical)
	return raw, name, ""
}

func renderEmbeddedContact(st *objectstore.Store, user string, ia reqItemAttachment) ([]byte, string, string) {
	cMsg, photoBytes, code := buildContactMessage(st, *ia.Contact)
	if code != "" {
		return nil, "", code
	}
	if len(photoBytes) > 0 {
		cMsg.Attachments = append(cMsg.Attachments, oxcmail.Attachment{
			Props: mapi.PropertyValues{
				{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
				{Tag: mapi.PrAttachDataBin, Value: photoBytes},
				{Tag: mapi.PrAttachmentContactPhoto, Value: true},
			},
		})
	}
	vcf, err := oxvcard.Export(cMsg, oxvcard.Options{Resolver: st.GetNamedPropIDs, Version3: true})
	if err != nil {
		return nil, "", "ErrorInternalServerError"
	}
	name := firstNonEmpty(strings.TrimSpace(ia.Name), ia.Contact.DisplayName, ia.Contact.FileAs, ia.Contact.Subject, "Attached Contact")
	raw := wrapRFC822Embedded(user, name, oxews.ContactClass, "text/vcard; charset=\"utf-8\"", "", vcf)
	return raw, name, ""
}

func renderEmbeddedTask(user string, ia reqItemAttachment) ([]byte, string, string) {
	tk := *ia.Task
	parsedTk, err := tk.model()
	if err != nil || parsedTk.Importance < -1 {
		return nil, "", "ErrorInvalidPropertySet"
	}
	meta := embeddedTaskMeta{
		Subject:    tk.Subject,
		Body:       tk.Body.Content,
		Categories: tk.Categories.String,
		Importance: tk.Importance,
		Status:     tk.Status,
		DueDate:    tk.DueDate,
		StartDate:  tk.StartDate,
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return nil, "", "ErrorInternalServerError"
	}
	name := firstNonEmpty(strings.TrimSpace(ia.Name), tk.Subject, "Attached Task")
	raw := wrapRFC822Embedded(user, name, "IPM.Task", "text/plain; charset=\"utf-8\"", base64.StdEncoding.EncodeToString(b), []byte(oxews.ToCRLF(tk.Body.Content)))
	return raw, name, ""
}

func renderEmbeddedNote(user string, ia reqItemAttachment) ([]byte, string, string) {
	it := *ia.Item
	if it.ItemClass != "" && !isNoteClass(it.ItemClass) {
		return nil, "", "ErrorInvalidPropertySet"
	}
	name := firstNonEmpty(strings.TrimSpace(ia.Name), it.Subject, "Attached Note")
	ct := "text/plain; charset=\"utf-8\""
	if strings.EqualFold(it.Body.Type, "HTML") {
		ct = "text/html; charset=\"utf-8\""
	}
	raw := wrapRFC822Embedded(user, name, oxews.NoteClass, ct, "", []byte(oxews.ToCRLF(it.Body.Content)))
	return raw, name, ""
}

func wrapRFC822Embedded(from, subject, itemClassName, contentType, taskPayload string, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("From: " + strings.TrimSpace(from) + "\r\n")
	b.WriteString("Subject: " + strings.ReplaceAll(strings.ReplaceAll(subject, "\r", ""), "\n", " ") + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("X-Hermex-Item-Class: " + itemClassName + "\r\n")
	if taskPayload != "" {
		b.WriteString("X-Hermex-Task: " + taskPayload + "\r\n")
	}
	b.WriteString("Content-Type: " + contentType + "\r\n\r\n")
	b.Write(body)
	return b.Bytes()
}

func embeddedAttachmentProps(ia reqItemAttachment, name string, raw []byte) mapi.PropertyValues {
	now := mapi.UnixToNTTime(time.Now())
	mimeTag := firstNonEmpty(ia.ContentType, "message/rfc822")
	props := mapi.PropertyValues{
		{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachEmbeddedMsg)},
		{Tag: mapi.PrRenderingPosition, Value: int32(-1)},
		{Tag: mapi.PrCreationTime, Value: now},
		{Tag: mapi.PrLastModificationTime, Value: now},
		{Tag: mapi.PrAttachLongFilename, Value: name},
		{Tag: mapi.PrAttachFilename, Value: name},
		{Tag: mapi.PrDisplayName, Value: name},
		{Tag: mapi.PrAttachMimeTag, Value: mimeTag},
		{Tag: mapi.PrAttachDataBin, Value: raw},
	}
	if ia.ContentID != "" {
		props.Set(mapi.PrAttachContentID, ia.ContentID)
	}
	if ia.IsInline {
		props.Set(mapi.PrAttachFlags, int32(mapi.AttMhtmlRef))
	}
	return props
}

// attachmentProps builds the stored properties of one file attachment.
func attachmentProps(fa reqFileAttachment, content []byte) mapi.PropertyValues {
	now := mapi.UnixToNTTime(time.Now())
	props := mapi.PropertyValues{
		{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
		{Tag: mapi.PrRenderingPosition, Value: int32(-1)}, // 0xFFFFFFFF: not body-rendered
		{Tag: mapi.PrCreationTime, Value: now},
		{Tag: mapi.PrLastModificationTime, Value: now},
		{Tag: mapi.PrAttachLongFilename, Value: fa.Name},
		{Tag: mapi.PrAttachFilename, Value: fa.Name},
		{Tag: mapi.PrDisplayName, Value: fa.Name},
		{Tag: mapi.PrAttachDataBin, Value: content},
	}
	if fa.ContentType != "" {
		props.Set(mapi.PrAttachMimeTag, fa.ContentType)
	}
	if fa.ContentID != "" {
		props.Set(mapi.PrAttachContentID, fa.ContentID)
	}
	if fa.IsInline {
		props.Set(mapi.PrAttachFlags, int32(mapi.AttMhtmlRef))
	}
	if fa.IsContactPhoto {
		props.Set(mapi.PrAttachmentContactPhoto, true)
	}
	return props
}

// attachmentError builds a CreateAttachment error response message.
func attachmentError(code string) createAttachmentResponseMessage {
	return createAttachmentResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

func buildEmbeddedItemAttachment(st *objectstore.Store, folderID, mid int64, idx int, att oxcmail.Attachment, mailbox string, includeMime bool) oxews.ItemAttachment {
	ia := oxews.BuildItemAttachmentContentWithMime(folderID, mid, idx, att, mailbox, includeMime)
	raw := attBinProp(att.Props, mapi.PrAttachDataBin)
	if len(raw) == 0 {
		return ia
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ia
	}
	itemCls := strings.TrimSpace(parsed.Header.Get("X-Hermex-Item-Class"))
	if itemCls == "" {
		return ia
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		return ia
	}
	var mc *oxews.MimeContent
	if includeMime {
		mc = &oxews.MimeContent{CharacterSet: "UTF-8", Content: base64.StdEncoding.EncodeToString(raw)}
	}
	meta := oxews.ItemMeta{
		ItemID:    oxews.EncodeAttachmentID(folderID, mid, idx, mailbox),
		FolderID:  folderID,
		MessageID: mid,
		Mailbox:   mailbox,
		ItemClass: itemCls,
	}
	return populateTypedEmbeddedAttachment(st, ia, parsed, itemCls, body, meta, mc)
}

func populateTypedEmbeddedAttachment(st *objectstore.Store, ia oxews.ItemAttachment, parsed *mail.Message,
	itemCls string, body []byte, meta oxews.ItemMeta, mc *oxews.MimeContent) oxews.ItemAttachment {
	switch {
	case isAppointment(itemCls):
		return decodeEmbeddedCalendarAttachment(st, ia, body, meta, mc)
	case isContactClass(itemCls):
		return decodeEmbeddedContactAttachment(st, ia, body, meta, mc)
	case strings.EqualFold(itemCls, oxtask.MessageClass):
		return decodeEmbeddedTaskAttachment(ia, parsed, body, meta, mc)
	case isNoteClass(itemCls):
		note := oxews.BuildNote(meta, parsed.Header.Get("Subject"), string(body), nil, time.Now())
		note.MimeContent = mc
		ia.Message = nil
		ia.Item = &note
		return ia
	}
	return ia
}

func decodeEmbeddedCalendarAttachment(st *objectstore.Store, ia oxews.ItemAttachment, body []byte, meta oxews.ItemMeta, mc *oxews.MimeContent) oxews.ItemAttachment {
	emb, err := oxcical.Import(body, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return ia
	}
	reader, rErr := newCalendarReader(st)
	if rErr != nil {
		return ia
	}
	calMeta := reader.meta(emb)
	cal := oxews.BuildCalendarItem(meta, calMeta)
	cal.MimeContent = mc
	ia.Message = nil
	ia.CalendarItem = &cal
	return ia
}

func decodeEmbeddedContactAttachment(st *objectstore.Store, ia oxews.ItemAttachment, body []byte, meta oxews.ItemMeta, mc *oxews.MimeContent) oxews.ItemAttachment {
	emb, err := oxvcard.Import(body, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return ia
	}
	con := readContactItem(st, oxews.ItemID{FolderID: meta.FolderID, MessageID: meta.MessageID, Mailbox: meta.Mailbox}, meta.ItemID, emb, nil, false, false)
	con.MimeContent = mc
	ia.Message = nil
	ia.Contact = &con
	return ia
}

func decodeEmbeddedTaskAttachment(ia oxews.ItemAttachment, parsed *mail.Message, body []byte, meta oxews.ItemMeta, mc *oxews.MimeContent) oxews.ItemAttachment {
	tk := oxews.Task{
		ItemID:  oxews.ItemIDElem{ID: meta.ItemID},
		Subject: parsed.Header.Get("Subject"),
		Body:    &oxews.Body{BodyType: "Text", Content: string(body)},
		Status:  "NotStarted",
	}
	if payload := strings.TrimSpace(parsed.Header.Get("X-Hermex-Task")); payload != "" {
		if rawJSON, err := base64.StdEncoding.DecodeString(payload); err == nil {
			var tm embeddedTaskMeta
			if uErr := json.Unmarshal(rawJSON, &tm); uErr == nil {
				applyEmbeddedTaskMeta(&tk, tm)
			}
		}
	}
	tk.MimeContent = mc
	ia.Message = nil
	ia.Task = &tk
	return ia
}

func applyEmbeddedTaskMeta(tk *oxews.Task, tm embeddedTaskMeta) {
	if tm.Subject != "" {
		tk.Subject = tm.Subject
	}
	if tm.Importance != "" {
		tk.Importance = tm.Importance
	}
	if tm.Status != "" {
		tk.Status = tm.Status
		tk.IsComplete = tm.Status == "Completed"
	}
	if len(tm.Categories) > 0 {
		tk.Categories = &oxews.Categories{String: tm.Categories}
	}
	tk.DueDate = tm.DueDate
	tk.StartDate = tm.StartDate
}

func attBinProp(props mapi.PropertyValues, tag mapi.PropTag) []byte {
	v, ok := props.Get(tag)
	if !ok {
		return nil
	}
	if b, isBytes := v.([]byte); isBytes {
		return b
	}
	if s, isStr := v.(string); isStr {
		return []byte(s)
	}
	return nil
}
