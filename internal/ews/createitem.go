package ews

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/http"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/meeting"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

// --- request ---

type createItemRequest struct {
	MessageDisposition string `xml:"MessageDisposition,attr"`
	// SendMeetingInvitations says whether a created meeting's request goes to its
	// attendees: SendToNone, SendOnlyToAll or SendToAllAndSaveCopy.
	SendMeetingInvitations string `xml:"SendMeetingInvitations,attr"`
	// SavedItemFolderID names the folder a created calendar item is stored in.
	SavedItemFolderID folderRefs `xml:"SavedItemFolderId"`
	Items             struct {
		Messages          []createMessage      `xml:"Message"`
		CalendarItems     []createCalendarItem `xml:"CalendarItem"`
		Contacts          []createContact      `xml:"Contact"`
		DistributionLists []createDistList     `xml:"DistributionList"`
		Tasks             []createTask         `xml:"Task"`
		// Items are base items, which a client sends for a sticky note.
		Items             []noteItem        `xml:"Item"`
		Accept            []meetingResponse `xml:"AcceptItem"`
		TentativelyAccept []meetingResponse `xml:"TentativelyAcceptItem"`
		Decline           []meetingResponse `xml:"DeclineItem"`
		// The smart-response types ([MS-OXWSMSG] ReplyToItemType and its siblings).
		// A client sends one of these instead of a plain Message when the user
		// replies to or forwards a message; saving such a draft is the common case,
		// and dropping the element would store nothing and report nothing.
		ReplyToItem    []smartResponse `xml:"ReplyToItem"`
		ReplyAllToItem []smartResponse `xml:"ReplyAllToItem"`
		ForwardItem    []smartResponse `xml:"ForwardItem"`
		// SuppressReadReceipt declines the read receipt a received message asks for.
		SuppressReadReceipt []struct {
			ReferenceItemID refID `xml:"ReferenceItemId"`
		} `xml:"SuppressReadReceipt"`
	} `xml:"Items"`
}

type createMessage struct {
	MimeContent *oxews.MimeContent `xml:"MimeContent"`
	ItemClass   string             `xml:"ItemClass"`
	Subject     string             `xml:"Subject"`
	Sensitivity string             `xml:"Sensitivity"`
	Body        struct {
		Type    string `xml:"BodyType,attr"`
		Content string `xml:",chardata"`
	} `xml:"Body"`
	Categories struct {
		String []string `xml:"String"`
	} `xml:"Categories"`
	Importance    string      `xml:"Importance"`
	IsRead        *bool       `xml:"IsRead"`
	ToRecipients  mailboxList `xml:"ToRecipients"`
	CcRecipients  mailboxList `xml:"CcRecipients"`
	BccRecipients mailboxList `xml:"BccRecipients"`
	// From is the identity the client chose to write as. It is authorized before it
	// is used, never trusted as sent.
	From struct {
		Mailbox mailboxEntry `xml:"Mailbox"`
	} `xml:"From"`
	// Extended are the MAPI properties the client sets by field URI. They are kept
	// on the stored copy; the MIME form sent to the recipients has no room for them.
	Extended []oxews.ExtendedProperty `xml:"ExtendedProperty"`
	// RightsManagementLicenseData is read-only per [MS-OXWSCORE] 2.2.4.24; any
	// client write is rejected with ErrorInvalidPropertySet.
	RightsManagementLicenseData *oxews.RightsManagementLicenseData `xml:"RightsManagementLicenseData"`
}

// smartResponse is one reply or forward item. Outlook for Mac nests a full Message
// element inside the smart-response element, while the published schema puts the
// message fields on the element itself; both shapes are read, and the nested one wins
// when it is present.
type smartResponse struct {
	ReferenceItemID refID          `xml:"ReferenceItemId"`
	Message         *createMessage `xml:"Message"`
	// NewBodyContent is the new text only; the server adds the original below it.
	NewBodyContent *struct {
		Type    string `xml:"BodyType,attr"`
		Content string `xml:",chardata"`
	} `xml:"NewBodyContent"`
	createMessage // the flat shape: the message fields on the element itself
}

// message returns the message body a smart response carries, preferring the nested
// Message element over the fields written directly on the smart-response element.
func (s smartResponse) message() createMessage {
	if s.Message != nil {
		return *s.Message
	}
	return s.createMessage
}

type mailboxList struct {
	Mailbox []mailboxEntry `xml:"Mailbox"`
}

type mailboxEntry struct {
	Name         string `xml:"Name"`
	EmailAddress string `xml:"EmailAddress"`
}

// --- response ---

type createItemResponse struct {
	XMLName  xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CreateItemResponse"`
	Messages []itemResponseMessage `xml:"ResponseMessages>CreateItemResponseMessage"`
}

// handleCreateItem answers CreateItem. The disposition selects send and/or save:
// SendOnly delivers; SaveOnly stores a draft; SendAndSaveCopy delivers and files
// a Sent copy. The message is built into an IPM.Note and rendered by
// oxcmail.Export (never hand-rolled MIME). Bcc recipients are delivered but kept
// off the wire, the delivery message carries only To/Cc bags.
func (s *Server) handleCreateItem(w http.ResponseWriter, inner []byte, sess *session) {
	var req createItemRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateItem: invalid request", err)
		return
	}
	disp := req.MessageDisposition
	if disp == "" {
		disp = "SaveOnly"
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	if req.storesItems(disp) {
		if code := quotaCode(st); code != "" {
			writeResponse(w, req.quotaRefusal(code))
			return
		}
	}

	send := disp == "SendOnly" || disp == "SendAndSaveCopy"
	save := disp == "SaveOnly" || disp == "SendAndSaveCopy"

	if pubMsgs, handled := s.tryCreatePublicItems(sess, req, disp); handled {
		writeResponse(w, createItemResponse{Messages: pubMsgs})
		return
	}

	msgs := s.createMessages(st, sess, req, disp, send, save)
	msgs = append(msgs, s.createCalendarItems(st, sess, req)...)
	msgs = append(msgs, s.createContacts(st, req)...)
	msgs = append(msgs, s.createDistributionLists(st, req)...)
	msgs = append(msgs, s.createTasks(st, req)...)
	msgs = append(msgs, s.createNotes(st, req)...)
	msgs = append(msgs, s.createMeetingResponses(st, sess, req, send, save)...)
	msgs = append(msgs, s.createReceiptSuppressions(sess, req)...)
	writeResponse(w, createItemResponse{Messages: msgs})
}

// createReceiptSuppressions answers the SuppressReadReceipt response objects in the
// request, each of which declines one message's read receipt.
func (s *Server) createReceiptSuppressions(sess *session, req createItemRequest) []itemResponseMessage {
	if len(req.Items.SuppressReadReceipt) == 0 {
		return nil
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	msgs := make([]itemResponseMessage, 0, len(req.Items.SuppressReadReceipt))
	for _, sr := range req.Items.SuppressReadReceipt {
		msgs = append(msgs, s.suppressReadReceipt(cache, sess, sr.ReferenceItemID))
	}
	return msgs
}

// createMessages stores every message-shaped item in the request: a plain Message and the
// smart-response elements a client sends when the user replies to or forwards a message.
// A reply or forward stores the same IPM.Note, so its body takes the same path.
func (s *Server) createMessages(st *objectstore.Store, sess *session, req createItemRequest,
	disp string, send, save bool) []itemResponseMessage {
	var msgs []itemResponseMessage
	for _, m := range req.Items.Messages {
		msgs = append(msgs, s.createOneItemWithFolder(st, sess, m, req.SavedItemFolderID, disp, send, save))
	}
	return append(msgs, s.createSmartResponses(st, sess, req, disp, send, save)...)
}

// createMeetingResponses answers the meeting responses in the request ([MS-OXWSMTGS]): an
// Accept/Tentative/Decline updates the attendee's calendar and the referenced request, and
// (when the disposition sends) notifies the organizer with an iTIP REPLY. A
// SendAndSaveCopy response is kept in the caller's own Sent Items, st, as any
// other message sent with that disposition is ([MS-OXWSCDATA] MessageDispositionType).
func (s *Server) createMeetingResponses(st *objectstore.Store, sess *session, req createItemRequest, send, save bool) []itemResponseMessage {
	var sentCopy func([]byte)
	if send && save {
		sentCopy = sentItemsCopy(st)
	}
	var msgs []itemResponseMessage
	for _, r := range []struct {
		items    []meetingResponse
		response int32
	}{
		{req.Items.Accept, meeting.ResponseAccepted},
		{req.Items.TentativelyAccept, meeting.ResponseTentative},
		{req.Items.Decline, meeting.ResponseDeclined},
	} {
		for _, mr := range r.items {
			msgs = append(msgs, s.meetingRespond(sess, mr, r.response, send, sentCopy))
		}
	}
	return msgs
}

// createOneItem builds one outgoing message, sends it when the disposition asks,
// and files the copy the disposition asks for.
func (s *Server) createOneItem(st *objectstore.Store, sess *session, m createMessage,
	disp string, send, save bool) itemResponseMessage {
	return s.createItemWith(st, sess, m, disp, send, save, nil)
}

func (s *Server) createOneItemWithFolder(st *objectstore.Store, sess *session, m createMessage,
	refs folderRefs, disp string, send, save bool) itemResponseMessage {
	if m.MimeContent != nil {
		return s.createMessageFromMime(st, sess, m, refs, disp, send, save)
	}
	return s.createItemWithFolder(st, sess, m, refs, disp, send, save, nil)
}

// renderCreated builds the IPM.Note a created message stands for, lets complete
// finish it when given, and renders it with oxcmail.Export.
func (s *Server) renderCreated(m createMessage, representing, sender string,
	complete func(*oxcmail.Message)) ([]byte, error) {
	out := oxews.BuildOutgoing(oxews.OutgoingInput{
		From:      representing,
		Sender:    sender,
		Subject:   m.Subject,
		Body:      m.Body.Content,
		BodyType:  m.Body.Type,
		To:        toMailboxes(m.ToRecipients),
		Cc:        toMailboxes(m.CcRecipients),
		MessageID: newMessageID(s.hostname),
		Sent:      time.Now(),
	})
	if complete != nil {
		complete(out)
	}
	return oxcmail.Export(out, oxcmail.Options{})
}

// createItemWith is createOneItem with a step that completes the built message
// before it is rendered (a smart response adds the original there); nil adds none.
func (s *Server) createItemWith(st *objectstore.Store, sess *session, m createMessage,
	disp string, send, save bool, complete func(*oxcmail.Message)) itemResponseMessage {
	return s.createItemWithFolder(st, sess, m, folderRefs{}, disp, send, save, complete)
}

var errInvalidSaveFolder = errors.New("invalid save folder")

func (s *Server) createItemWithFolder(st *objectstore.Store, sess *session, m createMessage,
	refs folderRefs, disp string, send, save bool, complete func(*oxcmail.Message)) itemResponseMessage {
	if m.RightsManagementLicenseData != nil {
		return itemError("ErrorInvalidPropertySet")
	}
	// A From the caller holds no send-as or send-on-behalf right to is refused with
	// the code Exchange gives it, which tells the client the sending account is the
	// problem rather than access to the folder.
	representing, sender, ok := s.resolveSender(sess.user, m.From.Mailbox.EmailAddress)
	if !ok {
		return itemError("ErrorSendAsDenied")
	}
	return s.persistOrSendCreatedItem(st, sess, m, refs, disp, representing, sender, send, save, complete)
}

func (s *Server) persistOrSendCreatedItem(st *objectstore.Store, sess *session, m createMessage,
	refs folderRefs, disp, representing, sender string, send, save bool, complete func(*oxcmail.Message)) itemResponseMessage {
	ext, code := extendedValues(st, m.Extended)
	if code != "" {
		return itemError(code)
	}
	msg, raw, err := s.buildAndExportCreated(st, m, representing, sender, ext, complete)
	if err != nil {
		return itemError("ErrorInternalServerError")
	}
	var meta votingMeta
	if send {
		if rm, handled := s.tryCreateItemRecall(st, m, msg, representing); handled {
			return rm
		}
		code, keepOwnCopy, voteMeta := s.sendCreatedItemWithVoting(st, sess, m, msg)
		if code != "" {
			return itemError(code)
		}
		meta = voteMeta
		save = save && keepOwnCopy
	}
	rm := itemResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Items: &itemsWrap{}}
	if !save {
		return rm
	}
	sentID, fErr := fileCreatedItemReturnID(st, refs, raw, disp, m, ext, rm.Items)
	if code := reportFileCreatedErr(st, fErr, send); code != "" {
		return itemError(code)
	}
	if send {
		s.trackSentVoting(st, sess.user, sentID, meta)
	}
	return rm
}

func (s *Server) buildAndExportCreated(st *objectstore.Store, m createMessage, representing, sender string, ext mapi.PropertyValues, complete func(*oxcmail.Message)) (*oxcmail.Message, []byte, error) {
	msg := s.buildCreatedMessage(m, representing, sender, ext, complete)
	opt := oxcmail.Options{}
	if len(ext) > 0 {
		opt = st.ExportOptions()
	}
	raw, err := oxcmail.Export(msg, opt)
	return msg, raw, err
}

func (s *Server) buildCreatedMessage(m createMessage, representing, sender string, ext mapi.PropertyValues, complete func(*oxcmail.Message)) *oxcmail.Message {
	out := oxews.BuildOutgoing(oxews.OutgoingInput{
		From:      representing,
		Sender:    sender,
		Subject:   m.Subject,
		Body:      m.Body.Content,
		BodyType:  m.Body.Type,
		To:        toMailboxes(m.ToRecipients),
		Cc:        toMailboxes(m.CcRecipients),
		MessageID: newMessageID(s.hostname),
		Sent:      time.Now(),
	})
	if m.ItemClass != "" {
		out.Props.Set(mapi.PrMessageClass, m.ItemClass)
	}
	for i := range ext {
		out.Props.Set(ext[i].Tag, ext[i].Value)
	}
	if complete != nil {
		complete(out)
	}
	return out
}

func reportFileCreatedErr(st *objectstore.Store, err error, send bool) string {
	if err == nil {
		return ""
	}
	if !send {
		if errors.Is(err, errInvalidSaveFolder) {
			return "ErrorFolderNotFound"
		}
		return "ErrorItemSave"
	}
	st.LogSwallowedError("ews.file_sent_copy", err)
	return ""
}

// fileCreatedItemReturnID stores the copy the disposition asks for and returns its message ID.
func fileCreatedItemReturnID(st *objectstore.Store, refs folderRefs, raw []byte, disp string,
	m createMessage, ext mapi.PropertyValues, items *itemsWrap) (int64, error) {
	folder, explicit, code := resolveMessageSaveFolder(st, refs, disp)
	if code != "" {
		return 0, errInvalidSaveFolder
	}
	flags := int64(objectstore.FlagSeen)
	if disp == "SaveOnly" && (!explicit || folder == int64(mapi.PrivateFIDDraft)) {
		flags = objectstore.FlagDraft
		if m.IsRead != nil && *m.IsRead {
			flags |= objectstore.FlagSeen
		}
	}
	info, err := st.AppendMessage(folder, raw, time.Now(), flags)
	if err != nil {
		return 0, err
	}
	if err := applyCreatedMessageOverlays(st, info.ID, m, ext); err != nil {
		return 0, err
	}
	if info, err = st.ReindexMessage(info.ID); err != nil {
		return 0, err
	}
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: folder, MessageID: info.ID, UID: info.UID})
	items.Messages = []oxews.Message{{ItemID: oxews.ItemIDElem{ID: id, ChangeKey: changeKey(st, info.ID)}}}
	return info.ID, nil
}

func (s *Server) tryCreatePublicItems(sess *session, req createItemRequest, disp string) ([]itemResponseMessage, bool) {
	if disp != "SaveOnly" || (len(req.SavedItemFolderID.Folders) == 0 && len(req.SavedItemFolderID.Distinguished) == 0) {
		return nil, false
	}
	targets := resolveTargets(req.SavedItemFolderID)
	if len(targets) == 0 || targets[0].mailbox != publicMailboxToken {
		return nil, false
	}
	if !targets[0].ok {
		return []itemResponseMessage{itemError(targets[0].code)}, true
	}
	return s.savePublicPostBatch(sess, targets[0].fid, req.Items.Messages), true
}

func (s *Server) savePublicPostBatch(sess *session, fid int64, items []createMessage) []itemResponseMessage {
	cache := s.newStoreCache()
	defer cache.closeAll()
	st, _, _, code := cache.open(sess, publicMailboxToken)
	if code == codePublicAbsent {
		return []itemResponseMessage{itemError("ErrorFolderNotFound")}
	}
	if code != "" {
		return []itemResponseMessage{itemError(code)}
	}
	if cErr := folderCreateAccess(st, fid, sess.user); cErr != "" {
		return []itemResponseMessage{itemError(cErr)}
	}
	msgs := make([]itemResponseMessage, 0, len(items))
	for _, m := range items {
		msgs = append(msgs, s.savePublicPostItem(st, sess, fid, m))
	}
	return msgs
}

func (s *Server) savePublicPostItem(st *objectstore.Store, sess *session, fid int64, m createMessage) itemResponseMessage {
	representing, sender, ok := s.resolveSender(sess.user, m.From.Mailbox.EmailAddress)
	if !ok {
		return itemError("ErrorSendAsDenied")
	}
	ext, code := extendedValues(st, m.Extended)
	if code != "" {
		return itemError(code)
	}
	raw, err := s.renderCreated(m, representing, sender, nil)
	if err != nil {
		return itemError("ErrorInternalServerError")
	}
	info, err := st.AppendPost(fid, raw, time.Now(), objectstore.FlagSeen, objectstore.PostMeta{
		CreatorEmail: sess.user,
		ConvTopic:    m.Subject,
	})
	if err != nil {
		return itemError("ErrorItemSave")
	}
	if info, err = storeExtended(st, info, ext); err != nil {
		return itemError("ErrorItemSave")
	}
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: info.ID, UID: info.UID, Mailbox: publicMailboxToken})
	return itemResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Items: &itemsWrap{Messages: []oxews.Message{{ItemID: oxews.ItemIDElem{ID: id, ChangeKey: changeKey(st, info.ID)}}}},
	}
}

// storeExtended writes the client's extended properties onto a filed message and
// indexes it again, so its IMAP form is read from the properties it now holds.
func storeExtended(st *objectstore.Store, info objectstore.MessageInfo, ext mapi.PropertyValues) (objectstore.MessageInfo, error) {
	if len(ext) == 0 {
		return info, nil
	}
	if err := st.SetMessageProperties(info.ID, ext); err != nil {
		return info, err
	}
	return st.ReindexMessage(info.ID)
}

// itemError builds an error response message with the given EWS response code.
func itemError(code string) itemResponseMessage {
	return itemResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// toMailboxes converts request mailboxes to oxews mailboxes.
func toMailboxes(list mailboxList) []oxews.Mailbox {
	out := make([]oxews.Mailbox, 0, len(list.Mailbox))
	for _, m := range list.Mailbox {
		out = append(out, oxews.Mailbox{Name: m.Name, EmailAddress: m.EmailAddress})
	}
	return out
}

// recipientEmails collects every To/Cc/Bcc address (Bcc is delivered but never
// placed on the wire copy).
func recipientEmails(m createMessage) []string {
	var out []string
	for _, list := range []mailboxList{m.ToRecipients, m.CcRecipients, m.BccRecipients} {
		for _, mb := range list.Mailbox {
			if mb.EmailAddress != "" {
				out = append(out, mb.EmailAddress)
			}
		}
	}
	return out
}

// newMessageID mints an opaque RFC 5322 Message-ID for an outgoing message.
func newMessageID(host string) string {
	if host == "" {
		host = "hermex"
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "<" + hex.EncodeToString(b) + "@" + host + ">"
}
