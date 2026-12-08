package ews

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

// createAttachmentRequest is the MS-OXWSATT CreateAttachment request: a parent
// item id plus the attachments to add. Only FileAttachment is consumed (matching
// the reference); an ItemAttachment on input is reported unsupported.
type createAttachmentRequest struct {
	ParentItemID refID `xml:"ParentItemId"`
	Attachments  struct {
		Files []reqFileAttachment `xml:"FileAttachment"`
		Items []struct{}          `xml:"ItemAttachment"`
	} `xml:"Attachments"`
}

// reqFileAttachment is the subset of <t:FileAttachment> CreateAttachment reads.
// ContentType and ContentId are set so a later GetAttachment round-trips them
// (the store's GetAttachment reads Pr_AttachMimeTag/Pr_AttachContentId back).
type reqFileAttachment struct {
	Name           string `xml:"Name"`
	ContentType    string `xml:"ContentType"`
	ContentID      string `xml:"ContentId"`
	IsInline       bool   `xml:"IsInline"`
	IsContactPhoto bool   `xml:"IsContactPhoto"`
	Content        string `xml:"Content"` // base64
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

// handleCreateAttachment answers CreateAttachment: each FileAttachment is written
// to the parent message as a single by-value attachment, and its new
// AttachmentId is returned (one CreateAttachmentResponseMessage per attachment,
// per MS-OXWSATT 3.1.4.1). The id encodes (message, position): a new attachment
// is always last in the message's attachment_id order (AUTOINCREMENT + the
// ORDER BY in OpenMessage), so its position is the message's prior attachment
// count plus the number created so far in this request, the same positional
// scheme GetAttachment decodes. After writing, the parent's change number is
// advanced (matching the reference's re-save) so ICS content sync observes the
// new attachment. Operates on the requester's own mailbox, as GetAttachment does.
//
// Deviations / v1 gaps: ItemAttachment input (an embedded item) is not supported;
// the ParentItemId ChangeKey is ignored (no optimistic-concurrency check); and the
// positional id is not stable across deletion of a lower-positioned attachment,
// the whole attachment surface (GetAttachment/DeleteAttachment) decodes positions,
// so a stable attach-number id cannot be introduced here in isolation.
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

	// The parent id self-encodes its mailbox; attaching to a delegated item is gated on
	// edit access to its folder (reference: CreateAttachment checks frightsEditAny on
	// the parent item's folder).
	cache := s.newStoreCache()
	defer cache.closeAll()
	parent, st, baseCount, code := s.openAttachmentParent(cache, sess, req.ParentItemID.ID)
	if code != "" {
		// Fail every requested attachment with one shared response code, since the
		// parent itself is unusable.
		msgs := make([]createAttachmentResponseMessage, total)
		for i := range msgs {
			msgs[i] = attachmentError(code)
		}
		writeResponse(w, createAttachmentResponse{Messages: msgs})
		return
	}

	var msgs []createAttachmentResponseMessage
	created := 0
	for _, fa := range req.Attachments.Files {
		resp, ok := s.createOneAttachment(st, sess, parent, fa, baseCount+created)
		if ok {
			created++
		}
		msgs = append(msgs, resp)
	}
	for range req.Attachments.Items {
		msgs = append(msgs, createAttachmentResponseMessage{ResponseClass: "Error", ResponseCode: "ErrorInvalidRequest"})
	}

	if created > 0 {
		if err := st.ModifyMessageProperties(parent.MessageID, mapi.PropertyValues{
			{Tag: mapi.PrLastModificationTime, Value: mapi.UnixToNTTime(time.Now())},
		}); err != nil {
			s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
			return
		}
	}
	writeResponse(w, createAttachmentResponse{Messages: msgs})
}

// openAttachmentParent resolves the parent item, opens its gated store, and
// reports how many attachments it already carries (a new attachment is always
// last, so that count is the first new position). A non-empty code refuses the
// whole request.
func (s *Server) openAttachmentParent(cache *storeCache, sess *session, parentID string) (oxews.ItemID, *objectstore.Store, int, string) {
	parent, err := oxews.DecodeItemID(parentID)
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
	return parent, st, len(msg.Attachments), ""
}

// createOneAttachment stores one file attachment on the parent item and reports
// whether it was created.
func (s *Server) createOneAttachment(st *objectstore.Store, sess *session, parent oxews.ItemID,
	fa reqFileAttachment, index int) (createAttachmentResponseMessage, bool) {
	content, err := base64.StdEncoding.DecodeString(fa.Content)
	if err != nil {
		return attachmentError("ErrorInvalidRequest"), false
	}
	// Bytes a client hands us to store never pass through delivery, so this is
	// the only point they can be scanned. A hit is quarantined and the
	// attachment is refused rather than parked in the mailbox.
	if mta.ScanStored(s.accounts, sess.user, fa.Name, content, time.Now()) {
		return attachmentError("ErrorItemSave"), false
	}
	if _, _, err := st.CreateAttachment(parent.MessageID, attachmentProps(fa, content)); err != nil {
		return attachmentError("ErrorItemSave"), false
	}
	if fa.IsContactPhoto {
		var hasPic mapi.PropertyValues
		if err := setNamedContactValue(st, &hasPic, mapi.NameHasPicture, mapi.PtBoolean, true); err != nil {
			st.LogSwallowedError("ews.contact_photo_flag", err)
		} else if err := st.ModifyMessageProperties(parent.MessageID, hasPic); err != nil {
			st.LogSwallowedError("ews.contact_photo_save", err)
		}
	}
	id := oxews.EncodeAttachmentID(parent.FolderID, parent.MessageID, index, parent.Mailbox)
	return createAttachmentResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Attachments: &attachmentsWrap{Files: []oxews.FileAttachment{{AttachmentID: oxews.AttachmentIDElem{ID: id}}}},
	}, true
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
