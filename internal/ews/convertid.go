package ews

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// ConvertId (MS-OXWSCVTID) translates mailbox and public-folder identifiers
// across Exchange's six IdFormatType encodings (EwsLegacyId, EwsId, EntryId,
// HexEntryId, StoreId, and OwaId) using each store's StoreGUID and MS-OXCDATA
// EntryID binary structures.

const (
	altKindMailbox      = "AlternateId"
	altKindPublicFolder = "AlternatePublicFolderId"
	altKindPublicItem   = "AlternatePublicFolderItemId"
)

type sourceIDEntry struct {
	Kind      string
	Format    string `xml:"Format,attr"`
	ID        string `xml:"Id,attr"`
	Mailbox   string `xml:"Mailbox,attr"`
	IsArchive bool   `xml:"IsArchive,attr"`
	FolderID  string `xml:"FolderId,attr"`
	ItemID    string `xml:"ItemId,attr"`
}

type sourceIDList []sourceIDEntry

func (l *sourceIDList) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		entry := sourceIDEntry{Kind: se.Name.Local}
		if err := d.DecodeElement(&entry, &se); err != nil {
			return err
		}
		*l = append(*l, entry)
	}
}

type convertIDRequest struct {
	DestinationFormat string       `xml:"DestinationFormat,attr"`
	SourceIDs         sourceIDList `xml:"SourceIds"`
}

type convertIDResponse struct {
	XMLName  xml.Name           `xml:"http://schemas.microsoft.com/exchange/services/2006/messages ConvertIdResponse"`
	Messages []convertIDMessage `xml:"ResponseMessages>ConvertIdResponseMessage"`
}

type convertIDMessage struct {
	ResponseClass string          `xml:"ResponseClass,attr"`
	ResponseCode  string          `xml:"ResponseCode"`
	AlternateID   *alternateIDOut `xml:"AlternateId,omitempty"`
}

// alternateIDOut is the converted id in a response. It inherits the messages
// namespace from the response root, matching the format Exchange emits.
type alternateIDOut struct {
	Format   string `xml:"Format,attr"`
	ID       string `xml:"Id,attr,omitempty"`
	Mailbox  string `xml:"Mailbox,attr,omitempty"`
	FolderID string `xml:"FolderId,attr,omitempty"`
	ItemID   string `xml:"ItemId,attr,omitempty"`
}

// handleConvertId answers ConvertId, converting each source id to the requested
// destination format.
func (s *Server) handleConvertId(w http.ResponseWriter, inner []byte, sess *session) {
	var req convertIDRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "ConvertId: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	msgs := make([]convertIDMessage, 0, len(req.SourceIDs))
	for _, src := range req.SourceIDs {
		msgs = append(msgs, convertOneID(cache, sess, src, req.DestinationFormat))
	}
	writeResponse(w, convertIDResponse{Messages: msgs})
}

func convertOneID(cache *storeCache, sess *session, src sourceIDEntry, dest string) convertIDMessage {
	if !isValidIDFormat(src.Format) || !isValidIDFormat(dest) {
		return convertIDError("ErrorUnsupportedTypeForConversion")
	}
	if src.Format == dest {
		return sameFormatResult(src, dest)
	}
	switch src.Kind {
	case altKindMailbox:
		return convertMailboxID(cache, sess, src, dest)
	case altKindPublicFolder:
		return convertPublicFolderID(cache, sess, src, dest)
	case altKindPublicItem:
		return convertPublicItemID(cache, sess, src, dest)
	}
	return convertIDError("ErrorUnsupportedTypeForConversion")
}

func sameFormatResult(src sourceIDEntry, dest string) convertIDMessage {
	switch src.Kind {
	case altKindMailbox:
		return convertSuccess(&alternateIDOut{Format: dest, ID: src.ID, Mailbox: src.Mailbox})
	case altKindPublicFolder:
		return convertSuccess(&alternateIDOut{Format: dest, FolderID: src.FolderID})
	case altKindPublicItem:
		return convertSuccess(&alternateIDOut{Format: dest, FolderID: src.FolderID, ItemID: src.ItemID})
	}
	return convertIDError("ErrorUnsupportedTypeForConversion")
}

func convertMailboxID(cache *storeCache, sess *session, src sourceIDEntry, dest string) convertIDMessage {
	parsed, ok := decodeIDToken(src.Format, src.ID, false)
	if !ok {
		return convertIDError("ErrorInvalidIdMalformed")
	}
	if src.Mailbox != "" && parsed.mailbox != "" && !strings.EqualFold(src.Mailbox, parsed.mailbox) {
		return convertIDError("ErrorInvalidIdMalformed")
	}
	targetMailbox := src.Mailbox
	if targetMailbox == "" {
		targetMailbox = parsed.mailbox
	}
	st, isOwn, storeGUID, code := openAndVerifyStore(cache, sess, targetMailbox, parsed)
	if code != "" {
		return convertIDError(code)
	}
	if errCode := enrichConvertIDUID(st, &parsed); errCode != "" {
		return convertIDError(errCode)
	}
	tokenMailbox := ""
	if !isOwn {
		tokenMailbox = targetMailbox
	}
	entryBytes := encodeEntryIDBytes(storeGUID, parsed, false)
	outID := formatConvertedToken(dest, entryBytes, parsed, tokenMailbox)
	return convertSuccess(&alternateIDOut{Format: dest, ID: outID, Mailbox: src.Mailbox})
}

func convertPublicFolderID(cache *storeCache, sess *session, src sourceIDEntry, dest string) convertIDMessage {
	parsed, ok := decodeIDToken(src.Format, src.FolderID, true)
	if !ok || parsed.isItem {
		return convertIDError("ErrorInvalidIdMalformed")
	}
	if parsed.mailbox != "" && parsed.mailbox != publicMailboxToken {
		return convertIDError("ErrorInvalidIdMalformed")
	}
	_, _, storeGUID, code := openAndVerifyStore(cache, sess, publicMailboxToken, parsed)
	if code != "" {
		return convertIDError(code)
	}
	entryBytes := encodeEntryIDBytes(storeGUID, parsed, true)
	outFolder := formatConvertedToken(dest, entryBytes, parsed, publicMailboxToken)
	return convertSuccess(&alternateIDOut{Format: dest, FolderID: outFolder})
}

func validPublicPair(src sourceIDEntry) (parsedAltID, parsedAltID, bool) {
	fld, fldOK := decodeIDToken(src.Format, src.FolderID, true)
	itm, itmOK := decodeIDToken(src.Format, src.ItemID, true)
	if !fldOK || fld.isItem || !itmOK || !itm.isItem || fld.folderID != itm.folderID {
		return parsedAltID{}, parsedAltID{}, false
	}
	fldMboxOK := fld.mailbox == "" || fld.mailbox == publicMailboxToken
	itmMboxOK := itm.mailbox == "" || itm.mailbox == publicMailboxToken
	return fld, itm, fldMboxOK && itmMboxOK
}

func convertPublicItemID(cache *storeCache, sess *session, src sourceIDEntry, dest string) convertIDMessage {
	fld, itm, ok := validPublicPair(src)
	if !ok {
		return convertIDError("ErrorInvalidIdMalformed")
	}
	st, _, storeGUID, code := openAndVerifyStore(cache, sess, publicMailboxToken, itm)
	if code != "" {
		return convertIDError(code)
	}
	if errCode := enrichConvertIDUID(st, &itm); errCode != "" {
		return convertIDError(errCode)
	}
	outFld := formatConvertedToken(dest, encodeEntryIDBytes(storeGUID, fld, true), fld, publicMailboxToken)
	outItm := formatConvertedToken(dest, encodeEntryIDBytes(storeGUID, itm, true), itm, publicMailboxToken)
	return convertSuccess(&alternateIDOut{Format: dest, FolderID: outFld, ItemID: outItm})
}

func openAndVerifyStore(cache *storeCache, sess *session, targetMailbox string, parsed parsedAltID) (*objectstore.Store, bool, mapi.GUID, string) {
	st, _, isOwn, code := cache.open(sess, targetMailbox)
	if code != "" {
		return nil, false, mapi.GUID{}, code
	}
	if !isOwn {
		if aclCode := checkConvertAccess(st, sess.user, parsed); aclCode != "" {
			return nil, false, mapi.GUID{}, aclCode
		}
	}
	guid, err := st.StoreGUID()
	if err != nil {
		return nil, false, mapi.GUID{}, "ErrorInternalServerError"
	}
	if parsed.hasGUID && parsed.storeGUID != guid {
		return nil, false, mapi.GUID{}, "ErrorInvalidIdMalformed"
	}
	return st, isOwn, guid, ""
}

func checkConvertAccess(st *objectstore.Store, caller string, parsed parsedAltID) string {
	rights, err := st.ResolvePermission(parsed.folderID, caller)
	if err != nil {
		return "ErrorInternalServerError"
	}
	need := mapi.FrightsVisible
	if parsed.isItem {
		need = mapi.FrightsReadAny
	}
	if rights&need == 0 {
		return "ErrorAccessDenied"
	}
	return ""
}

func enrichConvertIDUID(st *objectstore.Store, parsed *parsedAltID) string {
	if !parsed.isItem || parsed.uid != 0 {
		return ""
	}
	uid, found, err := st.MessageUIDByID(parsed.folderID, parsed.messageID)
	if err != nil {
		return "ErrorInternalServerError"
	}
	if found {
		parsed.uid = uid
	}
	return ""
}

func convertSuccess(alt *alternateIDOut) convertIDMessage {
	return convertIDMessage{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		AlternateID:   alt,
	}
}

func convertIDError(code string) convertIDMessage {
	return convertIDMessage{ResponseClass: "Error", ResponseCode: code}
}
