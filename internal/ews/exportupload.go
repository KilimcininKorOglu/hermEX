package ews

import (
	"strconv"

	"encoding/base64"
	"encoding/xml"
	"errors"
	"hermex/internal/directory"
	"net/http"
	"strings"

	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

type exportItemsRequest struct {
	ItemIDs itemRefs `xml:"ItemIds"`
}

type exportItemsResponse struct {
	XMLName  xml.Name                 `xml:"http://schemas.microsoft.com/exchange/services/2006/messages ExportItemsResponse"`
	Messages []exportItemsResponseMsg `xml:"ResponseMessages>ExportItemsResponseMessage"`
}

type exportItemsResponseMsg struct {
	ResponseClass string            `xml:"ResponseClass,attr"`
	ResponseCode  string            `xml:"ResponseCode"`
	ItemID        *oxews.ItemIDElem `xml:"ItemId,omitempty"`
	Data          string            `xml:"Data,omitempty"`
}

func (s *Server) handleExportItems(w http.ResponseWriter, inner []byte, sess *session) {
	var req exportItemsRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "ExportItems: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	msgs := make([]exportItemsResponseMsg, 0, len(req.ItemIDs.Items))
	for i := range req.ItemIDs.Items {
		token, code := resolveItemRef(cache, sess, req.ItemIDs.Items[i])
		if code != "" {
			msgs = append(msgs, exportError(code))
			continue
		}
		msgs = append(msgs, s.exportOneItem(cache, sess, token))
	}
	writeResponse(w, exportItemsResponse{Messages: msgs})
}

func (s *Server) exportOneItem(cache *storeCache, sess *session, token string) exportItemsResponseMsg {
	id, err := oxews.DecodeItemID(token)
	if err != nil {
		return exportError("ErrorInvalidId")
	}
	st, code := openReadable(cache, sess, id)
	if code != "" {
		return exportError(code)
	}
	if !s.isOwnMailbox(sess, id.Mailbox) && checkPrivateItemAccess(st, id.Mailbox, sess.user, id.MessageID) != "" {
		return exportError("ErrorAccessDenied")
	}
	if code := s.checkItemActionIRM(st, id.MessageID, nil, sess.user, irm.ActionExport); code != "" {
		return exportError(code)
	}
	raw, err := st.ExportMessageFX(id.MessageID)
	if err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return exportError("ErrorItemNotFound")
		}
		return exportError("ErrorInternalServerError")
	}
	s.auditEWSMailboxAction(sess, id.Mailbox, s.isOwnMailbox(sess, id.Mailbox), directory.MailboxAuditActionExport, map[string]any{
		"message_id": token,
		"folder":     strconv.FormatInt(id.FolderID, 10),
		"format":     "ews_export",
	})
	return exportItemsResponseMsg{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		ItemID:        &oxews.ItemIDElem{ID: token, ChangeKey: changeKey(st, id.MessageID)},
		Data:          base64.StdEncoding.EncodeToString(raw),
	}
}

func exportError(code string) exportItemsResponseMsg {
	return exportItemsResponseMsg{ResponseClass: "Error", ResponseCode: code}
}

type uploadItemsRequest struct {
	Items struct {
		List []uploadItemXML `xml:"Item"`
	} `xml:"Items"`
}

type uploadItemXML struct {
	CreateAction   string     `xml:"CreateAction,attr"`
	IsAssociated   bool       `xml:"IsAssociated,attr"`
	ParentFolderID folderRefs `xml:"ParentFolderId"`
	ItemID         *refID     `xml:"ItemId"`
	Data           string     `xml:"Data"`
}

type uploadItemsResponse struct {
	XMLName  xml.Name                 `xml:"http://schemas.microsoft.com/exchange/services/2006/messages UploadItemsResponse"`
	Messages []uploadItemsResponseMsg `xml:"ResponseMessages>UploadItemsResponseMessage"`
}

type uploadItemsResponseMsg struct {
	ResponseClass string            `xml:"ResponseClass,attr"`
	ResponseCode  string            `xml:"ResponseCode"`
	ItemID        *oxews.ItemIDElem `xml:"ItemId,omitempty"`
}

func (s *Server) handleUploadItems(w http.ResponseWriter, inner []byte, sess *session) {
	var req uploadItemsRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UploadItems: invalid request", err)
		return
	}
	if code, msg := validateUploadBatch(req.Items.List); code != "" {
		s.soapFault(w, code, msg, nil)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	msgs := make([]uploadItemsResponseMsg, 0, len(req.Items.List))
	for i := range req.Items.List {
		msgs = append(msgs, uploadOneItem(cache, sess, req.Items.List[i]))
	}
	writeResponse(w, uploadItemsResponse{Messages: msgs})
}

func validateUploadBatch(items []uploadItemXML) (string, string) {
	if len(items) == 0 {
		return "ErrorInvalidRequest", "UploadItems: empty Items list"
	}
	for i := range items {
		it := items[i]
		act, ok := parseUploadAction(it.CreateAction)
		if !ok {
			return "ErrorInvalidRequest", "UploadItems: invalid CreateAction"
		}
		if act == objectstore.UploadUpdate && (it.ItemID == nil || strings.TrimSpace(it.ItemID.ID) == "") {
			return "ErrorInvalidRequest", "UploadItems: Update requires ItemId"
		}
	}
	return "", ""
}

func parseUploadAction(raw string) (objectstore.UploadAction, bool) {
	switch raw {
	case "CreateNew":
		return objectstore.UploadCreateNew, true
	case "Update":
		return objectstore.UploadUpdate, true
	case "UpdateOrCreate":
		return objectstore.UploadUpdateOrCreate, true
	}
	return "", false
}

func uploadOneItem(cache *storeCache, sess *session, it uploadItemXML) uploadItemsResponseMsg {
	action, okAct := parseUploadAction(it.CreateAction)
	if !okAct {
		return uploadError("ErrorInvalidRequest")
	}
	tgt, st, isOwn, code := openUploadTarget(cache, sess, it.ParentFolderID, action)
	if code != "" {
		return uploadError(code)
	}
	if code := quotaCode(st); code != "" {
		return uploadError(code)
	}
	rawFX, okB64 := decodeMimeBase64(it.Data)
	if !okB64 {
		return uploadError("ErrorInvalidRequest")
	}
	existingID, idCode := resolveUploadExistingID(st, tgt.fid, action, it.ItemID)
	if idCode != "" {
		return uploadError(idCode)
	}
	info, err := st.UploadMessageFX(tgt.fid, existingID, action, it.IsAssociated, rawFX)
	if err != nil {
		return uploadError(mapUploadFXErr(err))
	}
	resID := oxews.EncodeItemID(oxews.ItemID{
		FolderID:  tgt.fid,
		MessageID: info.ID,
		UID:       info.UID,
		Mailbox:   delegatedMailbox(tgt, isOwn),
	})
	return uploadItemsResponseMsg{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		ItemID:        &oxews.ItemIDElem{ID: resID, ChangeKey: changeKey(st, info.ID)},
	}
}

func openUploadTarget(cache *storeCache, sess *session, refs folderRefs, action objectstore.UploadAction) (folderTarget, *objectstore.Store, bool, string) {
	targets := resolveTargets(refs)
	if len(targets) != 1 || !targets[0].ok {
		return folderTarget{}, nil, false, "ErrorFolderNotFound"
	}
	tgt := targets[0]
	st, folders, isOwn, code := cache.openTarget(sess, tgt)
	if code != "" {
		return folderTarget{}, nil, false, code
	}
	if !uploadFolderExists(st, tgt.fid, folders) {
		return folderTarget{}, nil, false, "ErrorFolderNotFound"
	}
	if !isOwn {
		need := mapi.FrightsCreate
		if action == objectstore.UploadUpdate || action == objectstore.UploadUpdateOrCreate {
			need = mapi.FrightsCreate | mapi.FrightsEditAny
		}
		rights, err := st.ResolvePermission(tgt.fid, sess.user)
		if err != nil || rights&need == 0 {
			return folderTarget{}, nil, false, "ErrorAccessDenied"
		}
	}
	return tgt, st, isOwn, ""
}

func uploadFolderExists(st *objectstore.Store, fid int64, folders []objectstore.FolderInfo) bool {
	for i := range folders {
		if folders[i].ID == fid {
			return true
		}
	}
	info, ok, err := st.FolderInfoByID(fid)
	return err == nil && ok && info.ID == fid
}

func resolveUploadExistingID(st *objectstore.Store, folderID int64, action objectstore.UploadAction, ref *refID) (int64, string) {
	if action == objectstore.UploadCreateNew || ref == nil || strings.TrimSpace(ref.ID) == "" {
		return 0, ""
	}
	dec, err := oxews.DecodeItemID(ref.ID)
	if err != nil {
		return 0, "ErrorInvalidId"
	}
	if dec.FolderID != folderID {
		return 0, "ErrorItemNotFound"
	}
	if ref.ChangeKey != "" {
		if ckCode := checkChangeKey(st, dec.MessageID, ref.ChangeKey, conflictNeverOverwrite); ckCode != "" {
			return 0, ckCode
		}
	}
	return dec.MessageID, ""
}

func mapUploadFXErr(err error) string {
	switch {
	case errors.Is(err, objectstore.ErrNotFound):
		return "ErrorItemNotFound"
	case errors.Is(err, objectstore.ErrQuotaExceeded):
		return "ErrorQuotaExceeded"
	default:
		return "ErrorCorruptData"
	}
}

func uploadError(code string) uploadItemsResponseMsg {
	return uploadItemsResponseMsg{ResponseClass: "Error", ResponseCode: code}
}
