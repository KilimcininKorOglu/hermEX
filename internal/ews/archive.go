package ews

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

const archiveEssdnPrefix = "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=archive-"

func (s *Server) archiveForUser(user string) (directory.ArchiveInfo, bool) {
	ar, ok := s.accounts.(directory.ArchiveResolver)
	if !ok {
		return directory.ArchiveInfo{}, false
	}
	info, found, err := ar.GetArchiveInfo(user)
	if err != nil || !found || !info.Enabled || info.GUID == "" {
		return directory.ArchiveInfo{}, false
	}
	return info, true
}

func (s *Server) poxAlternativeMailboxes(ctx context.Context, host, user string, mapiHTTP bool) []adAlternativeMailbox {
	var out []adAlternativeMailbox
	if info, ok := s.archiveForUser(user); ok {
		entry := adAlternativeMailbox{
			Type:        "Archive",
			DisplayName: info.DisplayName,
		}
		// [MS-OXDSCLI] §2.2.4.1.1.2.5: SmtpAddress and LegacyDN/Server are mutually exclusive.
		if mapiHTTP {
			entry.SmtpAddress = strings.ToLower(info.GUID) + "@" + directory.AddressDomain(user)
		} else {
			entry.LegacyDN = archiveEssdnPrefix + strings.ToLower(info.GUID)
			entry.Server = host
		}
		out = append(out, entry)
	}
	for _, del := range s.discoverDelegateMailboxes(ctx, user, true) {
		entry := adAlternativeMailbox{
			Type:        "Delegate",
			DisplayName: del.DisplayName,
		}
		if mapiHTTP {
			entry.SmtpAddress = del.Address
		} else {
			entry.LegacyDN = delegateEssdnPrefix + del.Address
			entry.Server = host
		}
		out = append(out, entry)
	}
	return out
}

func (s *Server) formatAlternateMailboxSetting(ctx context.Context, host, user string) (string, bool) {
	var parts []string
	if info, ok := s.archiveForUser(user); ok {
		smtp := strings.ToLower(info.GUID) + "@" + directory.AddressDomain(user)
		legacyDN := archiveEssdnPrefix + strings.ToLower(info.GUID)
		parts = append(parts, formatAlternateMailboxXML("Archive", info.DisplayName, legacyDN, host, smtp))
	}
	for _, del := range s.discoverDelegateMailboxes(ctx, user, true) {
		parts = append(parts, formatAlternateMailboxXML("Delegate", del.DisplayName, delegateEssdnPrefix+del.Address, host, del.Address))
	}
	if len(parts) == 0 {
		return "", false
	}
	return `<UserSetting i:type="AlternateMailboxCollectionSetting">` +
		`<Name>AlternateMailboxes</Name>` +
		`<AlternateMailboxes>` + strings.Join(parts, "") + `</AlternateMailboxes></UserSetting>`, true
}

func formatAlternateMailboxXML(typ, displayName, legacyDN, server, smtp string) string {
	return `<AlternateMailbox>` +
		`<Type>` + xmlEscapeString(typ) + `</Type>` +
		`<DisplayName>` + xmlEscapeString(displayName) + `</DisplayName>` +
		`<LegacyDN>` + xmlEscapeString(legacyDN) + `</LegacyDN>` +
		`<Server>` + xmlEscapeString(server) + `</Server>` +
		`<SmtpAddress>` + xmlEscapeString(smtp) + `</SmtpAddress>` +
		`</AlternateMailbox>`
}

func archiveQuotaBytes(s *Server, user, mailbox string) int64 {
	if mailbox != archiveMailboxToken {
		return 0
	}
	info, ok := s.archiveForUser(user)
	if !ok || info.QuotaKB <= 0 {
		return 0
	}
	return info.QuotaKB * 1024
}

func moveCopyCrossStore(srcSt *objectstore.Store, dest moveCopyDest, id oxews.ItemID, remove bool) itemResponseMessage {
	var info objectstore.MessageInfo
	var err error
	if remove {
		info, err = objectstore.MoveMessageCrossStore(srcSt, dest.st, id.FolderID, id.MessageID, dest.fid, dest.quotaBytes)
	} else {
		info, err = objectstore.CopyMessageCrossStore(srcSt, dest.st, id.FolderID, id.MessageID, dest.fid)
	}
	if errors.Is(err, objectstore.ErrQuotaExceeded) {
		return itemError("ErrorQuotaExceeded")
	}
	if err != nil {
		return itemError("ErrorItemNotFound")
	}
	newID := oxews.EncodeItemID(oxews.ItemID{FolderID: dest.fid, MessageID: info.ID, UID: info.UID, Mailbox: dest.mailbox})
	return itemResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Items: movedObject(dest.st, info.ID, oxews.ItemIDElem{ID: newID, ChangeKey: changeKey(dest.st, info.ID)}),
	}
}

// --- ArchiveItem ([MS-OXWSARCH]) ---

type archiveItemRequest struct {
	ArchiveSourceFolderID folderRefs `xml:"ArchiveSourceFolderId"`
	ItemIDs               itemRefs   `xml:"ItemIds"`
}

type archiveItemResponse struct {
	XMLName  xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages ArchiveItemResponse"`
	Messages []itemResponseMessage `xml:"ResponseMessages>ArchiveItemResponseMessage"`
}

// handleArchiveItem answers [MS-OXWSARCH] ArchiveItem: moves items from the
// primary mailbox into the caller's enabled Online Archive, mirroring the
// relative folder path beneath IPM_SUBTREE.
func validateArchiveSource(req archiveItemRequest) (folderTarget, string) {
	targets := resolveTargets(req.ArchiveSourceFolderID)
	if len(targets) != 1 || !targets[0].ok {
		return folderTarget{}, "ErrorInvalidRequest"
	}
	if targets[0].mailbox == publicMailboxToken {
		return folderTarget{}, "ErrorCannotArchiveItemsInPublicFolders"
	}
	if targets[0].mailbox == archiveMailboxToken {
		return folderTarget{}, "ErrorCannotArchiveItemsInArchiveMailbox"
	}
	return targets[0], ""
}

func (s *Server) handleArchiveItem(w http.ResponseWriter, inner []byte, sess *session) {
	var req archiveItemRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "ArchiveItem: invalid request", err)
		return
	}
	srcTarget, errCode := validateArchiveSource(req)
	if errCode != "" {
		writeResponse(w, archiveItemResponse{Messages: []itemResponseMessage{itemError(errCode)}})
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	archSt, _, _, code := cache.open(sess, archiveMailboxToken)
	if code != "" {
		writeResponse(w, archiveItemResponse{Messages: []itemResponseMessage{itemError(code)}})
		return
	}
	srcSt, _, _, srcCode := cache.openTarget(sess, srcTarget)
	if srcCode != "" {
		writeResponse(w, archiveItemResponse{Messages: []itemResponseMessage{itemError(srcCode)}})
		return
	}
	dest, errCode := buildArchiveDest(s, sess.user, srcSt, archSt, srcTarget.fid)
	if errCode != "" {
		writeResponse(w, archiveItemResponse{Messages: []itemResponseMessage{itemError(errCode)}})
		return
	}
	msgs := make([]itemResponseMessage, 0, len(req.ItemIDs.Items))
	for i := range req.ItemIDs.Items {
		ref := req.ItemIDs.Items[i]
		token, refCode := resolveItemRef(cache, sess, ref)
		if refCode != "" {
			msgs = append(msgs, itemError(refCode))
			continue
		}
		msgs = append(msgs, s.archiveOneItem(srcSt, srcTarget.fid, dest, token, ref.ChangeKey))
	}
	writeResponse(w, archiveItemResponse{Messages: msgs})
}

func buildArchiveDest(s *Server, user string, srcSt, archSt *objectstore.Store, srcFID int64) (moveCopyDest, string) {
	rel, err := srcSt.FolderRelPath(srcFID)
	if err != nil {
		return moveCopyDest{}, "ErrorFolderNotFound"
	}
	dstFID, err := archSt.EnsureArchiveFolderPath(rel)
	if err != nil {
		return moveCopyDest{}, "ErrorInternalServerError"
	}
	return moveCopyDest{
		st:         archSt,
		fid:        dstFID,
		mailbox:    archiveMailboxToken,
		isOwn:      true,
		quotaBytes: archiveQuotaBytes(s, user, archiveMailboxToken),
	}, ""
}

func (s *Server) archiveOneItem(srcSt *objectstore.Store, srcFID int64, dest moveCopyDest, rawItemID, reqChangeKey string) itemResponseMessage {
	id, err := oxews.DecodeItemID(rawItemID)
	if err != nil {
		return itemError("ErrorInvalidRequest")
	}
	if id.Mailbox == archiveMailboxToken {
		return itemError("ErrorCannotArchiveItemsInArchiveMailbox")
	}
	if id.Mailbox == publicMailboxToken {
		return itemError("ErrorCannotArchiveItemsInPublicFolders")
	}
	if id.Mailbox != "" {
		return itemError("ErrorAccessDenied")
	}
	if id.FolderID != srcFID {
		return itemError("ErrorItemNotFound")
	}
	if reqChangeKey != "" {
		if ckCode := checkChangeKey(srcSt, id.MessageID, reqChangeKey, conflictNeverOverwrite); ckCode != "" {
			return itemError(ckCode)
		}
	}
	return moveCopyCrossStore(srcSt, dest, id, true)
}

// --- CreateFolderPath ([MS-OXWSARCH]) ---

type createFolderPathRequest struct {
	ParentFolderID     folderRefs `xml:"ParentFolderId"`
	RelativeFolderPath struct {
		Folders []newFolderXML `xml:",any"`
	} `xml:"RelativeFolderPath"`
}

type createFolderPathResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CreateFolderPathResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>CreateFolderPathResponseMessage"`
}

// handleCreateFolderPath answers [MS-OXWSARCH] CreateFolderPath: ensures a
// multi-segment folder path exists under ParentFolderId in either primary or archive.
func (s *Server) handleCreateFolderPath(w http.ResponseWriter, inner []byte, sess *session) {
	var req createFolderPathRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateFolderPath: invalid request", err)
		return
	}
	targets := resolveTargets(req.ParentFolderID)
	if len(targets) != 1 || !targets[0].ok {
		writeResponse(w, createFolderPathResponse{Messages: []folderResponseMessage{folderError("ErrorInvalidRequest")}})
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	st, _, isOwn, code := cache.openTarget(sess, targets[0])
	if code != "" {
		writeResponse(w, createFolderPathResponse{Messages: []folderResponseMessage{folderError(code)}})
		return
	}
	if !isOwn {
		writeResponse(w, createFolderPathResponse{Messages: []folderResponseMessage{folderError("ErrorAccessDenied")}})
		return
	}
	idMailbox := delegatedMailbox(targets[0], isOwn)
	msgs := createFolderPathSegments(st, targets[0].fid, idMailbox, req.RelativeFolderPath.Folders)
	writeResponse(w, createFolderPathResponse{Messages: msgs})
}

func createFolderPathSegments(st *objectstore.Store, parentFID int64, idMailbox string, steps []newFolderXML) []folderResponseMessage {
	curParent := parentFID
	var msgs []folderResponseMessage
	for _, step := range steps {
		if strings.TrimSpace(step.DisplayName) == "" {
			msgs = append(msgs, folderError("ErrorInvalidRequest"))
			break
		}
		var parentPtr *int64
		if curParent != mapi.PrivateFIDIPMSubtree && curParent != mapi.PrivateFIDRoot {
			p := curParent
			parentPtr = &p
		}
		fid, found, err := st.FolderByName(parentPtr, step.DisplayName)
		if err != nil {
			msgs = append(msgs, folderError("ErrorInternalServerError"))
			break
		}
		if !found {
			fid, err = st.CreateFolder(parentPtr, step.DisplayName)
			if err != nil {
				msgs = append(msgs, folderError("ErrorInternalServerError"))
				break
			}
		}
		msgs = append(msgs, createdFolder(oxews.FolderInput{
			FolderID: fid, ParentID: &curParent, DisplayName: step.DisplayName, Class: mapi.ContainerClassNote, Mailbox: idMailbox,
		}))
		curParent = fid
	}
	return msgs
}
