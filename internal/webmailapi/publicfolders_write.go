package webmailapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
)

type createPublicFolderReq struct {
	ParentID int64  `json:"parent_id"`
	Name     string `json:"name"`
}

type renamePublicFolderReq struct {
	Name string `json:"name"`
}

type publicPostReq struct {
	Subject           string           `json:"subject"`
	Body              string           `json:"body"`
	IsHTML            bool             `json:"is_html"`
	BodyType          string           `json:"body_type"`
	Attachments       []mailAttachment `json:"attachments"`
	ReplyToUID        uint32           `json:"reply_to_uid"`
	ExpectedETag      string           `json:"expectedEtag,omitempty"`
	ExpectedChangeKey string           `json:"expectedChangeKey,omitempty"`
}

type movePublicMsgReq struct {
	TargetType          string `json:"target_type"`
	TargetFolderID      int64  `json:"target_folder_id"`
	TargetMailboxFolder string `json:"target_mailbox_folder"`
	Copy                bool   `json:"copy"`
}

type fromMailboxReq struct {
	MessageID string `json:"message_id"`
	Copy      bool   `json:"copy"`
}

func parseFIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil || fid <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad fid"})
		return 0, false
	}
	return fid, true
}

func parseFIDAndUIDParams(w http.ResponseWriter, r *http.Request) (int64, uint32, bool) {
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return 0, 0, false
	}
	uid64, err := strconv.ParseUint(r.PathValue("uid"), 10, 32)
	if err != nil || uid64 == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad uid"})
		return 0, 0, false
	}
	return fid, uint32(uid64), true
}

func (s *Server) openCallerPublic(w http.ResponseWriter, email string) (*objectstore.Store, bool) {
	if s.Pub == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public folders unavailable"})
		return nil, false
	}
	st, ok, err := s.Pub.OpenForCaller(email)
	if err != nil {
		logError("public-folder-open", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "public store unavailable"})
		return nil, false
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public store not provisioned"})
		return nil, false
	}
	return st, true
}

func (s *Server) publicRights(w http.ResponseWriter, email string, fid int64) (uint32, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.remotePublicRights(w, nodeID, email, fid)
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return 0, false
	}
	defer closeStore(st)
	if _, found, err := st.FolderInfoByID(fid); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect folder"})
		return 0, false
	} else if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
		return 0, false
	}
	rights, err := st.ResolvePermission(fid, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve permissions"})
		return 0, false
	}
	return rights, true
}

func (s *Server) remotePublicRights(w http.ResponseWriter, nodeID int, email string, fid int64) (uint32, bool) {
	domain := publicOwner(email)
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "resolve_perm", Domain: domain, Caller: strings.ToLower(strings.TrimSpace(email)), FID: fid,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve permissions"})
		return 0, false
	}
	if !resp.Exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
		return 0, false
	}
	return resp.Rights, true
}

// handleCreatePublicFolder creates a subfolder under an existing public folder
// when the caller holds FrightsCreateSubfolder on the parent.
func (s *Server) handleCreatePublicFolder(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req createPublicFolderReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if req.ParentID <= 0 || name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parent_id and name are required"})
		return
	}
	if s.Pub == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public folders unavailable"})
		return
	}
	fid, err := s.Pub.CreateSubfolderForCaller(c.Email, req.ParentID, name)
	if err != nil {
		writePublicFolderMutErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": fid, "parent_id": req.ParentID, "name": name})
}

func writePublicFolderMutErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, publicfolder.ErrAccessDenied):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
	case errors.Is(err, publicfolder.ErrStructuralFolder):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot modify structural folder"})
	case errors.Is(err, objectstore.ErrNotFound), errors.Is(err, objectstore.ErrNotProvisioned):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
	case errors.Is(err, objectstore.ErrFolderExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "folder already exists"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "public folder operation failed"})
	}
}

// handleRenamePublicFolder renames a non-structural public folder when the
// caller holds FrightsOwner.
func (s *Server) handleRenamePublicFolder(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	if fid < int64(mapi.PublicFIDUnassignedStart) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot rename structural folder"})
		return
	}
	var req renamePublicFolderReq
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsOwner == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if err := s.Pub.RenameFolder(publicOwner(c.Email), fid, name); err != nil {
		writePublicFolderMutErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": fid, "name": name})
}

// handleDeletePublicFolder deletes a non-structural public folder when the
// caller holds FrightsOwner.
func (s *Server) handleDeletePublicFolder(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	if fid < int64(mapi.PublicFIDUnassignedStart) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot delete structural folder"})
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsOwner == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if err := s.Pub.DeleteFolder(publicOwner(c.Email), fid); err != nil {
		writePublicFolderMutErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// handleCreatePublicPost posts a new IPM.Post or threaded reply to fid when the
// caller holds FrightsCreate.
func (s *Server) handleCreatePublicPost(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	var req publicPostReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	if rights&mapi.FrightsCreate == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	meta, raw, ok := s.buildPublicPostPayload(w, c.Email, fid, req)
	if !ok {
		return
	}
	if mta.ScanStored(s.accounts, c.Email, "public-post", raw, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "post rejected by antivirus scan"})
		return
	}
	info, ok := s.storePublicPost(w, c, fid, raw, meta)
	if !ok {
		return
	}
	s.markPublicRead(c.Mailbox, publicOwner(c.Email), info.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":            info.ID,
		"uid":           info.UID,
		"message_class": "IPM.Post",
	})
}

func (s *Server) buildPublicPostPayload(w http.ResponseWriter, email string, fid int64, req publicPostReq) (objectstore.PostMeta, []byte, bool) {
	subject := strings.TrimSpace(req.Subject)
	if subject == "" {
		subject = "(no subject)"
	}
	req.Subject = subject
	if strings.EqualFold(req.BodyType, "html") {
		req.IsHTML = true
	}
	now := time.Now().UTC()
	meta := objectstore.PostMeta{CreatorEmail: strings.ToLower(email), MessageClass: "IPM.Post"}
	var inReplyTo, references string
	if req.ReplyToUID > 0 {
		parent, found := s.lookupPublicPostMeta(email, fid, req.ReplyToUID)
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "parent post not found"})
			return objectstore.PostMeta{}, nil, false
		}
		meta.ConvTopic = parent.ConvTopic
		meta.ConvIndex = conversation.ChildIndex(parent.ConvIndex, now)
		inReplyTo = parent.InternetMsgID
		references = joinReplyReferences(parent.References, parent.InternetMsgID)
	}
	raw, err := s.buildPublicMIME(email, req, now, inReplyTo, references)
	if err != nil {
		writeBuildError(w, err, "could not build post")
		return objectstore.PostMeta{}, nil, false
	}
	return meta, raw, true
}

func joinReplyReferences(parentRefs, parentMsgID string) string {
	parentRefs = strings.TrimSpace(parentRefs)
	parentMsgID = strings.TrimSpace(parentMsgID)
	if parentRefs == "" {
		return parentMsgID
	}
	if parentMsgID == "" || strings.Contains(parentRefs, parentMsgID) {
		return parentRefs
	}
	return parentRefs + " " + parentMsgID
}

func (s *Server) buildPublicMIME(email string, req publicPostReq, now time.Time, inReplyTo, references string) ([]byte, error) {
	msg, err := s.buildPostMessage(email, req, now, inReplyTo, references)
	if err != nil {
		return nil, err
	}
	return oxcmail.Export(msg, oxcmail.Options{})
}

func (s *Server) buildPostMessage(email string, req publicPostReq, now time.Time, inReplyTo, references string) (*oxcmail.Message, error) {
	senderName := s.lookupSenderDisplayName(email)
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Post")
	props.Set(mapi.PrSentRepresentingSmtpAddress, email)
	props.Set(mapi.PrSentRepresentingEmailAddress, email)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	props.Set(mapi.PrSenderSmtpAddress, email)
	props.Set(mapi.PrSenderEmailAddress, email)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	if senderName != "" {
		props.Set(mapi.PrSentRepresentingName, senderName)
		props.Set(mapi.PrSenderName, senderName)
	}
	props.Set(mapi.PrSubject, req.Subject)
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(now))
	props.Set(mapi.PrInternetMessageID, "<"+randomHex()+"@"+s.hostname+">")
	if inReplyTo != "" {
		props.Set(mapi.PrInReplyToID, inReplyTo)
	}
	if references != "" {
		props.Set(mapi.PrInternetReferences, references)
	}
	inlineImgs, err := s.applyPostBody(&props, req)
	if err != nil {
		return nil, err
	}
	atts, err := sendAttachments(req.Attachments)
	if err != nil {
		return nil, err
	}
	msg := &oxcmail.Message{Props: props}
	msg.Attachments = append(msg.Attachments, inlineImgs...)
	msg.Attachments = append(msg.Attachments, atts...)
	return msg, nil
}

func (s *Server) lookupSenderDisplayName(email string) string {
	if s.accounts == nil {
		return ""
	}
	if gal, ok := s.accounts.(directory.GAL); ok {
		entries, err := gal.SearchGAL(email, email, 5, 0)
		if err == nil {
			for _, e := range entries {
				if strings.EqualFold(e.Address, email) && e.DisplayName != "" {
					return e.DisplayName
				}
			}
		}
	}
	return ""
}

func (s *Server) applyPostBody(props *mapi.PropertyValues, req publicPostReq) ([]oxcmail.Attachment, error) {
	if !req.IsHTML {
		props.Set(mapi.PrBody, toCRLF(req.Body))
		return nil, nil
	}
	rewritten, imgs, err := oxcmail.InlineDataURIs(req.Body, func(n int) string {
		return fmt.Sprintf("img%d.%s@%s", n+1, randomHex(), s.hostname)
	})
	if err != nil {
		return nil, err
	}
	props.Set(mapi.PrHTML, []byte(toCRLF(rewritten)))
	props.Set(mapi.PrBody, toCRLF(stripTags(rewritten)))
	return imgs, nil
}

func (s *Server) lookupPublicPostMetaWithLock(email string, fid int64, uid uint32, lock lockExpectation) (objectstore.PostThreadInfo, uint32, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "msg_meta", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid,
			ExpectedCN: lock.CN, HasExpected: lock.HasLock,
		})
		if err != nil || !resp.Exists {
			return objectstore.PostThreadInfo{}, 0, false
		}
		liveUID := uid
		if resp.UID != 0 {
			liveUID = resp.UID
		}
		return objectstore.PostThreadInfo{
			Creator:       resp.Creator,
			MessageClass:  resp.MessageClass,
			ConvTopic:     resp.ConvTopic,
			ConvIndex:     decodeBase64Bytes(resp.ConvIndexB64),
			InternetMsgID: resp.InternetMsgID,
			References:    resp.References,
		}, liveUID, true
	}
	if s.Pub == nil {
		return objectstore.PostThreadInfo{}, 0, false
	}
	st, ok, err := s.Pub.OpenForCaller(email)
	if err != nil || !ok {
		return objectstore.PostThreadInfo{}, 0, false
	}
	defer closeStore(st)
	msgID, liveUID, found := resolvePublicPostID(st, fid, uid, lock)
	if !found {
		return objectstore.PostThreadInfo{}, 0, false
	}
	meta, err := st.MessagePostMeta(msgID)
	if err != nil {
		return objectstore.PostThreadInfo{}, 0, false
	}
	return meta, liveUID, true
}

func resolvePublicPostID(st *objectstore.Store, fid int64, uid uint32, lock lockExpectation) (int64, uint32, bool) {
	info, err := st.MessageByUID(fid, uid)
	if err == nil {
		return info.ID, info.UID, true
	}
	if !lock.HasLock || lock.CN == 0 {
		return 0, 0, false
	}
	msgID, liveUID, curCN, ok := st.ResolveSupersededPost(fid, lock.CN)
	if !ok || curCN == 0 {
		return 0, 0, false
	}
	return msgID, liveUID, true
}

func (s *Server) lookupPublicPostMeta(email string, fid int64, uid uint32) (objectstore.PostThreadInfo, bool) {
	meta, liveUID, ok := s.lookupPublicPostMetaWithLock(email, fid, uid, lockExpectation{})
	return meta, ok && liveUID != 0
}

func (s *Server) storePublicPost(w http.ResponseWriter, c sessionClaims, fid int64, raw []byte, meta objectstore.PostMeta) (objectstore.MessageInfo, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(c.Email)); remote {
		resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "append_post", Domain: publicOwner(c.Email), Caller: c.Email, FID: fid,
			Creator: meta.CreatorEmail, ConvTopic: meta.ConvTopic,
			ConvIndexB64: base64.StdEncoding.EncodeToString(meta.ConvIndex),
			RawB64:       base64.StdEncoding.EncodeToString(raw),
		})
		if err != nil || !resp.Exists {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create post"})
			return objectstore.MessageInfo{}, false
		}
		return objectstore.MessageInfo{ID: resp.ID, UID: resp.UID}, true
	}
	st, ok := s.openCallerPublic(w, c.Email)
	if !ok {
		return objectstore.MessageInfo{}, false
	}
	defer closeStore(st)
	info, err := st.AppendPost(fid, raw, time.Now().UTC(), 0, meta)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create post"})
		return objectstore.MessageInfo{}, false
	}
	return info, true
}

// handleUpdatePublicPost edits an existing public folder post when the caller
// holds FrightsEditAny or (FrightsEditOwned as creator).
func (s *Server) handleUpdatePublicPost(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	var req publicPostReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	lock, ok := parseLockExpectation(r, req.ExpectedETag, req.ExpectedChangeKey)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match header"})
		return
	}
	liveUID, ok := s.authorizePublicEditLocked(w, c.Email, fid, uid, lock)
	if !ok {
		return
	}
	raw, ok := s.buildScannedPostEdit(w, c.Email, req)
	if !ok {
		return
	}
	updated, etag, changeKey, ok := s.applyPublicPostUpdateLocked(w, c.Email, fid, liveUID, raw, req, lock)
	if !ok {
		return
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": updated.ID, "uid": updated.UID, "etag": etag, "changeKey": changeKey})
}

func (s *Server) authorizePublicEdit(w http.ResponseWriter, email string, fid int64, uid uint32) bool {
	liveUID, ok := s.authorizePublicEditLocked(w, email, fid, uid, lockExpectation{})
	return ok && liveUID != 0
}

func (s *Server) authorizePublicEditLocked(w http.ResponseWriter, email string, fid int64, uid uint32, lock lockExpectation) (uint32, bool) {
	rights, ok := s.publicRights(w, email, fid)
	if !ok {
		return 0, false
	}
	meta, liveUID, found := s.lookupPublicPostMetaWithLock(email, fid, uid, lock)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return 0, false
	}
	if !objectstore.CanEditMessage(rights, meta.Creator, email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return 0, false
	}
	return liveUID, true
}

func (s *Server) buildScannedPostEdit(w http.ResponseWriter, email string, req publicPostReq) ([]byte, bool) {
	if strings.EqualFold(req.BodyType, "html") {
		req.IsHTML = true
	}
	raw, err := s.buildPublicMIME(email, req, time.Now().UTC(), "", "")
	if err != nil {
		writeBuildError(w, err, "could not build post")
		return nil, false
	}
	if mta.ScanStored(s.accounts, email, "public-post-edit", raw, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "post rejected by antivirus scan"})
		return nil, false
	}
	return raw, true
}

func (s *Server) applyPublicPostUpdateLocked(w http.ResponseWriter, email string, fid int64, uid uint32, raw []byte, req publicPostReq, lock lockExpectation) (objectstore.MessageInfo, string, string, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.applyRemotePublicPostUpdate(w, nodeID, email, fid, uid, raw, req, lock)
	}
	return s.applyLocalPublicPostUpdate(w, email, fid, uid, raw, req, lock)
}

func (s *Server) applyRemotePublicPostUpdate(w http.ResponseWriter, nodeID int, email string, fid int64, uid uint32, raw []byte, req publicPostReq, lock lockExpectation) (objectstore.MessageInfo, string, string, bool) {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "update_post", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid,
		RawB64: base64.StdEncoding.EncodeToString(raw), ExpectedCN: lock.CN, HasExpected: lock.HasLock,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update post"})
		return objectstore.MessageInfo{}, "", "", false
	}
	if resp.RequireLock {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "If-Match or expectedChangeKey is required"})
		return objectstore.MessageInfo{}, "", "", false
	}
	if resp.Conflict {
		detail, curAny := s.publicDetailForConflict(email, fid, uid)
		writeRemoteConflict(w, resp, curAny, diffPostFields(req.Subject, req.Body, detail.Subject, detail.Body))
		return objectstore.MessageInfo{}, "", "", false
	}
	if !resp.Exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return objectstore.MessageInfo{}, "", "", false
	}
	return objectstore.MessageInfo{ID: resp.ID, UID: resp.UID}, resp.ETag, strconv.FormatUint(resp.ChangeNumber, 10), true
}

func (s *Server) applyLocalPublicPostUpdate(w http.ResponseWriter, email string, fid int64, uid uint32, raw []byte, req publicPostReq, lock lockExpectation) (objectstore.MessageInfo, string, string, bool) {
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return objectstore.MessageInfo{}, "", "", false
	}
	defer closeStore(st)
	if !enforceLockIfRequired(w, st, lock) {
		return objectstore.MessageInfo{}, "", "", false
	}
	updated, err := st.UpdatePostIfMatch(fid, uid, lock.CN, lock.HasLock, raw, email, "publicfolder")
	if err != nil {
		s.writePublicUpdateErr(w, st, email, fid, uid, req, err)
		return objectstore.MessageInfo{}, "", "", false
	}
	etag, changeKey := itemETagFields(st, updated.ID)
	return updated, etag, changeKey, true
}

func (s *Server) writePublicUpdateErr(w http.ResponseWriter, st *objectstore.Store, email string, fid int64, uid uint32, req publicPostReq, err error) {
	if vce, ok := errors.AsType[*objectstore.VersionConflictError](err); ok {
		detail, msgID, found := s.loadPublicMessageDetail(email, fid, uid)
		var curAny any
		if found && msgID >= 0 {
			curAny = detail
		}
		writeVersionConflict(w, st, msgID, vce.CurrentCN, curAny, diffPostFields(req.Subject, req.Body, detail.Subject, detail.Body))
		return
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update post"})
}

func (s *Server) publicDetailForConflict(email string, fid int64, uid uint32) (mailDetailJSON, any) {
	detail, msgID, found := s.loadPublicMessageDetail(email, fid, uid)
	if found && msgID >= 0 {
		return detail, detail
	}
	return detail, nil
}

// handleDeletePublicMessage soft-deletes a public folder message into the
// dumpster when the caller holds FrightsDeleteAny or FrightsDeleteOwned.
func (s *Server) handleDeletePublicMessage(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	lock, ok := parseLockExpectation(r, "", "")
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match header"})
		return
	}
	rights, ok := s.publicRights(w, c.Email, fid)
	if !ok {
		return
	}
	meta, found := s.lookupPublicPostMeta(c.Email, fid, uid)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	if !objectstore.CanDeleteMessage(rights, meta.Creator, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if !s.checkPublicDeleteLock(w, c.Email, fid, uid, lock) {
		return
	}
	if !s.softDeletePublicMsg(w, c.Email, fid, uid) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) checkPublicDeleteLock(w http.ResponseWriter, email string, fid int64, uid uint32, lock lockExpectation) bool {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.checkRemotePublicDeleteLock(w, nodeID, email, fid, uid, lock)
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return false
	}
	defer closeStore(st)
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		return true
	}
	_, curAny := s.publicDetailForConflict(email, fid, uid)
	return checkDeleteLock(w, st, info.ID, lock, curAny)
}

func (s *Server) checkRemotePublicDeleteLock(w http.ResponseWriter, nodeID int, email string, fid int64, uid uint32, lock lockExpectation) bool {
	if !lock.HasLock {
		return true
	}
	metaResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "msg_meta", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid,
	})
	if err != nil || !metaResp.Exists || metaResp.ChangeNumber == lock.CN {
		return true
	}
	_, curAny := s.publicDetailForConflict(email, fid, uid)
	writeRemoteConflict(w, podbridge.PublicFolderResp{CurrentCN: metaResp.ChangeNumber, CurrentETag: metaResp.ETag}, curAny, nil)
	return false
}

func (s *Server) softDeletePublicMsg(w http.ResponseWriter, email string, fid int64, uid uint32) bool {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		_, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "expunge", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete message"})
			return false
		}
		return true
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return false
	}
	defer closeStore(st)
	if err := st.SoftDeleteMessage(fid, uid); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete message"})
		return false
	}
	return true
}

// handleMovePublicMessage moves or copies a public-folder message either to
// another public folder or to the caller's own mailbox.
func (s *Server) handleMovePublicMessage(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	var req movePublicMsgReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.authorizePublicSource(w, c.Email, fid, uid, req.Copy) {
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.TargetType)) {
	case "public", "":
		s.movePublicToPublic(w, c.Email, fid, uid, req)
	case "mailbox":
		s.movePublicToMailbox(w, c, fid, uid, req)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target_type"})
	}
}

func (s *Server) authorizePublicSource(w http.ResponseWriter, email string, fid int64, uid uint32, isCopy bool) bool {
	rights, ok := s.publicRights(w, email, fid)
	if !ok {
		return false
	}
	meta, found := s.lookupPublicPostMeta(email, fid, uid)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return false
	}
	if isCopy {
		if rights&mapi.FrightsReadAny == 0 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return false
		}
		return true
	}
	if !objectstore.CanDeleteMessage(rights, meta.Creator, email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return false
	}
	return true
}

func (s *Server) movePublicToPublic(w http.ResponseWriter, email string, fid int64, uid uint32, req movePublicMsgReq) {
	if req.TargetFolderID <= 0 || req.TargetFolderID == fid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target_folder_id"})
		return
	}
	dstRights, ok := s.publicRights(w, email, req.TargetFolderID)
	if !ok {
		return
	}
	if dstRights&mapi.FrightsCreate == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "no post permission on target folder"})
		return
	}
	info, ok := s.execPublicToPublic(w, email, fid, uid, req.TargetFolderID, req.Copy)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": info.ID, "uid": info.UID, "copied": req.Copy})
}

func (s *Server) execPublicToPublic(w http.ResponseWriter, email string, fid int64, uid uint32, dstFID int64, isCopy bool) (objectstore.MessageInfo, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		op := "move_msg"
		if isCopy {
			op = "copy_msg"
		}
		resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: op, Domain: publicOwner(email), Caller: email, FID: fid, UID: uid, DestFID: dstFID,
		})
		if err != nil || !resp.Exists {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not move message"})
			return objectstore.MessageInfo{}, false
		}
		return objectstore.MessageInfo{ID: resp.ID, UID: resp.UID}, true
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return objectstore.MessageInfo{}, false
	}
	defer closeStore(st)
	var (
		info objectstore.MessageInfo
		err  error
	)
	if isCopy {
		info, err = st.CopyMessage(fid, uid, dstFID)
	} else {
		info, err = st.MoveMessage(fid, uid, dstFID)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not transfer message"})
		return objectstore.MessageInfo{}, false
	}
	return info, true
}

func (s *Server) movePublicToMailbox(w http.ResponseWriter, c sessionClaims, fid int64, uid uint32, req movePublicMsgReq) {
	raw, _, ok := s.loadPublicMessageRaw(c.Email, fid, uid)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	own, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(own)
	dstSlug := strings.TrimSpace(req.TargetMailboxFolder)
	if dstSlug == "" {
		dstSlug = "inbox"
	}
	dstFID, found := resolveFolder(own, dstSlug)
	if !found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target_mailbox_folder"})
		return
	}
	if refuseOverQuota(w, own) {
		return
	}
	info, err := own.AppendMessage(dstFID, raw, time.Now().UTC(), objectstore.FlagSeen)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not copy to mailbox"})
		return
	}
	if !req.Copy && !s.softDeletePublicMsg(w, c.Email, fid, uid) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": messageID(slugOf(dstFID), info.UID), "copied": req.Copy})
}

// handleCopyFromMailboxToPublic moves or copies a message from the caller's own
// mailbox into public folder fid when the caller holds FrightsCreate.
func (s *Server) handleCopyFromMailboxToPublic(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, ok := parseFIDParam(w, r)
	if !ok {
		return
	}
	var req fromMailboxReq
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.MessageID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message_id is required"})
		return
	}
	if !s.requirePublicCreateRight(w, c.Email, fid) {
		return
	}
	s.transferMailboxToPublic(w, r, c.Email, fid, req)
}

func (s *Server) requirePublicCreateRight(w http.ResponseWriter, email string, fid int64) bool {
	rights, ok := s.publicRights(w, email, fid)
	if !ok {
		return false
	}
	if rights&mapi.FrightsCreate == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return false
	}
	return true
}

func (s *Server) transferMailboxToPublic(w http.ResponseWriter, r *http.Request, email string, fid int64, req fromMailboxReq) {
	access := accessWrite
	if req.Copy {
		access = accessRead
	}
	mb, srcFID, srcUID, ok := s.locateMailbox(w, r, req.MessageID, access)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	raw, err := mb.st.GetMessageRaw(srcFID, srcUID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "source message not found"})
		return
	}
	info, ok := s.appendPlainToPublic(w, email, fid, raw)
	if !ok {
		return
	}
	if !req.Copy {
		if delErr := mb.st.DeleteMessage(srcFID, srcUID); delErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "copied but could not remove source"})
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": info.ID, "uid": info.UID, "copied": req.Copy})
}

func (s *Server) appendPlainToPublic(w http.ResponseWriter, email string, fid int64, raw []byte) (objectstore.MessageInfo, bool) {
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
			Op: "append", Domain: publicOwner(email), Caller: email, FID: fid,
			RawB64: base64.StdEncoding.EncodeToString(raw),
		})
		if err != nil || !resp.Exists {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save to public folder"})
			return objectstore.MessageInfo{}, false
		}
		return objectstore.MessageInfo{ID: resp.ID, UID: resp.UID}, true
	}
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return objectstore.MessageInfo{}, false
	}
	defer closeStore(st)
	info, err := st.AppendMessage(fid, raw, time.Now().UTC(), 0)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save to public folder"})
		return objectstore.MessageInfo{}, false
	}
	return info, true
}
