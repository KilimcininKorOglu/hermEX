package webmailapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// publicFolderJSON is one public folder the caller may see, with live message
// counts and MS-OXCPERM capability booleans.
type publicFolderJSON struct {
	ID                 int64  `json:"id"`
	ParentID           *int64 `json:"parent_id,omitempty"`
	Name               string `json:"name"`
	Email              string `json:"email,omitempty"`
	Total              int    `json:"total"`
	Unread             int    `json:"unread"`
	Rights             uint32 `json:"rights"`
	CanPost            bool   `json:"can_post"`
	CanCreateSubfolder bool   `json:"can_create_subfolder"`
	CanManageACL       bool   `json:"can_manage_acl"`
	CanEditAny         bool   `json:"can_edit_any"`
	CanDeleteAny       bool   `json:"can_delete_any"`
	CanEditOwned       bool   `json:"can_edit_owned"`
	CanDeleteOwned     bool   `json:"can_delete_owned"`
}

func buildPublicFolderJSON(id int64, parentID *int64, name string, total, unread int, rights uint32) publicFolderJSON {
	return publicFolderJSON{
		ID:                 id,
		ParentID:           parentID,
		Name:               name,
		Total:              total,
		Unread:             unread,
		Rights:             rights,
		CanPost:            rights&mapi.FrightsCreate != 0,
		CanCreateSubfolder: rights&mapi.FrightsCreateSubfolder != 0,
		CanManageACL:       rights&mapi.FrightsOwner != 0,
		CanEditAny:         rights&mapi.FrightsEditAny != 0,
		CanDeleteAny:       rights&mapi.FrightsDeleteAny != 0,
		CanEditOwned:       rights&mapi.FrightsEditOwned != 0,
		CanDeleteOwned:     rights&mapi.FrightsDeleteOwned != 0,
	}
}

// handleGetPublicFolders lists the public folders in the caller's OWN domain that
// the caller may see (FrightsVisible), each with live counts. The domain is
// derived server-side by the publicfolder service from the caller's address,
// never from the request, so no request can reach another tenant's tree.
func (s *Server) handleGetPublicFolders(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	readSet := s.publicReadSet(c.Mailbox, publicOwner(c.Email))
	writeJSON(w, http.StatusOK, map[string]any{
		"owner":   publicOwner(c.Email),
		"folders": s.visiblePublicFolders(c.Email, readSet),
	})
}

func (s *Server) visiblePublicFolders(email string, readSet map[int64]bool) []publicFolderJSON {
	folders := []publicFolderJSON{}
	if s.Pub == nil {
		return folders
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.remoteVisiblePublicFolders(nodeID, email, readSet)
	}
	st, ok, err := s.Pub.OpenForCaller(email)
	if err != nil {
		logError("public-folder-open", err, logging.Fields{"user": email})
	}
	if err != nil || !ok {
		return folders
	}
	defer closeStore(st)
	all, err := st.ListFolders()
	if err != nil {
		logError("public-folder-list", err, logging.Fields{"user": email})
		return folders
	}
	user := strings.ToLower(email)
	mailMap := s.publicFolderMailEmails(publicOwner(email))
	for _, f := range all {
		rights, rErr := st.ResolvePermission(f.ID, user)
		if rErr != nil {
			logError("public-folder-rights", rErr, logging.Fields{"user": email, "folder": f.ID})
			continue
		}
		if rights&mapi.FrightsVisible == 0 {
			continue
		}
		total, unread := publicFolderCounts(st, f.ID, readSet)
		row := buildPublicFolderJSON(f.ID, f.ParentID, f.DisplayName, total, unread, rights)
		row.Email = mailMap[f.ID]
		folders = append(folders, row)
	}
	return folders
}

func (s *Server) publicFolderMailEmails(domain string) map[int64]string {
	st, ok := s.accounts.(directory.PublicFolderMailStore)
	if !ok {
		return nil
	}
	cfgs, err := st.ListPublicFolderMailConfigs(domain)
	if err != nil {
		return nil
	}
	out := make(map[int64]string, len(cfgs))
	for i := range cfgs {
		if cfgs[i].Enabled {
			out[cfgs[i].FolderID] = cfgs[i].PrimaryEmail
		}
	}
	return out
}

func (s *Server) remoteVisiblePublicFolders(nodeID int, email string, readSet map[int64]bool) []publicFolderJSON {
	domain := publicOwner(email)
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: domain, Caller: email,
	})
	if err != nil {
		logError("public-folder-remote-visible", err, logging.Fields{"user": email, "node_id": nodeID})
		return []publicFolderJSON{}
	}
	mailMap := s.publicFolderMailEmails(domain)
	folders := make([]publicFolderJSON, 0, len(resp.Folders))
	for _, f := range resp.Folders {
		total, unread := s.remotePublicCounts(nodeID, domain, email, f.ID, readSet)
		row := buildPublicFolderJSON(f.ID, f.ParentID, f.DisplayName, total, unread, f.Rights)
		row.Email = mailMap[f.ID]
		folders = append(folders, row)
	}
	return folders
}

func (s *Server) remotePublicCounts(nodeID int, domain, email string, fid int64, readSet map[int64]bool) (total, unread int) {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: email, FID: fid,
	})
	if err != nil || !resp.Exists {
		return 0, 0
	}
	for _, m := range resp.Messages {
		if !readSet[m.MessageID] {
			unread++
		}
	}
	return len(resp.Messages), unread
}

func publicFolderCounts(st *objectstore.Store, fid int64, readSet map[int64]bool) (total, unread int) {
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return 0, 0
	}
	for _, m := range msgs {
		if !readSet[m.ID] {
			unread++
		}
	}
	return len(msgs), unread
}

// handlePublicFolderMessages lists one public folder's messages, re-checking read
// access (FrightsReadAny) server-side so a forged fid cannot read a folder the
// caller may not.
func (s *Server) handlePublicFolderMessages(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad fid"})
		return
	}
	readSet := s.publicReadSet(c.Mailbox, publicOwner(c.Email))
	out, ok := s.listPublicFolderMessages(c.Email, fid, readSet)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"emails": out, "total": len(out)})
}

func (s *Server) listPublicFolderMessages(email string, fid int64, readSet map[int64]bool) ([]mailJSON, bool) {
	if s.Pub == nil {
		return nil, false
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.remotePublicFolderMessages(nodeID, email, fid, readSet)
	}
	st, _, rights, ok := s.publicTargetWithRights(email, fid, mapi.FrightsReadAny)
	if !ok {
		return nil, false
	}
	defer closeStore(st)
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return []mailJSON{}, true
	}
	out := make([]mailJSON, 0, len(msgs))
	for _, m := range msgs {
		item := buildLocalPublicMailJSON(st, m, email, rights, readSet)
		out = append(out, item)
	}
	return out, true
}

func buildLocalPublicMailJSON(st *objectstore.Store, m objectstore.MessageInfo, email string, rights uint32, readSet map[int64]bool) mailJSON {
	var creator, class, etag, changeKey string
	if meta, err := st.MessagePostMeta(m.ID); err == nil {
		creator = meta.Creator
		class = meta.MessageClass
	}
	etag, changeKey = itemETagFields(st, m.ID)
	return mailJSON{
		ID:             strconv.FormatUint(uint64(m.UID), 10),
		From:           m.Sender,
		FromName:       m.Sender,
		Subject:        m.Subject,
		Preview:        m.Preview,
		Date:           m.InternalDate.Format(time.RFC3339),
		Read:           readSet[m.ID],
		Starred:        m.Flags&objectstore.FlagFlagged != 0,
		Folder:         "public",
		HasAttachments: m.HasAttachments,
		Size:           int(m.Size),
		Creator:        creator,
		MessageClass:   class,
		CanEdit:        objectstore.CanEditMessage(rights, creator, email),
		CanDelete:      objectstore.CanDeleteMessage(rights, creator, email),
		ETag:           etag,
		ChangeKey:      changeKey,
	}
}

func (s *Server) remotePublicFolderMessages(nodeID int, email string, fid int64, readSet map[int64]bool) ([]mailJSON, bool) {
	domain := publicOwner(email)
	permResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "resolve_perm", Domain: domain, Caller: strings.ToLower(email), FID: fid,
	})
	if err != nil || !permResp.Exists || permResp.Rights&mapi.FrightsReadAny == 0 {
		return nil, false
	}
	msgsResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: email, FID: fid,
	})
	if err != nil || !msgsResp.Exists {
		return nil, false
	}
	out := make([]mailJSON, 0, len(msgsResp.Messages))
	for _, m := range msgsResp.Messages {
		ck := ""
		if m.ChangeNumber > 0 {
			ck = strconv.FormatUint(m.ChangeNumber, 10)
		}
		out = append(out, mailJSON{
			ID:             strconv.FormatUint(uint64(m.UID), 10),
			From:           m.Sender,
			FromName:       m.Sender,
			Subject:        m.Subject,
			Preview:        m.Preview,
			Date:           m.InternalDate.Format(time.RFC3339),
			Read:           readSet[m.MessageID],
			Starred:        int64(m.Flags)&objectstore.FlagFlagged != 0,
			Folder:         "public",
			HasAttachments: m.HasAttachments,
			Size:           int(m.Size),
			Creator:        m.Creator,
			MessageClass:   m.MessageClass,
			CanEdit:        objectstore.CanEditMessage(permResp.Rights, m.Creator, email),
			CanDelete:      objectstore.CanDeleteMessage(permResp.Rights, m.Creator, email),
			ETag:           m.ETag,
			ChangeKey:      ck,
		})
	}
	return out, true
}

// handlePublicMessage returns one public-folder message's full detail, gated by
// the read ACL and recording per-user read state in the caller's mailbox.
func (s *Server) handlePublicMessage(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, err := strconv.ParseInt(r.URL.Query().Get("fid"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad fid"})
		return
	}
	uid64, err := strconv.ParseUint(r.URL.Query().Get("uid"), 10, 32)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad uid"})
		return
	}
	detail, msgID, ok := s.loadPublicMessageDetail(c.Email, fid, uint32(uid64))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if msgID != 0 {
		s.markPublicRead(c.Mailbox, publicOwner(c.Email), msgID)
	}
	if detail.ETag != "" {
		w.Header().Set("ETag", detail.ETag)
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) loadPublicMessageFull(email string, fid int64, uid uint32) ([]byte, int64, objectstore.PostThreadInfo, uint32, bool) {
	full := s.loadPublicMessageFullWithVersion(email, fid, uid)
	return full.raw, full.msgID, full.meta, full.rights, full.ok
}

type publicMessageVersioned struct {
	raw       []byte
	msgID     int64
	meta      objectstore.PostThreadInfo
	rights    uint32
	etag      string
	changeKey string
	ok        bool
}

func (s *Server) loadPublicMessageDetail(email string, fid int64, uid uint32) (mailDetailJSON, int64, bool) {
	full := s.loadPublicMessageFullWithVersion(email, fid, uid)
	if !full.ok {
		return mailDetailJSON{}, 0, false
	}
	d := buildMailDetail(full.raw, "public", uid)
	d.Creator = full.meta.Creator
	d.MessageClass = full.meta.MessageClass
	d.CanEdit = objectstore.CanEditMessage(full.rights, full.meta.Creator, email)
	d.CanDelete = objectstore.CanDeleteMessage(full.rights, full.meta.Creator, email)
	d.CanReply = full.rights&mapi.FrightsCreate != 0
	d.ETag = full.etag
	d.ChangeKey = full.changeKey
	return d, full.msgID, true
}

func (s *Server) loadPublicMessageFullWithVersion(email string, fid int64, uid uint32) publicMessageVersioned {
	if s.Pub == nil {
		return publicMessageVersioned{}
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.remotePublicMessageFullWithVersion(nodeID, email, fid, uid)
	}
	st, _, rights, ok := s.publicTargetWithRights(email, fid, mapi.FrightsReadAny)
	if !ok {
		return publicMessageVersioned{}
	}
	defer closeStore(st)
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		return publicMessageVersioned{}
	}
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		return publicMessageVersioned{raw: raw, rights: rights, ok: true}
	}
	etag, changeKey := itemETagFields(st, info.ID)
	meta, err := st.MessagePostMeta(info.ID)
	if err != nil {
		return publicMessageVersioned{raw: raw, msgID: info.ID, rights: rights, etag: etag, changeKey: changeKey, ok: true}
	}
	return publicMessageVersioned{raw: raw, msgID: info.ID, meta: meta, rights: rights, etag: etag, changeKey: changeKey, ok: true}
}

func (s *Server) remotePublicMessageFullWithVersion(nodeID int, email string, fid int64, uid uint32) publicMessageVersioned {
	domain := publicOwner(email)
	permResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "resolve_perm", Domain: domain, Caller: strings.ToLower(email), FID: fid,
	})
	if err != nil || !permResp.Exists || permResp.Rights&mapi.FrightsReadAny == 0 {
		return publicMessageVersioned{}
	}
	rawResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "get_raw", Domain: domain, Caller: email, FID: fid, UID: uid,
	})
	if err != nil || !rawResp.Exists {
		return publicMessageVersioned{}
	}
	raw, err := base64.StdEncoding.DecodeString(rawResp.RawB64)
	if err != nil {
		return publicMessageVersioned{}
	}
	metaResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "msg_meta", Domain: domain, Caller: email, FID: fid, UID: uid,
	})
	if err != nil || !metaResp.Exists {
		return publicMessageVersioned{raw: raw, msgID: remotePublicMessageID(s.Bridge, nodeID, domain, email, fid, uid), rights: permResp.Rights, ok: true}
	}
	ck := ""
	if metaResp.ChangeNumber > 0 {
		ck = strconv.FormatUint(metaResp.ChangeNumber, 10)
	}
	return publicMessageVersioned{
		raw:   raw,
		msgID: metaResp.MessageID,
		meta: objectstore.PostThreadInfo{
			Creator:       metaResp.Creator,
			MessageClass:  metaResp.MessageClass,
			ConvTopic:     metaResp.ConvTopic,
			ConvIndex:     decodeBase64Bytes(metaResp.ConvIndexB64),
			InternetMsgID: metaResp.InternetMsgID,
			References:    metaResp.References,
		},
		rights:    permResp.Rights,
		etag:      metaResp.ETag,
		changeKey: ck,
		ok:        true,
	}
}

func decodeBase64Bytes(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func (s *Server) loadPublicMessageRaw(email string, fid int64, uid uint32) ([]byte, int64, bool) {
	raw, msgID, _, _, ok := s.loadPublicMessageFull(email, fid, uid)
	return raw, msgID, ok
}

func remotePublicMessageID(bridge *podbridge.Client, nodeID int, domain, email string, fid int64, uid uint32) int64 {
	msgsResp, err := bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: email, FID: fid,
	})
	if err != nil {
		return 0
	}
	for _, m := range msgsResp.Messages {
		if m.UID == uid {
			return m.MessageID
		}
	}
	return 0
}

// handlePublicAttachment downloads the Nth attachment of a readable public
// folder message while applying strict MIME type sniffing and nosniff headers.
func (s *Server) handlePublicAttachment(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, idx, ok := parsePublicAttachmentParams(w, r)
	if !ok {
		return
	}
	raw, _, found := s.loadPublicMessageRaw(c.Email, fid, uid)
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	part := nthAttachment(mime.ParseStructure(raw), idx)
	if part == nil {
		http.Error(w, "attachment not found", http.StatusNotFound)
		return
	}
	body, err := part.DecodedContent()
	if err != nil {
		http.Error(w, "cannot decode", http.StatusInternalServerError)
		return
	}
	filename := safeAttachmentName(part.Filename(), "attachment")
	served := servedAttachmentType(part.Type+"/"+part.Subtype, body)
	w.Header().Set("Content-Type", served)
	w.Header().Set("Content-Disposition", attachmentDisposition(served, r.URL.Query().Get("disposition"), filename))
	w.Header().Set("Cache-Control", "no-store")
	// #nosec G705 -- servedAttachmentType allows only sniffer-verified PDF/image else octet-stream, paired with nosniff
	writeBody(w, body)
}

func parsePublicAttachmentParams(w http.ResponseWriter, r *http.Request) (fid int64, uid uint32, idx int, ok bool) {
	var err error
	fid, err = strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		http.Error(w, "bad fid", http.StatusBadRequest)
		return 0, 0, 0, false
	}
	uid64, err := strconv.ParseUint(r.PathValue("uid"), 10, 32)
	if err != nil {
		http.Error(w, "bad uid", http.StatusBadRequest)
		return 0, 0, 0, false
	}
	idx, err = strconv.Atoi(r.PathValue("idx"))
	if err != nil || idx < 0 {
		http.Error(w, "bad attachment index", http.StatusBadRequest)
		return 0, 0, 0, false
	}
	return fid, uint32(uid64), idx, true
}

func (s *Server) publicTargetWithRights(email string, fid int64, need uint32) (*objectstore.Store, string, uint32, bool) {
	if s.Pub == nil {
		return nil, "", 0, false
	}
	st, ok, err := s.Pub.OpenForCaller(email)
	if err != nil {
		logError("public-folder-open", err, logging.Fields{"user": email})
	}
	if err != nil || !ok {
		return nil, "", 0, false
	}
	name, rights, allowed := resolvePublicFolderRights(st, email, fid, need)
	if !allowed {
		closeStore(st)
		return nil, "", 0, false
	}
	return st, name, rights, true
}

func resolvePublicFolderRights(st *objectstore.Store, email string, fid int64, need uint32) (string, uint32, bool) {
	all, err := st.ListFolders()
	if err != nil {
		logError("public-folder-list", err, logging.Fields{"user": email})
		return "", 0, false
	}
	name := ""
	for _, f := range all {
		if f.ID == fid {
			name = f.DisplayName
			break
		}
	}
	if name == "" {
		return "", 0, false
	}
	rights, err := st.ResolvePermission(fid, strings.ToLower(email))
	if err != nil {
		logError("public-folder-rights", err, logging.Fields{"user": email, "folder": fid})
		return "", 0, false
	}
	return name, rights, rights&need != 0
}

func (s *Server) publicReadSet(mailbox, owner string) map[int64]bool {
	own, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return map[int64]bool{}
	}
	defer closeStore(own)
	set, err := own.PublicReadSet(owner)
	if err != nil {
		return map[int64]bool{}
	}
	return set
}

func (s *Server) markPublicRead(mailbox, owner string, messageID int64) {
	own, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		logError("public-mark-read", err, logging.Fields{"id": messageID})
		return
	}
	defer closeStore(own)
	if err := own.MarkPublicMessageRead(owner, messageID); err != nil {
		logError("public-mark-read", err, logging.Fields{"id": messageID})
	}
}

func publicOwner(email string) string {
	return directory.AddressDomain(email)
}
