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
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// publicFolderJSON is one public folder the caller may see, with live message
// counts and whether the caller may post to it.
type publicFolderJSON struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Total   int    `json:"total"`
	Unread  int    `json:"unread"`
	CanPost bool   `json:"can_post"`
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
	// Per-user read state lives in the caller's OWN store; the shared public flag
	// is org-wide and intentionally never set on read, so the unread badge is
	// computed against this user's read set, not the shared flag.
	readSet := s.publicReadSet(c.Mailbox, publicOwner(c.Email))
	writeJSON(w, http.StatusOK, map[string]any{
		"owner":   publicOwner(c.Email),
		"folders": s.visiblePublicFolders(c.Email, readSet),
	})
}

// visiblePublicFolders lists the public folders the caller may see
// (FrightsVisible), each with its live counts.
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
	for _, f := range all {
		rights, err := st.ResolvePermission(f.ID, user)
		if err != nil {
			logError("public-folder-rights", err, logging.Fields{"user": email, "folder": f.ID})
			continue
		}
		if rights&mapi.FrightsVisible == 0 {
			continue
		}
		total, unread := publicFolderCounts(st, f.ID, readSet)
		folders = append(folders, publicFolderJSON{
			ID: f.ID, Name: f.DisplayName, Total: total, Unread: unread,
			CanPost: rights&mapi.FrightsCreate != 0,
		})
	}
	return folders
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
	folders := make([]publicFolderJSON, 0, len(resp.Folders))
	for _, f := range resp.Folders {
		total, unread := s.remotePublicCounts(nodeID, domain, email, f.ID, readSet)
		folders = append(folders, publicFolderJSON{
			ID: f.ID, Name: f.DisplayName, Total: total, Unread: unread,
			CanPost: f.Rights&mapi.FrightsCreate != 0,
		})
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

// publicFolderCounts counts one public folder against the caller's own read set,
// since the shared public flag is org-wide and never set on read.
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
	st, _, ok := s.publicTarget(email, fid)
	if !ok {
		return nil, false
	}
	defer closeStore(st)
	out := []mailJSON{}
	if msgs, err := st.ListMessages(fid); err == nil {
		for _, m := range msgs {
			out = append(out, mailJSON{
				ID: strconv.FormatUint(uint64(m.UID), 10), From: m.Sender, FromName: m.Sender,
				Subject: m.Subject, Date: m.InternalDate.Format(time.RFC3339),
				Read: readSet[m.ID], Starred: m.Flags&objectstore.FlagFlagged != 0,
				Folder: "public", Size: int(m.Size),
			})
		}
	}
	return out, true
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
		out = append(out, mailJSON{
			ID: strconv.FormatUint(uint64(m.UID), 10), From: m.Sender, FromName: m.Sender,
			Subject: m.Subject, Date: m.InternalDate.Format(time.RFC3339),
			Read: readSet[m.MessageID], Starred: int64(m.Flags)&objectstore.FlagFlagged != 0,
			Folder: "public", Size: int(m.Size),
		})
	}
	return out, true
}

// handlePublicMessage returns one public-folder message's full detail, gated by
// the same read ACL. It is read-only: the folder's flags are shared org-wide, so
// reading does NOT mark \Seen.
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
	raw, msgID, ok := s.loadPublicMessageRaw(c.Email, fid, uint32(uid64))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if msgID != 0 {
		s.markPublicRead(c.Mailbox, publicOwner(c.Email), msgID)
	}
	writeJSON(w, http.StatusOK, buildMailDetail(raw, "public", uint32(uid64)))
}

func (s *Server) loadPublicMessageRaw(email string, fid int64, uid uint32) ([]byte, int64, bool) {
	if s.Pub == nil {
		return nil, 0, false
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(email)); remote {
		return s.remotePublicMessageRaw(nodeID, email, fid, uid)
	}
	st, _, ok := s.publicTarget(email, fid)
	if !ok {
		return nil, 0, false
	}
	defer closeStore(st)
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		return nil, 0, false
	}
	var msgID int64
	if info, err := st.MessageByUID(fid, uid); err == nil {
		msgID = info.ID
	}
	return raw, msgID, true
}

func (s *Server) remotePublicMessageRaw(nodeID int, email string, fid int64, uid uint32) ([]byte, int64, bool) {
	domain := publicOwner(email)
	permResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "resolve_perm", Domain: domain, Caller: strings.ToLower(email), FID: fid,
	})
	if err != nil || !permResp.Exists || permResp.Rights&mapi.FrightsReadAny == 0 {
		return nil, 0, false
	}
	rawResp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "get_raw", Domain: domain, Caller: email, FID: fid, UID: uid,
	})
	if err != nil || !rawResp.Exists {
		return nil, 0, false
	}
	raw, err := base64.StdEncoding.DecodeString(rawResp.RawB64)
	if err != nil {
		return nil, 0, false
	}
	return raw, remotePublicMessageID(s.Bridge, nodeID, domain, email, fid, uid), true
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

// publicTarget opens the caller's own-domain public store and verifies fid is a
// folder the caller may read (FrightsReadAny). The domain is derived server-side
// from the caller, so a forged fid can never reach another tenant. The caller
// owns the returned store and must Close it when ok is true.
func (s *Server) publicTarget(email string, fid int64) (*objectstore.Store, string, bool) {
	if s.Pub == nil {
		return nil, "", false
	}
	st, ok, err := s.Pub.OpenForCaller(email)
	if err != nil {
		logError("public-folder-open", err, logging.Fields{"user": email})
	}
	if err != nil || !ok {
		return nil, "", false
	}
	name, ok := readablePublicFolder(st, email, fid)
	if !ok {
		closeStore(st)
		return nil, "", false
	}
	return st, name, true
}

// readablePublicFolder returns the display name of public folder fid when it
// exists and the caller holds FrightsReadAny on it. A failed read is recorded and
// answers not readable.
func readablePublicFolder(st *objectstore.Store, email string, fid int64) (string, bool) {
	all, err := st.ListFolders()
	if err != nil {
		logError("public-folder-list", err, logging.Fields{"user": email})
		return "", false
	}
	name := ""
	for _, f := range all {
		if f.ID == fid {
			name = f.DisplayName
			break
		}
	}
	if name == "" {
		return "", false
	}
	rights, err := st.ResolvePermission(fid, strings.ToLower(email))
	if err != nil {
		logError("public-folder-rights", err, logging.Fields{"user": email, "folder": fid})
		return "", false
	}
	return name, rights&mapi.FrightsReadAny != 0
}

// publicReadSet returns the caller's per-user read set for the given public
// owner, read from the caller's OWN store (mailbox). It is best-effort: any
// failure to open the store or read the table yields an empty set (everything
// unread), never an error to the client, so public-folder browsing degrades
// gracefully when per-user read state is unavailable.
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

// markPublicRead records, in the caller's OWN store (mailbox), that the user has
// read a public message. Best-effort by design: public-folder reading must
// succeed even when the per-user read state cannot be written.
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

// publicOwner returns the caller's domain, the key the SPA shows beside the
// public-folder section.
func publicOwner(email string) string {
	return directory.AddressDomain(email)
}
