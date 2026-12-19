package webmailapi

import (
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

type crossMoveReq struct {
	ID       string   `json:"id"`
	IDs      []string `json:"ids"`
	ToFolder string   `json:"toFolder"`
}

func (r crossMoveReq) normalizedIDs() []string {
	var out []string
	seen := make(map[string]bool)
	add := func(id string) {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	add(r.ID)
	for i := range r.IDs {
		add(r.IDs[i])
	}
	return out
}

func (s *Server) lookupUserArchive(user string) (directory.ArchiveInfo, bool, error) {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		if ar, ok := providers[i].(directory.ArchiveResolver); ok && ar != nil {
			info, found, err := ar.GetArchiveInfo(user)
			if err != nil {
				return directory.ArchiveInfo{}, false, err
			}
			if found {
				return info, true, nil
			}
		}
	}
	return directory.ArchiveInfo{}, false, nil
}

// handleArchiveStatus returns the authenticated user's In-Place Online Archive
// enablement, quota, storage usage, message count, and built-in folder counts.
func (s *Server) handleArchiveStatus(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if want := strings.TrimSpace(r.URL.Query().Get("owner")); want != "" && !strings.EqualFold(want, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "archive access denied"})
		return
	}
	arch, found, err := s.lookupUserArchive(c.Email)
	if err != nil {
		logError("archive-status", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "archive lookup failed"})
		return
	}
	if !found || !arch.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":      false,
			"displayName":  "",
			"quotaKB":      int64(0),
			"quotaBytes":   int64(0),
			"usedBytes":    int64(0),
			"messageCount": int64(0),
		})
		return
	}
	used, msgCount, folderCounts, folderUnread := readArchiveUsage(arch.Maildir)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":      true,
		"guid":         arch.GUID,
		"displayName":  arch.DisplayName,
		"quotaKB":      arch.QuotaKB,
		"quotaBytes":   arch.QuotaKB * 1024,
		"usedBytes":    used,
		"messageCount": msgCount,
		"folderCounts": folderCounts,
		"folderUnread": folderUnread,
	})
}

func readArchiveUsage(maildir string) (used int64, count int64, counts map[string]int, unreadCounts map[string]int) {
	counts = make(map[string]int)
	unreadCounts = make(map[string]int)
	if strings.TrimSpace(maildir) == "" {
		return 0, 0, counts, unreadCounts
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return 0, 0, counts, unreadCounts
	}
	defer closeStore(st)
	if sz, err := st.MailboxSize(); err == nil {
		used = sz
	}
	if n, err := st.CountAllMessages(); err == nil {
		count = n
	}
	for fid, slug := range builtinSlugs {
		if total, unread, err := st.CountMessages(fid); err == nil {
			counts[slug] = total
			unreadCounts[slug] = unread
		}
	}
	return used, count, counts, unreadCounts
}

// handleMoveToArchive moves one or more messages from the user's primary
// mailbox to their In-Place Online Archive, mirroring the folder path unless
// toFolder is specified.
func (s *Server) handleMoveToArchive(w http.ResponseWriter, r *http.Request) {
	var req crossMoveReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	ids := req.normalizedIDs()
	if len(ids) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ids is required"})
		return
	}
	primary, archSt, arch, ok := s.openPrimaryAndArchive(w, r)
	if !ok {
		return
	}
	defer closeStore(primary)
	defer closeStore(archSt)

	moved, status, errMsg := runCrossStoreMoveBatch(primary, archSt, ids, req.ToFolder, arch.QuotaKB*1024, func(dstFID int64, dstUID uint32) {
		s.enqueueWebmailArchiveWORM(arch.Username, archSt, dstFID, dstUID)
	})
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": errMsg, "moved": moved})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "moved": moved})
}

// handleRestoreFromArchive restores one or more messages from the user's
// Online Archive back into their primary mailbox, enforcing primary receive quota.
func (s *Server) handleRestoreFromArchive(w http.ResponseWriter, r *http.Request) {
	var req crossMoveReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	ids := req.normalizedIDs()
	if len(ids) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ids is required"})
		return
	}
	primary, archSt, arch, ok := s.openPrimaryAndArchive(w, r)
	if !ok {
		return
	}
	defer closeStore(primary)
	defer closeStore(archSt)
	if !arch.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "online archive is not enabled"})
		return
	}

	limits, qErr := primary.GetQuota()
	if qErr != nil {
		logError("primary-quota-read", qErr, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mailbox quota"})
		return
	}
	moved, status, errMsg := runCrossStoreMoveBatch(archSt, primary, ids, req.ToFolder, int64(limits.ReceiveKB)*1024, nil)
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": errMsg, "moved": moved})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "moved": moved})
}

func (s *Server) validateArchiveSession(w http.ResponseWriter, r *http.Request) (sessionClaims, directory.ArchiveInfo, bool) {
	c, hasSession := s.session(r)
	if !hasSession {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, directory.ArchiveInfo{}, false
	}
	if want := strings.TrimSpace(r.URL.Query().Get("owner")); want != "" && !strings.EqualFold(want, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "archive access denied"})
		return sessionClaims{}, directory.ArchiveInfo{}, false
	}
	arch, found, err := s.lookupUserArchive(c.Email)
	if err != nil {
		logError("archive-lookup", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "archive lookup failed"})
		return sessionClaims{}, directory.ArchiveInfo{}, false
	}
	if !found || !arch.Enabled || arch.Maildir == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "online archive is not enabled"})
		return sessionClaims{}, directory.ArchiveInfo{}, false
	}
	return c, arch, true
}

func (s *Server) openPrimaryAndArchive(w http.ResponseWriter, r *http.Request) (primary, archSt *objectstore.Store, arch directory.ArchiveInfo, ok bool) {
	c, arch, ok := s.validateArchiveSession(w, r)
	if !ok {
		return nil, nil, directory.ArchiveInfo{}, false
	}
	primary, ok = openSessionStore(w, c)
	if !ok {
		return nil, nil, directory.ArchiveInfo{}, false
	}
	var err error
	archSt, err = objectstore.OpenExisting(arch.Maildir)
	if err != nil {
		closeStore(primary)
		if errors.Is(err, objectstore.ErrNotProvisioned) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "online archive is not provisioned"})
			return nil, nil, directory.ArchiveInfo{}, false
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "online archive unavailable"})
		return nil, nil, directory.ArchiveInfo{}, false
	}
	return primary, archSt, arch, true
}

func runCrossStoreMoveBatch(src, dst *objectstore.Store, ids []string, toFolder string, dstQuotaBytes int64, onMoved func(dstFID int64, dstUID uint32)) (int, int, string) {
	moved := 0
	for i := range ids {
		status, errMsg := moveOneCrossStore(src, dst, ids[i], toFolder, dstQuotaBytes, onMoved)
		if status != 0 {
			return moved, status, errMsg
		}
		moved++
	}
	return moved, 0, ""
}

func moveOneCrossStore(src, dst *objectstore.Store, rawID, toFolder string, dstQuotaBytes int64, onMoved func(dstFID int64, dstUID uint32)) (int, string) {
	folder, uid, ok := parseMessageID(rawID)
	if !ok {
		return http.StatusBadRequest, "bad id"
	}
	srcFID, ok := resolveFolder(src, folder)
	if !ok {
		return http.StatusNotFound, "unknown folder"
	}
	m, err := src.MessageByUID(srcFID, uid)
	if err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return http.StatusNotFound, "message not found"
		}
		return http.StatusInternalServerError, "message lookup failed"
	}
	dstFID, status, errMsg := resolveArchiveTargetFID(src, dst, srcFID, toFolder)
	if status != 0 {
		return status, errMsg
	}
	movedInfo, err := objectstore.MoveMessageCrossStore(src, dst, srcFID, m.ID, dstFID, dstQuotaBytes)
	if err != nil {
		if errors.Is(err, objectstore.ErrQuotaExceeded) {
			return http.StatusInsufficientStorage, "destination mailbox quota exceeded"
		}
		return http.StatusInternalServerError, "cross-mailbox move failed"
	}
	if movedInfo.ID == 0 {
		return http.StatusInternalServerError, "cross-mailbox move failed"
	}
	if onMoved != nil {
		onMoved(dstFID, movedInfo.UID)
	}
	return 0, ""
}

func resolveArchiveTargetFID(src, dst *objectstore.Store, srcFID int64, toFolder string) (int64, int, string) {
	trimmed := strings.TrimSpace(toFolder)
	if trimmed != "" {
		dstFID, ok := resolveFolder(dst, trimmed)
		if !ok {
			return 0, http.StatusBadRequest, "unknown target folder"
		}
		return dstFID, 0, ""
	}
	relPath, err := src.FolderRelPath(srcFID)
	if err != nil {
		relPath = nil
	}
	dstFID, err := dst.EnsureArchiveFolderPath(relPath)
	if err != nil {
		return 0, http.StatusInternalServerError, "could not resolve target folder"
	}
	return dstFID, 0, ""
}
