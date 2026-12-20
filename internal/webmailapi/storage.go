package webmailapi

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const maxStorageCleanupBatch = 200

type quotaPolicyLookup interface {
	ResolveQuotaWarningPolicy(domain string) (directory.EffectiveQuotaWarningPolicy, error)
}

func (s *Server) resolveQuotaThresholds(email string) []int {
	dom := directory.AddressDomain(email)
	candidates := []any{s.accounts, s.auth}
	for i := range candidates {
		if r, ok := candidates[i].(quotaPolicyLookup); ok && r != nil {
			pol, err := r.ResolveQuotaWarningPolicy(dom)
			if err == nil && pol.Enabled && len(pol.Thresholds) > 0 {
				return pol.Thresholds
			}
		}
	}
	return directory.DefaultQuotaWarnThresholds()
}

func computeQuotaPercent(used, effectiveLimit int64) int {
	if effectiveLimit <= 0 || used <= 0 {
		return 0
	}
	return int((used * 100) / effectiveLimit)
}

func highestCrossedTier(pct int, effectiveLimit int64, thresholds []int) int {
	if effectiveLimit <= 0 {
		return 0
	}
	sorted := append([]int(nil), thresholds...)
	slices.Sort(sorted)
	hit := 0
	for _, t := range sorted {
		if pct >= t {
			hit = t
		}
	}
	return hit
}

func (s *Server) handleStorageOverview(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.openOwnStorageStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	payload, err := s.buildStorageOverviewPayload(c.Email, st)
	if err != nil {
		logError("storage-overview", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "storage overview failed"})
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) buildStorageOverviewPayload(email string, st *objectstore.Store) (map[string]any, error) {
	ov, err := st.StorageCleanupOverview()
	if err != nil {
		return nil, err
	}
	thresholds := s.resolveQuotaThresholds(email)
	pct := computeQuotaPercent(ov.UsedBytes, ov.EffectiveLimitBytes)
	tier := highestCrossedTier(pct, ov.EffectiveLimitBytes, thresholds)
	arch, found, aErr := s.lookupUserArchive(email)
	archEnabled := aErr == nil && found && arch.Enabled
	archUsed := int64(0)
	if archEnabled && arch.Maildir != "" {
		archUsed = readArchiveUsedBytes(arch.Maildir)
	}
	remaining := int64(0)
	if ov.EffectiveLimitBytes > ov.UsedBytes {
		remaining = ov.EffectiveLimitBytes - ov.UsedBytes
	}
	return map[string]any{
		"usedBytes":            ov.UsedBytes,
		"storageLimitBytes":    ov.StorageLimitBytes,
		"sendLimitBytes":       ov.SendLimitBytes,
		"receiveLimitBytes":    ov.ReceiveLimitBytes,
		"effectiveLimitBytes":  ov.EffectiveLimitBytes,
		"remainingBytes":       remaining,
		"percent":              pct,
		"thresholds":           thresholds,
		"warningTier":          tier,
		"totalMessages":        ov.TotalMessages,
		"attachmentCount":      ov.AttachmentCount,
		"attachmentBytes":      ov.AttachmentBytes,
		"trashMessages":        ov.TrashMessages,
		"trashBytes":           ov.TrashBytes,
		"junkMessages":         ov.JunkMessages,
		"junkBytes":            ov.JunkBytes,
		"folders":              ov.Folders,
		"onlineArchiveEnabled": archEnabled,
		"onlineArchiveUsed":    archUsed,
	}, nil
}

func readArchiveUsedBytes(maildir string) int64 {
	used, count, counts, unread := readArchiveUsage(maildir)
	if count >= 0 && counts != nil && unread != nil {
		return used
	}
	return used
}

func (s *Server) openOwnStorageStore(w http.ResponseWriter, r *http.Request) (sessionClaims, *objectstore.Store, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, false
	}
	if want := strings.TrimSpace(r.URL.Query().Get("owner")); want != "" && !strings.EqualFold(want, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "storage access denied"})
		return sessionClaims{}, nil, false
	}
	st, ok := openSessionStore(w, c)
	if !ok {
		return sessionClaims{}, nil, false
	}
	return c, st, true
}

func parseStorageListParams(r *http.Request, st *objectstore.Store) (fid, minBytes int64, limit int, ok bool) {
	q := r.URL.Query()
	fid, ok = parseStorageFolderParam(q.Get("folder"), st)
	if !ok {
		return 0, 0, 0, false
	}
	minBytes, ok = parseStorageMinBytesParam(q.Get("min_bytes"))
	if !ok {
		return 0, 0, 0, false
	}
	limit, ok = parseStorageLimitParam(q.Get("limit"))
	if !ok {
		return 0, 0, 0, false
	}
	return fid, minBytes, limit, true
}

func parseStorageFolderParam(raw string, st *objectstore.Store) (int64, bool) {
	folder := strings.TrimSpace(raw)
	if folder == "" || strings.EqualFold(folder, "all") {
		return 0, true
	}
	return resolveFolder(st, folder)
}

func parseStorageMinBytesParam(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func parseStorageLimitParam(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 50, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxStorageCleanupBatch {
		return 0, false
	}
	return n, true
}

func (s *Server) handleStorageLargestMessages(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.openOwnStorageStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	fid, minBytes, limit, valid := parseStorageListParams(r, st)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid query parameters"})
		return
	}
	items, err := st.ListLargestMessages(fid, minBytes, limit)
	if err != nil {
		logError("storage-largest-messages", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list largest messages"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleStorageLargestAttachments(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.openOwnStorageStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	fid, minBytes, limit, valid := parseStorageListParams(r, st)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid query parameters"})
		return
	}
	items, err := st.ListLargestAttachments(fid, minBytes, limit)
	if err != nil {
		logError("storage-largest-attachments", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list largest attachments"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleStorageOldestConversations(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.openOwnStorageStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	fid, _, limit, valid := parseStorageListParams(r, st)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid query parameters"})
		return
	}
	olderDays, sortBy, errMsg := parseConversationQueryParams(r)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	items, err := st.ListOldestConversations(fid, olderDays, sortBy, limit)
	if err != nil {
		logError("storage-oldest-conversations", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list oldest conversations"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseConversationQueryParams(r *http.Request) (olderDays int, sortBy, errMsg string) {
	if rawDays := strings.TrimSpace(r.URL.Query().Get("older_than_days")); rawDays != "" {
		n, err := strconv.Atoi(rawDays)
		if err != nil || n < 0 || n > 3650 {
			return 0, "", "invalid older_than_days"
		}
		olderDays = n
	}
	sortBy = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort")))
	if sortBy == "" {
		sortBy = "oldest"
	}
	if sortBy != "oldest" && sortBy != "size" {
		return 0, "", "invalid sort"
	}
	return olderDays, sortBy, ""
}

type stripAttachmentTarget struct {
	ID        string `json:"id"`
	AttachNum uint32 `json:"attachNum"`
}

type storageCleanupReq struct {
	Action               string                  `json:"action"`
	IDs                  []string                `json:"ids"`
	Attachments          []stripAttachmentTarget `json:"attachments"`
	FallbackLocalArchive bool                    `json:"fallbackLocalArchive"`
}

type storageCleanupStats struct {
	processed int
	skipped   int
	errs      []string
}

func (s *Server) handleStorageCleanup(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.openOwnStorageStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req storageCleanupReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if len(req.IDs) > maxStorageCleanupBatch || len(req.Attachments) > maxStorageCleanupBatch {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "batch too large"})
		return
	}
	beforeUsed, bErr := st.MailboxSize()
	if bErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mailbox size"})
		return
	}
	res, status, errMsg := s.executeStorageCleanup(c.Email, st, req)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": errMsg})
		return
	}
	s.writeStorageCleanupResponse(w, c.Email, st, beforeUsed, res)
}

func (s *Server) executeStorageCleanup(email string, st *objectstore.Store, req storageCleanupReq) (storageCleanupStats, int, string) {
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "archive":
		return s.cleanupArchive(email, st, req.IDs, req.FallbackLocalArchive)
	case "trash":
		return cleanupMoveToTrash(st, req.IDs)
	case "delete_permanent":
		return cleanupPermanentDelete(st, req.IDs)
	case "strip_attachments":
		return cleanupStripAttachments(st, req.Attachments)
	case "empty_trash":
		return cleanupEmptyFolders(st, []int64{mapi.PrivateFIDDeletedItems})
	case "empty_junk":
		return cleanupEmptyFolders(st, []int64{mapi.PrivateFIDJunk})
	case "empty_trash_and_junk":
		return cleanupEmptyFolders(st, []int64{mapi.PrivateFIDDeletedItems, mapi.PrivateFIDJunk})
	default:
		return storageCleanupStats{}, http.StatusBadRequest, "unsupported cleanup action"
	}
}

func (s *Server) cleanupArchive(email string, st *objectstore.Store, ids []string, fallbackLocal bool) (storageCleanupStats, int, string) {
	if len(ids) == 0 {
		return storageCleanupStats{}, http.StatusBadRequest, "ids is required"
	}
	arch, found, err := s.lookupUserArchive(email)
	if err != nil {
		return storageCleanupStats{}, http.StatusInternalServerError, "archive lookup failed"
	}
	if found && arch.Enabled && arch.Maildir != "" {
		archSt, openErr := objectstore.OpenExisting(arch.Maildir)
		if openErr != nil {
			return storageCleanupStats{}, http.StatusInternalServerError, "online archive unavailable"
		}
		defer closeStore(archSt)
		moved, status, errMsg := runCrossStoreMoveBatch(st, archSt, ids, "", arch.QuotaKB*1024, func(dstFID int64, dstUID uint32) {
			s.enqueueWebmailArchiveWORM(arch.Username, archSt, dstFID, dstUID)
		})
		if status != 0 {
			return storageCleanupStats{processed: moved, skipped: len(ids) - moved, errs: []string{errMsg}}, status, errMsg
		}
		return storageCleanupStats{processed: moved}, 0, ""
	}
	if !fallbackLocal {
		return storageCleanupStats{}, http.StatusBadRequest, "online archive is not enabled"
	}
	return cleanupMoveToFolder(st, ids, int64(mapi.PrivateFIDArchive))
}

func cleanupMoveToTrash(st *objectstore.Store, ids []string) (storageCleanupStats, int, string) {
	if len(ids) == 0 {
		return storageCleanupStats{}, http.StatusBadRequest, "ids is required"
	}
	return cleanupMoveToFolder(st, ids, int64(mapi.PrivateFIDDeletedItems))
}

func cleanupMoveToFolder(st *objectstore.Store, ids []string, dstFID int64) (storageCleanupStats, int, string) {
	var stats storageCleanupStats
	for _, rawID := range ids {
		folder, uid, ok := parseMessageID(rawID)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "invalid id: "+rawID)
			continue
		}
		srcFID, ok := resolveFolder(st, folder)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "unknown folder: "+folder)
			continue
		}
		if srcFID == dstFID {
			stats.skipped++
			continue
		}
		if _, err := st.MoveMessage(srcFID, uid, dstFID); err != nil {
			stats.skipped++
			stats.errs = append(stats.errs, rawID+": move failed")
			continue
		}
		stats.processed++
	}
	return stats, 0, ""
}

func cleanupPermanentDelete(st *objectstore.Store, ids []string) (storageCleanupStats, int, string) {
	if len(ids) == 0 {
		return storageCleanupStats{}, http.StatusBadRequest, "ids is required"
	}
	var stats storageCleanupStats
	for _, rawID := range ids {
		folder, uid, ok := parseMessageID(rawID)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "invalid id: "+rawID)
			continue
		}
		srcFID, ok := resolveFolder(st, folder)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "unknown folder: "+folder)
			continue
		}
		if err := st.SoftDeleteMessage(srcFID, uid); err != nil {
			stats.skipped++
			stats.errs = append(stats.errs, rawID+": delete failed")
			continue
		}
		stats.processed++
	}
	return stats, 0, ""
}

func cleanupStripAttachments(st *objectstore.Store, targets []stripAttachmentTarget) (storageCleanupStats, int, string) {
	if len(targets) == 0 {
		return storageCleanupStats{}, http.StatusBadRequest, "attachments is required"
	}
	var stats storageCleanupStats
	for _, tgt := range targets {
		folder, uid, ok := parseMessageID(tgt.ID)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "invalid id: "+tgt.ID)
			continue
		}
		srcFID, ok := resolveFolder(st, folder)
		if !ok {
			stats.skipped++
			stats.errs = append(stats.errs, "unknown folder: "+folder)
			continue
		}
		if _, err := st.StripAttachment(srcFID, uid, tgt.AttachNum); err != nil {
			stats.skipped++
			if errors.Is(err, objectstore.ErrSmimeProtectedAttachment) {
				stats.errs = append(stats.errs, tgt.ID+": S/MIME protected")
			} else {
				stats.errs = append(stats.errs, tgt.ID+": strip failed")
			}
			continue
		}
		stats.processed++
	}
	return stats, 0, ""
}

func cleanupEmptyFolders(st *objectstore.Store, fids []int64) (storageCleanupStats, int, string) {
	var stats storageCleanupStats
	for _, fid := range fids {
		msgs, err := st.ListMessages(fid)
		if err != nil {
			stats.errs = append(stats.errs, "list failed")
			continue
		}
		n, eErr := emptyMessages(st, fid, msgs, true)
		stats.processed += n
		if eErr != nil {
			stats.errs = append(stats.errs, "partial empty failure")
		}
	}
	return stats, 0, ""
}

func (s *Server) writeStorageCleanupResponse(w http.ResponseWriter, email string, st *objectstore.Store, beforeUsed int64, res storageCleanupStats) {
	afterUsed, err := st.MailboxSize()
	if err != nil {
		afterUsed = beforeUsed
	}
	reclaimed := int64(0)
	if beforeUsed > afterUsed {
		reclaimed = beforeUsed - afterUsed
	}
	q, qErr := st.GetQuota()
	eff := int64(0)
	if qErr == nil {
		eff = objectstore.EffectiveQuotaBytes(q)
	}
	thresholds := s.resolveQuotaThresholds(email)
	pct := computeQuotaPercent(afterUsed, eff)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"processed":           res.processed,
		"skipped":             res.skipped,
		"errors":              res.errs,
		"reclaimedBytes":      reclaimed,
		"usedBytes":           afterUsed,
		"effectiveLimitBytes": eff,
		"percent":             pct,
		"warningTier":         highestCrossedTier(pct, eff, thresholds),
	})
}
