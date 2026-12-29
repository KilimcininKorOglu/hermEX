package objectstore

import (
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// ErrSmimeProtectedAttachment rejects stripping attachments from S/MIME signed or encrypted messages.
var ErrSmimeProtectedAttachment = errors.New("objectstore: cannot strip attachment from S/MIME protected message")

const (
	defaultCleanupLimit = 50
	maxCleanupLimit     = 200
)

var reCleanupThreadPrefix = regexp.MustCompile(`(?i)^(\s*(re|fwd|fw)\s*:\s*)+`)

// FolderStorageBreakdown reports live message count and byte total for one mail folder.
type FolderStorageBreakdown struct {
	FolderID     int64  `json:"folderId"`
	Slug         string `json:"slug"`
	Name         string `json:"name"`
	MessageCount int64  `json:"messageCount"`
	TotalBytes   int64  `json:"totalBytes"`
}

// StorageOverview summarizes a mailbox's live storage consumption and quota status.
type StorageOverview struct {
	UsedBytes           int64                    `json:"usedBytes"`
	StorageLimitBytes   int64                    `json:"storageLimitBytes"`
	SendLimitBytes      int64                    `json:"sendLimitBytes"`
	ReceiveLimitBytes   int64                    `json:"receiveLimitBytes"`
	EffectiveLimitBytes int64                    `json:"effectiveLimitBytes"`
	TotalMessages       int64                    `json:"totalMessages"`
	AttachmentCount     int64                    `json:"attachmentCount"`
	AttachmentBytes     int64                    `json:"attachmentBytes"`
	TrashMessages       int64                    `json:"trashMessages"`
	TrashBytes          int64                    `json:"trashBytes"`
	JunkMessages        int64                    `json:"junkMessages"`
	JunkBytes           int64                    `json:"junkBytes"`
	Folders             []FolderStorageBreakdown `json:"folders"`
}

// LargestMessageItem describes one large mail item eligible for cleanup.
type LargestMessageItem struct {
	ID              string `json:"id"`
	MessageID       int64  `json:"messageId"`
	FolderID        int64  `json:"folderId"`
	Folder          string `json:"folder"`
	FolderName      string `json:"folderName"`
	UID             uint32 `json:"uid"`
	Subject         string `json:"subject"`
	From            string `json:"from"`
	Date            string `json:"date"`
	SizeBytes       int64  `json:"sizeBytes"`
	AttachmentCount int    `json:"attachmentCount"`
	AttachmentBytes int64  `json:"attachmentBytes"`
	HasSmime        bool   `json:"hasSmime"`
}

// LargestAttachmentItem describes one large attachment with its owning message reference.
type LargestAttachmentItem struct {
	ID             string `json:"id"`
	MessageID      int64  `json:"messageId"`
	FolderID       int64  `json:"folderId"`
	Folder         string `json:"folder"`
	FolderName     string `json:"folderName"`
	UID            uint32 `json:"uid"`
	AttachNum      uint32 `json:"attachNum"`
	Filename       string `json:"filename"`
	ContentType    string `json:"contentType"`
	SizeBytes      int64  `json:"sizeBytes"`
	Subject        string `json:"subject"`
	From           string `json:"from"`
	Date           string `json:"date"`
	Strippable     bool   `json:"strippable"`
	SmimeProtected bool   `json:"smimeProtected"`
}

// StorageMessageRef identifies a message inside a grouped conversation cleanup entry.
type StorageMessageRef struct {
	ID        string `json:"id"`
	FolderID  int64  `json:"folderId"`
	Folder    string `json:"folder"`
	UID       uint32 `json:"uid"`
	SizeBytes int64  `json:"sizeBytes"`
	Date      string `json:"date"`
}

// OldestConversationItem groups mail items sharing a normalized subject for bulk cleanup.
type OldestConversationItem struct {
	Key          string              `json:"key"`
	Subject      string              `json:"subject"`
	Participants []string            `json:"participants"`
	MessageCount int                 `json:"messageCount"`
	TotalBytes   int64               `json:"totalBytes"`
	OldestDate   string              `json:"oldestDate"`
	NewestDate   string              `json:"newestDate"`
	Messages     []StorageMessageRef `json:"messages"`
}

type cleanupFolderMeta struct {
	id   int64
	slug string
	name string
}

var excludedMailFIDs = map[int64]bool{
	int64(mapi.PrivateFIDRoot):                       true,
	int64(mapi.PrivateFIDDeferredAction):             true,
	int64(mapi.PrivateFIDSpoolerQueue):               true,
	int64(mapi.PrivateFIDShortcuts):                  true,
	int64(mapi.PrivateFIDFinder):                     true,
	int64(mapi.PrivateFIDViews):                      true,
	int64(mapi.PrivateFIDCommonViews):                true,
	int64(mapi.PrivateFIDSchedule):                   true,
	int64(mapi.PrivateFIDIPMSubtree):                 true,
	int64(mapi.PrivateFIDOutbox):                     true,
	int64(mapi.PrivateFIDCalendar):                   true,
	int64(mapi.PrivateFIDJournal):                    true,
	int64(mapi.PrivateFIDNotes):                      true,
	int64(mapi.PrivateFIDTasks):                      true,
	int64(mapi.PrivateFIDContacts):                   true,
	int64(mapi.PrivateFIDQuickContacts):              true,
	int64(mapi.PrivateFIDIMContactList):              true,
	int64(mapi.PrivateFIDGALContacts):                true,
	int64(mapi.PrivateFIDLocalFreebusy):              true,
	int64(mapi.PrivateFIDSyncIssues):                 true,
	int64(mapi.PrivateFIDConflicts):                  true,
	int64(mapi.PrivateFIDLocalFailures):              true,
	int64(mapi.PrivateFIDServerFailures):             true,
	int64(mapi.PrivateFIDConversationActionSettings): true,
	int64(mapi.PrivateFIDRecipientCache):             true,
}

var builtinFolderSlugs = map[int64]string{
	int64(mapi.PrivateFIDInbox):               "inbox",
	int64(mapi.PrivateFIDSentItems):           "sent",
	int64(mapi.PrivateFIDDraft):               "drafts",
	int64(mapi.PrivateFIDDeletedItems):        "trash",
	int64(mapi.PrivateFIDJunk):                "spam",
	int64(mapi.PrivateFIDArchive):             "archive",
	int64(mapi.PrivateFIDSnoozed):             "snoozed",
	int64(mapi.PrivateFIDConversationHistory): "conversation-history",
}

// EffectiveQuotaBytes returns StorageKB*1024 when set, falling back to ReceiveKB*1024.
func EffectiveQuotaBytes(q QuotaLimits) int64 {
	if q.StorageKB > 0 {
		return int64(q.StorageKB) * 1024
	}
	if q.ReceiveKB > 0 {
		return int64(q.ReceiveKB) * 1024
	}
	return 0
}

func clampCleanupLimit(limit int) int {
	if limit <= 0 {
		return defaultCleanupLimit
	}
	if limit > maxCleanupLimit {
		return maxCleanupLimit
	}
	return limit
}

func (s *Store) mailFolderMap() (map[int64]cleanupFolderMeta, error) {
	folders, err := s.ListFolders()
	if err != nil {
		return nil, err
	}
	out := make(map[int64]cleanupFolderMeta, len(folders))
	for _, f := range folders {
		if excludedMailFIDs[f.ID] {
			continue
		}
		if s.hasNonMailContainerClass(f.ID) {
			continue
		}
		slug, ok := builtinFolderSlugs[f.ID]
		if !ok {
			slug = "f-" + strconv.FormatInt(f.ID, 10)
		}
		out[f.ID] = cleanupFolderMeta{id: f.ID, slug: slug, name: f.DisplayName}
	}
	return out, nil
}

func (s *Store) hasNonMailContainerClass(fid int64) bool {
	props, err := s.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return false
	}
	raw, ok := props.Get(mapi.PrContainerClass)
	if !ok {
		return false
	}
	cls, ok := raw.(string)
	if !ok {
		return false
	}
	return isNonMailContainerClass(cls)
}

func isNonMailContainerClass(cls string) bool {
	c := strings.ToUpper(strings.TrimSpace(cls))
	if c == "" {
		return false
	}
	for _, prefix := range []string{"IPF.APPOINTMENT", "IPF.CONTACT", "IPF.TASK", "IPF.STICKYNOTE", "IPF.JOURNAL", "IPF.CONFIGURATION"} {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// StorageCleanupOverview computes live quota status and per-folder storage totals.
func (s *Store) StorageCleanupOverview() (StorageOverview, error) {
	q, err := s.GetQuota()
	if err != nil {
		return StorageOverview{}, err
	}
	used, err := s.MailboxSize()
	if err != nil {
		return StorageOverview{}, err
	}
	mailFolders, err := s.mailFolderMap()
	if err != nil {
		return StorageOverview{}, err
	}
	ov := StorageOverview{
		UsedBytes:           used,
		StorageLimitBytes:   int64(q.StorageKB) * 1024,
		SendLimitBytes:      int64(q.SendKB) * 1024,
		ReceiveLimitBytes:   int64(q.ReceiveKB) * 1024,
		EffectiveLimitBytes: EffectiveQuotaBytes(q),
	}
	if err := s.populateFolderTotals(&ov, mailFolders); err != nil {
		return StorageOverview{}, err
	}
	_, attBytes, attCount, err := s.aggregateAttachmentTypes()
	if err != nil {
		return StorageOverview{}, err
	}
	ov.AttachmentBytes = attBytes
	ov.AttachmentCount = attCount
	return ov, nil
}

func (s *Store) populateFolderTotals(ov *StorageOverview, mailFolders map[int64]cleanupFolderMeta) (err error) {
	rows, err := s.objdb.Query(
		`SELECT parent_fid, COUNT(*), COALESCE(SUM(message_size), 0)
		   FROM messages
		  WHERE is_deleted = 0 AND COALESCE(is_associated, 0) = 0
		  GROUP BY parent_fid`,
	)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var fid, cnt, bytes int64
		if sErr := rows.Scan(&fid, &cnt, &bytes); sErr != nil {
			return sErr
		}
		meta, ok := mailFolders[fid]
		if !ok {
			continue
		}
		ov.TotalMessages += cnt
		ov.Folders = append(ov.Folders, FolderStorageBreakdown{
			FolderID: fid, Slug: meta.slug, Name: meta.name, MessageCount: cnt, TotalBytes: bytes,
		})
		if fid == int64(mapi.PrivateFIDDeletedItems) {
			ov.TrashMessages, ov.TrashBytes = cnt, bytes
		}
		if fid == int64(mapi.PrivateFIDJunk) {
			ov.JunkMessages, ov.JunkBytes = cnt, bytes
		}
	}
	sort.Slice(ov.Folders, func(i, j int) bool {
		if ov.Folders[i].TotalBytes != ov.Folders[j].TotalBytes {
			return ov.Folders[i].TotalBytes > ov.Folders[j].TotalBytes
		}
		return ov.Folders[i].FolderID < ov.Folders[j].FolderID
	})
	return rows.Err()
}

// ListLargestMessages returns the largest live mail messages across mail folders (or folderFID).
func (s *Store) ListLargestMessages(folderFID, minBytes int64, limit int) ([]LargestMessageItem, error) {
	limit = clampCleanupLimit(limit)
	mailFolders, err := s.mailFolderMap()
	if err != nil {
		return nil, err
	}
	uids, err := s.loadAllUIDMap()
	if err != nil {
		return nil, err
	}
	attStats, err := s.loadMessageAttachmentSummary()
	if err != nil {
		return nil, err
	}
	rows, err := s.queryLargestMessageRows(folderFID, minBytes)
	if err != nil {
		return nil, err
	}
	return s.buildLargestMessageItems(rows, mailFolders, uids, attStats, limit)
}

type rawMsgSizeRow struct {
	msgID int64
	fid   int64
	size  int64
}

func (s *Store) queryLargestMessageRows(folderFID, minBytes int64) (out []rawMsgSizeRow, err error) {
	query := `SELECT message_id, parent_fid, message_size FROM messages WHERE is_deleted = 0 AND COALESCE(is_associated, 0) = 0 AND message_size >= ?`
	args := []any{minBytes}
	if folderFID > 0 {
		query += ` AND parent_fid = ?`
		args = append(args, folderFID)
	}
	query += ` ORDER BY message_size DESC, message_id DESC`
	rows, err := s.objdb.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var r rawMsgSizeRow
		if sErr := rows.Scan(&r.msgID, &r.fid, &r.size); sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) buildLargestMessageItems(rows []rawMsgSizeRow, folders map[int64]cleanupFolderMeta, uids map[int64]uidPair, attStats map[int64]msgAttSummary, limit int) ([]LargestMessageItem, error) {
	out := make([]LargestMessageItem, 0, min(len(rows), limit))
	for _, r := range rows {
		if len(out) >= limit {
			break
		}
		meta, ok := folders[r.fid]
		if !ok {
			continue
		}
		u, hasUID := uids[r.msgID]
		if !hasUID {
			continue
		}
		mInfo, err := s.loadCleanupMsgMeta(r.msgID)
		if err != nil {
			return nil, err
		}
		aSum := attStats[r.msgID]
		out = append(out, LargestMessageItem{
			ID:              meta.slug + ":" + strconv.FormatUint(uint64(u.uid), 10),
			MessageID:       r.msgID,
			FolderID:        r.fid,
			Folder:          meta.slug,
			FolderName:      meta.name,
			UID:             u.uid,
			Subject:         mInfo.subject,
			From:            mInfo.from,
			Date:            formatUnixRFC3339(mInfo.unixTime),
			SizeBytes:       r.size,
			AttachmentCount: aSum.count,
			AttachmentBytes: aSum.bytes,
			HasSmime:        mInfo.hasSmime,
		})
	}
	return out, nil
}

// ListLargestAttachments returns the largest live attachments across mail folders (or folderFID).
func (s *Store) ListLargestAttachments(folderFID, minBytes int64, limit int) ([]LargestAttachmentItem, error) {
	limit = clampCleanupLimit(limit)
	folders, err := s.mailFolderMap()
	if err != nil {
		return nil, err
	}
	uids, err := s.loadAllUIDMap()
	if err != nil {
		return nil, err
	}
	attRows, err := s.loadDetailedAttachmentRows(folderFID)
	if err != nil {
		return nil, err
	}
	return s.buildLargestAttachmentItems(attRows, folders, uids, minBytes, limit)
}

type detailAttRow struct {
	msgID    int64
	fid      int64
	num      uint32
	extName  string
	filename string
	shortFn  string
	mimeType string
	size     int64
	cid      string
}

func (s *Store) loadDetailedAttachmentRows(folderFID int64) (out []*detailAttRow, err error) {
	query := `SELECT a.attachment_id, a.message_id, m.parent_fid, ap.proptag, ap.propval
		        FROM attachments a
		        JOIN messages m ON m.message_id = a.message_id
		        JOIN attachment_properties ap ON ap.attachment_id = a.attachment_id
		       WHERE m.is_deleted = 0 AND COALESCE(m.is_associated, 0) = 0
		         AND ap.proptag IN (?, ?, ?, ?, ?, ?, ?)`
	args := []any{
		int64(uint32(mapi.PrAttachNum)),
		int64(uint32(mapi.PrAttachExtension)),
		int64(uint32(mapi.PrAttachLongFilename)),
		int64(uint32(mapi.PrAttachFilename)),
		int64(uint32(mapi.PrAttachMimeTag)),
		int64(uint32(mapi.PrAttachSize)),
		int64(uint32(mapi.PrAttachDataBin)),
	}
	if folderFID > 0 {
		query += ` AND m.parent_fid = ?`
		args = append(args, folderFID)
	}
	rows, err := s.objdb.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	byID := map[int64]*detailAttRow{}
	for rows.Next() {
		var aid, msgID, fid, tagNum int64
		var raw any
		if sErr := rows.Scan(&aid, &msgID, &fid, &tagNum, &raw); sErr != nil {
			return nil, sErr
		}
		row := byID[aid]
		if row == nil {
			row = &detailAttRow{msgID: msgID, fid: fid}
			byID[aid] = row
		}
		// #nosec G115 -- SQLite stores 32-bit unsigned MAPI proptag in int64 column
		applyDetailAttProp(row, mapi.PropTag(uint32(tagNum)), raw)
	}
	out = make([]*detailAttRow, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	return out, rows.Err()
}

func applyDetailAttProp(row *detailAttRow, tag mapi.PropTag, col any) {
	if tag == mapi.PrAttachDataBin {
		agg := &attAggRow{size: row.size, cid: row.cid}
		recordAttachDataProp(agg, col)
		row.size, row.cid = agg.size, agg.cid
		return
	}
	val, err := decodeValue(tag.Type(), col)
	if err != nil {
		return
	}
	if s, ok := val.(string); ok {
		applyDetailAttString(row, tag, s)
		return
	}
	if n, ok := val.(int32); ok {
		if tag == mapi.PrAttachNum {
			// #nosec G115 -- attach number is a non-negative 32-bit MAPI long
			row.num = uint32(n)
		} else if tag == mapi.PrAttachSize && int64(n) > row.size {
			row.size = int64(n)
		}
	}
}

func applyDetailAttString(row *detailAttRow, tag mapi.PropTag, val string) {
	switch tag {
	case mapi.PrAttachExtension:
		row.extName = val
	case mapi.PrAttachLongFilename:
		row.filename = val
	case mapi.PrAttachFilename:
		row.shortFn = val
	case mapi.PrAttachMimeTag:
		row.mimeType = strings.ToLower(strings.TrimSpace(val))
	}
}

func (s *Store) buildLargestAttachmentItems(rows []*detailAttRow, folders map[int64]cleanupFolderMeta, uids map[int64]uidPair, minBytes int64, limit int) ([]LargestAttachmentItem, error) {
	items := s.collectAttachmentCandidates(rows, folders, uids, minBytes)
	sortLargestAttachments(items)
	if len(items) > limit {
		items = items[:limit]
	}
	if err := s.enrichAttachmentItemsMeta(items); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) collectAttachmentCandidates(rows []*detailAttRow, folders map[int64]cleanupFolderMeta, uids map[int64]uidPair, minBytes int64) []LargestAttachmentItem {
	items := make([]LargestAttachmentItem, 0, len(rows))
	for _, r := range rows {
		meta, ok := folders[r.fid]
		if !ok {
			continue
		}
		u, hasUID := uids[r.msgID]
		if !hasUID {
			continue
		}
		sz := s.resolveAttachmentBytes(&attAggRow{size: r.size, cid: r.cid})
		if sz < minBytes {
			continue
		}
		items = append(items, LargestAttachmentItem{
			ID:          meta.slug + ":" + strconv.FormatUint(uint64(u.uid), 10),
			MessageID:   r.msgID,
			FolderID:    r.fid,
			Folder:      meta.slug,
			FolderName:  meta.name,
			UID:         u.uid,
			AttachNum:   r.num,
			Filename:    firstNonEmpty(r.filename, r.shortFn, "attachment-"+strconv.FormatUint(uint64(r.num), 10)),
			ContentType: firstNonEmpty(r.mimeType, "application/octet-stream"),
			SizeBytes:   sz,
		})
	}
	return items
}

func sortLargestAttachments(items []LargestAttachmentItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].SizeBytes != items[j].SizeBytes {
			return items[i].SizeBytes > items[j].SizeBytes
		}
		if items[i].MessageID != items[j].MessageID {
			return items[i].MessageID > items[j].MessageID
		}
		return items[i].AttachNum < items[j].AttachNum
	})
}

func (s *Store) enrichAttachmentItemsMeta(items []LargestAttachmentItem) error {
	cache := map[int64]cleanupMsgMeta{}
	for i := range items {
		meta, ok := cache[items[i].MessageID]
		if !ok {
			loaded, err := s.loadCleanupMsgMeta(items[i].MessageID)
			if err != nil {
				return err
			}
			meta = loaded
			cache[items[i].MessageID] = meta
		}
		items[i].Subject = meta.subject
		items[i].From = meta.from
		items[i].Date = formatUnixRFC3339(meta.unixTime)
		items[i].SmimeProtected = meta.hasSmime
		items[i].Strippable = !meta.hasSmime
	}
	return nil
}

// ListOldestConversations groups mail messages by normalized subject and returns oldest or largest threads.
func (s *Store) ListOldestConversations(folderFID int64, olderThanDays int, sortBy string, limit int) ([]OldestConversationItem, error) {
	limit = clampCleanupLimit(limit)
	folders, err := s.mailFolderMap()
	if err != nil {
		return nil, err
	}
	uids, err := s.loadAllUIDMap()
	if err != nil {
		return nil, err
	}
	rows, err := s.queryLargestMessageRows(folderFID, 0)
	if err != nil {
		return nil, err
	}
	groups, err := s.groupConversationRows(rows, folderFID, folders, uids)
	if err != nil {
		return nil, err
	}
	return filterAndSortConversations(groups, olderThanDays, sortBy, limit), nil
}

type convBucket struct {
	key          string
	subject      string
	participants map[string]bool
	oldestUnix   int64
	newestUnix   int64
	totalBytes   int64
	refs         []StorageMessageRef
}

func (s *Store) groupConversationRows(rows []rawMsgSizeRow, folderFID int64, folders map[int64]cleanupFolderMeta, uids map[int64]uidPair) (map[string]*convBucket, error) {
	buckets := map[string]*convBucket{}
	for _, r := range rows {
		if folderFID == 0 && (r.fid == int64(mapi.PrivateFIDDeletedItems) || r.fid == int64(mapi.PrivateFIDJunk)) {
			continue
		}
		meta, ok := folders[r.fid]
		if !ok {
			continue
		}
		u, hasUID := uids[r.msgID]
		if !hasUID {
			continue
		}
		mm, err := s.loadCleanupMsgMeta(r.msgID)
		if err != nil {
			return nil, err
		}
		addConvBucketEntry(buckets, r, meta, u.uid, mm)
	}
	return buckets, nil
}

func addConvBucketEntry(buckets map[string]*convBucket, r rawMsgSizeRow, meta cleanupFolderMeta, uid uint32, mm cleanupMsgMeta) {
	norm := strings.TrimSpace(reCleanupThreadPrefix.ReplaceAllString(mm.subject, ""))
	key := strings.ToLower(norm)
	if key == "" {
		key = "(no subject)"
		norm = "(no subject)"
	}
	b := buckets[key]
	if b == nil {
		b = &convBucket{key: key, subject: norm, participants: map[string]bool{}, oldestUnix: mm.unixTime, newestUnix: mm.unixTime}
		buckets[key] = b
	}
	if mm.from != "" {
		b.participants[mm.from] = true
	}
	if mm.unixTime > 0 && (b.oldestUnix == 0 || mm.unixTime < b.oldestUnix) {
		b.oldestUnix = mm.unixTime
	}
	if mm.unixTime > b.newestUnix {
		b.newestUnix = mm.unixTime
	}
	b.totalBytes += r.size
	b.refs = append(b.refs, StorageMessageRef{
		ID:        meta.slug + ":" + strconv.FormatUint(uint64(uid), 10),
		FolderID:  r.fid,
		Folder:    meta.slug,
		UID:       uid,
		SizeBytes: r.size,
		Date:      formatUnixRFC3339(mm.unixTime),
	})
}

type rankedConv struct {
	item       OldestConversationItem
	newestUnix int64
}

func filterAndSortConversations(buckets map[string]*convBucket, olderThanDays int, sortBy string, limit int) []OldestConversationItem {
	var cutoff int64
	if olderThanDays > 0 {
		cutoff = time.Now().Add(-time.Duration(olderThanDays) * 24 * time.Hour).Unix()
	}
	list := buildRankedConversations(buckets, cutoff)
	sortRankedConversations(list, sortBy)
	out := make([]OldestConversationItem, 0, min(len(list), limit))
	for i := 0; i < len(list) && i < limit; i++ {
		out = append(out, list[i].item)
	}
	return out
}

func buildRankedConversations(buckets map[string]*convBucket, cutoff int64) []rankedConv {
	list := make([]rankedConv, 0, len(buckets))
	for _, b := range buckets {
		if cutoff > 0 && (b.newestUnix == 0 || b.newestUnix > cutoff) {
			continue
		}
		parts := make([]string, 0, len(b.participants))
		for p := range b.participants {
			parts = append(parts, p)
		}
		sort.Strings(parts)
		list = append(list, rankedConv{
			newestUnix: b.newestUnix,
			item: OldestConversationItem{
				Key:          b.key,
				Subject:      b.subject,
				Participants: parts,
				MessageCount: len(b.refs),
				TotalBytes:   b.totalBytes,
				OldestDate:   formatUnixRFC3339(b.oldestUnix),
				NewestDate:   formatUnixRFC3339(b.newestUnix),
				Messages:     b.refs,
			},
		})
	}
	return list
}

func sortRankedConversations(list []rankedConv, sortBy string) {
	sort.Slice(list, func(i, j int) bool {
		if strings.EqualFold(sortBy, "size") && list[i].item.TotalBytes != list[j].item.TotalBytes {
			return list[i].item.TotalBytes > list[j].item.TotalBytes
		}
		if list[i].newestUnix != list[j].newestUnix {
			return list[i].newestUnix < list[j].newestUnix
		}
		return list[i].item.TotalBytes > list[j].item.TotalBytes
	})
}

// StripAttachment deletes one attachment from a non-S/MIME message, keeping the
// message body intact and returning reclaimed mailbox bytes.
func (s *Store) StripAttachment(folderID int64, uid, attachNum uint32) (int64, error) {
	info, err := s.MessageByUID(folderID, uid)
	if err != nil {
		return 0, err
	}
	meta, err := s.loadCleanupMsgMeta(info.ID)
	if err != nil {
		return 0, err
	}
	if meta.hasSmime {
		return 0, ErrSmimeProtectedAttachment
	}
	before, err := s.queryMessageSize(info.ID)
	if err != nil {
		return 0, err
	}
	if err := s.DeleteAttachment(info.ID, attachNum); err != nil {
		return 0, err
	}
	if err := s.syncHasAttachmentsFlag(info.ID); err != nil {
		return 0, err
	}
	after, err := s.queryMessageSize(info.ID)
	if err != nil {
		return 0, err
	}
	if before > after {
		return before - after, nil
	}
	return 0, nil
}

func (s *Store) queryMessageSize(messageID int64) (int64, error) {
	var sz int64
	err := s.objdb.QueryRow(`SELECT message_size FROM messages WHERE message_id = ?`, messageID).Scan(&sz)
	return sz, err
}

func (s *Store) syncHasAttachmentsFlag(messageID int64) error {
	var rem int
	if err := s.objdb.QueryRow(`SELECT COUNT(*) FROM attachments WHERE message_id = ?`, messageID).Scan(&rem); err != nil {
		return err
	}
	if rem > 0 {
		return nil
	}
	if err := s.SetMessageProperties(messageID, mapi.PropertyValues{{Tag: mapi.PrHasAttachments, Value: false}}); err != nil {
		return err
	}
	s.messageEdited(messageID)
	return nil
}

type uidPair struct {
	fid int64
	uid uint32
}

func (s *Store) loadAllUIDMap() (out map[int64]uidPair, err error) {
	out = map[int64]uidPair{}
	rows, err := s.idxdb.Query(`SELECT message_id, folder_id, uid FROM messages`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var msgID, fid int64
		var uid int64
		if sErr := rows.Scan(&msgID, &fid, &uid); sErr != nil {
			return nil, sErr
		}
		// #nosec G115 -- IMAP UIDs are positive 32-bit values
		out[msgID] = uidPair{fid: fid, uid: uint32(uid)}
	}
	return out, rows.Err()
}

type msgAttSummary struct {
	count int
	bytes int64
}

func (s *Store) loadMessageAttachmentSummary() (map[int64]msgAttSummary, error) {
	rows, err := s.loadDetailedAttachmentRows(0)
	if err != nil {
		return nil, err
	}
	out := map[int64]msgAttSummary{}
	for _, r := range rows {
		cur := out[r.msgID]
		cur.count++
		cur.bytes += s.resolveAttachmentBytes(&attAggRow{size: r.size, cid: r.cid})
		out[r.msgID] = cur
	}
	return out, nil
}

type cleanupMsgMeta struct {
	subject  string
	from     string
	unixTime int64
	hasSmime bool
}

func (s *Store) loadCleanupMsgMeta(messageID int64) (meta cleanupMsgMeta, err error) {
	rows, err := s.objdb.Query(
		`SELECT proptag, propval FROM message_properties WHERE message_id = ? AND proptag IN (?, ?, ?, ?, ?)`,
		messageID,
		int64(uint32(mapi.PrSubject)),
		int64(uint32(mapi.PrSenderEmailAddress)),
		int64(uint32(mapi.PrMessageDeliveryTime)),
		int64(uint32(mapi.PrClientSubmitTime)),
		int64(uint32(mapi.PrSmimeOriginal)),
	)
	if err != nil {
		return cleanupMsgMeta{}, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var tagNum int64
		var raw any
		if sErr := rows.Scan(&tagNum, &raw); sErr != nil {
			return cleanupMsgMeta{}, sErr
		}
		// #nosec G115 -- SQLite stores 32-bit unsigned MAPI proptag in int64 column
		applyCleanupMsgProp(&meta, mapi.PropTag(uint32(tagNum)), raw)
	}
	return meta, rows.Err()
}

func applyCleanupMsgProp(meta *cleanupMsgMeta, tag mapi.PropTag, raw any) {
	if tag == mapi.PrSmimeOriginal {
		meta.hasSmime = true
		return
	}
	if tag == mapi.PrMessageDeliveryTime || tag == mapi.PrClientSubmitTime {
		if ts := decodeSysTimeUnix(raw); ts > meta.unixTime {
			meta.unixTime = ts
		}
		return
	}
	val, err := decodeValue(tag.Type(), raw)
	if err != nil {
		return
	}
	if s, ok := val.(string); ok {
		switch tag {
		case mapi.PrSubject:
			meta.subject = s
		case mapi.PrSenderEmailAddress:
			meta.from = s
		}
	}
}

func formatUnixRFC3339(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
