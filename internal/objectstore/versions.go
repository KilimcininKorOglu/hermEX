package objectstore

import (
	"database/sql"
	"errors"
	"sync"
	"time"

	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// HoldDecision describes whether an item in a store is protected by an active
// Litigation Hold or Query-Based / Time-Based In-Place Hold.
type HoldDecision struct {
	Protected bool
	QueryHold bool
}

// HoldResolverFunc evaluates active holds for storeDir against item metadata doc.
type HoldResolverFunc func(storeDir string, doc kql.Document) HoldDecision

var (
	holdResolverMu sync.RWMutex
	holdResolverFn HoldResolverFunc
)

// RegisterHoldResolver sets the process-wide hold evaluation callback used by
// objectstore Copy-on-Write snapshotting and public-folder folder deletion guards.
func RegisterHoldResolver(fn HoldResolverFunc) {
	holdResolverMu.Lock()
	defer holdResolverMu.Unlock()
	holdResolverFn = fn
}

// ResolveHoldDecision evaluates whether doc inside storeDir is currently covered
// by an active Litigation Hold or matching In-Place Hold.
func ResolveHoldDecision(storeDir string, doc kql.Document) HoldDecision {
	holdResolverMu.RLock()
	fn := holdResolverFn
	holdResolverMu.RUnlock()
	if fn == nil || storeDir == "" {
		return HoldDecision{}
	}
	return fn(storeDir, doc)
}

var nonSubstantiveEditTags = map[mapi.PropTag]bool{
	mapi.PrRead:                  true,
	mapi.PrMessageFlags:          true,
	mapi.PrDeletedOn:             true,
	mapi.PrChangeNumber:          true,
	mapi.PrSearchKey:             true,
	mapi.PrLastModificationTime:  true,
	mapi.PrChangeKey:             true,
	mapi.PrPredecessorChangeList: true,
	mapi.PrPolicyTag:             true,
	mapi.PrArchiveTag:            true,
	mapi.PrRetentionDate:         true,
	mapi.PrArchiveDate:           true,
	mapi.PrRetentionPeriod:       true,
	mapi.PrArchivePeriod:         true,
	mapi.PrRetentionFlags:        true,
	mapi.PrStartDateEtc:          true,
	mapi.PrSmimeOriginal:         true,
	mapi.PrIcalOriginal:          true,
	mapi.PrScheduleOriginal:      true,
}

func isSubstantivePropEdit(props mapi.PropertyValues, deletes []mapi.PropTag) bool {
	if len(deletes) > 0 {
		return true
	}
	for _, p := range props {
		if !nonSubstantiveEditTags[p.Tag] {
			return true
		}
	}
	return false
}

// maybeSnapshotBeforeEdit captures a Recoverable Items\Versions Copy-on-Write
// snapshot before a substantive property modification commits on a held item.
func (s *Store) maybeSnapshotBeforeEdit(messageID int64, props mapi.PropertyValues, deletes []mapi.PropTag) {
	if !isSubstantivePropEdit(props, deletes) {
		return
	}
	s.maybeSnapshotVersion(messageID, "property_modify")
}

// maybeSnapshotVersion snapshots messageID into DeletedStateVersion (is_deleted=3)
// when an active hold protects it. Hold resolution runs outside SQLite write locks.
func (s *Store) maybeSnapshotVersion(messageID int64, reason string) {
	if messageID <= 0 {
		return
	}
	holdResolverMu.RLock()
	hasResolver := holdResolverFn != nil
	holdResolverMu.RUnlock()
	if !hasResolver {
		return
	}
	doc, live, err := s.loadHoldEvalDoc(messageID)
	if err != nil || !live {
		return
	}
	dec := ResolveHoldDecision(s.dir, doc)
	if !dec.Protected {
		return
	}
	if _, sErr := s.SnapshotVersion(messageID, reason); sErr != nil {
		s.logStoreError("cow.snapshot", sErr)
	}
}

func (s *Store) loadHoldEvalDoc(messageID int64) (kql.Document, bool, error) {
	var isDeleted, isAssoc int
	var parentFID, msgSize int64
	err := s.objdb.QueryRow(
		`SELECT parent_fid, is_deleted, COALESCE(is_associated, 0), message_size
		   FROM messages WHERE message_id=?`, messageID).Scan(&parentFID, &isDeleted, &isAssoc, &msgSize)
	if errors.Is(err, sql.ErrNoRows) {
		return kql.Document{}, false, nil
	}
	if err != nil || isDeleted != DeletedStateLive || isAssoc != 0 {
		return kql.Document{}, false, err
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil || msg == nil || len(msg.Props) == 0 {
		return kql.Document{}, false, err
	}
	cats, cErr := s.GetCategories(messageID)
	if cErr != nil {
		cats = nil
	}
	return s.buildHoldKQLDocument(parentFID, msgSize, msg, cats), true, nil
}

func (s *Store) buildHoldKQLDocument(parentFID, msgSize int64, msg *oxcmail.Message, cats []string) kql.Document {
	fd := buildFTSDoc(msg, cats)
	cls, _ := stringProp(msg.Props, mapi.PrMessageClass)
	midHdr, _ := stringProp(msg.Props, mapi.PrInternetMessageID)
	folderName, fErr := s.folderDisplayName(parentFID)
	if fErr != nil {
		folderName = ""
	}
	recv := deliveryTime(msg.Props)
	sent := sysTimeProp(msg.Props, mapi.PrClientSubmitTime)
	if sent.IsZero() {
		sent = recv
	}
	return kql.Document{
		Subject:         fd.Subject,
		Sender:          fd.Sender,
		RcptTo:          fd.RcptTo,
		RcptCc:          fd.RcptCc,
		RcptBcc:         fd.RcptBcc,
		Body:            fd.Body,
		Categories:      fd.Categories,
		AttachmentNames: fd.AttNames,
		AttachmentText:  fd.AttText,
		HasAttachment:   projectHasAttachments(msg),
		SentTime:        sent,
		ReceivedTime:    recv,
		Size:            msgSize,
		ItemClass:       cls,
		Importance:      importanceLabel(msg.Props),
		Read:            readState(msg.Props) != 0,
		Folder:          folderName,
		MessageID:       midHdr,
	}
}

func importanceLabel(props mapi.PropertyValues) string {
	raw, ok := props.Get(mapi.PrImportance)
	if !ok {
		return "normal"
	}
	v, ok := raw.(int32)
	if !ok {
		return "normal"
	}
	if v == mapi.ImportanceHigh {
		return "high"
	}
	if v == mapi.ImportanceLow {
		return "low"
	}
	return "normal"
}

// SnapshotVersion captures an immutable Copy-on-Write snapshot of a live message
// inside Recoverable Items\Versions (is_deleted=3) and links it in message_versions.
func (s *Store) SnapshotVersion(messageID int64, reason string) (versionID int64, err error) {
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return 0, err
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	var parentFID, msgSize int64
	var isDeleted, isAssoc int
	scanErr := tx.QueryRow(
		`SELECT parent_fid, is_deleted, COALESCE(is_associated, 0), message_size
		   FROM messages WHERE message_id=?`, messageID).Scan(&parentFID, &isDeleted, &isAssoc, &msgSize)
	if errors.Is(scanErr, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if scanErr != nil {
		return 0, scanErr
	}
	if isDeleted != DeletedStateLive || isAssoc != 0 {
		return 0, nil
	}
	return s.insertVersionTx(tx, messageID, parentFID, msgSize, msg, reason)
}

func (s *Store) insertVersionTx(tx *sql.Tx, origID, parentFID, msgSize int64, msg *oxcmail.Message, reason string) (int64, error) {
	eid, err := allocateEIDFromFolder(tx, parentFID)
	if err != nil {
		return 0, err
	}
	cn, err := allocateCN(tx)
	if err != nil {
		return 0, err
	}
	// #nosec G115 -- SQLite stores 64-bit store id in signed integer column
	vid := int64(eid)
	mid := midString(eid)
	if _, err := tx.Exec(
		`INSERT INTO messages
		   (message_id, parent_fid, is_deleted, is_associated, change_number, read_state, message_size, mid_string)
		 VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
		// #nosec G115 -- change_number stored in SQLite signed 64-bit column
		vid, parentFID, DeletedStateVersion, int64(cn), readState(msg.Props), msgSize, mid); err != nil {
		return 0, err
	}
	if err := s.insertMessageProps(tx, vid, msg.Props); err != nil {
		return 0, err
	}
	if err := s.insertMessageChildren(tx, vid, msg); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(
		`INSERT INTO message_versions (version_id, original_message_id, reason, created_at) VALUES (?, ?, ?, ?)`,
		vid, origID, reason, time.Now().Unix()); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return vid, nil
}

// StoreHoldDocument builds a kql.Document for any existing message in s.
func (s *Store) StoreHoldDocument(messageID int64) (kql.Document, error) {
	var parentFID, msgSize int64
	if err := s.objdb.QueryRow(`SELECT parent_fid, message_size FROM messages WHERE message_id=?`, messageID).Scan(&parentFID, &msgSize); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return kql.Document{}, ErrNotFound
		}
		return kql.Document{}, err
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return kql.Document{}, err
	}
	cats, cErr := s.GetCategories(messageID)
	if cErr != nil {
		cats = nil
	}
	return s.buildHoldKQLDocument(parentFID, msgSize, msg, cats), nil
}

// StoreHoldDocumentByUID builds a kql.Document for a live message addressed by folderID and IMAP UID.
func (s *Store) StoreHoldDocumentByUID(folderID int64, uid uint32) (int64, kql.Document, error) {
	var messageID int64
	err := s.idxdb.QueryRow(`SELECT message_id FROM messages WHERE folder_id=? AND uid=?`, folderID, int64(uid)).Scan(&messageID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, kql.Document{}, ErrNotFound
	}
	if err != nil {
		return 0, kql.Document{}, err
	}
	doc, err := s.StoreHoldDocument(messageID)
	return messageID, doc, err
}

func (s *Store) versionOriginMap() (out map[int64]int64, err error) {
	rows, qErr := s.objdb.Query(`SELECT version_id, original_message_id FROM message_versions`)
	if qErr != nil {
		return nil, nil
	}
	defer closeRows(rows, &err)
	out = map[int64]int64{}
	for rows.Next() {
		var vid, oid int64
		if scanErr := rows.Scan(&vid, &oid); scanErr != nil {
			return nil, scanErr
		}
		out[vid] = oid
	}
	return out, rows.Err()
}

// HoldSafeDeleteUID permanently deletes (folderID, uid) when unprotected by any
// active hold, or moves it into Purges (is_deleted=2) / DiscoveryHolds
// (is_deleted=4) when a Litigation Hold or matching In-Place Hold applies.
func (s *Store) HoldSafeDeleteUID(folderID int64, uid uint32) error {
	msgID, doc, err := s.StoreHoldDocumentByUID(folderID, uid)
	if err != nil {
		return err
	}
	dec := ResolveHoldDecision(s.dir, doc)
	if !dec.Protected {
		return s.DeleteMessage(folderID, uid)
	}
	if err := s.SoftDeleteObject(msgID); err != nil {
		return err
	}
	if dec.QueryHold {
		return s.PurgeToDiscoveryHold(folderID, msgID)
	}
	return s.PurgeToHold(folderID, msgID)
}

// PreservePreFilingDiscard evaluates an inbound RFC 5322 message dropped by a
// pre-filing rule (e.g. Sieve discard/reject) against active holds and preserves
// it in Purges or DiscoveryHolds when protected.
func (s *Store) PreservePreFilingDiscard(folderID int64, raw []byte, received time.Time) error {
	holdResolverMu.RLock()
	hasResolver := holdResolverFn != nil
	holdResolverMu.RUnlock()
	if !hasResolver {
		return nil
	}
	info, err := s.AppendMessage(folderID, raw, received, 0)
	if err != nil {
		return err
	}
	return s.HoldSafeDeleteUID(folderID, info.UID)
}
