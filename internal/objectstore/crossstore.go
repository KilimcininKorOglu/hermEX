package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// ErrQuotaExceeded reports that writing or moving an item would exceed the
// target mailbox's storage quota limit.
var ErrQuotaExceeded = errors.New("objectstore: destination mailbox quota exceeded")

// storeBoundIdentityTags are cleared when copying an object between stores so
// the destination allocates clean local IDs and change tracking metadata.
var storeBoundIdentityTags = []mapi.PropTag{
	mapi.PrMid,
	mapi.PrParentFolderID,
	mapi.PrFolderID,
	mapi.PrChangeNumber,
	mapi.PrChangeKey,
	mapi.PrPredecessorChangeList,
	mapi.PrSourceKey,
	mapi.PrParentSourceKey,
	mapi.PrParentEntryID,
	mapi.PrEntryID,
}

var builtinPathFIDs = map[string]int64{
	"inbox":                int64(mapi.PrivateFIDInbox),
	"drafts":               int64(mapi.PrivateFIDDraft),
	"outbox":               int64(mapi.PrivateFIDOutbox),
	"sent items":           int64(mapi.PrivateFIDSentItems),
	"deleted items":        int64(mapi.PrivateFIDDeletedItems),
	"junk email":           int64(mapi.PrivateFIDJunk),
	"archive":              int64(mapi.PrivateFIDArchive),
	"contacts":             int64(mapi.PrivateFIDContacts),
	"calendar":             int64(mapi.PrivateFIDCalendar),
	"tasks":                int64(mapi.PrivateFIDTasks),
	"notes":                int64(mapi.PrivateFIDNotes),
	"journal":              int64(mapi.PrivateFIDJournal),
	"conversation history": int64(mapi.PrivateFIDConversationHistory),
}

func (s *Store) stepFolderRelPath(fid int64) (name string, nextFID int64, done bool, err error) {
	parent, err := s.liveFolderParent(fid)
	if err != nil {
		return "", 0, false, err
	}
	name, err = s.folderDisplayName(fid)
	if err != nil {
		return "", 0, false, err
	}
	if !parent.Valid || parent.Int64 == 0 || parent.Int64 == int64(mapi.PrivateFIDRoot) {
		return name, 0, true, nil
	}
	return name, parent.Int64, false, nil
}

// FolderRelPath returns the folder path segments beneath the IPM subtree.
func (s *Store) FolderRelPath(fid int64) ([]string, error) {
	subtree := s.ipmSubtree()
	if fid == subtree || fid == int64(mapi.PrivateFIDRoot) {
		return nil, nil
	}
	var segments []string
	cur := fid
	for depth := 0; depth < 64 && cur != 0 && cur != subtree; depth++ {
		name, nextFID, done, err := s.stepFolderRelPath(cur)
		if err != nil {
			return nil, err
		}
		segments = append(segments, name)
		if done {
			break
		}
		cur = nextFID
	}
	slices.Reverse(segments)
	return segments, nil
}

func (s *Store) liveFolderParent(fid int64) (sql.NullInt64, error) {
	var parent sql.NullInt64
	err := s.objdb.QueryRow(`SELECT parent_id FROM folders WHERE folder_id=? AND is_deleted=0`, fid).Scan(&parent)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullInt64{}, ErrNotFound
	}
	return parent, err
}

// EnsureArchiveFolderPath resolves or creates a nested folder hierarchy beneath
// the IPM subtree. Built-in top-level folders map to their PrivateFID_* constants.
func (s *Store) EnsureArchiveFolderPath(relPath []string) (int64, error) {
	if len(relPath) == 0 {
		return int64(mapi.PrivateFIDInbox), nil
	}
	var parent *int64
	startIdx := 0
	if fid, ok := builtinPathFIDs[strings.ToLower(strings.TrimSpace(relPath[0]))]; ok {
		parent = &fid
		startIdx = 1
	}
	for i := startIdx; i < len(relPath); i++ {
		seg := strings.TrimSpace(relPath[i])
		if seg == "" {
			continue
		}
		fid, err := s.ensureFolderSegment(parent, seg)
		if err != nil {
			return 0, err
		}
		next := fid
		parent = &next
	}
	if parent == nil {
		return int64(mapi.PrivateFIDInbox), nil
	}
	return *parent, nil
}

// CopyMessageCrossStore copies a live message from src/srcFID to dst/dstFID,
// remapping named property IDs, cloning attachments/recipients/flags/categories,
// and indexing the destination copy.
func CopyMessageCrossStore(src, dst *Store, srcFID, srcMsgID, dstFID int64) (MessageInfo, error) {
	if err := verifySourceLiveMessage(src, srcFID, srcMsgID); err != nil {
		return MessageInfo{}, err
	}
	msg, err := src.openTransferMessage(srcMsgID)
	if err != nil {
		return MessageInfo{}, err
	}
	cloned, err := cloneAndRemapMessage(src, dst, msg)
	if err != nil {
		return MessageInfo{}, err
	}
	newID, err := dst.CreateMessage(dstFID, cloned)
	if err != nil {
		return MessageInfo{}, err
	}
	return indexClonedMessageIfMail(src, dst, srcMsgID, dstFID, newID, cloned)
}

// MoveMessageCrossStore checks destination quota, copies srcMsgID into dst/dstFID,
// and deletes the source copy only after the destination write commits.
func MoveMessageCrossStore(src, dst *Store, srcFID, srcMsgID, dstFID int64, dstQuotaBytes int64) (MessageInfo, error) {
	if err := checkDestinationQuota(src, dst, srcMsgID, dstQuotaBytes); err != nil {
		return MessageInfo{}, err
	}
	info, err := CopyMessageCrossStore(src, dst, srcFID, srcMsgID, dstFID)
	if err != nil {
		return MessageInfo{}, err
	}
	if err := src.DeleteObject(srcMsgID); err != nil {
		return MessageInfo{}, err
	}
	return info, nil
}

func verifySourceLiveMessage(src *Store, srcFID, srcMsgID int64) error {
	var parent sql.NullInt64
	var isDeleted int
	err := src.objdb.QueryRow(
		`SELECT parent_fid, is_deleted FROM messages WHERE message_id=?`, srcMsgID).Scan(&parent, &isDeleted)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !parent.Valid || parent.Int64 != srcFID || isDeleted != DeletedStateLive {
		return ErrNotFound
	}
	return nil
}

func checkDestinationQuota(src, dst *Store, srcMsgID, dstQuotaBytes int64) error {
	if dstQuotaBytes <= 0 {
		return nil
	}
	used, err := dst.MailboxSize()
	if err != nil {
		return err
	}
	var itemSize int64
	if err := src.objdb.QueryRow(`SELECT message_size FROM messages WHERE message_id=?`, srcMsgID).Scan(&itemSize); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if used+itemSize > dstQuotaBytes {
		return ErrQuotaExceeded
	}
	return nil
}

func cloneAndRemapMessage(src, dst *Store, msg *oxcmail.Message) (*oxcmail.Message, error) {
	idMap, err := remapNamedPropIDsForMessage(src, dst, msg)
	if err != nil {
		return nil, err
	}
	out := &oxcmail.Message{
		Props: stripIdentityAndRemapProps(msg.Props, idMap, true),
	}
	for _, rcpt := range msg.Recipients {
		out.Recipients = append(out.Recipients, stripIdentityAndRemapProps(rcpt, idMap, false))
	}
	for _, att := range msg.Attachments {
		out.Attachments = append(out.Attachments, oxcmail.Attachment{
			Props: stripIdentityAndRemapProps(att.Props, idMap, false),
		})
	}
	return out, nil
}

func remapNamedPropIDsForMessage(src, dst *Store, msg *oxcmail.Message) (map[uint16]uint16, error) {
	seen := map[uint16]struct{}{}
	collectNamedPropIDs(msg.Props, seen)
	for _, r := range msg.Recipients {
		collectNamedPropIDs(r, seen)
	}
	for _, a := range msg.Attachments {
		collectNamedPropIDs(a.Props, seen)
	}
	if len(seen) == 0 {
		return nil, nil
	}
	srcIDs := make([]uint16, 0, len(seen))
	names := make([]mapi.PropertyName, 0, len(seen))
	for pid := range seen {
		name, ok, err := src.NamedPropName(pid)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		srcIDs = append(srcIDs, pid)
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, nil
	}
	dstIDs, err := dst.GetNamedPropIDs(true, names)
	if err != nil {
		return nil, err
	}
	idMap := make(map[uint16]uint16, len(srcIDs))
	for i, srcID := range srcIDs {
		idMap[srcID] = dstIDs[i]
	}
	return idMap, nil
}

func collectNamedPropIDs(pv mapi.PropertyValues, seen map[uint16]struct{}) {
	for _, p := range pv {
		// #nosec G115 -- high 16 bits of 32-bit MAPI proptag are propid
		pid := uint16(uint32(p.Tag) >> 16)
		if uint64(pid) >= namedPropBase {
			seen[pid] = struct{}{}
		}
	}
}

func stripIdentityAndRemapProps(pv mapi.PropertyValues, idMap map[uint16]uint16, topLevel bool) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(pv))
	for _, p := range pv {
		if topLevel && slices.Contains(storeBoundIdentityTags, p.Tag) {
			continue
		}
		tag := p.Tag
		// #nosec G115 -- high 16 bits of 32-bit MAPI proptag are propid
		pid := uint16(uint32(tag) >> 16)
		if uint64(pid) >= namedPropBase {
			dstID := idMap[pid]
			if dstID == 0 {
				continue
			}
			tag = mapi.PropTag(uint32(dstID)<<16 | uint32(tag.Type()))
		}
		out = append(out, mapi.TaggedPropVal{Tag: tag, Value: p.Value})
	}
	return out
}

func indexClonedMessageIfMail(src, dst *Store, srcMsgID, dstFID, newID int64, cloned *oxcmail.Message) (MessageInfo, error) {
	flags, received, srcEmailID, indexed, err := src.readIndexMeta(srcMsgID)
	if err != nil {
		return MessageInfo{}, err
	}
	if !indexed {
		return MessageInfo{ID: newID, InternalDate: propTime(cloned.Props, mapi.PrMessageDeliveryTime)}, nil
	}
	if srcEmailID == "" {
		srcEmailID = src.EffectiveEmailID(MessageInfo{ID: srcMsgID})
	}
	// #nosec G115 -- store id crosses SQLite signed 64-bit column
	mid := midString(uint64(newID))
	var eml []byte
	if orig := dst.preservedOriginal(newID); orig != nil {
		eml = orig
	} else {
		eml, err = oxcmail.Export(cloned, dst.ExportOptions())
		if err != nil {
			return MessageInfo{}, fmt.Errorf("objectstore: export cloned message: %w", err)
		}
	}
	if err := dst.writeEML(mid, eml); err != nil {
		return MessageInfo{}, err
	}
	uid, assignedEmailID, savedAt, err := dst.indexMessageWithEmailID(dstFID, newID, mid, cloned, int64(len(eml)), received, flags, srcEmailID)
	if err != nil {
		return MessageInfo{}, err
	}
	return MessageInfo{
		ID: newID,
		// #nosec G115 -- IMAP UID is 32-bit counter
		UID:            uint32(uid),
		InternalDate:   received.UTC(),
		Size:           int64(len(eml)),
		Flags:          flags,
		Subject:        projectSubject(cloned.Props),
		Sender:         projectSender(cloned.Props),
		Preview:        projectPreview(cloned.Props),
		HasAttachments: projectHasAttachments(cloned),
		EmailID:        assignedEmailID,
		SaveDate:       savedAt,
	}, nil
}

func (s *Store) readIndexMeta(messageID int64) (flags int64, received time.Time, emailID string, indexed bool, err error) {
	var unsent, read, flagged, replied, deleted int
	var rcvUnix int64
	err = s.idxdb.QueryRow(
		`SELECT unsent, read, flagged, replied, deleted, received, email_id FROM messages WHERE message_id=? LIMIT 1`,
		messageID).Scan(&unsent, &read, &flagged, &replied, &deleted, &rcvUnix, &emailID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, "", false, nil
	}
	if err != nil {
		return 0, time.Time{}, "", false, err
	}
	if read != 0 {
		flags |= FlagSeen
	}
	if replied != 0 {
		flags |= FlagAnswered
	}
	if flagged != 0 {
		flags |= FlagFlagged
	}
	if deleted != 0 {
		flags |= FlagDeleted
	}
	if unsent != 0 {
		flags |= FlagDraft
	}
	return flags, time.Unix(rcvUnix, 0).UTC(), emailID, true, nil
}
