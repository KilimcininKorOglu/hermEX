package objectstore

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/mapi"
)

// Item kind constants recorded in item_revisions.
const (
	ItemKindContact    = "contact"
	ItemKindCalendar   = "calendar"
	ItemKindTask       = "task"
	ItemKindPublicPost = "public_post"
)

// ErrVersionConflict is matched with errors.Is when an optimistic-lock write
// observes a newer change_number than the caller supplied.
var ErrVersionConflict = errors.New("objectstore: item version conflict")

// VersionConflictError carries the stale and current change numbers observed
// inside the SQLite write transaction.
type VersionConflictError struct {
	ExpectedCN uint64
	CurrentCN  uint64
}

func (e *VersionConflictError) Error() string {
	return fmt.Sprintf("objectstore: version conflict (expected %d, current %d)", e.ExpectedCN, e.CurrentCN)
}

func (e *VersionConflictError) Unwrap() error { return ErrVersionConflict }

// ETagFromCN formats a message change number as an HTTP strong ETag, matching
// the CalDAV/CardDAV wire format.
func ETagFromCN(cn uint64) string {
	return fmt.Sprintf(`"%d"`, cn)
}

// ParseETagCN parses a strong/weak ETag or bare change-number string.
func ParseETagCN(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" {
		return 0, false
	}
	s = strings.TrimPrefix(s, "W/")
	s = strings.TrimPrefix(s, "w/")
	s = strings.Trim(s, `"`)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 {
		return 0, false
	}
	return v, true
}

// ItemVersionPolicy controls optimistic locking and append-only revision
// tracking for one store.
type ItemVersionPolicy struct {
	Enabled             bool
	IncludePersonal     bool
	RequireLock         bool
	IsSharedMailbox     bool
	MaxRevisionsPerItem int
	RetentionDays       int
}

// DefaultItemVersionPolicy returns the fallback policy when no directory
// resolver is registered.
func DefaultItemVersionPolicy() ItemVersionPolicy {
	return ItemVersionPolicy{
		Enabled:             true,
		IncludePersonal:     false,
		RequireLock:         false,
		MaxRevisionsPerItem: 50,
		RetentionDays:       90,
	}
}

// ItemVersionResolverFunc returns the active ItemVersionPolicy for storeDir.
type ItemVersionResolverFunc func(storeDir string) ItemVersionPolicy

var (
	itemVerMu       sync.RWMutex
	itemVerResolver ItemVersionResolverFunc
)

// RegisterItemVersionResolver installs the process-wide policy callback used by
// objectstore revision recording and protocol locking.
func RegisterItemVersionResolver(fn ItemVersionResolverFunc) {
	itemVerMu.Lock()
	defer itemVerMu.Unlock()
	itemVerResolver = fn
}

// ResolveItemVersionPolicy evaluates the effective ItemVersionPolicy for s.
func (s *Store) ResolveItemVersionPolicy() ItemVersionPolicy {
	itemVerMu.RLock()
	fn := itemVerResolver
	itemVerMu.RUnlock()
	pol := DefaultItemVersionPolicy()
	if fn != nil {
		pol = fn(s.dir)
	}
	if !pol.IsSharedMailbox && !s.IsPublic() && s.hasAnyStoreGrant() {
		pol.IsSharedMailbox = true
	}
	return pol
}

func (s *Store) hasAnyStoreGrant() bool {
	var one int
	err := s.objdb.QueryRow(`SELECT 1 FROM permissions LIMIT 1`).Scan(&one)
	return err == nil && one == 1
}

// ShouldVersionKind reports whether pol records history for itemKind in s.
func (s *Store) ShouldVersionKind(pol ItemVersionPolicy, itemKind string) bool {
	if !pol.Enabled || itemKind == "" {
		return false
	}
	if s.IsPublic() {
		return true
	}
	if pol.IsSharedMailbox {
		return true
	}
	return pol.IncludePersonal
}

// ShouldRequireLock reports whether writes to s must supply an optimistic lock.
func (s *Store) ShouldRequireLock() bool {
	pol := s.ResolveItemVersionPolicy()
	if !pol.RequireLock {
		return false
	}
	return s.IsPublic() || pol.IsSharedMailbox || pol.IncludePersonal
}

// RevisionMeta supplies actor and protocol metadata when recording a revision.
type RevisionMeta struct {
	Actor   string
	Source  string
	Summary string
}

// ItemRevisionMeta summarizes one stored item revision without its full bag.
type ItemRevisionMeta struct {
	RevisionID   int64  `json:"revisionId"`
	MessageID    int64  `json:"messageId"`
	FolderID     int64  `json:"folderId"`
	ItemKind     string `json:"itemKind"`
	RevisionNum  int    `json:"revisionNum"`
	ChangeNumber uint64 `json:"changeNumber"`
	ETag         string `json:"etag"`
	Actor        string `json:"actor"`
	Source       string `json:"source"`
	Summary      string `json:"summary"`
	CreatedAt    int64  `json:"createdAt"`
}

// RevisionFieldDiff describes one changed human-readable field between revisions.
type RevisionFieldDiff struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// ItemRevision carries one full revision record plus readable field snapshots.
type ItemRevision struct {
	ItemRevisionMeta
	Fields map[string]string   `json:"fields"`
	Diffs  []RevisionFieldDiff `json:"diffs,omitempty"`
}

// ItemVersionStats summarizes item_revisions rows for admin visibility.
type ItemVersionStats struct {
	TotalRevisions int64 `json:"total_revisions"`
	VersionedItems int64 `json:"versioned_items"`
}

type revisionPropEntry struct {
	Tag   uint32   `json:"tag"`
	Kind  string   `json:"kind"`
	Val   string   `json:"val,omitempty"`
	Items []string `json:"items,omitempty"`
	Num   int64    `json:"num,omitempty"`
	UNum  uint64   `json:"unum,omitempty"`
	Flt   float64  `json:"flt,omitempty"`
	Flag  bool     `json:"flag,omitempty"`
}

type revisionSnapshot struct {
	Kind       string              `json:"kind"`
	MessageCls string              `json:"class"`
	Props      []revisionPropEntry `json:"props"`
	Fields     map[string]string   `json:"fields"`
}

// ModifyMessagePropertiesIfMatch updates messageID atomically only when its
// current change_number equals expectedCN (if hasExpected is true).
func (s *Store) ModifyMessagePropertiesIfMatch(messageID int64, expectedCN uint64, hasExpected bool, props mapi.PropertyValues, deletes ...mapi.PropTag) (newCN uint64, err error) {
	s.maybeSnapshotBeforeEdit(messageID, props, deletes)
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err := checkExpectedCNTx(tx, messageID, expectedCN, hasExpected); err != nil {
		return 0, err
	}
	if err := s.insertProps(tx, "message_properties", "message_id", messageID, rectifyTopic(props, false)); err != nil {
		return 0, err
	}
	if len(deletes) > 0 {
		if err := s.deleteProps(tx, "message_properties", "message_id", messageID, deletes); err != nil {
			return 0, err
		}
	}
	cn, err := s.bumpMessagePropsTx(tx, messageID, props)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.messageEdited(messageID)
	s.publishChange("modify", cn, "")
	return cn, nil
}

func checkExpectedCNTx(tx *sql.Tx, messageID int64, expectedCN uint64, hasExpected bool) error {
	var curCN int64
	err := tx.QueryRow(`SELECT change_number FROM messages WHERE message_id=?`, messageID).Scan(&curCN)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	// #nosec G115 -- change_number is stored in SQLite signed 64-bit integer
	if hasExpected && uint64(curCN) != expectedCN {
		// #nosec G115 -- matches check above
		return &VersionConflictError{ExpectedCN: expectedCN, CurrentCN: uint64(curCN)}
	}
	return nil
}

// ModifyMessagePropertiesIfMatchWithRevision captures a baseline revision when
// needed, applies the optimistic-lock property edit, records the new revision,
// and trims history according to policy.
func (s *Store) ModifyMessagePropertiesIfMatchWithRevision(messageID int64, expectedCN uint64, hasExpected bool, meta RevisionMeta, props mapi.PropertyValues, deletes ...mapi.PropTag) (uint64, error) {
	baseline := s.PreparePreEditRevision(messageID)
	cn, err := s.ModifyMessagePropertiesIfMatch(messageID, expectedCN, hasExpected, props, deletes...)
	if err != nil {
		return 0, err
	}
	s.CommitItemRevision(messageID, baseline, meta)
	return cn, nil
}

// PreEditRevision holds a pre-mutation snapshot captured before modifying msgID.
type PreEditRevision struct {
	folderID int64
	kind     string
	cn       uint64
	actor    string
	snapJSON string
	active   bool
}

// PreparePreEditRevision reads the item's current state if versioning applies.
func (s *Store) PreparePreEditRevision(messageID int64) PreEditRevision {
	pol := s.ResolveItemVersionPolicy()
	if !pol.Enabled || messageID <= 0 {
		return PreEditRevision{}
	}
	fid, cn, kind, snap, ok := s.loadVersionSnapshot(messageID)
	if !ok || !s.ShouldVersionKind(pol, kind) {
		return PreEditRevision{}
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		s.logStoreError("revision.marshal_pre", err)
		return PreEditRevision{}
	}
	return PreEditRevision{
		folderID: fid,
		kind:     kind,
		cn:       cn,
		actor:    snap.Fields["lastModifier"],
		snapJSON: string(raw),
		active:   true,
	}
}

// CommitItemRevision ensures the pre-edit baseline exists when the item has no
// prior revisions, appends the post-edit revision, and enforces max-revision cap.
func (s *Store) CommitItemRevision(messageID int64, pre PreEditRevision, meta RevisionMeta) {
	if !pre.active || messageID <= 0 {
		return
	}
	pol := s.ResolveItemVersionPolicy()
	if !s.ShouldVersionKind(pol, pre.kind) {
		return
	}
	fid, cn, kind, snap, ok := s.loadVersionSnapshot(messageID)
	if !ok {
		return
	}
	postBytes, err := json.Marshal(snap)
	if err != nil {
		s.logStoreError("revision.marshal_post", err)
		return
	}
	postJSON := string(postBytes)
	summary := strings.TrimSpace(meta.Summary)
	if summary == "" {
		summary = summarizeDiffFields(DiffSnapshotJSON(pre.snapJSON, postJSON))
	}
	if err := s.insertRevisionPair(messageID, fid, kind, pre, cn, meta, summary, postJSON, pol.MaxRevisionsPerItem); err != nil {
		s.logStoreError("revision.insert", err)
	}
}

func (s *Store) insertRevisionPair(msgID, fid int64, kind string, pre PreEditRevision, postCN uint64, meta RevisionMeta, summary, postJSON string, maxKeep int) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var maxNum int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(revision_num), 0) FROM item_revisions WHERE message_id=?`, msgID).Scan(&maxNum); err != nil {
		return err
	}
	now := time.Now().Unix()
	if maxNum == 0 {
		maxNum = 1
		if _, err := tx.Exec(
			`INSERT INTO item_revisions (message_id, folder_id, item_kind, revision_num, change_number, actor, source, summary, snapshot_json, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, 'baseline', 'initial', ?, ?)`,
			// #nosec G115 -- change_number stored in SQLite signed 64-bit integer
			msgID, pre.folderID, pre.kind, maxNum, int64(pre.cn), sanitizeRevActor(pre.actor), pre.snapJSON, now); err != nil {
			return err
		}
	}
	nextNum := maxNum + 1
	if _, err := tx.Exec(
		`INSERT INTO item_revisions (message_id, folder_id, item_kind, revision_num, change_number, actor, source, summary, snapshot_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		// #nosec G115 -- change_number stored in SQLite signed 64-bit integer
		msgID, fid, kind, nextNum, int64(postCN), sanitizeRevActor(meta.Actor), sanitizeRevSource(meta.Source), summary, postJSON, now); err != nil {
		return err
	}
	if maxKeep > 0 {
		if err := pruneMessageRevisionsTx(tx, msgID, maxKeep); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pruneMessageRevisionsTx(tx *sql.Tx, msgID int64, maxKeep int) error {
	_, err := tx.Exec(
		`DELETE FROM item_revisions
		  WHERE message_id = ?
		    AND revision_id NOT IN (
		      SELECT revision_id FROM item_revisions
		       WHERE message_id = ?
		       ORDER BY revision_num DESC
		       LIMIT ?
		    )`,
		msgID, msgID, maxKeep,
	)
	return err
}

// ListItemRevisions returns up to limit revision metadata rows newest-first.
func (s *Store) ListItemRevisions(messageID int64, limit int) (out []ItemRevisionMeta, err error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.objdb.Query(
		`SELECT revision_id, message_id, folder_id, item_kind, revision_num,
		        change_number, actor, source, summary, created_at
		   FROM item_revisions
		  WHERE message_id = ?
		  ORDER BY revision_num DESC
		  LIMIT ?`,
		messageID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r ItemRevisionMeta
		var cn int64
		if scanErr := rows.Scan(&r.RevisionID, &r.MessageID, &r.FolderID, &r.ItemKind, &r.RevisionNum, &cn, &r.Actor, &r.Source, &r.Summary, &r.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		// #nosec G115 -- change_number stored in SQLite signed 64-bit integer
		r.ChangeNumber = uint64(cn)
		r.ETag = ETagFromCN(r.ChangeNumber)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetItemRevision fetches one revision scoped strictly to messageID and computes
// field diffs against the item's live state.
func (s *Store) GetItemRevision(messageID, revisionID int64) (ItemRevision, error) {
	var r ItemRevision
	var cn int64
	var snapJSON string
	err := s.objdb.QueryRow(
		`SELECT revision_id, message_id, folder_id, item_kind, revision_num,
		        change_number, actor, source, summary, snapshot_json, created_at
		   FROM item_revisions
		  WHERE message_id = ? AND revision_id = ?`,
		messageID, revisionID,
	).Scan(&r.RevisionID, &r.MessageID, &r.FolderID, &r.ItemKind, &r.RevisionNum, &cn, &r.Actor, &r.Source, &r.Summary, &snapJSON, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ItemRevision{}, ErrNotFound
	}
	if err != nil {
		return ItemRevision{}, err
	}
	// #nosec G115 -- change_number stored in SQLite signed 64-bit integer
	r.ChangeNumber = uint64(cn)
	r.ETag = ETagFromCN(r.ChangeNumber)
	snap, err := decodeRevisionSnapshot(snapJSON)
	if err != nil {
		return ItemRevision{}, err
	}
	r.Fields = snap.Fields
	if _, _, _, liveSnap, ok := s.loadVersionSnapshot(messageID); ok {
		liveBytes, mErr := json.Marshal(liveSnap)
		if mErr == nil {
			r.Diffs = DiffSnapshotJSON(snapJSON, string(liveBytes))
		}
	}
	return r, nil
}

// RestoreItemRevision applies revisionID's property snapshot onto messageID as
// an append-only restore revision, guarding against concurrent edits atomically.
func (s *Store) RestoreItemRevision(messageID, revisionID int64, expectedCN uint64, hasExpected bool, actor string) (uint64, error) {
	var revNum int
	var snapJSON string
	err := s.objdb.QueryRow(
		`SELECT revision_num, snapshot_json FROM item_revisions WHERE message_id = ? AND revision_id = ?`,
		messageID, revisionID,
	).Scan(&revNum, &snapJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	snap, err := decodeRevisionSnapshot(snapJSON)
	if err != nil {
		return 0, err
	}
	targetProps := decodeRevisionProps(snap.Props)
	deletes, err := s.computeRestoreDeletes(messageID, targetProps)
	if err != nil {
		return 0, err
	}
	if mod := normalizeIdentity(actor); mod != "" {
		targetProps.Set(mapi.PrLastModifierName, mod)
	}
	meta := RevisionMeta{
		Actor:   actor,
		Source:  "restore",
		Summary: fmt.Sprintf("restored from v%d", revNum),
	}
	newCN, err := s.ModifyMessagePropertiesIfMatchWithRevision(messageID, expectedCN, hasExpected, meta, targetProps, deletes...)
	if err != nil {
		return 0, err
	}
	if _, rErr := s.ReindexMessage(messageID); rErr != nil {
		s.logStoreError("revision.restore_reindex", rErr)
	}
	return newCN, nil
}

func (s *Store) computeRestoreDeletes(messageID int64, target mapi.PropertyValues) ([]mapi.PropTag, error) {
	cur, err := s.GetMessageProperties(messageID)
	if err != nil {
		return nil, err
	}
	keep := make(map[mapi.PropTag]bool, len(target))
	for i := range target {
		keep[target[i].Tag] = true
	}
	var deletes []mapi.PropTag
	for i := range cur {
		tag := cur[i].Tag
		if nonSubstantiveEditTags[tag] || keep[tag] {
			continue
		}
		deletes = append(deletes, tag)
	}
	return deletes, nil
}

// PruneItemRevisions deletes revisions older than retentionDays and beyond
// maxPerItem per message while always retaining the latest revision of each item.
func (s *Store) PruneItemRevisions(maxPerItem, retentionDays int, now time.Time) (int64, error) {
	var total int64
	if retentionDays > 0 {
		cutoff := now.UTC().AddDate(0, 0, -retentionDays).Unix()
		res, err := s.objdb.Exec(
			`DELETE FROM item_revisions
			  WHERE created_at < ?
			    AND revision_id NOT IN (
			      SELECT r2.revision_id FROM item_revisions r2
			       WHERE r2.message_id = item_revisions.message_id
			       ORDER BY r2.revision_num DESC
			       LIMIT 1
			    )`,
			cutoff,
		)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		total += n
	}
	if maxPerItem > 0 {
		n, err := s.pruneByMaxPerItem(maxPerItem)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (s *Store) pruneByMaxPerItem(maxPerItem int) (int64, error) {
	rows, err := s.objdb.Query(`SELECT DISTINCT message_id FROM item_revisions`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			if cErr := rows.Close(); cErr != nil {
				s.logStoreError("revision.prune_close", cErr)
			}
			return 0, sErr
		}
		ids = append(ids, id)
	}
	if rErr := rows.Close(); rErr != nil {
		return 0, rErr
	}
	var total int64
	for _, msgID := range ids {
		res, dErr := s.objdb.Exec(
			`DELETE FROM item_revisions
			  WHERE message_id = ?
			    AND revision_id NOT IN (
			      SELECT revision_id FROM item_revisions
			       WHERE message_id = ?
			       ORDER BY revision_num DESC
			       LIMIT ?
			    )`,
			msgID, msgID, maxPerItem,
		)
		if dErr != nil {
			return total, dErr
		}
		n, nErr := res.RowsAffected()
		if nErr != nil {
			return total, nErr
		}
		total += n
	}
	return total, nil
}

// ResolveSupersededPost maps a stale change_number inside folderID back to the
// live message_id and reindexed IMAP UID after UpdatePost reindexes an item.
// It returns ok=false when the item was deleted or no matching revision exists.
func (s *Store) ResolveSupersededPost(folderID int64, expectedCN uint64) (int64, uint32, uint64, bool) {
	if folderID <= 0 || expectedCN == 0 {
		return 0, 0, 0, false
	}
	var msgID int64
	// #nosec G115 -- change_number stored as signed 64-bit integer in SQLite
	err := s.objdb.QueryRow(
		`SELECT message_id FROM item_revisions
		  WHERE folder_id = ? AND change_number = ?
		  ORDER BY revision_id DESC LIMIT 1`,
		folderID, int64(expectedCN),
	).Scan(&msgID)
	if err != nil || msgID <= 0 {
		return 0, 0, 0, false
	}
	var parentFID, curCN int64
	var isDeleted int
	if err := s.objdb.QueryRow(
		`SELECT parent_fid, change_number, is_deleted FROM messages WHERE message_id = ?`,
		msgID,
	).Scan(&parentFID, &curCN, &isDeleted); err != nil || parentFID != folderID || isDeleted != DeletedStateLive {
		return 0, 0, 0, false
	}
	var liveUID int64
	if err := s.idxdb.QueryRow(
		`SELECT uid FROM messages WHERE folder_id = ? AND message_id = ? LIMIT 1`,
		folderID, msgID,
	).Scan(&liveUID); err != nil || liveUID <= 0 {
		return 0, 0, 0, false
	}
	// #nosec G115 -- IMAP UID is a positive 32-bit value and change_number is non-negative
	return msgID, uint32(liveUID), uint64(curCN), true
}

// ItemVersionStats returns aggregate counts for admin observability.
func (s *Store) ItemVersionStats() (ItemVersionStats, error) {
	var st ItemVersionStats
	err := s.objdb.QueryRow(
		`SELECT COUNT(*), COUNT(DISTINCT message_id) FROM item_revisions`,
	).Scan(&st.TotalRevisions, &st.VersionedItems)
	return st, err
}

func (s *Store) loadVersionSnapshot(messageID int64) (int64, uint64, string, revisionSnapshot, bool) {
	var fid, cn int64
	var isDeleted, isAssoc int
	err := s.objdb.QueryRow(
		`SELECT parent_fid, change_number, is_deleted, COALESCE(is_associated, 0)
		   FROM messages WHERE message_id = ?`, messageID,
	).Scan(&fid, &cn, &isDeleted, &isAssoc)
	if err != nil || isDeleted != DeletedStateLive || isAssoc != 0 {
		return 0, 0, "", revisionSnapshot{}, false
	}
	props, err := s.GetMessageProperties(messageID)
	if err != nil {
		return 0, 0, "", revisionSnapshot{}, false
	}
	cls := propStrOrEmpty(props, mapi.PrMessageClass)
	kind := classifyVersionableItem(s.IsPublic(), cls)
	if kind == "" {
		return 0, 0, "", revisionSnapshot{}, false
	}
	// #nosec G115 -- change_number stored in SQLite signed 64-bit integer
	return fid, uint64(cn), kind, revisionSnapshot{
		Kind:       kind,
		MessageCls: cls,
		Props:      encodeRevisionProps(props),
		Fields:     s.extractReadableFields(props),
	}, true
}

func classifyVersionableItem(isPublic bool, msgClass string) string {
	up := strings.ToUpper(strings.TrimSpace(msgClass))
	switch {
	case strings.HasPrefix(up, "IPM.CONTACT"), strings.HasPrefix(up, "IPM.DISTLIST"):
		return ItemKindContact
	case strings.HasPrefix(up, "IPM.APPOINTMENT"):
		return ItemKindCalendar
	case strings.HasPrefix(up, "IPM.TASK"):
		return ItemKindTask
	case isPublic && (up == "" || strings.HasPrefix(up, "IPM.POST") || strings.HasPrefix(up, "IPM.NOTE")):
		return ItemKindPublicPost
	default:
		return ""
	}
}

func (s *Store) extractReadableFields(props mapi.PropertyValues) map[string]string {
	out := map[string]string{}
	add := func(k, v string) {
		if t := strings.TrimSpace(v); t != "" {
			out[k] = t
		}
	}
	add("subject", propStrOrEmpty(props, mapi.PrSubject))
	add("name", propStrOrEmpty(props, mapi.PrDisplayName))
	add("company", propStrOrEmpty(props, mapi.PrCompanyName))
	add("jobTitle", propStrOrEmpty(props, mapi.PrTitle))
	add("department", propStrOrEmpty(props, mapi.PrDepartmentName))
	add("phone", propStrOrEmpty(props, mapi.PrBusinessTelephoneNumber))
	add("mobilePhone", propStrOrEmpty(props, mapi.PrMobileTelephoneNumber))
	add("body", propStrOrEmpty(props, mapi.PrBody))
	add("lastModifier", propStrOrEmpty(props, mapi.PrLastModifierName))
	s.extractNamedReadableFields(props, out)
	return out
}

func (s *Store) extractNamedReadableFields(props mapi.PropertyValues, out map[string]string) {
	specs := []struct {
		key  string
		name mapi.PropertyName
	}{
		{"email", mapi.NameEmail1Address},
		{"location", mapi.NameAppointmentLocation},
		{"start", mapi.NameAppointmentStartWhole},
		{"end", mapi.NameAppointmentEndWhole},
		{"due", mapi.NameTaskDueDate},
		{"status", mapi.NameTaskStatus},
		{"percentComplete", mapi.NamePercentComplete},
		{"categories", mapi.NameKeywords},
	}
	names := make([]mapi.PropertyName, len(specs))
	for i := range specs {
		names[i] = specs[i].name
	}
	ids, err := s.GetNamedPropIDs(false, names)
	if err != nil {
		return
	}
	for i := range specs {
		if i >= len(ids) || ids[i] == 0 {
			continue
		}
		if val := findNamedPropDisplay(props, ids[i]); val != "" {
			out[specs[i].key] = val
		}
	}
}

func findNamedPropDisplay(props mapi.PropertyValues, propID uint16) string {
	for i := range props {
		if props[i].Tag.ID() != propID {
			continue
		}
		return formatDisplayValue(props[i].Tag, props[i].Value)
	}
	return ""
}

func formatDisplayValue(tag mapi.PropTag, v any) string {
	if tag.Type() == mapi.PtSysTime {
		if nt, ok := v.(uint64); ok && nt != 0 {
			return mapi.NTTimeToUnix(nt).UTC().Format(time.RFC3339)
		}
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []string:
		return strings.Join(x, ", ")
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func encodeRevisionProps(props mapi.PropertyValues) []revisionPropEntry {
	out := make([]revisionPropEntry, 0, len(props))
	for i := range props {
		p := props[i]
		if nonSubstantiveEditTags[p.Tag] {
			continue
		}
		if ent, ok := encodeOneRevisionProp(p); ok {
			out = append(out, ent)
		}
	}
	return out
}

func encodeOneRevisionProp(p mapi.TaggedPropVal) (revisionPropEntry, bool) {
	tag := uint32(p.Tag)
	switch v := p.Value.(type) {
	case string:
		return revisionPropEntry{Tag: tag, Kind: "str", Val: v}, true
	case int16:
		return revisionPropEntry{Tag: tag, Kind: "i16", Num: int64(v)}, true
	case int32:
		return revisionPropEntry{Tag: tag, Kind: "i32", Num: int64(v)}, true
	case int64:
		return revisionPropEntry{Tag: tag, Kind: "i64", Num: v}, true
	case uint64:
		return revisionPropEntry{Tag: tag, Kind: "u64", UNum: v}, true
	case float64:
		return revisionPropEntry{Tag: tag, Kind: "f64", Flt: v}, true
	case bool:
		return revisionPropEntry{Tag: tag, Kind: "bool", Flag: v}, true
	default:
		return encodeSliceRevisionProp(tag, p.Value)
	}
}

func encodeSliceRevisionProp(tag uint32, raw any) (revisionPropEntry, bool) {
	switch v := raw.(type) {
	case []byte:
		return revisionPropEntry{Tag: tag, Kind: "bytes", Val: base64.StdEncoding.EncodeToString(v)}, true
	case []string:
		return revisionPropEntry{Tag: tag, Kind: "strs", Items: slices.Clone(v)}, true
	case [][]byte:
		items := make([]string, len(v))
		for i := range v {
			items[i] = base64.StdEncoding.EncodeToString(v[i])
		}
		return revisionPropEntry{Tag: tag, Kind: "bins", Items: items}, true
	default:
		return revisionPropEntry{}, false
	}
}

func decodeRevisionProps(entries []revisionPropEntry) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(entries))
	for i := range entries {
		e := entries[i]
		if e.Tag == 0 {
			continue
		}
		if v, ok := decodeOneRevisionProp(e); ok {
			out = append(out, mapi.TaggedPropVal{Tag: mapi.PropTag(e.Tag), Value: v})
		}
	}
	return out
}

func decodeOneRevisionProp(e revisionPropEntry) (any, bool) {
	switch e.Kind {
	case "str":
		return e.Val, true
	case "i16":
		// #nosec G115 -- value originated from int16 during encodeOneRevisionProp
		return int16(e.Num), true
	case "i32":
		// #nosec G115 -- value originated from int32 during encodeOneRevisionProp
		return int32(e.Num), true
	case "i64":
		return e.Num, true
	case "u64":
		return e.UNum, true
	case "f64":
		return e.Flt, true
	case "bool":
		return e.Flag, true
	default:
		return decodeSliceRevisionProp(e)
	}
}

func decodeSliceRevisionProp(e revisionPropEntry) (any, bool) {
	switch e.Kind {
	case "bytes":
		b, err := base64.StdEncoding.DecodeString(e.Val)
		if err != nil {
			return nil, false
		}
		return b, true
	case "strs":
		return slices.Clone(e.Items), true
	case "bins":
		bins := make([][]byte, 0, len(e.Items))
		for i := range e.Items {
			b, err := base64.StdEncoding.DecodeString(e.Items[i])
			if err != nil {
				return nil, false
			}
			bins = append(bins, b)
		}
		return bins, true
	default:
		return nil, false
	}
}

func decodeRevisionSnapshot(raw string) (revisionSnapshot, error) {
	var snap revisionSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		return revisionSnapshot{}, err
	}
	if snap.Fields == nil {
		snap.Fields = map[string]string{}
	}
	return snap, nil
}

// DiffSnapshotJSON compares readable fields in two revision JSON snapshots.
func DiffSnapshotJSON(oldJSON, newJSON string) []RevisionFieldDiff {
	oldSnap, err1 := decodeRevisionSnapshot(oldJSON)
	newSnap, err2 := decodeRevisionSnapshot(newJSON)
	if err1 != nil || err2 != nil {
		return nil
	}
	keys := sortedDiffKeys(oldSnap.Fields, newSnap.Fields)
	var diffs []RevisionFieldDiff
	for _, k := range keys {
		ov := oldSnap.Fields[k]
		nv := newSnap.Fields[k]
		if ov != nv {
			diffs = append(diffs, RevisionFieldDiff{Field: k, Old: ov, New: nv})
		}
	}
	return diffs
}

func sortedDiffKeys(oldFields, newFields map[string]string) []string {
	seen := make(map[string]bool, len(oldFields)+len(newFields))
	keys := make([]string, 0, len(oldFields)+len(newFields))
	add := func(m map[string]string) {
		for k := range m {
			if k != "lastModifier" && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	add(oldFields)
	add(newFields)
	slices.Sort(keys)
	return keys
}

func summarizeDiffFields(diffs []RevisionFieldDiff) string {
	if len(diffs) == 0 {
		return "updated"
	}
	names := make([]string, 0, len(diffs))
	for i := range diffs {
		names = append(names, diffs[i].Field)
	}
	s := strings.Join(names, ", ")
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

func sanitizeRevActor(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 255 {
		return s[:255]
	}
	return s
}

func sanitizeRevSource(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	if len(s) > 32 {
		return s[:32]
	}
	return s
}
