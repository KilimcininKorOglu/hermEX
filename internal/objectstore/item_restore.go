package objectstore

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
	"hermex/internal/smime"
)

// Restore destination and mode constants.
const (
	RestoreModeItems  = "items"
	RestoreModeFolder = "folder"

	RestoreDestRecoveryFolder = "recovery_folder"
	RestoreDestOriginalFolder = "original_folder"

	maxRestoreBundleItems = 2000
	maxRestoreBundleBytes = 128 << 20
)

// BackupFolderEntry describes one visible folder in a backup mailbox snapshot.
type BackupFolderEntry struct {
	ID             int64  `json:"id"`
	ParentID       *int64 `json:"parent_id,omitempty"`
	DisplayName    string `json:"display_name"`
	Path           string `json:"path"`
	ContainerClass string `json:"container_class"`
	Kind           string `json:"kind"`
	Builtin        bool   `json:"builtin"`
	ItemCount      int    `json:"item_count"`
}

// BackupItemSummary describes one browsable mail, calendar, contact, task, or note item inside a backup.
type BackupItemSummary struct {
	MessageID         int64  `json:"message_id"`
	FolderID          int64  `json:"folder_id"`
	FolderPath        string `json:"folder_path"`
	Kind              string `json:"kind"`
	MessageClass      string `json:"message_class"`
	Subject           string `json:"subject"`
	Sender            string `json:"sender"`
	Location          string `json:"location,omitempty"`
	DateUnix          int64  `json:"date_unix"`
	StartUnix         int64  `json:"start_unix,omitempty"`
	EndUnix           int64  `json:"end_unix,omitempty"`
	SizeBytes         int64  `json:"size_bytes"`
	HasAttachments    bool   `json:"has_attachments"`
	InternetMessageID string `json:"internet_message_id,omitempty"`
	GlobalObjectID    string `json:"global_object_id,omitempty"`
}

// PortableProp holds one MAPI property serialized losslessly with its optional named-property key.
type PortableProp struct {
	Tag   uint32             `json:"tag"`
	Named *mapi.PropertyName `json:"named,omitempty"`
	Raw   string             `json:"raw"`
}

// PortableFolder describes one exported folder and its relative path inside the restore bundle.
type PortableFolder struct {
	SourceID       int64  `json:"source_id"`
	Path           string `json:"path"`
	DisplayName    string `json:"display_name"`
	ContainerClass string `json:"container_class"`
	Kind           string `json:"kind"`
	Builtin        bool   `json:"builtin"`
}

// PortableItem carries one full message or PIM item with recipients, attachments, and IMAP metadata.
type PortableItem struct {
	SourceMessageID int64            `json:"source_message_id"`
	SourceFolderID  int64            `json:"source_folder_id"`
	SourcePath      string           `json:"source_path"`
	ContainerClass  string           `json:"container_class"`
	Kind            string           `json:"kind"`
	BuiltinFolder   bool             `json:"builtin_folder"`
	InternalDate    int64            `json:"internal_date"`
	Flags           int64            `json:"flags"`
	Props           []PortableProp   `json:"props"`
	Recipients      [][]PortableProp `json:"recipients,omitempty"`
	Attachments     [][]PortableProp `json:"attachments,omitempty"`
}

// ItemRestoreBundle is a self-contained, store-independent snapshot of selected items or folders.
type ItemRestoreBundle struct {
	Version int              `json:"version"`
	Mode    string           `json:"mode"`
	Folders []PortableFolder `json:"folders,omitempty"`
	Items   []PortableItem   `json:"items"`
}

// ItemRestoreOptions controls target folder placement and deduplication on restore import.
type ItemRestoreOptions struct {
	DestinationMode   string `json:"destination_mode"`
	DestinationFolder string `json:"destination_folder,omitempty"`
	SkipDuplicates    bool   `json:"skip_duplicates"`
}

// ItemRestoreOutcome summarizes imported, skipped, and failed items from one restore operation.
type ItemRestoreOutcome struct {
	RequestedCount    int      `json:"requested_count"`
	RestoredCount     int      `json:"restored_count"`
	SkippedCount      int      `json:"skipped_count"`
	FailedCount       int      `json:"failed_count"`
	DestinationFolder string   `json:"destination_folder"`
	RestoredIDs       []int64  `json:"restored_ids,omitempty"`
	Errors            []string `json:"errors,omitempty"`
}

// InspectBackupFolders enumerates visible folders in this store with paths, classes, kinds, and live item counts.
func (s *Store) InspectBackupFolders() ([]BackupFolderEntry, error) {
	infos, err := s.ListFolders()
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]FolderInfo, len(infos))
	for _, fi := range infos {
		byID[fi.ID] = fi
	}
	out := make([]BackupFolderEntry, 0, len(infos))
	for _, fi := range infos {
		entry, eErr := s.buildBackupFolderEntry(fi, byID)
		if eErr != nil {
			return nil, eErr
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b BackupFolderEntry) int {
		return strings.Compare(strings.ToLower(a.Path), strings.ToLower(b.Path))
	})
	return out, nil
}

func (s *Store) buildBackupFolderEntry(fi FolderInfo, byID map[int64]FolderInfo) (BackupFolderEntry, error) {
	class, err := s.folderContainerClass(fi.ID)
	if err != nil {
		return BackupFolderEntry{}, err
	}
	cnt, err := s.countLiveFolderObjects(fi.ID)
	if err != nil {
		return BackupFolderEntry{}, err
	}
	return BackupFolderEntry{
		ID:             fi.ID,
		ParentID:       fi.ParentID,
		DisplayName:    fi.DisplayName,
		Path:           buildFolderPath(fi.ID, byID),
		ContainerClass: class,
		Kind:           classifyFolderKind(fi.ID, class),
		Builtin:        s.isBuiltinFolder(fi.ID),
		ItemCount:      cnt,
	}, nil
}

func (s *Store) folderContainerClass(fid int64) (string, error) {
	props, err := s.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return "", err
	}
	cls, ok := stringProp(props, mapi.PrContainerClass)
	if !ok || strings.TrimSpace(cls) == "" {
		return mapi.ContainerClassNote, nil
	}
	return strings.TrimSpace(cls), nil
}

func (s *Store) countLiveFolderObjects(fid int64) (int, error) {
	var cnt int
	err := s.objdb.QueryRow(
		`SELECT COUNT(*) FROM messages WHERE parent_fid=? AND is_deleted=0 AND is_associated=0`, fid,
	).Scan(&cnt)
	return cnt, err
}

func buildFolderPath(fid int64, byID map[int64]FolderInfo) string {
	var parts []string
	cur := fid
	seen := map[int64]bool{}
	for !seen[cur] {
		seen[cur] = true
		fi, ok := byID[cur]
		if !ok {
			break
		}
		parts = append(parts, fi.DisplayName)
		if fi.ParentID == nil {
			break
		}
		cur = *fi.ParentID
	}
	slices.Reverse(parts)
	return strings.Join(parts, "/")
}

func classifyFolderKind(fid int64, containerClass string) string {
	if kind := builtinFolderKind(fid); kind != "" {
		return kind
	}
	return containerClassKind(containerClass)
}

func builtinFolderKind(fid int64) string {
	switch fid {
	case int64(mapi.PrivateFIDCalendar):
		return "calendar"
	case int64(mapi.PrivateFIDContacts):
		return "contacts"
	case int64(mapi.PrivateFIDTasks):
		return "tasks"
	case int64(mapi.PrivateFIDNotes):
		return "notes"
	case int64(mapi.PrivateFIDDraft):
		return "drafts"
	case int64(mapi.PrivateFIDSentItems):
		return "sent"
	case int64(mapi.PrivateFIDDeletedItems):
		return "trash"
	case int64(mapi.PrivateFIDJunk):
		return "junk"
	case int64(mapi.PrivateFIDArchive):
		return "archive"
	default:
		return ""
	}
}

func containerClassKind(cls string) string {
	upper := strings.ToUpper(strings.TrimSpace(cls))
	switch {
	case strings.HasPrefix(upper, "IPF.APPOINTMENT"):
		return "calendar"
	case strings.HasPrefix(upper, "IPF.CONTACT"):
		return "contacts"
	case strings.HasPrefix(upper, "IPF.TASK"):
		return "tasks"
	case strings.HasPrefix(upper, "IPF.STICKYNOTE"):
		return "notes"
	default:
		return "mail"
	}
}

func classifyItemKind(msgClass, folderKind string) string {
	upper := strings.ToUpper(strings.TrimSpace(msgClass))
	switch {
	case strings.HasPrefix(upper, "IPM.APPOINTMENT"):
		return "calendar"
	case strings.HasPrefix(upper, "IPM.CONTACT"), strings.HasPrefix(upper, "IPM.DISTLIST"):
		return "contacts"
	case strings.HasPrefix(upper, "IPM.TASK"):
		return "tasks"
	case strings.HasPrefix(upper, "IPM.STICKYNOTE"):
		return "notes"
	case folderKind == "calendar", folderKind == "contacts", folderKind == "tasks", folderKind == "notes":
		return folderKind
	default:
		return "mail"
	}
}

// ListBackupItems lists live mail and PIM items inside folderID (or all visible folders when folderID <= 0).
func (s *Store) ListBackupItems(folderID int64, kindFilter, query string, limit int) ([]BackupItemSummary, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	folders, err := s.selectBrowseFolders(folderID)
	if err != nil {
		return nil, err
	}
	kindWant := strings.ToLower(strings.TrimSpace(kindFilter))
	qLower := strings.ToLower(strings.TrimSpace(query))
	tags := s.backupSummaryPropTags()
	var out []BackupItemSummary
	for _, f := range folders {
		items, err := s.collectFolderBackupItems(f, kindWant, qLower, tags, limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *Store) selectBrowseFolders(folderID int64) ([]BackupFolderEntry, error) {
	folders, err := s.InspectBackupFolders()
	if err != nil {
		return nil, err
	}
	if folderID <= 0 {
		return folders, nil
	}
	for _, f := range folders {
		if f.ID == folderID {
			return []BackupFolderEntry{f}, nil
		}
	}
	return nil, ErrNotFound
}

type summaryPropTags struct {
	list   []mapi.PropTag
	loc    mapi.PropTag
	start  mapi.PropTag
	end    mapi.PropTag
	globID mapi.PropTag
}

func (s *Store) backupSummaryPropTags() summaryPropTags {
	st := summaryPropTags{
		list: []mapi.PropTag{
			mapi.PrMessageClass,
			mapi.PrSubject,
			mapi.PrDisplayName,
			mapi.PrSenderName,
			mapi.PrSenderEmailAddress,
			mapi.PrMessageDeliveryTime,
			mapi.PrCreationTime,
			mapi.PrInternetMessageID,
			mapi.PrMessageFlags,
			mapi.PrMessageSize,
			mapi.PrHasAttachments,
		},
	}
	ids, err := s.GetNamedPropIDs(false, []mapi.PropertyName{
		mapi.NameAppointmentLocation,
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameGlobalObjectId,
	})
	if err != nil || len(ids) != 4 {
		return st
	}
	appendNamedTag := func(id uint16, typ mapi.PropType, dst *mapi.PropTag) {
		if id != 0 {
			*dst = mapi.MakeTag(id, typ)
			st.list = append(st.list, *dst)
		}
	}
	appendNamedTag(ids[0], mapi.PtUnicode, &st.loc)
	appendNamedTag(ids[1], mapi.PtSysTime, &st.start)
	appendNamedTag(ids[2], mapi.PtSysTime, &st.end)
	appendNamedTag(ids[3], mapi.PtBinary, &st.globID)
	return st
}

func (s *Store) collectFolderBackupItems(f BackupFolderEntry, kindWant, qLower string, tags summaryPropTags, remaining int) ([]BackupItemSummary, error) {
	if remaining <= 0 {
		return nil, nil
	}
	objs, err := s.ListFolderObjects(f.ID)
	if err != nil {
		return nil, err
	}
	out := make([]BackupItemSummary, 0, min(len(objs), remaining))
	for i := len(objs) - 1; i >= 0 && len(out) < remaining; i-- {
		sum, ok, err := s.buildBackupItemSummary(f, objs[i].ID, tags)
		if err != nil {
			return nil, err
		}
		if !ok || !matchBackupItemFilter(sum, kindWant, qLower) {
			continue
		}
		out = append(out, sum)
	}
	return out, nil
}

func (s *Store) buildBackupItemSummary(f BackupFolderEntry, mid int64, tags summaryPropTags) (BackupItemSummary, bool, error) {
	props, err := s.GetMessageProperties(mid, tags.list...)
	if errors.Is(err, ErrNotFound) {
		return BackupItemSummary{}, false, nil
	}
	if err != nil {
		return BackupItemSummary{}, false, err
	}
	msgClass, hasClass := stringProp(props, mapi.PrMessageClass)
	if !hasClass {
		msgClass = ""
	}
	hasAtt, attErr := s.HasAttachments(mid)
	if attErr != nil {
		return BackupItemSummary{}, false, attErr
	}
	sum := BackupItemSummary{
		MessageID:         mid,
		FolderID:          f.ID,
		FolderPath:        f.Path,
		Kind:              classifyItemKind(msgClass, f.Kind),
		MessageClass:      msgClass,
		Subject:           pickItemSubject(props),
		Sender:            projectSender(props),
		DateUnix:          pickItemDateUnix(props),
		SizeBytes:         pickItemSize(props),
		HasAttachments:    hasAtt,
		InternetMessageID: propStringVal(props, mapi.PrInternetMessageID),
	}
	fillNamedItemSummary(&sum, props, tags)
	return sum, true, nil
}

func fillNamedItemSummary(sum *BackupItemSummary, props mapi.PropertyValues, tags summaryPropTags) {
	if tags.loc != 0 {
		sum.Location = propStringVal(props, tags.loc)
	}
	if tags.start != 0 {
		sum.StartUnix = propTimeUnix(props, tags.start)
	}
	if tags.end != 0 {
		sum.EndUnix = propTimeUnix(props, tags.end)
	}
	if tags.globID != 0 {
		if b, ok := props.Get(tags.globID); ok {
			if raw, isBytes := b.([]byte); isBytes && len(raw) > 0 {
				sum.GlobalObjectID = base64.StdEncoding.EncodeToString(raw)
			}
		}
	}
}

func pickItemSubject(props mapi.PropertyValues) string {
	if s := propStringVal(props, mapi.PrSubject); s != "" {
		return s
	}
	return propStringVal(props, mapi.PrDisplayName)
}

func pickItemDateUnix(props mapi.PropertyValues) int64 {
	if ts := propTimeUnix(props, mapi.PrMessageDeliveryTime); ts > 0 {
		return ts
	}
	return propTimeUnix(props, mapi.PrCreationTime)
}

func pickItemSize(props mapi.PropertyValues) int64 {
	v, ok := props.Get(mapi.PrMessageSize)
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case int32:
		return int64(n)
	case int64:
		return n
	default:
		return 0
	}
}

func propStringVal(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.Get(tag)
	if !ok {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		return ""
	}
	return strings.TrimSpace(s)
}

func propTimeUnix(props mapi.PropertyValues, tag mapi.PropTag) int64 {
	v, ok := props.Get(tag)
	if !ok {
		return 0
	}
	nt, isUint := v.(uint64)
	if !isUint || nt == 0 {
		return 0
	}
	return mapi.NTTimeToUnix(nt).UTC().Unix()
}

func matchBackupItemFilter(sum BackupItemSummary, kindWant, qLower string) bool {
	if kindWant != "" && kindWant != "all" && sum.Kind != kindWant {
		return false
	}
	if qLower == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		sum.Subject, sum.Sender, sum.Location, sum.InternetMessageID, sum.FolderPath,
	}, " "))
	return strings.Contains(hay, qLower)
}

// ExportRestoreBundleForItems extracts specific live messages/PIM items with resolved named properties.
func (s *Store) ExportRestoreBundleForItems(messageIDs []int64) (ItemRestoreBundle, error) {
	if len(messageIDs) == 0 {
		return ItemRestoreBundle{}, errors.New("objectstore: at least one message_id is required")
	}
	if len(messageIDs) > maxRestoreBundleItems {
		return ItemRestoreBundle{}, fmt.Errorf("objectstore: too many items requested (max %d)", maxRestoreBundleItems)
	}
	folders, err := s.InspectBackupFolders()
	if err != nil {
		return ItemRestoreBundle{}, err
	}
	byID := make(map[int64]BackupFolderEntry, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
	}
	bundle := ItemRestoreBundle{Version: 1, Mode: RestoreModeItems}
	var totalBytes int64
	for _, mid := range messageIDs {
		item, nBytes, err := s.exportOnePortableItem(mid, byID)
		if err != nil {
			return ItemRestoreBundle{}, err
		}
		totalBytes += nBytes
		if totalBytes > maxRestoreBundleBytes {
			return ItemRestoreBundle{}, fmt.Errorf("objectstore: restore bundle exceeds %d byte limit", maxRestoreBundleBytes)
		}
		bundle.Items = append(bundle.Items, item)
	}
	return bundle, nil
}

// ExportRestoreBundleForFolder extracts one folder (and optionally its subtree) with all live items.
func (s *Store) ExportRestoreBundleForFolder(folderID int64, includeSubfolders bool) (ItemRestoreBundle, error) {
	folders, err := s.InspectBackupFolders()
	if err != nil {
		return ItemRestoreBundle{}, err
	}
	byID := make(map[int64]BackupFolderEntry, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
	}
	rootEntry, ok := byID[folderID]
	if !ok {
		return ItemRestoreBundle{}, ErrNotFound
	}
	selected := s.collectRestoreFolders(rootEntry, folders, includeSubfolders)
	bundle := ItemRestoreBundle{Version: 1, Mode: RestoreModeFolder}
	var totalBytes int64
	for _, f := range selected {
		bundle.Folders = append(bundle.Folders, PortableFolder{
			SourceID: f.ID, Path: f.Path, DisplayName: f.DisplayName,
			ContainerClass: f.ContainerClass, Kind: f.Kind, Builtin: f.Builtin,
		})
		if err := s.appendFolderItemsToBundle(&bundle, f, byID, &totalBytes); err != nil {
			return ItemRestoreBundle{}, err
		}
	}
	return bundle, nil
}

func (s *Store) collectRestoreFolders(root BackupFolderEntry, all []BackupFolderEntry, recursive bool) []BackupFolderEntry {
	if !recursive {
		return []BackupFolderEntry{root}
	}
	prefix := root.Path + "/"
	var out []BackupFolderEntry
	for _, f := range all {
		if f.ID == root.ID || strings.HasPrefix(f.Path, prefix) {
			out = append(out, f)
		}
	}
	return out
}

func (s *Store) appendFolderItemsToBundle(bundle *ItemRestoreBundle, f BackupFolderEntry, byID map[int64]BackupFolderEntry, totalBytes *int64) error {
	objs, err := s.ListFolderObjects(f.ID)
	if err != nil {
		return err
	}
	for _, obj := range objs {
		if len(bundle.Items) >= maxRestoreBundleItems {
			return fmt.Errorf("objectstore: restore bundle exceeds %d item limit", maxRestoreBundleItems)
		}
		item, nBytes, err := s.exportOnePortableItem(obj.ID, byID)
		if err != nil {
			return err
		}
		*totalBytes += nBytes
		if *totalBytes > maxRestoreBundleBytes {
			return fmt.Errorf("objectstore: restore bundle exceeds %d byte limit", maxRestoreBundleBytes)
		}
		bundle.Items = append(bundle.Items, item)
	}
	return nil
}

func (s *Store) exportOnePortableItem(mid int64, byID map[int64]BackupFolderEntry) (PortableItem, int64, error) {
	fid, err := s.MessageFolder(mid)
	if err != nil {
		return PortableItem{}, 0, err
	}
	fEntry := byID[fid]
	msg, err := s.OpenMessage(mid)
	if err != nil {
		return PortableItem{}, 0, err
	}
	flags, recvUnix := s.readBackupIndexMeta(mid, msg.Props)
	props, nBytes, err := s.encodePortableProps(msg.Props)
	if err != nil {
		return PortableItem{}, 0, err
	}
	recips, rBytes, err := s.encodePortableBags(msg.Recipients)
	if err != nil {
		return PortableItem{}, 0, err
	}
	attBags := make([]mapi.PropertyValues, 0, len(msg.Attachments))
	for _, a := range msg.Attachments {
		attBags = append(attBags, a.Props)
	}
	atts, aBytes, err := s.encodePortableBags(attBags)
	if err != nil {
		return PortableItem{}, 0, err
	}
	item := PortableItem{
		SourceMessageID: mid,
		SourceFolderID:  fid,
		SourcePath:      fEntry.Path,
		ContainerClass:  fEntry.ContainerClass,
		Kind:            classifyItemKind(propStringVal(msg.Props, mapi.PrMessageClass), fEntry.Kind),
		BuiltinFolder:   s.isBuiltinFolder(fid),
		InternalDate:    recvUnix,
		Flags:           flags,
		Props:           props,
		Recipients:      recips,
		Attachments:     atts,
	}
	return item, nBytes + rBytes + aBytes, nil
}

func (s *Store) readBackupIndexMeta(mid int64, props mapi.PropertyValues) (int64, int64) {
	var read, replied, flagged, deleted, unsent int
	var recv int64
	err := s.idxdb.QueryRow(
		`SELECT read, replied, flagged, deleted, unsent, received FROM messages WHERE message_id=?`, mid,
	).Scan(&read, &replied, &flagged, &deleted, &unsent, &recv)
	if err == nil {
		return composeFlags(read, replied, flagged, deleted, unsent), recv
	}
	var flags int64
	if v, ok := props.Get(mapi.PrMessageFlags); ok {
		if mf, isInt := v.(int32); isInt && mf&mapi.MsgFlagRead != 0 {
			flags |= FlagSeen
		}
	}
	return flags, deliveryTime(props).UTC().Unix()
}

func (s *Store) encodePortableBags(bags []mapi.PropertyValues) ([][]PortableProp, int64, error) {
	if len(bags) == 0 {
		return nil, 0, nil
	}
	out := make([][]PortableProp, 0, len(bags))
	var total int64
	for _, bag := range bags {
		pBag, n, err := s.encodePortableProps(bag)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, pBag)
		total += n
	}
	return out, total, nil
}

func (s *Store) encodePortableProps(props mapi.PropertyValues) ([]PortableProp, int64, error) {
	out := make([]PortableProp, 0, len(props))
	var total int64
	for _, p := range props {
		if isStoreLocalTag(p.Tag) {
			continue
		}
		pp, size, err := s.encodeOnePortableProp(p)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, pp)
		total += size
	}
	return out, total, nil
}

func (s *Store) encodeOnePortableProp(p mapi.TaggedPropVal) (PortableProp, int64, error) {
	var named *mapi.PropertyName
	if propid := uint16(uint32(p.Tag) >> 16); uint64(propid) >= namedPropBase {
		name, ok, err := s.NamedPropName(propid)
		if err != nil {
			return PortableProp{}, 0, err
		}
		if !ok {
			return PortableProp{}, 0, fmt.Errorf("objectstore: unresolved named property %#x", propid)
		}
		nameCopy := name
		named = &nameCopy
	}
	push := ext.NewPush(propExtFlags)
	if err := push.PropValue(p.Tag.Type(), p.Value); err != nil {
		return PortableProp{}, 0, fmt.Errorf("objectstore: encode prop %s: %w", p.Tag, err)
	}
	raw := push.Bytes()
	return PortableProp{
		Tag:   uint32(p.Tag),
		Named: named,
		Raw:   base64.StdEncoding.EncodeToString(raw),
	}, int64(len(raw)), nil
}

func isStoreLocalTag(tag mapi.PropTag) bool {
	switch tag {
	case mapi.PrChangeKey, mapi.PrSourceKey, mapi.PrPredecessorChangeList:
		return true
	default:
		return false
	}
}

// ImportRestoreBundle imports items and folders into this store, remapping named properties,
// enforcing destination placement mode, optionally skipping duplicates, and reindexing mail items.
func (s *Store) ImportRestoreBundle(bundle ItemRestoreBundle, opts ItemRestoreOptions) (ItemRestoreOutcome, error) {
	mode, err := normalizeRestoreDestMode(opts.DestinationMode)
	if err != nil {
		return ItemRestoreOutcome{}, err
	}
	if len(bundle.Items) > maxRestoreBundleItems {
		return ItemRestoreOutcome{}, fmt.Errorf("objectstore: restore bundle exceeds %d item limit", maxRestoreBundleItems)
	}
	recoveryBase := strings.TrimSpace(opts.DestinationFolder)
	if recoveryBase == "" {
		recoveryBase = "Restored " + time.Now().UTC().Format("2006-01-02 15:04")
	}
	out := ItemRestoreOutcome{
		RequestedCount:    len(bundle.Items),
		DestinationFolder: describeRestoreDestination(mode, recoveryBase),
	}
	s.ensureBundleFolders(bundle, mode, recoveryBase, &out)
	for _, item := range bundle.Items {
		s.importOnePortableItem(item, mode, recoveryBase, opts.SkipDuplicates, &out)
	}
	return out, nil
}

func normalizeRestoreDestMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return RestoreDestRecoveryFolder, nil
	}
	if mode != RestoreDestRecoveryFolder && mode != RestoreDestOriginalFolder {
		return "", fmt.Errorf("objectstore: invalid destination_mode %q", raw)
	}
	return mode, nil
}

func describeRestoreDestination(mode, recoveryBase string) string {
	if mode == RestoreDestOriginalFolder {
		return "original"
	}
	return recoveryBase
}

func (s *Store) ensureBundleFolders(bundle ItemRestoreBundle, mode, recoveryBase string, out *ItemRestoreOutcome) {
	for _, f := range bundle.Folders {
		if _, err := s.resolveRestoreFolder(f.SourceID, f.Path, f.ContainerClass, f.Kind, f.Builtin, mode, recoveryBase); err != nil {
			out.Errors = append(out.Errors, fmt.Sprintf("folder %s: %v", f.Path, err))
		}
	}
}

func (s *Store) importOnePortableItem(item PortableItem, mode, recoveryBase string, skipDup bool, out *ItemRestoreOutcome) {
	msg, err := s.decodePortableMessage(item)
	if err != nil {
		out.FailedCount++
		out.Errors = append(out.Errors, fmt.Sprintf("item %d decode: %v", item.SourceMessageID, err))
		return
	}
	dstFID, err := s.resolveRestoreFolder(item.SourceFolderID, item.SourcePath, item.ContainerClass, item.Kind, item.BuiltinFolder, mode, recoveryBase)
	if err != nil {
		out.FailedCount++
		out.Errors = append(out.Errors, fmt.Sprintf("item %d folder: %v", item.SourceMessageID, err))
		return
	}
	if skipDup {
		dup, dErr := s.restoreDuplicateExists(dstFID, item.Kind, msg.Props)
		if dErr != nil {
			out.FailedCount++
			out.Errors = append(out.Errors, fmt.Sprintf("item %d dedup: %v", item.SourceMessageID, dErr))
			return
		}
		if dup {
			out.SkippedCount++
			return
		}
	}
	newID, err := s.persistRestoredItem(dstFID, item, msg)
	if err != nil {
		out.FailedCount++
		out.Errors = append(out.Errors, fmt.Sprintf("item %d write: %v", item.SourceMessageID, err))
		return
	}
	out.RestoredCount++
	out.RestoredIDs = append(out.RestoredIDs, newID)
}

func (s *Store) decodePortableMessage(item PortableItem) (*oxcmail.Message, error) {
	props, err := s.decodePortableProps(item.Props)
	if err != nil {
		return nil, err
	}
	msg := &oxcmail.Message{Props: props}
	for _, rBag := range item.Recipients {
		rp, err := s.decodePortableProps(rBag)
		if err != nil {
			return nil, err
		}
		msg.Recipients = append(msg.Recipients, rp)
	}
	for _, aBag := range item.Attachments {
		ap, err := s.decodePortableProps(aBag)
		if err != nil {
			return nil, err
		}
		msg.Attachments = append(msg.Attachments, oxcmail.Attachment{Props: ap})
	}
	return msg, nil
}

func (s *Store) decodePortableProps(list []PortableProp) (mapi.PropertyValues, error) {
	out := make(mapi.PropertyValues, 0, len(list))
	for _, pp := range list {
		tag := mapi.PropTag(pp.Tag)
		if pp.Named != nil {
			ids, err := s.GetNamedPropIDs(true, []mapi.PropertyName{*pp.Named})
			if err != nil || len(ids) != 1 || ids[0] == 0 {
				return nil, fmt.Errorf("objectstore: remap named property: %w", err)
			}
			tag = mapi.MakeTag(ids[0], tag.Type())
		}
		raw, err := base64.StdEncoding.DecodeString(pp.Raw)
		if err != nil {
			return nil, err
		}
		val, err := ext.NewPull(raw, propExtFlags).PropValue(tag.Type())
		if err != nil {
			return nil, fmt.Errorf("objectstore: decode prop %s: %w", tag, err)
		}
		out = append(out, mapi.TaggedPropVal{Tag: tag, Value: val})
	}
	return out, nil
}

func (s *Store) resolveRestoreFolder(srcFID int64, srcPath, containerClass, kind string, builtin bool, mode, recoveryBase string) (int64, error) {
	if mode == RestoreDestOriginalFolder {
		if builtin && s.isBuiltinFolder(srcFID) {
			return srcFID, nil
		}
		return s.ensureFolderPath(s.ipmSubtree(), srcPath, defaultContainerClass(kind, containerClass))
	}
	rootFID, class := recoveryRootForKind(s.ipmSubtree(), kind, containerClass)
	parts := sanitizePathSegments(recoveryBase)
	if len(parts) == 0 {
		parts = []string{"Restored"}
	}
	if !builtin && strings.TrimSpace(srcPath) != "" {
		parts = append(parts, sanitizePathSegments(srcPath)...)
	}
	return s.ensureFolderPathSegments(rootFID, parts, class)
}

func recoveryRootForKind(ipmSubtree int64, kind, fallbackClass string) (int64, string) {
	switch kind {
	case "calendar":
		return int64(mapi.PrivateFIDCalendar), mapi.ContainerClassAppointment
	case "contacts":
		return int64(mapi.PrivateFIDContacts), mapi.ContainerClassContact
	case "tasks":
		return int64(mapi.PrivateFIDTasks), mapi.ContainerClassTask
	case "notes":
		return int64(mapi.PrivateFIDNotes), mapi.ContainerClassStickyNote
	default:
		return ipmSubtree, defaultContainerClass(kind, fallbackClass)
	}
}

func defaultContainerClass(kind, cls string) string {
	if strings.TrimSpace(cls) != "" {
		return strings.TrimSpace(cls)
	}
	switch kind {
	case "calendar":
		return mapi.ContainerClassAppointment
	case "contacts":
		return mapi.ContainerClassContact
	case "tasks":
		return mapi.ContainerClassTask
	case "notes":
		return mapi.ContainerClassStickyNote
	default:
		return mapi.ContainerClassNote
	}
}

func sanitizePathSegments(p string) []string {
	var out []string
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, `/`), `/`) {
		clean := strings.TrimSpace(seg)
		if clean == "" || clean == "." || clean == ".." {
			continue
		}
		out = append(out, clean)
	}
	return out
}

func (s *Store) ensureFolderPath(rootFID int64, rawPath, containerClass string) (int64, error) {
	parts := sanitizePathSegments(rawPath)
	if len(parts) == 0 {
		return rootFID, nil
	}
	return s.ensureFolderPathSegments(rootFID, parts, containerClass)
}

func (s *Store) ensureFolderPathSegments(rootFID int64, parts []string, containerClass string) (int64, error) {
	cur := rootFID
	for _, name := range parts {
		parentArg := &cur
		if cur == s.ipmSubtree() {
			parentArg = nil
		}
		existing, ok, err := s.FolderByName(parentArg, name)
		if err != nil {
			return 0, err
		}
		if ok {
			cur = existing
			continue
		}
		newID, err := s.CreateFolder(parentArg, name)
		if err != nil {
			return 0, err
		}
		if containerClass != "" && containerClass != mapi.ContainerClassNote {
			if err := s.SetFolderProperties(newID, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: containerClass}}); err != nil {
				return 0, err
			}
		}
		cur = newID
	}
	return cur, nil
}

func (s *Store) restoreDuplicateExists(dstFID int64, kind string, props mapi.PropertyValues) (bool, error) {
	if kind == "calendar" {
		return s.calendarDuplicateExists(dstFID, props)
	}
	if kind == "mail" {
		return s.mailDuplicateExists(dstFID, props)
	}
	return s.genericDuplicateExists(dstFID, props)
}

func (s *Store) mailDuplicateExists(dstFID int64, props mapi.PropertyValues) (bool, error) {
	msgID := propStringVal(props, mapi.PrInternetMessageID)
	if msgID == "" {
		return false, nil
	}
	return s.folderHasPropValue(dstFID, mapi.PrInternetMessageID, msgID)
}

func (s *Store) calendarDuplicateExists(dstFID int64, props mapi.PropertyValues) (bool, error) {
	ids, err := s.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameGlobalObjectId, mapi.NameAppointmentStartWhole})
	if err != nil || len(ids) != 2 {
		return false, err
	}
	if ids[0] != 0 {
		tag := mapi.MakeTag(ids[0], mapi.PtBinary)
		if v, ok := props.Get(tag); ok {
			if raw, isBytes := v.([]byte); isBytes && len(raw) > 0 {
				return s.folderHasPropValue(dstFID, tag, raw)
			}
		}
	}
	return s.calendarSubjectStartDuplicate(dstFID, ids[1], props)
}

func (s *Store) calendarSubjectStartDuplicate(dstFID int64, startID uint16, props mapi.PropertyValues) (bool, error) {
	subj := propStringVal(props, mapi.PrSubject)
	if subj == "" || startID == 0 {
		return false, nil
	}
	startTag := mapi.MakeTag(startID, mapi.PtSysTime)
	startVal, ok := props.Get(startTag)
	if !ok {
		return false, nil
	}
	objs, err := s.ListFolderObjects(dstFID)
	if err != nil {
		return false, err
	}
	for _, obj := range objs {
		ep, eErr := s.GetMessageProperties(obj.ID, mapi.PrSubject, startTag)
		if eErr != nil {
			return false, eErr
		}
		if propStringVal(ep, mapi.PrSubject) == subj && propTimeUnix(ep, startTag) == uint64ToUnix(startVal) {
			return true, nil
		}
	}
	return false, nil
}

func uint64ToUnix(v any) int64 {
	nt, ok := v.(uint64)
	if !ok || nt == 0 {
		return 0
	}
	return mapi.NTTimeToUnix(nt).UTC().Unix()
}

func (s *Store) genericDuplicateExists(dstFID int64, props mapi.PropertyValues) (bool, error) {
	subj := pickItemSubject(props)
	cls := propStringVal(props, mapi.PrMessageClass)
	ct := propTimeUnix(props, mapi.PrCreationTime)
	if subj == "" || ct == 0 {
		return false, nil
	}
	objs, err := s.ListFolderObjects(dstFID)
	if err != nil {
		return false, err
	}
	for _, obj := range objs {
		ep, eErr := s.GetMessageProperties(obj.ID, mapi.PrSubject, mapi.PrDisplayName, mapi.PrMessageClass, mapi.PrCreationTime)
		if eErr != nil {
			return false, eErr
		}
		if pickItemSubject(ep) == subj && propStringVal(ep, mapi.PrMessageClass) == cls && propTimeUnix(ep, mapi.PrCreationTime) == ct {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) folderHasPropValue(dstFID int64, tag mapi.PropTag, val any) (bool, error) {
	enc, err := encodeValue(tag.Type(), val)
	if err != nil {
		return false, err
	}
	var one int
	err = s.objdb.QueryRow(
		`SELECT 1 FROM messages m
		 JOIN message_properties p ON p.message_id = m.message_id
		 WHERE m.parent_fid=? AND m.is_deleted=0 AND m.is_associated=0 AND p.proptag=? AND p.propval=? LIMIT 1`,
		dstFID, int64(uint32(tag)), enc,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) persistRestoredItem(dstFID int64, item PortableItem, msg *oxcmail.Message) (int64, error) {
	eid, err := s.CreateMessage(dstFID, msg)
	if err != nil {
		return 0, err
	}
	if item.Kind != "mail" {
		return eid, nil
	}
	if err := s.indexRestoredMail(dstFID, eid, item, msg); err != nil {
		return eid, err
	}
	return eid, nil
}

func (s *Store) indexRestoredMail(dstFID, eid int64, item PortableItem, msg *oxcmail.Message) error {
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column cleanly
	mid := midString(uint64(eid))
	eml, err := s.restoredMailWireBytes(msg)
	if err != nil {
		return err
	}
	if err := s.writeEML(mid, eml); err != nil {
		return err
	}
	recv := time.Unix(item.InternalDate, 0).UTC()
	if item.InternalDate <= 0 {
		recv = deliveryTime(msg.Props)
	}
	if _, err := s.indexMessage(dstFID, eid, mid, msg, int64(len(eml)), recv, item.Flags); err != nil {
		return err
	}
	s.publishChange("create", 0, mid)
	return nil
}

func (s *Store) restoredMailWireBytes(msg *oxcmail.Message) ([]byte, error) {
	if raw := verbatimPropBytes(msg.Props, mapi.PrSmimeOriginal); len(raw) > 0 && smime.IsSMIME(raw) {
		return raw, nil
	}
	if raw := verbatimPropBytes(msg.Props, mapi.PrScheduleOriginal); len(raw) > 0 && isSchedulingMessage(msg) {
		return raw, nil
	}
	return oxcmail.Export(msg, s.ExportOptions())
}

func verbatimPropBytes(props mapi.PropertyValues, tag mapi.PropTag) []byte {
	v, ok := props.Get(tag)
	if !ok {
		return nil
	}
	b, isBytes := v.([]byte)
	if !isBytes || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return b
}
