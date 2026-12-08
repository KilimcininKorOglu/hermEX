// Package mrm implements Exchange-compatible Messaging Records Management (MRM)
// evaluation and the background Managed Folder Assistant engine.
package mrm

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Decision is the deterministic evaluation output for one message.
type Decision struct {
	PolicyTag        *directory.RetentionTag
	ArchiveTag       *directory.RetentionTag
	RetentionDate    time.Time
	ArchiveDate      time.Time
	ExecuteAction    string // directory.RetentionAction* or "" when no action is due
	HoldSkipped      bool
	NeedsStampUpdate bool
}

// IndexedPolicy organizes a user's RetentionPolicy for O(1) message evaluation.
type IndexedPolicy struct {
	Policy       directory.RetentionPolicy
	ByGUID       map[string]directory.RetentionTag
	RPTByType    map[string]directory.RetentionTag
	CategoryTags []directory.RetentionTag
	RetentionDPT *directory.RetentionTag
	ArchiveDPT   *directory.RetentionTag
}

// IndexPolicy builds fast lookup tables from a directory RetentionPolicy.
func IndexPolicy(pol directory.RetentionPolicy) *IndexedPolicy {
	ip := &IndexedPolicy{
		Policy:    pol,
		ByGUID:    make(map[string]directory.RetentionTag, len(pol.Tags)),
		RPTByType: make(map[string]directory.RetentionTag, len(pol.Tags)),
	}
	for _, t := range pol.Tags {
		ip.ByGUID[strings.ToUpper(t.GUID)] = t
		switch t.TagType {
		case directory.RetentionTagPersonal:
		case directory.RetentionTagCategory:
			ip.CategoryTags = append(ip.CategoryTags, t)
		case directory.RetentionTagAll:
			tc := t
			if t.Action == directory.RetentionActionMoveToArchive {
				ip.ArchiveDPT = &tc
			} else {
				ip.RetentionDPT = &tc
			}
		default:
			ip.RPTByType[t.TagType] = t
		}
	}
	return ip
}

var folderTagTypes = map[int64]string{
	int64(mapi.PrivateFIDInbox):        directory.RetentionTagInbox,
	int64(mapi.PrivateFIDSentItems):    directory.RetentionTagSentItems,
	int64(mapi.PrivateFIDDeletedItems): directory.RetentionTagDeletedItems,
	int64(mapi.PrivateFIDDraft):        directory.RetentionTagDrafts,
	int64(mapi.PrivateFIDJunk):         directory.RetentionTagJunkEmail,
	int64(mapi.PrivateFIDCalendar):     directory.RetentionTagCalendar,
	int64(mapi.PrivateFIDContacts):     directory.RetentionTagContacts,
	int64(mapi.PrivateFIDTasks):        directory.RetentionTagTasks,
	int64(mapi.PrivateFIDNotes):        directory.RetentionTagNotes,
	int64(mapi.PrivateFIDJournal):      directory.RetentionTagJournal,
	int64(mapi.PrivateFIDOutbox):       directory.RetentionTagOutbox,
	int64(mapi.PrivateFIDArchive):      directory.RetentionTagArchive,
}

// FolderTagType maps a built-in private folder ID to its MRM ElcFolderType.
func FolderTagType(fid int64) string {
	return folderTagTypes[fid]
}

// EvaluateMessage determines the applicable retention/archive tags, computed
// expiration dates, and whether an MRM action is due at now.
func EvaluateMessage(
	ip *IndexedPolicy,
	folderID int64,
	folderStamp objectstore.RetentionStamp,
	msg objectstore.MRMMessageRow,
	retentionHold bool,
	now time.Time,
) Decision {
	if ip == nil {
		return Decision{}
	}
	var d Decision
	d.PolicyTag = resolveRetentionTrack(ip, folderID, folderStamp, msg)
	d.ArchiveTag = resolveArchiveTrack(ip, folderID, folderStamp, msg)

	start := messageStartTime(msg)
	if !start.IsZero() {
		d.RetentionDate = tagExpiryDate(start, d.PolicyTag)
		d.ArchiveDate = tagExpiryDate(start, d.ArchiveTag)
	}
	d.NeedsStampUpdate = stampDiffers(msg.Stamp, d)
	if retentionHold {
		if hasDueTag(d.RetentionDate, d.PolicyTag, now) || hasDueTag(d.ArchiveDate, d.ArchiveTag, now) {
			d.HoldSkipped = true
		}
		return d
	}
	d.ExecuteAction = pickDueAction(d, now)
	return d
}

func messageStartTime(msg objectstore.MRMMessageRow) time.Time {
	if !msg.Stamp.StartDate.IsZero() {
		return msg.Stamp.StartDate.UTC()
	}
	if !msg.ReceivedTime.IsZero() {
		return msg.ReceivedTime.UTC()
	}
	if !msg.CreatedTime.IsZero() {
		return msg.CreatedTime.UTC()
	}
	return time.Time{}
}

func tagExpiryDate(start time.Time, tag *directory.RetentionTag) time.Time {
	if tag == nil || tag.RetentionDays <= 0 {
		return time.Time{}
	}
	return start.AddDate(0, 0, tag.RetentionDays)
}

func hasDueTag(expiry time.Time, tag *directory.RetentionTag, now time.Time) bool {
	return tag != nil && tag.Action != directory.RetentionActionNone && !expiry.IsZero() && !now.Before(expiry)
}

func pickDueAction(d Decision, now time.Time) string {
	if hasDueTag(d.RetentionDate, d.PolicyTag, now) {
		return d.PolicyTag.Action
	}
	if hasDueTag(d.ArchiveDate, d.ArchiveTag, now) {
		return directory.RetentionActionMoveToArchive
	}
	return ""
}

func resolveRetentionTrack(ip *IndexedPolicy, fid int64, fs objectstore.RetentionStamp, msg objectstore.MRMMessageRow) *directory.RetentionTag {
	if t := explicitItemTag(ip, msg.Stamp, false); t != nil {
		return t
	}
	if t := bestCategoryTag(ip, msg.Categories, false); t != nil {
		return t
	}
	if t := folderTag(ip, fid, fs, false); t != nil {
		return t
	}
	return ip.RetentionDPT
}

func resolveArchiveTrack(ip *IndexedPolicy, fid int64, fs objectstore.RetentionStamp, msg objectstore.MRMMessageRow) *directory.RetentionTag {
	if t := explicitItemTag(ip, msg.Stamp, true); t != nil {
		return t
	}
	if t := bestCategoryTag(ip, msg.Categories, true); t != nil {
		return t
	}
	if t := folderTag(ip, fid, fs, true); t != nil {
		return t
	}
	return ip.ArchiveDPT
}

func explicitItemTag(ip *IndexedPolicy, st objectstore.RetentionStamp, archive bool) *directory.RetentionTag {
	if archive {
		return explicitArchiveTag(ip, st)
	}
	return explicitPolicyTag(ip, st)
}

func explicitArchiveTag(ip *IndexedPolicy, st objectstore.RetentionStamp) *directory.RetentionTag {
	isExplicit := st.RetentionFlags&mapi.RetentionFlagExplicitArchiveTag != 0 ||
		(st.HasArchiveTag && st.RetentionFlags&mapi.RetentionFlagAutoTag == 0)
	if !isExplicit || !st.HasArchiveTag {
		return nil
	}
	if t, ok := ip.ByGUID[strings.ToUpper(st.ArchiveTag)]; ok && t.Action == directory.RetentionActionMoveToArchive {
		return &t
	}
	return &directory.RetentionTag{
		GUID: st.ArchiveTag, RetentionDays: int(st.ArchivePeriod), Action: directory.RetentionActionMoveToArchive,
	}
}

func explicitPolicyTag(ip *IndexedPolicy, st objectstore.RetentionStamp) *directory.RetentionTag {
	isExplicit := st.RetentionFlags&mapi.RetentionFlagExplicitTag != 0 ||
		(st.HasPolicyTag && st.RetentionFlags&mapi.RetentionFlagAutoTag == 0)
	if !isExplicit || !st.HasPolicyTag {
		return nil
	}
	if t, ok := ip.ByGUID[strings.ToUpper(st.PolicyTag)]; ok && t.Action != directory.RetentionActionMoveToArchive {
		return &t
	}
	act := directory.RetentionActionDeleteAndAllowRecovery
	if st.RetentionPeriod == 0 {
		act = directory.RetentionActionNone
	}
	return &directory.RetentionTag{GUID: st.PolicyTag, RetentionDays: int(st.RetentionPeriod), Action: act}
}

func bestCategoryTag(ip *IndexedPolicy, cats []string, archive bool) *directory.RetentionTag {
	var best *directory.RetentionTag
	for _, c := range cats {
		for _, tag := range ip.CategoryTags {
			if (tag.Action == directory.RetentionActionMoveToArchive) != archive {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(c), tag.CategoryName) {
				continue
			}
			best = pickBetterCategoryTag(best, tag, archive)
		}
	}
	return best
}

func pickBetterCategoryTag(best *directory.RetentionTag, cand directory.RetentionTag, archive bool) *directory.RetentionTag {
	cp := cand
	if best == nil {
		return &cp
	}
	if archive {
		if cand.RetentionDays > 0 && (best.RetentionDays <= 0 || cand.RetentionDays < best.RetentionDays) {
			return &cp
		}
		return best
	}
	if cand.RetentionDays == 0 || (best.RetentionDays != 0 && cand.RetentionDays > best.RetentionDays) {
		return &cp
	}
	return best
}

func folderTag(ip *IndexedPolicy, fid int64, fs objectstore.RetentionStamp, archive bool) *directory.RetentionTag {
	if t := explicitFolderStampTag(ip, fs, archive); t != nil {
		return t
	}
	ftype := FolderTagType(fid)
	if ftype == "" {
		return nil
	}
	if t, ok := ip.RPTByType[ftype]; ok && (t.Action == directory.RetentionActionMoveToArchive) == archive {
		return &t
	}
	return nil
}

func explicitFolderStampTag(ip *IndexedPolicy, fs objectstore.RetentionStamp, archive bool) *directory.RetentionTag {
	if archive && fs.HasArchiveTag {
		if t, ok := ip.ByGUID[strings.ToUpper(fs.ArchiveTag)]; ok && t.Action == directory.RetentionActionMoveToArchive {
			return &t
		}
	}
	if !archive && fs.HasPolicyTag {
		if t, ok := ip.ByGUID[strings.ToUpper(fs.PolicyTag)]; ok && t.Action != directory.RetentionActionMoveToArchive {
			return &t
		}
	}
	return nil
}

func stampDiffers(cur objectstore.RetentionStamp, d Decision) bool {
	if tagGUID(d.PolicyTag) != strings.ToUpper(cur.PolicyTag) {
		return true
	}
	if tagGUID(d.ArchiveTag) != strings.ToUpper(cur.ArchiveTag) {
		return true
	}
	if !sameTimestamp(cur.RetentionDate, d.RetentionDate) {
		return true
	}
	return !sameTimestamp(cur.ArchiveDate, d.ArchiveDate)
}

func tagGUID(t *directory.RetentionTag) string {
	if t == nil {
		return ""
	}
	return strings.ToUpper(t.GUID)
}

func sameTimestamp(a, b time.Time) bool {
	if a.IsZero() && b.IsZero() {
		return true
	}
	if a.IsZero() != b.IsZero() {
		return false
	}
	return a.Unix() == b.Unix()
}
