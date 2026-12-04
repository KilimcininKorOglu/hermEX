package pst

import (
	"io"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

// ImportOptions controls PST import behavior.
type ImportOptions struct {
	DryRun    bool
	SkipDedup bool
}

// ImportStats summarizes messages processed during ImportMailbox.
type ImportStats struct {
	Copied    int    `json:"copied"`
	Skipped   int    `json:"skipped"`
	Failed    int    `json:"failed"`
	LastError string `json:"last_error,omitempty"`
}

// ImportMailbox reads an ANSI or Unicode MS-PST archive from r and imports
// folders, messages, attachments, recipients, and PIM items into st.
func ImportMailbox(st *objectstore.Store, r io.ReaderAt, size int64, opt ImportOptions) (ImportStats, error) {
	ndb, err := openNDB(r, size)
	if err != nil {
		return ImportStats{}, err
	}
	arch, err := readArchive(ndb)
	if err != nil {
		return ImportStats{}, err
	}
	return importArchive(st, arch, opt)
}

func importArchive(st *objectstore.Store, arch *pstArchive, opt ImportOptions) (ImportStats, error) {
	var stats ImportStats
	folderIDs := map[uint32]int64{}
	dedupCache := map[int64]map[string]bool{}
	for _, pm := range arch.messages {
		ok, err := importSinglePSTMessage(st, arch, pm, opt, folderIDs, dedupCache)
		if err != nil {
			stats.Failed++
			stats.LastError = err.Error()
			continue
		}
		if ok {
			stats.Copied++
		} else {
			stats.Skipped++
		}
	}
	return stats, nil
}

func importSinglePSTMessage(st *objectstore.Store, arch *pstArchive, pm parsedMessage, opt ImportOptions, folderIDs map[uint32]int64, dedupCache map[int64]map[string]bool) (bool, error) {
	dstFID, err := resolvePSTDestFolder(st, arch, pm, opt.DryRun, folderIDs)
	if err != nil {
		return false, err
	}
	msg, err := remapIncomingMessage(st, arch.nameIDs, pm.msg)
	if err != nil {
		return false, err
	}
	if !opt.SkipDedup && dstFID > 0 && isDuplicatePSTItem(st, dstFID, msg, dedupCache) {
		return false, nil
	}
	if opt.DryRun {
		return true, nil
	}
	internalDate := extractMessageDate(msg.Props)
	ensureImportMailDefaults(msg, internalDate)
	var flags int64
	if pm.seen {
		flags = objectstore.FlagSeen
	}
	if _, err := st.ImportMAPIMessage(dstFID, msg, internalDate, flags); err != nil {
		return false, err
	}
	recordDedupKey(dstFID, msg, dedupCache)
	return true, nil
}

func resolvePSTDestFolder(st *objectstore.Store, arch *pstArchive, pm parsedMessage, dryRun bool, cache map[uint32]int64) (int64, error) {
	if fid, ok := cache[pm.folderNID]; ok {
		return fid, nil
	}
	segs, cls, ok := arch.folderPathSegments(pm.folderNID)
	if !ok {
		return int64(mapi.PrivateFIDInbox), nil
	}
	if dryRun {
		if fid, found, err := st.ResolveFolderPath(strings.Join(segs, "/")); err == nil && found {
			cache[pm.folderNID] = fid
			return fid, nil
		}
		return 0, nil
	}
	fid, err := st.EnsureMigrationFolder(segs, "", cls)
	if err != nil {
		return 0, err
	}
	cache[pm.folderNID] = fid
	return fid, nil
}

func remapIncomingMessage(st *objectstore.Store, nidMap *nameIDMap, src *oxcmail.Message) (*oxcmail.Message, error) {
	props, err := remapPropsToStore(st, nidMap, src.Props)
	if err != nil {
		return nil, err
	}
	recips := make([]mapi.PropertyValues, len(src.Recipients))
	for i, r := range src.Recipients {
		rp, rErr := remapPropsToStore(st, nidMap, r)
		if rErr != nil {
			return nil, rErr
		}
		recips[i] = rp
	}
	atts := make([]oxcmail.Attachment, len(src.Attachments))
	for i, a := range src.Attachments {
		ap, aErr := remapPropsToStore(st, nidMap, a.Props)
		if aErr != nil {
			return nil, aErr
		}
		atts[i] = oxcmail.Attachment{Props: ap}
	}
	return &oxcmail.Message{Props: props, Recipients: recips, Attachments: atts}, nil
}

func remapPropsToStore(st *objectstore.Store, nidMap *nameIDMap, in mapi.PropertyValues) (mapi.PropertyValues, error) {
	var names []mapi.PropertyName
	var needIdx []int
	for i, pv := range in {
		if pv.Tag.ID() < 0x8000 || nidMap == nil {
			continue
		}
		if pn, ok := nidMap.propIDToName[pv.Tag.ID()]; ok {
			names = append(names, pn)
			needIdx = append(needIdx, i)
		}
	}
	var resolved []uint16
	if len(names) > 0 {
		ids, err := st.GetNamedPropIDs(true, names)
		if err != nil {
			return nil, err
		}
		resolved = ids
	}
	return assembleRemappedProps(in, needIdx, resolved), nil
}

func assembleRemappedProps(in mapi.PropertyValues, needIdx []int, resolved []uint16) mapi.PropertyValues {
	mapIdx := map[int]uint16{}
	for k, orig := range needIdx {
		if k < len(resolved) {
			mapIdx[orig] = resolved[k]
		}
	}
	out := make(mapi.PropertyValues, 0, len(in))
	for i, pv := range in {
		if pv.Tag.ID() >= 0x8000 {
			newID, ok := mapIdx[i]
			if !ok {
				continue
			}
			pv.Tag = mapi.MakeTag(newID, pv.Tag.Type())
		}
		out = append(out, pv)
	}
	return out
}

func isDuplicatePSTItem(st *objectstore.Store, folderID int64, msg *oxcmail.Message, cache map[int64]map[string]bool) bool {
	keys, ok := cache[folderID]
	if !ok {
		loaded, err := st.FolderDedupKeys(folderID)
		if err != nil {
			return false
		}
		keys = loaded
		cache[folderID] = keys
	}
	k := messageDedupKey(msg)
	return k != "" && keys[k]
}

func recordDedupKey(folderID int64, msg *oxcmail.Message, cache map[int64]map[string]bool) {
	if folderID <= 0 {
		return
	}
	keys, ok := cache[folderID]
	if !ok {
		keys = map[string]bool{}
		cache[folderID] = keys
	}
	if k := messageDedupKey(msg); k != "" {
		keys[k] = true
	}
}

func messageDedupKey(msg *oxcmail.Message) string {
	if mid := readStringPropAny(msg.Props, mapi.PrInternetMessageID); mid != "" {
		if norm := objectstore.NormalizeDedupMessageID(mid); norm != "" {
			return norm
		}
	}
	cls := readStringPropAny(msg.Props, mapi.PrMessageClass)
	subj := readStringPropAny(msg.Props, mapi.PrSubject)
	disp := readStringPropAny(msg.Props, mapi.PrDisplayName)
	if cls != "" && cls != "IPM.Note" && (subj != "" || disp != "") {
		return "pim:" + strings.ToLower(cls) + "|" + subj + "|" + disp
	}
	return ""
}

func extractMessageDate(props mapi.PropertyValues) time.Time {
	for _, tag := range []mapi.PropTag{mapi.PrMessageDeliveryTime, mapi.PrClientSubmitTime, mapi.PrCreationTime} {
		if v, ok := props.Get(tag); ok {
			if nt, okT := v.(uint64); okT && nt > 0 {
				return mapi.NTTimeToUnix(nt).UTC()
			}
		}
	}
	return time.Now().UTC()
}

func ensureImportMailDefaults(msg *oxcmail.Message, internalDate time.Time) {
	cls := readStringPropAny(msg.Props, mapi.PrMessageClass)
	if cls != "" && cls != "IPM.Note" && !strings.HasPrefix(cls, "IPM.Note.") {
		return
	}
	if !msg.Props.Has(mapi.PrClientSubmitTime) {
		msg.Props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(internalDate))
	}
}
