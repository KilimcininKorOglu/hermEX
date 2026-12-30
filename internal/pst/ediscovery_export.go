package pst

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"hermex/internal/atomicfile"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

// EDiscoveryPSTEntry identifies one matched item and target folder path for PST export.
type EDiscoveryPSTEntry struct {
	Mailbox      string
	StorePath    string
	StoreKind    string // "primary", "archive", "public"
	FolderPath   string
	State        int
	MessageID    int64
	SizeEstimate int64
}

// EDiscoveryLoadedItem carries an opened MAPI message plus an optional named-property resolver.
type EDiscoveryLoadedItem struct {
	Msg       *oxcmail.Message
	NamedProp func(uint16) (mapi.PropertyName, bool)
}

// EDiscoveryItemLoader loads an item and named-property metadata for PST serialization.
type EDiscoveryItemLoader func(entry EDiscoveryPSTEntry) (EDiscoveryLoadedItem, error)

// ExportedPSTFile describes one finalized [MS-PST] file produced during a split export.
type ExportedPSTFile struct {
	Filename  string `json:"filename"`
	Path      string `json:"path"`
	ItemCount int    `json:"item_count"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// ExportEDiscoveryPSTSplit exports entries across live and Recoverable Items folders
// into one or more Unicode [MS-PST] files inside outDir, automatically splitting
// when maxBytes is exceeded (0 disables splitting).
func ExportEDiscoveryPSTSplit(
	outDir string,
	baseName string,
	maxBytes int64,
	includeMailboxRoot bool,
	entries []EDiscoveryPSTEntry,
	loader EDiscoveryItemLoader,
) ([]ExportedPSTFile, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, err
	}
	batches := partitionPSTEntries(entries, maxBytes)
	out := make([]ExportedPSTFile, 0, len(batches))
	for i, batch := range batches {
		name := pstPartFilename(baseName, i+1, len(batches))
		fullPath := filepath.Join(outDir, name)
		meta, err := writeSingleEDiscoveryPST(fullPath, name, includeMailboxRoot, batch, loader)
		if err != nil {
			return nil, err
		}
		out = append(out, meta)
	}
	return out, nil
}

func partitionPSTEntries(entries []EDiscoveryPSTEntry, maxBytes int64) [][]EDiscoveryPSTEntry {
	if maxBytes <= 0 {
		return [][]EDiscoveryPSTEntry{entries}
	}
	const perItemOverhead = int64(2048)
	var parts [][]EDiscoveryPSTEntry
	var cur []EDiscoveryPSTEntry
	var estBytes int64 = 65536
	for _, ent := range entries {
		itemCost := max(ent.SizeEstimate, 512) + perItemOverhead
		if len(cur) > 0 && estBytes+itemCost > maxBytes {
			parts = append(parts, cur)
			cur = nil
			estBytes = 65536
		}
		cur = append(cur, ent)
		estBytes += itemCost
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
}

func pstPartFilename(base string, idx, total int) string {
	clean := sanitizePSTFilename(base)
	if total <= 1 {
		return clean + ".pst"
	}
	return fmt.Sprintf("%s_part%03d.pst", clean, idx)
}

func isSafeFilenameRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '@'
}

func sanitizePSTFilename(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "export"
	}
	var b []byte
	for _, r := range s {
		if isSafeFilenameRune(r) {
			b = utf8.AppendRune(b, r)
		} else {
			b = append(b, '_')
		}
	}
	return string(b)
}

type ediscPSTFolder struct {
	key          string
	name         string
	pstNID       uint32
	parentNID    uint32
	msgNIDs      []uint32
	childFolders []uint32
	msgCount     int32
	unreadCount  int32
}

type ediscPSTWriter struct {
	nw          *ndbWriter
	nib         *nameIDBuilder
	recKey      []byte
	folders     map[string]*ediscPSTFolder
	folderOrder []string
	rootNID     uint32
	subNID      uint32
	trashNID    uint32
	exported    int
}

func writeSingleEDiscoveryPST(
	fullPath string,
	filename string,
	includeMailboxRoot bool,
	entries []EDiscoveryPSTEntry,
	loader EDiscoveryItemLoader,
) (ExportedPSTFile, error) {
	hasher := sha256.New()
	var cnt int
	var bytesOut int64
	err := atomicfile.WriteFunc(fullPath, 0o640, func(w io.Writer) error {
		cw := &pstCountingWriter{w: io.MultiWriter(w, hasher)}
		n, wErr := streamEntriesToPSTWriter(cw, includeMailboxRoot, entries, loader)
		cnt = n
		bytesOut = cw.n
		return wErr
	})
	if err != nil {
		return ExportedPSTFile{}, err
	}
	return ExportedPSTFile{
		Filename:  filename,
		Path:      fullPath,
		ItemCount: cnt,
		SizeBytes: bytesOut,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

type pstCountingWriter struct {
	w io.Writer
	n int64
}

func (c *pstCountingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func streamEntriesToPSTWriter(
	w io.Writer,
	includeMailboxRoot bool,
	entries []EDiscoveryPSTEntry,
	loader EDiscoveryItemLoader,
) (int, error) {
	recKey := make([]byte, 16)
	if _, err := rand.Read(recKey); err != nil {
		return 0, err
	}
	nw := newNDBWriter(w, CryptMethodPermute)
	wctx := &ediscPSTWriter{
		nw:       nw,
		nib:      newNameIDBuilder(),
		recKey:   recKey,
		folders:  map[string]*ediscPSTFolder{},
		rootNID:  0x0122,
		subNID:   nw.allocNID(nidTypeNormalFolder),
		trashNID: nw.allocNID(nidTypeNormalFolder),
	}
	wctx.ensureDefaultTrashFolder()
	for _, ent := range entries {
		loaded, err := loader(ent)
		if err != nil {
			return 0, err
		}
		if loaded.Msg == nil {
			continue
		}
		segs := pstVirtualFolderSegments(includeMailboxRoot, ent)
		fld := wctx.ensureFolderPath(segs)
		wctx.writeEntry(fld, loaded)
	}
	wctx.writeFolderNodes()
	wctx.writeStoreNodes()
	if err := nw.finalize(); err != nil {
		return 0, err
	}
	return wctx.exported, nil
}

func pstVirtualFolderSegments(includeMailboxRoot bool, ent EDiscoveryPSTEntry) []string {
	var segs []string
	if includeMailboxRoot && strings.TrimSpace(ent.Mailbox) != "" {
		segs = append(segs, ent.Mailbox)
	}
	switch ent.StoreKind {
	case "archive":
		segs = append(segs, "Online Archive")
	case "public":
		segs = append(segs, "Public Folders")
	}
	if layer := recoverableLayerSegment(ent.State); layer != "" {
		segs = append(segs, "Recoverable Items", layer)
	}
	for part := range strings.SplitSeq(ent.FolderPath, "/") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" && trimmed != "Recoverable Items" {
			segs = append(segs, trimmed)
		}
	}
	if len(segs) == 0 {
		segs = []string{"Inbox"}
	}
	return segs
}

func recoverableLayerSegment(state int) string {
	switch state {
	case objectstore.DeletedStateRecoverable:
		return "Deletions"
	case objectstore.DeletedStatePurgedHeld:
		return "Purges"
	case objectstore.DeletedStateVersion:
		return "Versions"
	case objectstore.DeletedStateDiscoveryHold:
		return "DiscoveryHolds"
	default:
		return ""
	}
}

func (c *ediscPSTWriter) ensureDefaultTrashFolder() {
	c.folders["Deleted Items"] = &ediscPSTFolder{
		key:       "Deleted Items",
		name:      "Deleted Items",
		pstNID:    c.trashNID,
		parentNID: c.subNID,
	}
	c.folderOrder = append(c.folderOrder, "Deleted Items")
}

func (c *ediscPSTWriter) ensureFolderPath(segs []string) *ediscPSTFolder {
	parentNID := c.subNID
	var curKey string
	var curFld *ediscPSTFolder
	for _, seg := range segs {
		if curKey == "" {
			curKey = seg
		} else {
			curKey = curKey + "/" + seg
		}
		if existing, ok := c.folders[curKey]; ok {
			parentNID = existing.pstNID
			curFld = existing
			continue
		}
		nid := c.nw.allocNID(nidTypeNormalFolder)
		fld := &ediscPSTFolder{
			key:       curKey,
			name:      seg,
			pstNID:    nid,
			parentNID: parentNID,
		}
		if curFld != nil && !slices.Contains(curFld.childFolders, nid) {
			curFld.childFolders = append(curFld.childFolders, nid)
		}
		c.folders[curKey] = fld
		c.folderOrder = append(c.folderOrder, curKey)
		parentNID = nid
		curFld = fld
	}
	return curFld
}

func (c *ediscPSTWriter) writeEntry(fld *ediscPSTFolder, loaded EDiscoveryLoadedItem) {
	helper := &exportContext{
		nw:  c.nw,
		nib: c.nib,
	}
	props := c.remapWithLookup(loaded.Msg.Props, loaded.NamedProp)
	ensureRequiredMsgProps(&props, loaded.Msg)
	var subs []slEntry
	if len(loaded.Msg.Recipients) > 0 {
		subs = append(subs, buildRecipSubnodeWith(helper, loaded.Msg.Recipients, loaded.NamedProp))
	}
	if len(loaded.Msg.Attachments) > 0 {
		subs = append(subs, buildAttachSubnodesWith(helper, loaded.Msg.Attachments, loaded.NamedProp)...)
	}
	msgNID := c.nw.allocNID(nidTypeNormalMessage)
	bidData, bidSub := c.nw.writePC(props, subs)
	c.nw.addNode(nbtEntry{nid: msgNID, bidData: bidData, bidSub: bidSub, nidParent: fld.pstNID})
	fld.msgNIDs = append(fld.msgNIDs, msgNID)
	fld.msgCount++
	if !hasReadFlag(props) {
		fld.unreadCount++
	}
	c.exported++
}

func (c *ediscPSTWriter) remapWithLookup(in mapi.PropertyValues, lookup func(uint16) (mapi.PropertyName, bool)) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(in))
	for _, pv := range in {
		if pv.Tag.ID() < 0x8000 {
			out = append(out, pv)
			continue
		}
		if lookup == nil {
			continue
		}
		pn, ok := lookup(pv.Tag.ID())
		if !ok {
			continue
		}
		pstID := c.nib.ensure(pn)
		out = append(out, mapi.TaggedPropVal{Tag: mapi.MakeTag(pstID, pv.Tag.Type()), Value: pv.Value})
	}
	return out
}

func buildRecipSubnodeWith(c *exportContext, recips []mapi.PropertyValues, lookup func(uint16) (mapi.PropertyName, bool)) slEntry {
	rows := make([]mapi.PropertyValues, len(recips))
	for i, r := range recips {
		rows[i] = remapGenericProps(c.nib, r, lookup)
	}
	cols := []mapi.PropTag{mapi.PrRecipientType, mapi.PrDisplayName, mapi.PrEmailAddress, mapi.PrAddrType}
	bidD, bidS := c.nw.writeTC(cols, rows)
	return slEntry{nid: nidRecipientTable, bidData: bidD, bidSub: bidS}
}

func buildAttachSubnodesWith(c *exportContext, atts []oxcmail.Attachment, lookup func(uint16) (mapi.PropertyName, bool)) []slEntry {
	var subs []slEntry
	rows := make([]mapi.PropertyValues, len(atts))
	for i, a := range atts {
		attNID := c.nw.allocNID(nidTypeAttachment)
		aProps := remapGenericProps(c.nib, a.Props, lookup)
		bidD, bidS := c.nw.writePC(aProps, nil)
		subs = append(subs, slEntry{nid: attNID, bidData: bidD, bidSub: bidS})
		// #nosec G115 -- [MS-PST] PidTagLtpRowId stores 32-bit attachment NID
		row := mapi.PropertyValues{{Tag: pidTagLtpRowID, Value: int32(attNID)}}
		for _, tag := range []mapi.PropTag{mapi.PrAttachLongFilename, mapi.PrAttachMethod, pidTagAttachSize} {
			if v, ok := aProps.Get(tag); ok {
				row = append(row, mapi.TaggedPropVal{Tag: tag, Value: v})
			}
		}
		rows[i] = row
	}
	cols := []mapi.PropTag{mapi.PrAttachLongFilename, mapi.PrAttachMethod, pidTagAttachSize}
	tcD, tcS := c.nw.writeTC(cols, rows)
	subs = append(subs, slEntry{nid: nidAttachTable, bidData: tcD, bidSub: tcS})
	return subs
}

func remapGenericProps(nib *nameIDBuilder, in mapi.PropertyValues, lookup func(uint16) (mapi.PropertyName, bool)) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(in))
	for _, pv := range in {
		if pv.Tag.ID() < 0x8000 {
			out = append(out, pv)
			continue
		}
		if lookup == nil {
			continue
		}
		if pn, ok := lookup(pv.Tag.ID()); ok {
			pstID := nib.ensure(pn)
			out = append(out, mapi.TaggedPropVal{Tag: mapi.MakeTag(pstID, pv.Tag.Type()), Value: pv.Value})
		}
	}
	return out
}

func (c *ediscPSTWriter) writeFolderNodes() {
	helper := &exportContext{nw: c.nw, recKey: c.recKey, rootNID: c.rootNID, subNID: c.subNID, trashNID: c.trashNID}
	helper.writeFolderNode(c.rootNID, nidMessageStore, "Root Mailbox", "", 0, 0, true)
	helper.writeFolderNode(c.subNID, c.rootNID, "Top of Personal Folders", "", 0, 0, len(c.folderOrder) > 0)
	for _, key := range c.folderOrder {
		fld := c.folders[key]
		helper.writeFolderNode(fld.pstNID, fld.parentNID, fld.name, "", fld.msgCount, fld.unreadCount, len(fld.childFolders) > 0)
	}
}

func (c *ediscPSTWriter) writeStoreNodes() {
	helper := &exportContext{nw: c.nw, nib: c.nib, recKey: c.recKey, rootNID: c.rootNID, subNID: c.subNID, trashNID: c.trashNID}
	helper.writeMessageStoreAndNameID()
}
