package pst

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type folderExportItem struct {
	info         objectstore.FolderPathInfo
	pstNID       uint32
	parentNID    uint32
	msgNIDs      []uint32
	childFolders []uint32
	msgCount     int32
	unreadCount  int32
}

type exportContext struct {
	st       *objectstore.Store
	nw       *ndbWriter
	nib      *nameIDBuilder
	recKey   []byte
	folders  map[int64]*folderExportItem
	rootNID  uint32
	subNID   uint32
	trashNID uint32
	exported int
}

// ExportMailbox writes all accessible folders and items in st to w as a Unicode
// MS-PST archive using NDB_CRYPT_PERMUTE obfuscation.
func ExportMailbox(st *objectstore.Store, w io.Writer) (int, error) {
	return ExportMailboxWithCrypt(st, w, CryptMethodPermute)
}

// ExportMailboxWithCrypt writes all folders and items in st to w as a Unicode
// MS-PST archive using the specified NDB crypt method.
func ExportMailboxWithCrypt(st *objectstore.Store, w io.Writer, crypt byte) (int, error) {
	recKey := make([]byte, 16)
	if _, err := rand.Read(recKey); err != nil {
		return 0, err
	}
	nw := newNDBWriter(w, crypt)
	ctx := &exportContext{
		st:       st,
		nw:       nw,
		nib:      newNameIDBuilder(),
		recKey:   recKey,
		folders:  map[int64]*folderExportItem{},
		rootNID:  0x0122,
		subNID:   nw.allocNID(nidTypeNormalFolder),
		trashNID: nw.allocNID(nidTypeNormalFolder),
	}
	if err := ctx.exportAll(); err != nil {
		return 0, err
	}
	if err := nw.finalize(); err != nil {
		return 0, err
	}
	return ctx.exported, nil
}

func (c *exportContext) exportAll() error {
	paths, err := c.st.FolderPaths()
	if err != nil {
		return err
	}
	for _, fp := range paths {
		nid := c.nw.allocNID(nidTypeNormalFolder)
		if fp.ID == int64(mapi.PrivateFIDDeletedItems) {
			nid = c.trashNID
		}
		c.folders[fp.ID] = &folderExportItem{info: fp, pstNID: nid, parentNID: c.subNID}
	}
	for _, fp := range paths {
		if fp.ParentID != nil && *fp.ParentID > 0 {
			if par, ok := c.folders[*fp.ParentID]; ok {
				c.folders[fp.ID].parentNID = par.pstNID
				par.childFolders = append(par.childFolders, c.folders[fp.ID].pstNID)
			}
		}
	}
	for _, fp := range paths {
		if err := c.exportFolderMessages(fp); err != nil {
			return err
		}
	}
	c.writeFolderTreeNodes(paths)
	c.writeMessageStoreAndNameID()
	return nil
}

func (c *exportContext) exportFolderMessages(fp objectstore.FolderPathInfo) error {
	fItem := c.folders[fp.ID]
	objs, err := c.st.ListFolderObjects(fp.ID)
	if err != nil {
		return err
	}
	for _, obj := range objs {
		msg, err := c.st.OpenMessage(obj.ID)
		if err != nil {
			return err
		}
		msgNID := c.nw.allocNID(nidTypeNormalMessage)
		c.writeMessageNode(msgNID, fItem.pstNID, msg)
		fItem.msgNIDs = append(fItem.msgNIDs, msgNID)
		fItem.msgCount++
		if !hasReadFlag(msg.Props) {
			fItem.unreadCount++
		}
		c.exported++
	}
	return nil
}

func hasReadFlag(props mapi.PropertyValues) bool {
	mf, ok := int32Prop(props, mapi.PrMessageFlags)
	return ok && (mf&1) != 0
}

func (c *exportContext) writeMessageNode(msgNID, folderNID uint32, msg *oxcmail.Message) {
	props := c.remapPropsToPST(msg.Props)
	ensureRequiredMsgProps(&props, msg)
	var subs []slEntry
	if len(msg.Recipients) > 0 {
		subs = append(subs, c.buildRecipSubnode(msg.Recipients))
	}
	if len(msg.Attachments) > 0 {
		attSubs := c.buildAttachSubnodes(msg.Attachments)
		subs = append(subs, attSubs...)
	}
	bidData, bidSub := c.nw.writePC(props, subs)
	c.nw.addNode(nbtEntry{nid: msgNID, bidData: bidData, bidSub: bidSub, nidParent: folderNID})
}

func ensureRequiredMsgProps(props *mapi.PropertyValues, msg *oxcmail.Message) {
	if !props.Has(mapi.PrMessageClass) {
		props.Set(mapi.PrMessageClass, "IPM.Note")
	}
	if !props.Has(mapi.PrMessageFlags) {
		props.Set(mapi.PrMessageFlags, int32(1))
	}
	if !props.Has(mapi.PrMessageSize) {
		props.Set(mapi.PrMessageSize, estimatePSTMessageSize(msg))
	}
	if !props.Has(mapi.PrMsgStatus) {
		props.Set(mapi.PrMsgStatus, int32(0))
	}
	nowNT := mapi.UnixToNTTime(time.Now().UTC())
	if !props.Has(mapi.PrCreationTime) {
		props.Set(mapi.PrCreationTime, nowNT)
	}
	if !props.Has(mapi.PrLastModificationTime) {
		props.Set(mapi.PrLastModificationTime, nowNT)
	}
	if !props.Has(mapi.PrSearchKey) {
		sk := make([]byte, 16)
		if _, err := rand.Read(sk); err == nil {
			props.Set(mapi.PrSearchKey, sk)
		}
	}
}

func estimatePSTMessageSize(msg *oxcmail.Message) int32 {
	var total int64
	if msg != nil {
		total += estimatePSTHeaderBytes(msg)
		total += int64(len(readStringPropAny(msg.Props, mapi.PrBody)))
		total += binaryPropLen(msg.Props, mapi.PrHTML)
		total += binaryPropLen(msg.Props, mapi.PrRTFCompressed)
		for _, att := range msg.Attachments {
			total += binaryPropLen(att.Props, mapi.PrAttachDataBin)
		}
	}
	if total < 256 {
		return 256
	}
	if total > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(total)
}

func estimatePSTHeaderBytes(msg *oxcmail.Message) int64 {
	// Baseline RFC 5322 / MIME framing headers (MIME-Version, Date, Importance, Sensitivity, Thread-Index, Content-Type).
	total := int64(256)
	for _, tag := range []mapi.PropTag{
		mapi.PrSubject,
		mapi.PrInternetMessageID,
		mapi.PrSenderEmailAddress,
		mapi.PrSentRepresentingEmailAddress,
		mapi.PrDisplayTo,
		mapi.PrDisplayCc,
	} {
		total += int64(len(readStringPropAny(msg.Props, tag)))
	}
	for _, r := range msg.Recipients {
		total += int64(len(readStringPropAny(r, mapi.PrEmailAddress)) + len(readStringPropAny(r, mapi.PrDisplayName)))
	}
	return total
}

func binaryPropLen(props mapi.PropertyValues, tag mapi.PropTag) int64 {
	raw, ok := props.Get(tag)
	if !ok {
		return 0
	}
	if b, okB := raw.([]byte); okB {
		return int64(len(b))
	}
	return 0
}

func (c *exportContext) buildRecipSubnode(recips []mapi.PropertyValues) slEntry {
	rows := make([]mapi.PropertyValues, len(recips))
	for i, r := range recips {
		rows[i] = c.remapPropsToPST(r)
	}
	cols := []mapi.PropTag{mapi.PrRecipientType, mapi.PrDisplayName, mapi.PrEmailAddress, mapi.PrAddrType}
	bidD, bidS := c.nw.writeTC(cols, rows)
	return slEntry{nid: nidRecipientTable, bidData: bidD, bidSub: bidS}
}

func (c *exportContext) buildAttachSubnodes(atts []oxcmail.Attachment) []slEntry {
	var subs []slEntry
	rows := make([]mapi.PropertyValues, len(atts))
	for i, a := range atts {
		attNID := c.nw.allocNID(nidTypeAttachment)
		aProps := c.remapPropsToPST(a.Props)
		bidD, bidS := c.nw.writePC(aProps, nil)
		subs = append(subs, slEntry{nid: attNID, bidData: bidD, bidSub: bidS})
		// #nosec G115 -- [MS-PST] PidTagLtpRowId holds 32-bit attachment NID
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

func (c *exportContext) remapPropsToPST(in mapi.PropertyValues) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(in))
	for _, pv := range in {
		if pv.Tag.ID() < 0x8000 {
			out = append(out, pv)
			continue
		}
		pn, ok, err := c.st.NamedPropName(pv.Tag.ID())
		if err != nil || !ok {
			continue
		}
		pstID := c.nib.ensure(pn)
		out = append(out, mapi.TaggedPropVal{
			Tag:   mapi.MakeTag(pstID, pv.Tag.Type()),
			Value: pv.Value,
		})
	}
	return out
}

func (c *exportContext) writeFolderTreeNodes(paths []objectstore.FolderPathInfo) {
	c.writeFolderNode(c.rootNID, nidMessageStore, "Root Mailbox", "", 0, 0, true)
	c.writeFolderNode(c.subNID, c.rootNID, "Top of Personal Folders", "", 0, 0, len(paths) > 0)
	for _, fp := range paths {
		item := c.folders[fp.ID]
		name := fp.Name
		if idx := strings.LastIndex(fp.Path, "/"); idx >= 0 {
			name = fp.Path[idx+1:]
		}
		var cls string
		if fpProps, fErr := c.st.GetFolderProperties(fp.ID, mapi.PrContainerClass); fErr == nil {
			cls = readStringPropAny(fpProps, mapi.PrContainerClass)
		}
		c.writeFolderNode(item.pstNID, item.parentNID, name, cls, item.msgCount, item.unreadCount, len(item.childFolders) > 0)
	}
}

func (c *exportContext) writeFolderNode(nid, parent uint32, name, cls string, count, unread int32, sub bool) {
	props := mapi.PropertyValues{
		{Tag: mapi.PrDisplayName, Value: name},
		{Tag: mapi.PrContentCount, Value: count},
		{Tag: mapi.PrContentUnreadCount, Value: unread},
		{Tag: mapi.PrSubfolders, Value: sub},
	}
	if cls != "" {
		props = append(props, mapi.TaggedPropVal{Tag: mapi.PrContainerClass, Value: cls})
	}
	bidD, bidS := c.nw.writePC(props, nil)
	c.nw.addNode(nbtEntry{nid: nid, bidData: bidD, bidSub: bidS, nidParent: parent})
}

func (c *exportContext) writeMessageStoreAndNameID() {
	eid := func(nid uint32) []byte {
		b := make([]byte, 24)
		copy(b[4:20], c.recKey)
		binary.LittleEndian.PutUint32(b[20:24], nid)
		return b
	}
	storeProps := mapi.PropertyValues{
		{Tag: mapi.PrRecordKey, Value: c.recKey},
		{Tag: mapi.PrDisplayName, Value: "hermEX Export"},
		{Tag: pidTagIpmSubTreeEntryID, Value: eid(c.subNID)},
		{Tag: pidTagIpmWastebasketEID, Value: eid(c.trashNID)},
		{Tag: pidTagFinderEntryID, Value: eid(c.rootNID)},
	}
	sD, sS := c.nw.writePC(storeProps, nil)
	c.nw.addNode(nbtEntry{nid: nidMessageStore, bidData: sD, bidSub: sS})
	nD, nS := c.nw.writePC(c.nib.pcProps(), nil)
	c.nw.addNode(nbtEntry{nid: nidNameToIDMap, bidData: nD, bidSub: nS})
}
