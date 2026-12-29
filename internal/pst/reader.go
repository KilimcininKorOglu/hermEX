package pst

import (
	"encoding/binary"
	"fmt"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

type parsedFolder struct {
	nid            uint32
	parentNID      uint32
	name           string
	containerClass string
}

type parsedMessage struct {
	folderNID uint32
	msg       *oxcmail.Message
	seen      bool
}

type pstArchive struct {
	folders  map[uint32]*parsedFolder
	subtree  uint32
	rootNID  uint32
	messages []parsedMessage
	nameIDs  *nameIDMap
}

func readArchive(r *ndbReader) (*pstArchive, error) {
	nidMap, err := r.loadNameIDMap()
	if err != nil {
		return nil, err
	}
	arch := &pstArchive{
		folders: map[uint32]*parsedFolder{},
		nameIDs: nidMap,
	}
	if err := arch.detectSubtree(r); err != nil {
		return nil, err
	}
	arch.collectFolders(r)
	if err := arch.collectMessages(r); err != nil {
		return nil, err
	}
	return arch, nil
}

func (a *pstArchive) detectSubtree(r *ndbReader) error {
	storeEnt, ok := r.nbt[nidMessageStore]
	if !ok {
		return fmt.Errorf("pst: missing NID_MESSAGE_STORE")
	}
	props, err := r.readPC(storeEnt.bidData, storeEnt.bidSub)
	if err != nil {
		return fmt.Errorf("pst: read message store: %w", err)
	}
	if v, has := props.Get(pidTagIpmSubTreeEntryID); has {
		if eid, okB := v.([]byte); okB && len(eid) >= 24 {
			a.subtree = binary.LittleEndian.Uint32(eid[20:24])
		}
	}
	return nil
}

func (a *pstArchive) collectFolders(r *ndbReader) {
	for _, ent := range r.nbtOrder {
		if (ent.nid & 0x1F) != nidTypeNormalFolder {
			continue
		}
		props, err := r.readPC(ent.bidData, ent.bidSub)
		if err != nil {
			continue
		}
		name := readStringPropAny(props, mapi.PrDisplayName)
		cls := readStringPropAny(props, mapi.PrContainerClass)
		if isSystemWrapperFolder(ent.nid, a.subtree, name) {
			if a.rootNID == 0 {
				a.rootNID = ent.nid
			}
		}
		a.folders[ent.nid] = &parsedFolder{
			nid:            ent.nid,
			parentNID:      ent.nidParent,
			name:           name,
			containerClass: cls,
		}
	}
}

func isSystemWrapperFolder(nid, subtree uint32, name string) bool {
	if nid == 0x122 || nid == subtree {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "top of personal folders" || low == "top of outlook data file" || low == "root mailbox"
}

func (a *pstArchive) folderPathSegments(folderNID uint32) ([]string, string, bool) {
	var segs []string
	var cls string
	cur := folderNID
	visited := map[uint32]bool{}
	for cur != 0 && !visited[cur] {
		visited[cur] = true
		f, ok := a.folders[cur]
		if !ok || a.isFolderBoundary(f) {
			break
		}
		if cls == "" {
			cls = f.containerClass
		}
		if name := strings.TrimSpace(f.name); name != "" {
			segs = append(segs, name)
		}
		if f.parentNID == nidMessageStore || f.parentNID == f.nid {
			break
		}
		cur = f.parentNID
	}
	if len(segs) == 0 {
		return nil, "", false
	}
	reverseStrings(segs)
	return segs, cls, true
}

func (a *pstArchive) isFolderBoundary(f *parsedFolder) bool {
	return isSystemWrapperFolder(f.nid, a.subtree, f.name) || strings.HasPrefix(strings.ToLower(f.name), "finder")
}

func reverseStrings(s []string) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

func (a *pstArchive) collectMessages(r *ndbReader) error {
	for _, ent := range r.nbtOrder {
		if (ent.nid & 0x1F) != nidTypeNormalMessage {
			continue
		}
		msg, seen, err := readMessageNode(r, ent)
		if err != nil {
			return err
		}
		a.messages = append(a.messages, parsedMessage{
			folderNID: ent.nidParent,
			msg:       msg,
			seen:      seen,
		})
	}
	return nil
}

func readMessageNode(r *ndbReader, ent nbtEntry) (*oxcmail.Message, bool, error) {
	props, err := r.readPC(ent.bidData, ent.bidSub)
	if err != nil {
		return nil, false, fmt.Errorf("pst: read message %#x: %w", ent.nid, err)
	}
	subs, err := r.readSubnodes(ent.bidSub, 0)
	if err != nil {
		return nil, false, err
	}
	recips, err := readRecipientsSubnode(r, subs)
	if err != nil {
		return nil, false, err
	}
	atts, err := readAttachmentsSubnode(r, subs)
	if err != nil {
		return nil, false, err
	}
	var seen bool
	if mf, ok := int32Prop(props, mapi.PrMessageFlags); ok && (mf&1) != 0 {
		seen = true
	}
	return &oxcmail.Message{
		Props:       normalizePropStrings(props),
		Recipients:  recips,
		Attachments: atts,
	}, seen, nil
}

func readRecipientsSubnode(r *ndbReader, subs map[uint32]slEntry) ([]mapi.PropertyValues, error) {
	se, ok := subs[nidRecipientTable]
	if !ok {
		return nil, nil
	}
	rows, err := r.readTC(se.bidData, se.bidSub)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i] = normalizePropStrings(rows[i])
	}
	return rows, nil
}

func readAttachmentsSubnode(r *ndbReader, subs map[uint32]slEntry) ([]oxcmail.Attachment, error) {
	se, ok := subs[nidAttachTable]
	if !ok {
		return nil, nil
	}
	rows, err := r.readTC(se.bidData, se.bidSub)
	if err != nil {
		return nil, err
	}
	var out []oxcmail.Attachment
	for _, row := range rows {
		attProps, lErr := loadAttachmentPC(r, subs, row)
		if lErr != nil {
			return nil, lErr
		}
		out = append(out, oxcmail.Attachment{Props: normalizePropStrings(attProps)})
	}
	return out, nil
}

func loadAttachmentPC(r *ndbReader, subs map[uint32]slEntry, row mapi.PropertyValues) (mapi.PropertyValues, error) {
	rowID, ok := int32Prop(row, pidTagLtpRowID)
	if !ok {
		return nil, fmt.Errorf("pst: attachment row missing PrLtpRowID")
	}
	// #nosec G115 -- [MS-PST] rowID encodes 32-bit subnode NID
	attSub, has := subs[uint32(rowID)]
	if !has {
		// #nosec G115 -- [MS-PST] rowID encodes 32-bit subnode NID
		return nil, fmt.Errorf("pst: missing attachment subnode %#x", uint32(rowID))
	}
	return r.readPC(attSub.bidData, attSub.bidSub)
}

func normalizePropStrings(props mapi.PropertyValues) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(props))
	for _, p := range props {
		if p.Tag.Type() == mapi.PtString8 {
			p.Tag = p.Tag.WithType(mapi.PtUnicode)
		}
		out = append(out, p)
	}
	return out
}

func readStringPropAny(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.GetAnyCharset(tag)
	if !ok {
		return ""
	}
	s, okS := v.(string)
	if !okS {
		return ""
	}
	return s
}

func int32Prop(props mapi.PropertyValues, tag mapi.PropTag) (int32, bool) {
	v, ok := props.Get(tag)
	if !ok {
		return 0, false
	}
	n, okN := v.(int32)
	return n, okN
}
