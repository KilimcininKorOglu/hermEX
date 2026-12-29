package pst

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"

	"hermex/internal/mapi"
)

const (
	nidMessageStore   uint32 = 0x0021
	nidNameToIDMap    uint32 = 0x0061
	nidRecipientTable uint32 = 0x0692
	nidAttachTable    uint32 = 0x0671

	nidTypeNormalFolder  uint32 = 0x02
	nidTypeSearchFolder  uint32 = 0x03
	nidTypeNormalMessage uint32 = 0x04
	nidTypeAttachment    uint32 = 0x05

	pidTagNameidBucketCount  mapi.PropTag = 0x00010003
	pidTagNameidStreamGuid   mapi.PropTag = 0x00020102
	pidTagNameidStreamEntry  mapi.PropTag = 0x00030102
	pidTagNameidStreamString mapi.PropTag = 0x00040102
	pidTagIpmSubTreeEntryID  mapi.PropTag = 0x35E00102
	pidTagIpmWastebasketEID  mapi.PropTag = 0x35E30102
	pidTagFinderEntryID      mapi.PropTag = 0x35E70102
	pidTagLtpRowID           mapi.PropTag = 0x67F20003
	pidTagLtpRowVer          mapi.PropTag = 0x67F30003
	pidTagAttachSize         mapi.PropTag = 0x0E200003
)

var (
	psMAPI = mapi.GUID{Data1: 0x00020328, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
)

type nameIDMap struct {
	propIDToName map[uint16]mapi.PropertyName
}

func (n *ndbReader) loadNameIDMap() (*nameIDMap, error) {
	m := &nameIDMap{propIDToName: map[uint16]mapi.PropertyName{}}
	ent, ok := n.nbt[nidNameToIDMap]
	if !ok {
		return m, nil
	}
	props, err := n.readPC(ent.bidData, ent.bidSub)
	if err != nil {
		return nil, err
	}
	guidRaw, hasG := props.Get(pidTagNameidStreamGuid)
	entryRaw, hasE := props.Get(pidTagNameidStreamEntry)
	strRaw, hasS := props.Get(pidTagNameidStreamString)
	if !hasE {
		return m, nil
	}
	entries, okE := entryRaw.([]byte)
	var guids, strs []byte
	if hasG {
		if b, ok := guidRaw.([]byte); ok {
			guids = b
		}
	}
	if hasS {
		if b, ok := strRaw.([]byte); ok {
			strs = b
		}
	}
	if !okE {
		return m, nil
	}
	for off := 0; off+8 <= len(entries); off += 8 {
		m.addEntry(entries[off:off+8], guids, strs)
	}
	return m, nil
}

func (m *nameIDMap) addEntry(rec, guids, strs []byte) {
	dwPropID := binary.LittleEndian.Uint32(rec[0:4])
	flags := binary.LittleEndian.Uint16(rec[4:6])
	wPropIdx := binary.LittleEndian.Uint16(rec[6:8])
	isStr := (flags & 1) != 0
	wGuid := flags >> 1
	guid, ok := resolveNameIDGuid(wGuid, guids)
	if !ok && isStr {
		guid = mapi.PsPublicStrings
	}
	npid := uint16(0x8000) + wPropIdx
	if isStr {
		if name, okS := readNameIDString(strs, dwPropID); okS {
			m.propIDToName[npid] = mapi.PropertyName{Kind: mapi.MnidString, GUID: guid, Name: name}
		}
		return
	}
	m.propIDToName[npid] = mapi.PropertyName{Kind: mapi.MnidID, GUID: guid, LID: dwPropID}
}

func resolveNameIDGuid(wGuid uint16, guids []byte) (mapi.GUID, bool) {
	switch wGuid {
	case 0:
		return mapi.GUID{}, false
	case 1:
		return psMAPI, true
	case 2:
		return mapi.PsPublicStrings, true
	}
	off := int(wGuid-3) * 16
	if off < 0 || off+16 > len(guids) {
		return mapi.GUID{}, false
	}
	if g, ok, gErr := decodeGUIDBytes(guids[off : off+16]); gErr == nil && ok {
		return g, true
	}
	return mapi.GUID{}, false
}

func readNameIDString(strs []byte, off uint32) (string, bool) {
	if int(off)+4 > len(strs) {
		return "", false
	}
	nBytes := int(binary.LittleEndian.Uint32(strs[off : off+4]))
	start := int(off) + 4
	end := start + nBytes
	if end > len(strs) {
		return "", false
	}
	return decodeUTF16String(strs[start:end]), true
}

type nameIDBuilder struct {
	entries []byte
	guids   []byte
	strs    []byte
	guidIdx map[mapi.GUID]uint16
	nameIdx map[string]uint16
	nextIdx uint16
}

func newNameIDBuilder() *nameIDBuilder {
	return &nameIDBuilder{
		guidIdx: map[mapi.GUID]uint16{},
		nameIdx: map[string]uint16{},
	}
}

func (b *nameIDBuilder) ensure(pn mapi.PropertyName) uint16 {
	key := fmt.Sprintf("%s:%d:%s:%d", pn.GUID.String(), pn.Kind, pn.Name, pn.LID)
	if id, ok := b.nameIdx[key]; ok {
		return id
	}
	wPropIdx := b.nextIdx
	b.nextIdx++
	id := 0x8000 + wPropIdx
	b.nameIdx[key] = id
	wGuid := b.internGUID(pn.GUID)
	var dwPropID uint32
	var nBit uint16
	if pn.Kind == mapi.MnidString {
		nBit = 1
		dwPropID = b.appendString(pn.Name)
	} else {
		dwPropID = pn.LID
	}
	b.entries = binary.LittleEndian.AppendUint32(b.entries, dwPropID)
	b.entries = binary.LittleEndian.AppendUint16(b.entries, (wGuid<<1)|nBit)
	b.entries = binary.LittleEndian.AppendUint16(b.entries, wPropIdx)
	return id
}

func (b *nameIDBuilder) internGUID(g mapi.GUID) uint16 {
	if g == psMAPI {
		return 1
	}
	if g == mapi.PsPublicStrings {
		return 2
	}
	if idx, ok := b.guidIdx[g]; ok {
		return idx
	}
	// #nosec G115 -- [MS-PST] GUID table entry index fits in uint16
	idx := uint16(3 + len(b.guids)/16)
	b.guidIdx[g] = idx
	b.guids = append(b.guids, encodeGUIDBytes(g)...)
	return idx
}

func (b *nameIDBuilder) appendString(name string) uint32 {
	// #nosec G115 -- [MS-PST] string stream offset fits in uint32
	off := uint32(len(b.strs))
	u := utf16.Encode([]rune(name))
	// #nosec G115 -- [MS-PST] UTF-16LE name byte length fits in uint32
	b.strs = binary.LittleEndian.AppendUint32(b.strs, uint32(len(u)*2))
	for _, w := range u {
		b.strs = binary.LittleEndian.AppendUint16(b.strs, w)
	}
	for len(b.strs)%4 != 0 {
		b.strs = append(b.strs, 0)
	}
	return off
}

func (b *nameIDBuilder) pcProps() mapi.PropertyValues {
	return mapi.PropertyValues{
		{Tag: pidTagNameidBucketCount, Value: int32(251)},
		{Tag: pidTagNameidStreamGuid, Value: b.guids},
		{Tag: pidTagNameidStreamEntry, Value: b.entries},
		{Tag: pidTagNameidStreamString, Value: b.strs},
	}
}
