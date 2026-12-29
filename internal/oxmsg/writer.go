package oxmsg

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"

	"hermex/internal/cfb"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// ExportMessage converts raw RFC 5322 / MIME bytes into an MS-OXMSG Unicode .msg file.
func ExportMessage(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("oxmsg: empty message")
	}
	var named []mapi.PropertyName
	opt := oxcmail.Options{
		Resolver: func(create bool, names []mapi.PropertyName) ([]uint16, error) {
			ids := make([]uint16, len(names))
			for i := range names {
				ids[i] = allocNamedID(&named, names[i], create)
			}
			return ids, nil
		},
	}
	msg, err := oxcmail.Import(raw, opt)
	if err != nil {
		return nil, err
	}
	return MarshalWithNamedProps(msg, named)
}

func allocNamedID(list *[]mapi.PropertyName, name mapi.PropertyName, create bool) uint16 {
	for i := range *list {
		if (*list)[i] == name {
			return uint16(0x8000 + i)
		}
	}
	if !create {
		return 0
	}
	*list = append(*list, name)
	// #nosec G115 -- named property index fits in uint16 per [MS-OXMSG]
	return uint16(0x8000 + len(*list) - 1)
}

// Marshal serializes msg as an MS-OXMSG Unicode v3 compound file without named property entries.
func Marshal(msg *oxcmail.Message) ([]byte, error) {
	return MarshalWithNamedProps(msg, nil)
}

// MarshalWithNamedProps serializes msg and its ordered named property table (base 0x8000) to .msg bytes.
func MarshalWithNamedProps(msg *oxcmail.Message, named []mapi.PropertyName) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("oxmsg: nil message")
	}
	if len(msg.Recipients) > maxRecipients {
		return nil, errors.New("oxmsg: recipient count exceeds limit")
	}
	if len(msg.Attachments) > maxAttachments {
		return nil, errors.New("oxmsg: attachment count exceeds limit")
	}
	root := &cfb.Entry{Name: "Root Entry", IsStorage: true}
	if err := writeMessageStorage(root, msg, true, 0); err != nil {
		return nil, err
	}
	root.AddChild(buildNameIDStorage(named))
	return cfb.Write(root)
}

func writeMessageStorage(st *cfb.Entry, msg *oxcmail.Message, topLevel bool, depth int) error {
	if depth > 8 {
		return errors.New("oxmsg: embedded message nesting exceeds limit")
	}
	props := append(mapi.PropertyValues(nil), msg.Props...)
	props.Set(prStoreSupportMask, int32(StoreUnicodeOK))
	if !props.Has(mapi.PrMessageClass) {
		props.Set(mapi.PrMessageClass, "IPM.Note")
	}
	hdr := buildMessagePropHeader(topLevel, len(msg.Recipients), len(msg.Attachments))
	propBuf := encodePropsAndStreams(st, props, hdr)
	st.AddChild(&cfb.Entry{Name: propsStreamName, Data: propBuf})
	writeRecipients(st, msg.Recipients)
	return writeAttachments(st, msg.Attachments, depth)
}

func buildMessagePropHeader(topLevel bool, recips, atts int) []byte {
	size := embeddedHeaderLen
	if topLevel {
		size = topLevelHeaderLen
	}
	hdr := make([]byte, size)
	// #nosec G115 -- counts fit in uint32 header fields per [MS-OXMSG]
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(recips))
	// #nosec G115 -- counts fit in uint32 header fields per [MS-OXMSG]
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(atts))
	// #nosec G115 -- counts fit in uint32 header fields per [MS-OXMSG]
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(recips))
	// #nosec G115 -- counts fit in uint32 header fields per [MS-OXMSG]
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(atts))
	return hdr
}

func writeRecipients(st *cfb.Entry, recips []mapi.PropertyValues) {
	for i := range recips {
		rs := st.AddChild(&cfb.Entry{Name: recipStoragePrefix + hexIdx(i), IsStorage: true})
		rp := append(mapi.PropertyValues(nil), recips[i]...)
		rp.Set(prRowID, int32(i))
		if !rp.Has(prRecipientType) {
			rp.Set(prRecipientType, int32(1))
		}
		buf := encodePropsAndStreams(rs, rp, make([]byte, subObjHeaderLen))
		rs.AddChild(&cfb.Entry{Name: propsStreamName, Data: buf})
	}
}

func writeAttachments(st *cfb.Entry, atts []oxcmail.Attachment, depth int) error {
	for i := range atts {
		as := st.AddChild(&cfb.Entry{Name: attachStoragePrefix + hexIdx(i), IsStorage: true})
		ap := append(mapi.PropertyValues(nil), atts[i].Props...)
		ap.Set(prAttachNum, int32(i))
		if err := maybeWriteEmbeddedAttachment(as, &ap, depth); err != nil {
			return err
		}
		buf := encodePropsAndStreams(as, ap, make([]byte, subObjHeaderLen))
		as.AddChild(&cfb.Entry{Name: propsStreamName, Data: buf})
	}
	return nil
}

func maybeWriteEmbeddedAttachment(as *cfb.Entry, ap *mapi.PropertyValues, depth int) error {
	mv, ok := ap.Get(prAttachMethod)
	if !ok {
		return nil
	}
	m, isInt := mv.(int32)
	if !isInt || m != attachEmbeddedMsg {
		return nil
	}
	rawVal, hasRaw := ap.Get(mapi.PrAttachDataBin)
	if !hasRaw {
		return nil
	}
	rawBytes, isBytes := rawVal.([]byte)
	if !isBytes || len(rawBytes) == 0 {
		return nil
	}
	em, err := oxcmail.Import(rawBytes, oxcmail.Options{})
	if err != nil {
		return nil
	}
	sub := as.AddChild(&cfb.Entry{Name: embedStorageName, IsStorage: true})
	if err := writeMessageStorage(sub, em, false, depth+1); err != nil {
		return err
	}
	ap.Set(mapi.PrAttachDataObj, nil)
	return nil
}

func encodePropsAndStreams(st *cfb.Entry, props mapi.PropertyValues, hdr []byte) []byte {
	buf := make([]byte, 0, len(hdr)+len(props)*propEntryLen)
	buf = append(buf, hdr...)
	for i := range props {
		pv := props[i]
		entry := encodeOneProp(st, pv)
		if entry != nil {
			buf = append(buf, entry...)
		}
	}
	return buf
}

func encodeOneProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	pt := pv.Tag.Type()
	if isFixedType(pt) {
		return encodeFixedProp(pv.Tag, pv.Value)
	}
	if pt == mapi.PtObject {
		e := make([]byte, propEntryLen)
		binary.LittleEndian.PutUint32(e[0:4], uint32(pv.Tag))
		binary.LittleEndian.PutUint32(e[4:8], defaultPropFlags)
		binary.LittleEndian.PutUint32(e[8:12], 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(e[12:16], 0x01)
		return e
	}
	if isMultiValueType(pt) {
		return encodeMultiProp(st, pv)
	}
	return encodeVariableProp(st, pv)
}

func encodeFixedProp(tag mapi.PropTag, val any) []byte {
	e := make([]byte, propEntryLen)
	binary.LittleEndian.PutUint32(e[0:4], uint32(tag))
	binary.LittleEndian.PutUint32(e[4:8], defaultPropFlags)
	if !putFixedValue(tag.Type(), val, e[8:16]) {
		return nil
	}
	return e
}

func putFixedValue(pt mapi.PropType, val any, dst []byte) bool {
	if ok := putFixedSmallValue(pt, val, dst); ok {
		return true
	}
	return putFixedWideValue(pt, val, dst)
}

func putFixedSmallValue(pt mapi.PropType, val any, dst []byte) bool {
	switch pt {
	case mapi.PtShort:
		return putShortVal(val, dst)
	case mapi.PtLong:
		return putLongVal(val, dst)
	case mapi.PtError:
		return putUint32Val(val, dst)
	case mapi.PtBoolean:
		return putBoolVal(val, dst)
	case mapi.PtFloat:
		return putFloatVal(val, dst)
	default:
		return false
	}
}

func putFixedWideValue(pt mapi.PropType, val any, dst []byte) bool {
	switch pt {
	case mapi.PtDouble, mapi.PtAppTime:
		v, ok := val.(float64)
		if ok {
			binary.LittleEndian.PutUint64(dst[0:8], math.Float64bits(v))
		}
		return ok
	case mapi.PtCurrency, mapi.PtI8:
		v, ok := val.(int64)
		if ok {
			binary.LittleEndian.PutUint64(dst[0:8], uint64(v))
		}
		return ok
	case mapi.PtSysTime:
		v, ok := val.(uint64)
		if ok {
			binary.LittleEndian.PutUint64(dst[0:8], v)
		}
		return ok
	default:
		return false
	}
}

func putShortVal(val any, dst []byte) bool {
	v, ok := val.(int16)
	if ok {
		binary.LittleEndian.PutUint16(dst[0:2], uint16(v))
	}
	return ok
}

func putLongVal(val any, dst []byte) bool {
	v, ok := val.(int32)
	if ok {
		binary.LittleEndian.PutUint32(dst[0:4], uint32(v))
	}
	return ok
}

func putUint32Val(val any, dst []byte) bool {
	v, ok := val.(uint32)
	if ok {
		binary.LittleEndian.PutUint32(dst[0:4], v)
	}
	return ok
}

func putBoolVal(val any, dst []byte) bool {
	v, ok := val.(bool)
	if ok && v {
		dst[0] = 1
	}
	return ok
}

func putFloatVal(val any, dst []byte) bool {
	v, ok := val.(float32)
	if ok {
		binary.LittleEndian.PutUint32(dst[0:4], math.Float32bits(v))
	}
	return ok
}

func encodeVariableProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	tag := pv.Tag
	var data []byte
	sizeField := uint32(0)
	switch tag.Type() {
	case mapi.PtUnicode, mapi.PtString8:
		s, ok := pv.Value.(string)
		if !ok || s == "" {
			return nil
		}
		tag = tag.WithType(mapi.PtUnicode)
		data = encodeUTF16LE(s)
		// #nosec G115 -- property payload length fits in uint32 per [MS-OXMSG]
		sizeField = uint32(len(data) + 2)
	case mapi.PtBinary:
		b, ok := pv.Value.([]byte)
		if !ok {
			return nil
		}
		data = b
		// #nosec G115 -- property payload length fits in uint32 per [MS-OXMSG]
		sizeField = uint32(len(data))
	case mapi.PtCLSID:
		g, ok := pv.Value.(mapi.GUID)
		if !ok {
			return nil
		}
		gb := guidBytes(g)
		data = gb[:]
		sizeField = 16
	default:
		return nil
	}
	st.AddChild(&cfb.Entry{Name: substgPrefix + hexTag(tag), Data: data})
	e := make([]byte, propEntryLen)
	binary.LittleEndian.PutUint32(e[0:4], uint32(tag))
	binary.LittleEndian.PutUint32(e[4:8], defaultPropFlags)
	binary.LittleEndian.PutUint32(e[8:12], sizeField)
	return e
}

func encodeMultiProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	switch pv.Tag.Type() {
	case mapi.PtMvUnicode, mapi.PtMvString8:
		return encodeMultiStringProp(st, pv)
	case mapi.PtMvBinary:
		return encodeMultiBinaryProp(st, pv)
	case mapi.PtMvLong:
		return encodeMultiLongProp(st, pv)
	default:
		return nil
	}
}

func encodeMultiStringProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	vals, ok := pv.Value.([]string)
	if !ok || len(vals) == 0 {
		return nil
	}
	tag := pv.Tag.WithType(mapi.PtMvUnicode)
	prefix := substgPrefix + hexTag(tag)
	lenBuf := make([]byte, len(vals)*4)
	for i := range vals {
		b := append(encodeUTF16LE(vals[i]), 0, 0)
		// #nosec G115 -- multi-value element length fits in uint32 per [MS-OXMSG]
		binary.LittleEndian.PutUint32(lenBuf[i*4:i*4+4], uint32(len(b)))
		st.AddChild(&cfb.Entry{Name: prefix + "-" + hexIdx(i), Data: b})
	}
	st.AddChild(&cfb.Entry{Name: prefix, Data: lenBuf})
	// #nosec G115 -- length table size fits in uint32 per [MS-OXMSG]
	return makeVarEntry(tag, uint32(len(lenBuf)))
}

func encodeMultiBinaryProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	vals, ok := pv.Value.([][]byte)
	if !ok || len(vals) == 0 {
		return nil
	}
	prefix := substgPrefix + hexTag(pv.Tag)
	lenBuf := make([]byte, len(vals)*8)
	for i := range vals {
		// #nosec G115 -- multi-value binary length fits in uint32 per [MS-OXMSG]
		binary.LittleEndian.PutUint32(lenBuf[i*8:i*8+4], uint32(len(vals[i])))
		st.AddChild(&cfb.Entry{Name: prefix + "-" + hexIdx(i), Data: vals[i]})
	}
	st.AddChild(&cfb.Entry{Name: prefix, Data: lenBuf})
	// #nosec G115 -- length table size fits in uint32 per [MS-OXMSG]
	return makeVarEntry(pv.Tag, uint32(len(lenBuf)))
}

func encodeMultiLongProp(st *cfb.Entry, pv mapi.TaggedPropVal) []byte {
	vals, ok := pv.Value.([]int32)
	if !ok || len(vals) == 0 {
		return nil
	}
	buf := make([]byte, len(vals)*4)
	for i := range vals {
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], uint32(vals[i]))
	}
	st.AddChild(&cfb.Entry{Name: substgPrefix + hexTag(pv.Tag), Data: buf})
	// #nosec G115 -- encoded property value length fits in uint32 per [MS-OXMSG]
	return makeVarEntry(pv.Tag, uint32(len(buf)))
}

func makeVarEntry(tag mapi.PropTag, sz uint32) []byte {
	e := make([]byte, propEntryLen)
	binary.LittleEndian.PutUint32(e[0:4], uint32(tag))
	binary.LittleEndian.PutUint32(e[4:8], defaultPropFlags)
	binary.LittleEndian.PutUint32(e[8:12], sz)
	return e
}

func buildNameIDStorage(named []mapi.PropertyName) *cfb.Entry {
	ns := &cfb.Entry{Name: nameidStorageName, IsStorage: true}
	var guidBuf, entryBuf, strBuf []byte
	guidIdxMap := map[mapi.GUID]uint32{}
	hashBuckets := map[uint32][]byte{}
	for i := range named {
		n := named[i]
		gIdx := assignNameIDGUID(n.GUID, guidIdxMap, &guidBuf)
		entry, crcOrID, kindBit := encodeNameIDEntry(n, i, gIdx, &strBuf)
		entryBuf = append(entryBuf, entry[:]...)
		streamID := 0x1000 + ((crcOrID ^ ((gIdx << 1) | kindBit)) % 0x1F)
		var bucketItem [8]byte
		binary.LittleEndian.PutUint32(bucketItem[0:4], crcOrID)
		copy(bucketItem[4:8], entry[4:8])
		hashBuckets[streamID] = append(hashBuckets[streamID], bucketItem[:]...)
	}
	ns.AddChild(&cfb.Entry{Name: "__substg1.0_00020102", Data: guidBuf})
	ns.AddChild(&cfb.Entry{Name: "__substg1.0_00030102", Data: entryBuf})
	ns.AddChild(&cfb.Entry{Name: "__substg1.0_00040102", Data: strBuf})
	for sid, payload := range hashBuckets {
		tag := mapi.PropTag((sid << 16) | 0x0102)
		ns.AddChild(&cfb.Entry{Name: substgPrefix + hexTag(tag), Data: payload})
	}
	return ns
}

func assignNameIDGUID(g mapi.GUID, idxMap map[mapi.GUID]uint32, guidBuf *[]byte) uint32 {
	if g == psMapi {
		return 1
	}
	if g == mapi.PsPublicStrings {
		return 2
	}
	if idx, ok := idxMap[g]; ok {
		return idx
	}
	// #nosec G115 -- GUID stream index fits in uint32 per [MS-OXMSG]
	idx := uint32(len(*guidBuf)/16 + 3)
	gb := guidBytes(g)
	*guidBuf = append(*guidBuf, gb[:]...)
	idxMap[g] = idx
	return idx
}

func encodeNameIDEntry(n mapi.PropertyName, propIdx int, gIdx uint32, strBuf *[]byte) (entry [8]byte, crcOrID, kindBit uint32) {
	if n.Kind == mapi.MnidID {
		binary.LittleEndian.PutUint32(entry[0:4], n.LID)
		// #nosec G115 -- named property index fits in uint16/uint32 per [MS-OXMSG]
		binary.LittleEndian.PutUint32(entry[4:8], (uint32(propIdx)<<16)|(gIdx<<1))
		return entry, n.LID, 0
	}
	// #nosec G115 -- string stream offset fits in uint32 per [MS-OXMSG]
	strOff := uint32(len(*strBuf))
	nameBytes := encodeUTF16LE(strings.TrimSpace(n.Name))
	var lenHdr [4]byte
	// #nosec G115 -- named property UTF-16LE name length fits in uint32 per [MS-OXMSG]
	binary.LittleEndian.PutUint32(lenHdr[:], uint32(len(nameBytes)))
	*strBuf = append(*strBuf, lenHdr[:]...)
	*strBuf = append(*strBuf, nameBytes...)
	if rem := len(*strBuf) % 4; rem != 0 {
		*strBuf = append(*strBuf, make([]byte, 4-rem)...)
	}
	binary.LittleEndian.PutUint32(entry[0:4], strOff)
	// #nosec G115 -- named property index fits in uint16/uint32 per [MS-OXMSG]
	binary.LittleEndian.PutUint32(entry[4:8], (uint32(propIdx)<<16)|(gIdx<<1)|1)
	return entry, namedStreamCRC(n.GUID, n.Name), 1
}
