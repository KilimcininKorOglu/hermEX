package pst

import (
	"encoding/binary"
	"math"
	"sort"
	"unicode/utf16"

	"golang.org/x/text/encoding/charmap"

	"hermex/internal/mapi"
)

func (n *ndbReader) readPC(bidData, bidSub uint64) (mapi.PropertyValues, error) {
	if bidData == 0 {
		return nil, nil
	}
	blocks, err := n.readDataBlocks(bidData, 0)
	if err != nil {
		return nil, err
	}
	hn, err := openHeap(blocks)
	if err != nil {
		return nil, err
	}
	subs, err := n.readSubnodes(bidSub, 0)
	if err != nil {
		return nil, err
	}
	_, _, recs, err := hn.readBTH(hn.hidRootRec)
	if err != nil {
		return nil, err
	}
	return n.decodePCRecords(hn, subs, recs)
}

func (n *ndbReader) decodePCRecords(hn *heapNode, subs map[uint32]slEntry, recs []bthRecord) (mapi.PropertyValues, error) {
	props := make(mapi.PropertyValues, 0, len(recs))
	for _, r := range recs {
		if len(r.key) != 2 || len(r.data) != 6 {
			continue
		}
		propID := binary.LittleEndian.Uint16(r.key)
		propType := binary.LittleEndian.Uint16(r.data[0:2])
		hnid := binary.LittleEndian.Uint32(r.data[2:6])
		tag := mapi.MakeTag(propID, mapi.PropType(propType))
		val, ok, err := n.decodePCValue(tag, hnid, hn, subs)
		if err != nil {
			return nil, err
		}
		if ok {
			props = append(props, mapi.TaggedPropVal{Tag: tag, Value: val})
		}
	}
	return props, nil
}

func (n *ndbReader) decodePCValue(tag mapi.PropTag, hnid uint32, hn *heapNode, subs map[uint32]slEntry) (any, bool, error) {
	if isInlineScalar(tag.Type()) {
		return decodeInlineScalar(tag.Type(), hnid), true, nil
	}
	raw, err := n.resolveHNID(hnid, hn, subs)
	if err != nil {
		return nil, false, err
	}
	if raw == nil {
		return nil, false, nil
	}
	return decodePropBytes(tag.Type(), raw)
}

func (n *ndbReader) resolveHNID(hnid uint32, hn *heapNode, subs map[uint32]slEntry) ([]byte, error) {
	if hnid == 0 {
		return nil, nil
	}
	if (hnid & 0x1F) == 0 {
		return hn.get(hnid)
	}
	se, ok := subs[hnid]
	if !ok {
		return nil, nil
	}
	return n.readDataStream(se.bidData, 0)
}

func isInlineScalar(pt mapi.PropType) bool {
	switch pt {
	case mapi.PtShort, mapi.PtLong, mapi.PtError, mapi.PtFloat, mapi.PtBoolean:
		return true
	}
	return false
}

func decodeInlineScalar(pt mapi.PropType, v uint32) any {
	switch pt {
	case mapi.PtShort:
		// #nosec G115 -- [MS-PST] signed 16-bit MAPI PT_SHORT bit pattern
		return int16(v)
	case mapi.PtLong:
		// #nosec G115 -- [MS-PST] signed 32-bit MAPI PT_LONG bit pattern
		return int32(v)
	case mapi.PtError:
		return v
	case mapi.PtFloat:
		return math.Float32frombits(v)
	case mapi.PtBoolean:
		return (v & 0xFF) != 0
	}
	return nil
}

func decodePropBytes(pt mapi.PropType, raw []byte) (any, bool, error) {
	if val, handled, ok := decodeScalarPropBytes(pt, raw); handled {
		return val, ok, nil
	}
	switch pt {
	case mapi.PtUnicode:
		return decodeUTF16String(raw), true, nil
	case mapi.PtString8:
		return decodeANSIString(raw), true, nil
	case mapi.PtCLSID:
		return decodeGUIDBytes(raw)
	case mapi.PtBinary:
		return raw, true, nil
	default:
		return decodeMVPropBytes(pt, raw)
	}
}

func decodeScalarPropBytes(pt mapi.PropType, raw []byte) (any, bool, bool) {
	if len(raw) < 8 {
		return nil, false, false
	}
	v := binary.LittleEndian.Uint64(raw[:8])
	switch pt {
	case mapi.PtDouble, mapi.PtAppTime:
		return math.Float64frombits(v), true, true
	case mapi.PtCurrency, mapi.PtI8:
		return int64(v), true, true
	case mapi.PtSysTime:
		return v, true, true
	}
	return nil, false, false
}

func decodeMVPropBytes(pt mapi.PropType, raw []byte) (any, bool, error) {
	switch pt {
	case mapi.PtMvUnicode:
		return decodeMVStrings(raw, true), true, nil
	case mapi.PtMvString8:
		return decodeMVStrings(raw, false), true, nil
	case mapi.PtMvBinary:
		return decodeMVBinary(raw), true, nil
	case mapi.PtMvLong:
		out := make([]int32, len(raw)/4)
		for i := range out {
			out[i] = int32(binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4]))
		}
		return out, true, nil
	}
	return nil, false, nil
}

func decodeMVStrings(raw []byte, wide bool) []string {
	parts := decodeMVBinary(raw)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if wide {
			out = append(out, decodeUTF16String(p))
		} else {
			out = append(out, decodeANSIString(p))
		}
	}
	return out
}

func decodeMVBinary(raw []byte) [][]byte {
	if len(raw) < 4 {
		return nil
	}
	cnt := int(binary.LittleEndian.Uint32(raw[:4]))
	if 4+cnt*4 > len(raw) {
		return nil
	}
	out := make([][]byte, 0, cnt)
	for i := range cnt {
		start := int(binary.LittleEndian.Uint32(raw[4+i*4 : 8+i*4]))
		end := len(raw)
		if i+1 < cnt {
			end = int(binary.LittleEndian.Uint32(raw[8+i*4 : 12+i*4]))
		}
		if start <= end && end <= len(raw) {
			out = append(out, raw[start:end])
		}
	}
	return out
}

func decodeUTF16String(raw []byte) string {
	n := len(raw) / 2
	u := make([]uint16, 0, n)
	for i := range n {
		w := binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		if w == 0 {
			break
		}
		u = append(u, w)
	}
	return string(utf16.Decode(u))
}

func decodeANSIString(raw []byte) string {
	for i, b := range raw {
		if b == 0 {
			raw = raw[:i]
			break
		}
	}
	s, err := charmap.Windows1252.NewDecoder().Bytes(raw)
	if err != nil {
		return string(raw)
	}
	return string(s)
}

func decodeGUIDBytes(raw []byte) (mapi.GUID, bool, error) {
	if len(raw) < 16 {
		return mapi.GUID{}, false, nil
	}
	var g mapi.GUID
	g.Data1 = binary.LittleEndian.Uint32(raw[0:4])
	g.Data2 = binary.LittleEndian.Uint16(raw[4:6])
	g.Data3 = binary.LittleEndian.Uint16(raw[6:8])
	copy(g.Data4[:], raw[8:16])
	return g, true, nil
}

func (nw *ndbWriter) writePC(props mapi.PropertyValues, extraSubs []slEntry) (bidData, bidSub uint64) {
	hb := newHeapBuilder(bTypePC)
	sorted := sortedProps(props)
	bthHeaderHID := hb.reserveBlockZero(make([]byte, 8))
	hb.hidUserRoot = bthHeaderHID
	rows := make([]byte, 0, len(sorted)*8)
	subs := append([]slEntry(nil), extraSubs...)
	for _, pv := range sorted {
		valHnid := nw.storePropValue(pv, hb, &subs)
		rows = binary.LittleEndian.AppendUint16(rows, pv.Tag.ID())
		rows = binary.LittleEndian.AppendUint16(rows, uint16(pv.Tag.Type()))
		rows = binary.LittleEndian.AppendUint32(rows, valHnid)
	}
	var hidRoot uint32
	if len(rows) > 0 {
		hidRoot = hb.alloc(rows)
	}
	bthHdr := buildBTHHeader(2, 6, 0, hidRoot)
	hb.blocks = nil
	copy(hb.items[0], bthHdr)
	blocks := hb.finish()
	bidData = nw.writeHNBlocks(blocks)
	if len(subs) > 0 {
		bidSub = nw.writeSubnodes(subs)
	}
	return bidData, bidSub
}

func buildBTHHeader(cbKey, cbEnt, levels byte, hidRoot uint32) []byte {
	b := make([]byte, 8)
	b[0] = bTypeBTH
	b[1] = cbKey
	b[2] = cbEnt
	b[3] = levels
	binary.LittleEndian.PutUint32(b[4:8], hidRoot)
	return b
}

func (nw *ndbWriter) writeHNBlocks(blocks [][]byte) uint64 {
	if len(blocks) == 1 {
		return nw.putBlock(blocks[0], false)
	}
	var bids []uint64
	var total uint32
	for _, b := range blocks {
		bids = append(bids, nw.putBlock(b, false))
		// #nosec G115 -- [MS-PST] multi-value heap payload fits in uint32
		total += uint32(len(b))
	}
	return nw.writeXBlockTree(bids, total)
}

func sortedProps(props mapi.PropertyValues) mapi.PropertyValues {
	byID := map[uint16]mapi.TaggedPropVal{}
	for _, p := range props {
		if p.Value == nil {
			continue
		}
		byID[p.Tag.ID()] = p
	}
	ids := make([]int, 0, len(byID))
	for id := range byID {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	out := make(mapi.PropertyValues, 0, len(ids))
	for _, id := range ids {
		// #nosec G115 -- [MS-PST] property ID fits in uint16
		out = append(out, byID[uint16(id)])
	}
	return out
}

func (nw *ndbWriter) storePropValue(pv mapi.TaggedPropVal, hb *heapBuilder, subs *[]slEntry) uint32 {
	if v, ok := encodeInlineProp(pv.Tag.Type(), pv.Value); ok {
		return v
	}
	raw := encodePropBytes(pv.Tag.Type(), pv.Value)
	if len(raw) == 0 {
		return 0
	}
	if len(raw) <= 3580 {
		return hb.alloc(raw)
	}
	subNID := nw.allocNID(0x01)
	*subs = append(*subs, slEntry{nid: subNID, bidData: nw.writeDataStream(raw)})
	return subNID
}

var inlineEncoders = map[mapi.PropType]func(any) (uint32, bool){
	mapi.PtShort: func(val any) (uint32, bool) {
		v, ok := val.(int16)
		// #nosec G115 -- [MS-PST] unsigned 16-bit PT_SHORT wire encoding
		return uint32(uint16(v)), ok
	},
	mapi.PtLong: func(val any) (uint32, bool) {
		v, ok := val.(int32)
		// #nosec G115 -- [MS-PST] unsigned 32-bit PT_LONG wire encoding
		return uint32(v), ok
	},
	mapi.PtError: func(val any) (uint32, bool) {
		v, ok := val.(uint32)
		return v, ok
	},
	mapi.PtFloat: func(val any) (uint32, bool) {
		v, ok := val.(float32)
		return math.Float32bits(v), ok
	},
}

func encodeInlineProp(pt mapi.PropType, val any) (uint32, bool) {
	if fn, ok := inlineEncoders[pt]; ok {
		return fn(val)
	}
	if pt == mapi.PtBoolean {
		if v, ok := val.(bool); ok && v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func encodePropBytes(pt mapi.PropType, val any) []byte {
	if out, ok := encodeFixedWidthPropBytes(pt, val); ok {
		return out
	}
	switch pt {
	case mapi.PtUnicode, mapi.PtString8:
		if s, ok := val.(string); ok {
			return encodePropString(pt, s)
		}
	case mapi.PtBinary:
		if b, ok := val.([]byte); ok {
			return b
		}
	case mapi.PtCLSID:
		if v, ok := val.(mapi.GUID); ok {
			return encodeGUIDBytes(v)
		}
	default:
		return encodeMVPropBytes(pt, val)
	}
	return nil
}

func encodeFixedWidthPropBytes(pt mapi.PropType, val any) ([]byte, bool) {
	switch pt {
	case mapi.PtDouble, mapi.PtAppTime:
		if v, ok := val.(float64); ok {
			return binary.LittleEndian.AppendUint64(nil, math.Float64bits(v)), true
		}
	case mapi.PtCurrency, mapi.PtI8:
		if v, ok := val.(int64); ok {
			return binary.LittleEndian.AppendUint64(nil, uint64(v)), true
		}
	case mapi.PtSysTime:
		if v, ok := val.(uint64); ok {
			return binary.LittleEndian.AppendUint64(nil, v), true
		}
	}
	return nil, false
}

func encodePropString(pt mapi.PropType, s string) []byte {
	if pt == mapi.PtString8 {
		b, err := charmap.Windows1252.NewEncoder().Bytes([]byte(s))
		if err != nil {
			return []byte(s)
		}
		return b
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, w := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], w)
	}
	return out
}

func encodeGUIDBytes(g mapi.GUID) []byte {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:4], g.Data1)
	binary.LittleEndian.PutUint16(b[4:6], g.Data2)
	binary.LittleEndian.PutUint16(b[6:8], g.Data3)
	copy(b[8:16], g.Data4[:])
	return b[:]
}

func encodeMVPropBytes(pt mapi.PropType, val any) []byte {
	switch pt {
	case mapi.PtMvUnicode, mapi.PtMvString8:
		strs, ok := val.([]string)
		if !ok {
			return nil
		}
		parts := make([][]byte, len(strs))
		for i, s := range strs {
			parts[i] = encodePropString(pt.Base(), s)
		}
		return encodeMVChunks(parts)
	case mapi.PtMvBinary:
		bins, ok := val.([][]byte)
		if !ok {
			return nil
		}
		return encodeMVChunks(bins)
	case mapi.PtMvLong:
		nums, ok := val.([]int32)
		if !ok {
			return nil
		}
		out := make([]byte, 0, len(nums)*4)
		for _, v := range nums {
			out = binary.LittleEndian.AppendUint32(out, uint32(v))
		}
		return out
	}
	return nil
}

func encodeMVChunks(chunks [][]byte) []byte {
	hdrLen := 4 + len(chunks)*4
	out := make([]byte, hdrLen)
	// #nosec G115 -- [MS-PST] chunk count fits in uint32
	binary.LittleEndian.PutUint32(out[:4], uint32(len(chunks)))
	cur := hdrLen
	for i, c := range chunks {
		// #nosec G115 -- [MS-PST] chunk offset fits in uint32
		binary.LittleEndian.PutUint32(out[4+i*4:8+i*4], uint32(cur))
		out = append(out, c...)
		cur += len(c)
	}
	return out
}
