package pst

import (
	"encoding/binary"
	"fmt"
	"sort"

	"hermex/internal/mapi"
)

type tcColDesc struct {
	tag    uint32
	ibData uint16
	cbData uint8
	iBit   uint8
}

func (n *ndbReader) readTC(bidData, bidSub uint64) ([]mapi.PropertyValues, error) {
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
	tcInfo, err := hn.get(hn.hidRootRec)
	if err != nil {
		return nil, err
	}
	return n.decodeTCRows(tcInfo, hn, subs)
}

func (n *ndbReader) decodeTCRows(tcInfo []byte, hn *heapNode, subs map[uint32]slEntry) ([]mapi.PropertyValues, error) {
	if len(tcInfo) < 22 || tcInfo[0] != bTypeTC {
		return nil, fmt.Errorf("pst: invalid TCINFO")
	}
	cCols := int(tcInfo[1])
	rowSize := int(binary.LittleEndian.Uint16(tcInfo[8:10]))
	hnidRows := binary.LittleEndian.Uint32(tcInfo[14:18])
	if hnidRows == 0 || rowSize == 0 || 22+cCols*8 > len(tcInfo) {
		return nil, nil
	}
	cols := parseTCColumns(tcInfo[22:], cCols)
	rowBlocks, err := n.readTCMatrixBlocks(hnidRows, hn, subs)
	if err != nil {
		return nil, err
	}
	return n.parseRowMatrix(rowBlocks, rowSize, cols, hn, subs)
}

func parseTCColumns(raw []byte, cCols int) []tcColDesc {
	cols := make([]tcColDesc, cCols)
	for i := range cCols {
		off := i * 8
		cols[i] = tcColDesc{
			tag:    binary.LittleEndian.Uint32(raw[off : off+4]),
			ibData: binary.LittleEndian.Uint16(raw[off+4 : off+6]),
			cbData: raw[off+6],
			iBit:   raw[off+7],
		}
	}
	return cols
}

func (n *ndbReader) readTCMatrixBlocks(hnid uint32, hn *heapNode, subs map[uint32]slEntry) ([][]byte, error) {
	if (hnid & 0x1F) == 0 {
		b, err := hn.get(hnid)
		if err != nil || b == nil {
			return nil, err
		}
		return [][]byte{b}, nil
	}
	se, ok := subs[hnid]
	if !ok {
		return nil, nil
	}
	return n.readDataBlocks(se.bidData, 0)
}

func (n *ndbReader) parseRowMatrix(blocks [][]byte, rowSize int, cols []tcColDesc, hn *heapNode, subs map[uint32]slEntry) ([]mapi.PropertyValues, error) {
	cebStart := rowSize - (len(cols)+7)/8
	var rows []mapi.PropertyValues
	for _, blk := range blocks {
		for off := 0; off+rowSize <= len(blk); off += rowSize {
			rowBytes := blk[off : off+rowSize]
			rowProps, err := n.decodeTCRow(rowBytes, cebStart, cols, hn, subs)
			if err != nil {
				return nil, err
			}
			rows = append(rows, rowProps)
		}
	}
	return rows, nil
}

func (n *ndbReader) decodeTCRow(rowBytes []byte, cebStart int, cols []tcColDesc, hn *heapNode, subs map[uint32]slEntry) (mapi.PropertyValues, error) {
	var props mapi.PropertyValues
	for _, col := range cols {
		if !cebBitSet(rowBytes[cebStart:], int(col.iBit)) {
			continue
		}
		tag := mapi.PropTag(col.tag)
		val, ok, err := n.decodeTCCell(tag, rowBytes, col, hn, subs)
		if err != nil {
			return nil, err
		}
		if ok {
			props = append(props, mapi.TaggedPropVal{Tag: tag, Value: val})
		}
	}
	return props, nil
}

func cebBitSet(ceb []byte, bit int) bool {
	byteIdx := bit / 8
	if byteIdx >= len(ceb) {
		return false
	}
	return (ceb[byteIdx] & (1 << uint(7-(bit%8)))) != 0
}

func (n *ndbReader) decodeTCCell(tag mapi.PropTag, rowBytes []byte, col tcColDesc, hn *heapNode, subs map[uint32]slEntry) (any, bool, error) {
	start := int(col.ibData)
	end := start + int(col.cbData)
	if end > len(rowBytes) {
		return nil, false, nil
	}
	cell := rowBytes[start:end]
	if !isVariableOrLargeTC(tag.Type()) {
		return decodeFixedTCCell(tag.Type(), cell)
	}
	if len(cell) < 4 {
		return nil, false, nil
	}
	hnid := binary.LittleEndian.Uint32(cell[:4])
	raw, err := n.resolveHNID(hnid, hn, subs)
	if err != nil || raw == nil {
		return nil, false, err
	}
	return decodePropBytes(tag.Type(), raw)
}

func isVariableOrLargeTC(pt mapi.PropType) bool {
	switch pt {
	case mapi.PtShort, mapi.PtLong, mapi.PtError, mapi.PtFloat, mapi.PtBoolean,
		mapi.PtDouble, mapi.PtAppTime, mapi.PtCurrency, mapi.PtI8, mapi.PtSysTime:
		return false
	}
	return true
}

func decodeFixedTCCell(pt mapi.PropType, cell []byte) (any, bool, error) {
	if pt == mapi.PtBoolean && len(cell) >= 1 {
		return cell[0] != 0, true, nil
	}
	if pt == mapi.PtShort && len(cell) >= 2 {
		return int16(binary.LittleEndian.Uint16(cell[:2])), true, nil
	}
	if len(cell) == 4 {
		return decodeInlineScalar(pt, binary.LittleEndian.Uint32(cell)), true, nil
	}
	return decodePropBytes(pt, cell)
}

func (nw *ndbWriter) writeTC(colTags []mapi.PropTag, rows []mapi.PropertyValues) (bidData, bidSub uint64) {
	hb := newHeapBuilder(bTypeTC)
	cols, rowSize, rgib := buildTCColumns(colTags)
	tcInfoHID := hb.reserveBlockZero(make([]byte, 22+len(cols)*8))
	hb.hidUserRoot = tcInfoHID
	var rowIdxBytes, matrixBytes []byte
	for idx, row := range rows {
		rowID := uint32(idx + 1)
		if v, ok := row.Get(pidTagLtpRowID); ok {
			if id32, okID := v.(int32); okID {
				// #nosec G115 -- [MS-PST] table rowID is a 32-bit NID bit pattern
				rowID = uint32(id32)
			}
		}
		rowBuf := nw.encodeTCRow(rowID, cols, rowSize, row, hb)
		matrixBytes = append(matrixBytes, rowBuf...)
		rowIdxBytes = binary.LittleEndian.AppendUint32(rowIdxBytes, rowID)
		rowIdxBytes = binary.LittleEndian.AppendUint32(rowIdxBytes, uint32(idx))
	}
	var hidRowIndex uint32
	if len(rowIdxBytes) > 0 {
		hidRowIndex = hb.alloc(rowIdxBytes)
	}
	var subs []slEntry
	var hnidRows uint32
	if len(matrixBytes) > 0 && len(matrixBytes) <= 2048 {
		hnidRows = hb.alloc(matrixBytes)
	} else if len(matrixBytes) > 0 {
		subNID := nw.allocNID(0x01)
		subs = append(subs, slEntry{nid: subNID, bidData: nw.writeDataStream(matrixBytes)})
		hnidRows = subNID
	}
	copy(hb.items[0], buildTCInfoBytes(cols, rgib, hidRowIndex, hnidRows))
	bidData = nw.writeHNBlocks(hb.finish())
	if len(subs) > 0 {
		bidSub = nw.writeSubnodes(subs)
	}
	return bidData, bidSub
}

func buildTCColumns(extra []mapi.PropTag) (cols []tcColDesc, rowSize int, rgib [4]uint16) {
	seen := map[uint32]bool{uint32(pidTagLtpRowID): true, uint32(pidTagLtpRowVer): true}
	var tags []uint32
	for _, t := range extra {
		if !seen[uint32(t)] {
			seen[uint32(t)] = true
			tags = append(tags, uint32(t))
		}
	}
	cols = []tcColDesc{
		{tag: uint32(pidTagLtpRowID), ibData: 0, cbData: 4, iBit: 0},
		{tag: uint32(pidTagLtpRowVer), ibData: 4, cbData: 4, iBit: 1},
	}
	cur := 8
	for i, t := range tags {
		sz := tcCellSize(mapi.PropTag(t).Type())
		// #nosec G115 -- [MS-PST] column descriptor offset/size/bit indices fit in uint16/uint8
		cols = append(cols, tcColDesc{tag: t, ibData: uint16(cur), cbData: uint8(sz), iBit: uint8(i + 2)})
		cur += sz
	}
	sort.Slice(cols, func(i, j int) bool { return cols[i].tag < cols[j].tag })
	// #nosec G115 -- [MS-PST] table row offset table values fit in uint16
	rgib = [4]uint16{uint16(cur), uint16(cur), uint16(cur), uint16(cur + (len(cols)+7)/8)}
	return cols, int(rgib[3]), rgib
}

func tcCellSize(pt mapi.PropType) int {
	switch pt {
	case mapi.PtDouble, mapi.PtAppTime, mapi.PtCurrency, mapi.PtI8, mapi.PtSysTime:
		return 8
	case mapi.PtShort:
		return 2
	case mapi.PtBoolean:
		return 1
	}
	return 4
}

func (nw *ndbWriter) encodeTCRow(rowID uint32, cols []tcColDesc, rowSize int, row mapi.PropertyValues, hb *heapBuilder) []byte {
	buf := make([]byte, rowSize)
	cebStart := rowSize - (len(cols)+7)/8
	for _, col := range cols {
		tag := mapi.PropTag(col.tag)
		val, ok := resolveTCCellValue(rowID, tag, row)
		if !ok {
			continue
		}
		setCEBBit(buf[cebStart:], int(col.iBit))
		nw.writeTCCell(buf[col.ibData:col.ibData+uint16(col.cbData)], tag.Type(), val, hb)
	}
	return buf
}

func resolveTCCellValue(rowID uint32, tag mapi.PropTag, row mapi.PropertyValues) (any, bool) {
	if tag == pidTagLtpRowID {
		if v, ok := row.Get(pidTagLtpRowID); ok {
			return v, true
		}
		// #nosec G115 -- [MS-PST] PidTagLtpRowId holds 32-bit NID bit pattern
		return int32(rowID), true
	}
	if tag == pidTagLtpRowVer {
		return int32(1), true
	}
	return row.Get(tag)
}

func setCEBBit(ceb []byte, bit int) {
	ceb[bit/8] |= 1 << uint(7-(bit%8))
}

func (nw *ndbWriter) writeTCCell(dst []byte, pt mapi.PropType, val any, hb *heapBuilder) {
	if v, ok := encodeInlineProp(pt, val); ok {
		switch len(dst) {
		case 1:
			// #nosec G115 -- [MS-PST] 1-byte table cell value
			dst[0] = byte(v)
		case 2:
			// #nosec G115 -- [MS-PST] 2-byte table cell value
			binary.LittleEndian.PutUint16(dst, uint16(v))
		default:
			binary.LittleEndian.PutUint32(dst, v)
		}
		return
	}
	raw := encodePropBytes(pt, val)
	if len(dst) == 8 && len(raw) == 8 {
		copy(dst, raw)
		return
	}
	if len(raw) > 0 && len(raw) <= 3580 {
		binary.LittleEndian.PutUint32(dst, hb.alloc(raw))
	}
}

func buildTCInfoBytes(cols []tcColDesc, rgib [4]uint16, hidRowIndex, hnidRows uint32) []byte {
	buf := make([]byte, 22+len(cols)*8)
	buf[0] = bTypeTC
	// #nosec G115 -- [MS-PST] column count fits in 1-byte TCINFO header field
	buf[1] = byte(len(cols))
	for i, v := range rgib {
		binary.LittleEndian.PutUint16(buf[2+i*2:4+i*2], v)
	}
	binary.LittleEndian.PutUint32(buf[10:14], hidRowIndex)
	binary.LittleEndian.PutUint32(buf[14:18], hnidRows)
	for i, c := range cols {
		off := 22 + i*8
		binary.LittleEndian.PutUint32(buf[off:off+4], c.tag)
		binary.LittleEndian.PutUint16(buf[off+4:off+6], c.ibData)
		buf[off+6] = c.cbData
		buf[off+7] = c.iBit
	}
	return buf
}
