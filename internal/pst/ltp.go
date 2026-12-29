package pst

import (
	"encoding/binary"
	"fmt"
)

const (
	hnSig    byte = 0xEC
	bTypeTC  byte = 0x7C
	bTypeBTH byte = 0xB5
	bTypePC  byte = 0xBC
)

type heapNode struct {
	blocks     [][]byte
	clientSig  byte
	hidRootRec uint32
}

func (n *ndbReader) readDataBlocks(bid uint64, depth int) ([][]byte, error) {
	if bid == 0 {
		return nil, nil
	}
	if depth > maxPSTTreeDepth {
		return nil, fmt.Errorf("pst: HN tree depth exceeded")
	}
	blk, err := n.readSingleBlock(bid)
	if err != nil {
		return nil, err
	}
	if (bid & 2) == 0 {
		return [][]byte{blk}, nil
	}
	return n.expandXBlockSlices(blk, depth)
}

func (n *ndbReader) expandXBlockSlices(blk []byte, depth int) ([][]byte, error) {
	if len(blk) < 8 || blk[0] != 0x01 || (blk[1] != 0x01 && blk[1] != 0x02) {
		return nil, fmt.Errorf("pst: invalid HN XBLOCK")
	}
	cEnt := int(binary.LittleEndian.Uint16(blk[2:4]))
	bidBytes := 4
	if n.unicode {
		bidBytes = 8
	}
	if 8+cEnt*bidBytes > len(blk) {
		return nil, fmt.Errorf("pst: truncated HN XBLOCK")
	}
	var out [][]byte
	for i := range cEnt {
		off := 8 + i*bidBytes
		child := readBIDField(blk[off:off+bidBytes], n.unicode)
		parts, err := n.readDataBlocks(child, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, parts...)
	}
	return out, nil
}

func openHeap(blocks [][]byte) (*heapNode, error) {
	if len(blocks) == 0 || len(blocks[0]) < 12 {
		return nil, fmt.Errorf("pst: empty HN")
	}
	b0 := blocks[0]
	if b0[2] != hnSig {
		return nil, fmt.Errorf("pst: invalid HNHDR signature %#x", b0[2])
	}
	return &heapNode{
		blocks:     blocks,
		clientSig:  b0[3],
		hidRootRec: binary.LittleEndian.Uint32(b0[4:8]),
	}, nil
}

func (h *heapNode) get(hid uint32) ([]byte, error) {
	if hid == 0 || (hid&0x1F) != 0 {
		return nil, fmt.Errorf("pst: invalid HID %#x", hid)
	}
	blkIdx := int(hid >> 16)
	allocIdx := int((hid >> 5) & 0x7FF)
	if blkIdx >= len(h.blocks) || allocIdx == 0 {
		return nil, fmt.Errorf("pst: HID %#x out of range", hid)
	}
	blk := h.blocks[blkIdx]
	if len(blk) < 2 {
		return nil, fmt.Errorf("pst: short HN block %d", blkIdx)
	}
	ibHnpm := int(binary.LittleEndian.Uint16(blk[0:2]))
	return readHNPagemapAlloc(blk, ibHnpm, allocIdx)
}

func readHNPagemapAlloc(blk []byte, ibHnpm, allocIdx int) ([]byte, error) {
	if ibHnpm+4 > len(blk) {
		return nil, fmt.Errorf("pst: invalid HNPAGEMAP offset %d", ibHnpm)
	}
	cAlloc := int(binary.LittleEndian.Uint16(blk[ibHnpm : ibHnpm+2]))
	if allocIdx > cAlloc {
		return nil, fmt.Errorf("pst: alloc index %d > cAlloc %d", allocIdx, cAlloc)
	}
	mapPos := ibHnpm + 4 + (allocIdx-1)*2
	if mapPos+4 > len(blk) {
		return nil, fmt.Errorf("pst: truncated HNPAGEMAP")
	}
	start := int(binary.LittleEndian.Uint16(blk[mapPos : mapPos+2]))
	end := int(binary.LittleEndian.Uint16(blk[mapPos+2 : mapPos+4]))
	if start > end || end > len(blk) {
		return nil, fmt.Errorf("pst: invalid alloc bounds [%d:%d]", start, end)
	}
	return blk[start:end], nil
}

type bthRecord struct {
	key  []byte
	data []byte
}

func (h *heapNode) readBTH(hid uint32) (cbKey, cbEnt int, recs []bthRecord, err error) {
	hdr, err := h.get(hid)
	if err != nil {
		return 0, 0, nil, err
	}
	if len(hdr) < 8 || hdr[0] != bTypeBTH {
		return 0, 0, nil, fmt.Errorf("pst: invalid BTHHEADER")
	}
	cbKey = int(hdr[1])
	cbEnt = int(hdr[2])
	levels := int(hdr[3])
	hidRoot := binary.LittleEndian.Uint32(hdr[4:8])
	if hidRoot == 0 {
		return cbKey, cbEnt, nil, nil
	}
	if err := h.walkBTH(hidRoot, cbKey, cbEnt, levels, &recs); err != nil {
		return 0, 0, nil, err
	}
	return cbKey, cbEnt, recs, nil
}

func (h *heapNode) walkBTH(hid uint32, cbKey, cbEnt, level int, out *[]bthRecord) error {
	raw, err := h.get(hid)
	if err != nil {
		return err
	}
	if level == 0 {
		step := cbKey + cbEnt
		for off := 0; step > 0 && off+step <= len(raw); off += step {
			*out = append(*out, bthRecord{
				key:  raw[off : off+cbKey],
				data: raw[off+cbKey : off+step],
			})
		}
		return nil
	}
	step := cbKey + 4
	for off := 0; step > 0 && off+step <= len(raw); off += step {
		nextHID := binary.LittleEndian.Uint32(raw[off+cbKey : off+step])
		if err := h.walkBTH(nextHID, cbKey, cbEnt, level-1, out); err != nil {
			return err
		}
	}
	return nil
}

// heapBuilder builds single- or multi-block HNs (falling back cleanly to multi-block when > maxDataBlockBody).
type heapBuilder struct {
	clientSig   byte
	hidUserRoot uint32
	blocks      [][]byte
	items       [][]byte
	curLen      int
}

func newHeapBuilder(clientSig byte) *heapBuilder {
	return &heapBuilder{
		clientSig: clientSig,
		curLen:    12, // HNHDR size
	}
}

func (hb *heapBuilder) reserveBlockZero(item []byte) uint32 {
	hb.items = append(hb.items, item)
	hb.curLen += len(item)
	// #nosec G115 -- [MS-PST] HID packs block index and item count into uint32
	return (uint32(len(hb.blocks)) << 16) | (uint32(len(hb.items)) << 5)
}

func (hb *heapBuilder) alloc(item []byte) uint32 {
	pagemapExtra := 4 + (len(hb.items)+2)*2
	if hb.curLen+len(item)+1+pagemapExtra > maxDataBlockBody {
		hb.flushCurrentBlock()
	}
	return hb.reserveBlockZero(item)
}

func (hb *heapBuilder) flushCurrentBlock() {
	blk := buildHNBlock(len(hb.blocks) == 0, len(hb.blocks), hb.clientSig, hb.hidUserRoot, hb.items)
	hb.blocks = append(hb.blocks, blk)
	hb.items = nil
	if len(hb.blocks)%128 == 8 {
		hb.curLen = 66 // HNBITMAPHDR
	} else {
		hb.curLen = 2 // HNPAGEHDR
	}
}

func (hb *heapBuilder) finish() [][]byte {
	if len(hb.blocks) == 0 || len(hb.items) > 0 {
		hb.flushCurrentBlock()
	}
	return hb.blocks
}

func buildHNBlock(isFirst bool, blkIdx int, clientSig byte, hidRoot uint32, items [][]byte) []byte {
	hdrLen := hnBlockHeaderSize(isFirst, blkIdx)
	offs := make([]uint16, len(items)+1)
	cur := hdrLen
	for i, it := range items {
		// #nosec G115 -- [MS-PST] HN block offset fits in uint16
		offs[i] = uint16(cur)
		cur += len(it)
	}
	// #nosec G115 -- [MS-PST] HN block offset fits in uint16
	offs[len(items)] = uint16(cur)
	if cur%2 != 0 {
		cur++
	}
	pmapSize := 4 + len(offs)*2
	buf := make([]byte, cur+pmapSize)
	// #nosec G115 -- [MS-PST] HN block offset fits in uint16
	writeHNHeader(buf, isFirst, blkIdx, uint16(cur), clientSig, hidRoot)
	for i, it := range items {
		copy(buf[offs[i]:], it)
	}
	// #nosec G115 -- [MS-PST] HN item count fits in uint16
	binary.LittleEndian.PutUint16(buf[cur:cur+2], uint16(len(items)))
	for i, o := range offs {
		binary.LittleEndian.PutUint16(buf[cur+4+i*2:cur+6+i*2], o)
	}
	return buf
}

func hnBlockHeaderSize(isFirst bool, blkIdx int) int {
	if isFirst {
		return 12
	}
	if blkIdx%128 == 8 {
		return 66
	}
	return 2
}

func writeHNHeader(buf []byte, isFirst bool, blkIdx int, ibHnpm uint16, clientSig byte, hidRoot uint32) {
	binary.LittleEndian.PutUint16(buf[0:2], ibHnpm)
	if isFirst {
		buf[2] = hnSig
		buf[3] = clientSig
		binary.LittleEndian.PutUint32(buf[4:8], hidRoot)
	}
}
