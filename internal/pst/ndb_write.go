package pst

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
)

const (
	amapFirstOffset  = 0x4400
	amapCoverage     = 253952 // 496 * 8 * 64
	maxLeafBBTCount  = 488 / 24
	maxLeafNBTCount  = 488 / 32
	maxInterBTCount  = 488 / 24
	maxDataBlockBody = 8192 - 16
)

type ndbWriter struct {
	w           io.Writer
	pos         uint64
	cryptMethod byte
	nextDataBID uint64
	nextPageBID uint64
	bbt         []bbtEntry
	nbt         []nbtEntry
	blocks      map[uint64][]byte
	rgnid       [32]uint32
}

func newNDBWriter(w io.Writer, cryptMethod byte) *ndbWriter {
	var rgnid [32]uint32
	for i := range rgnid {
		rgnid[i] = 0x400
	}
	rgnid[0x03] = 0x4000
	rgnid[0x04] = 0x10000
	rgnid[0x08] = 0x8000
	return &ndbWriter{
		w:           w,
		pos:         amapFirstOffset + 1024, // skip header(0x4400) + initial AMap(512) + initial PMap(512)
		cryptMethod: cryptMethod,
		nextDataBID: 4,
		nextPageBID: 4,
		blocks:      map[uint64][]byte{},
		rgnid:       rgnid,
	}
}

func (nw *ndbWriter) allocExternalBID() uint64 {
	bid := nw.nextDataBID
	nw.nextDataBID += 4
	return bid
}

func (nw *ndbWriter) allocInternalBID() uint64 {
	bid := nw.nextDataBID | 2
	nw.nextDataBID += 4
	return bid
}

func (nw *ndbWriter) allocPageBID() uint64 {
	bid := nw.nextPageBID
	nw.nextPageBID += 4
	return bid
}

func (nw *ndbWriter) allocNID(nidType uint32) uint32 {
	slot := nidType & 0x1F
	nw.rgnid[slot]++
	return (nw.rgnid[slot] << 5) | slot
}

func (nw *ndbWriter) writeDataStream(raw []byte) uint64 {
	if len(raw) == 0 {
		return 0
	}
	if len(raw) <= maxDataBlockBody {
		return nw.putBlock(raw, false)
	}
	var bids []uint64
	for off := 0; off < len(raw); off += maxDataBlockBody {
		end := min(off+maxDataBlockBody, len(raw))
		bids = append(bids, nw.putBlock(raw[off:end], false))
	}
	// #nosec G115 -- [MS-PST] data block byte length fits in uint32
	return nw.writeXBlockTree(bids, uint32(len(raw)))
}

func (nw *ndbWriter) writeXBlockTree(bids []uint64, total uint32) uint64 {
	maxPerX := (maxDataBlockBody - 8) / 8
	if len(bids) <= maxPerX {
		return nw.putXBlock(0x01, total, bids)
	}
	var xbIDs []uint64
	for off := 0; off < len(bids); off += maxPerX {
		end := min(off+maxPerX, len(bids))
		xbIDs = append(xbIDs, nw.putXBlock(0x01, 0, bids[off:end]))
	}
	return nw.putXBlock(0x02, total, xbIDs)
}

func (nw *ndbWriter) putXBlock(level byte, total uint32, bids []uint64) uint64 {
	buf := make([]byte, 8+len(bids)*8)
	buf[0] = 0x01
	buf[1] = level
	// #nosec G115 -- [MS-PST] XBLOCK entry count fits in uint16
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(bids)))
	binary.LittleEndian.PutUint32(buf[4:8], total)
	for i, b := range bids {
		binary.LittleEndian.PutUint64(buf[8+i*8:16+i*8], b)
	}
	return nw.putBlock(buf, true)
}

func (nw *ndbWriter) writeSubnodes(entries []slEntry) uint64 {
	if len(entries) == 0 {
		return 0
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].nid < entries[j].nid })
	maxPerSL := (maxDataBlockBody - 8) / 24
	if len(entries) <= maxPerSL {
		return nw.putSLBlock(entries)
	}
	var siBytes []byte
	for off := 0; off < len(entries); off += maxPerSL {
		end := min(off+maxPerSL, len(entries))
		slBID := nw.putSLBlock(entries[off:end])
		siBytes = binary.LittleEndian.AppendUint64(siBytes, uint64(entries[off].nid))
		siBytes = binary.LittleEndian.AppendUint64(siBytes, slBID)
	}
	hdr := []byte{0x02, 0x01, 0, 0, 0, 0, 0, 0}
	// #nosec G115 -- [MS-PST] subnode entry count fits in uint16
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(siBytes)/16))
	return nw.putBlock(append(hdr, siBytes...), true)
}

func (nw *ndbWriter) putSLBlock(entries []slEntry) uint64 {
	buf := make([]byte, 8+len(entries)*24)
	buf[0] = 0x02
	buf[1] = 0x00
	// #nosec G115 -- [MS-PST] SLBLOCK entry count fits in uint16
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(entries)))
	for i, e := range entries {
		off := 8 + i*24
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(e.nid))
		binary.LittleEndian.PutUint64(buf[off+8:off+16], e.bidData)
		binary.LittleEndian.PutUint64(buf[off+16:off+24], e.bidSub)
	}
	return nw.putBlock(buf, true)
}

func (nw *ndbWriter) putBlock(raw []byte, internal bool) uint64 {
	var bid uint64
	if internal {
		bid = nw.allocInternalBID()
	} else {
		bid = nw.allocExternalBID()
	}
	padded := max(((len(raw)+16+63)/64)*64, 64)
	blk := make([]byte, padded)
	copy(blk, raw)
	if !internal {
		EncodeBlock(nw.cryptMethod, bid, blk[:len(raw)])
	}
	ib := nw.allocSpan(uint64(padded))
	tOff := len(blk) - 16
	// #nosec G115 -- [MS-PST] PST block size is <= 8176 bytes
	binary.LittleEndian.PutUint16(blk[tOff:tOff+2], uint16(len(raw)))
	binary.LittleEndian.PutUint16(blk[tOff+2:tOff+4], ComputeSig(ib, bid))
	binary.LittleEndian.PutUint32(blk[tOff+4:tOff+8], ComputeCRC(blk[:len(raw)]))
	binary.LittleEndian.PutUint64(blk[tOff+8:tOff+16], bid)
	// #nosec G115 -- [MS-PST] PST block size is <= 8176 bytes
	nw.bbt = append(nw.bbt, bbtEntry{bid: bid, ib: ib, cb: uint16(len(raw)), cRef: 2})
	nw.blocks[ib] = blk
	return bid
}

func (nw *ndbWriter) allocSpan(sz uint64) uint64 {
	nw.pos = ((nw.pos + 63) / 64) * 64
	rel := (nw.pos - amapFirstOffset) % amapCoverage
	if rel < 512 || rel+sz > amapCoverage {
		idx := (nw.pos-amapFirstOffset)/amapCoverage + 1
		nextAMap := amapFirstOffset + idx*amapCoverage
		pad := uint64(512)
		if idx%8 == 0 {
			pad = 1024
		}
		nw.pos = nextAMap + pad
	}
	ib := nw.pos
	nw.pos += sz
	return ib
}

func (nw *ndbWriter) addNode(ent nbtEntry) {
	nw.nbt = append(nw.nbt, ent)
}

type btKeyPage struct {
	key uint64
	bid uint64
	ib  uint64
}

func (nw *ndbWriter) finalize() error {
	sort.Slice(nw.nbt, func(i, j int) bool { return nw.nbt[i].nid < nw.nbt[j].nid })
	nbtRoot, err := nw.buildNBTPages()
	if err != nil {
		return err
	}
	bbtRoot, err := nw.buildBBTPages()
	if err != nil {
		return err
	}
	amaps := nw.buildAMaps()
	fileEOF := nw.pos
	if rem := fileEOF % 512; rem != 0 {
		fileEOF += 512 - rem
	}
	hdr := nw.buildHeader(fileEOF, amaps, nbtRoot, bbtRoot)
	return nw.writeStream(fileEOF, hdr, amaps)
}

func (nw *ndbWriter) buildBBTPages() (btKeyPage, error) {
	sort.Slice(nw.bbt, func(i, j int) bool { return nw.bbt[i].bid < nw.bbt[j].bid })
	var leaves []btKeyPage
	for off := 0; off < len(nw.bbt) || off == 0; off += maxLeafBBTCount {
		end := min(off+maxLeafBBTCount, len(nw.bbt))
		var slice []bbtEntry
		if off < len(nw.bbt) {
			slice = nw.bbt[off:end]
		}
		var firstKey uint64
		if len(slice) > 0 {
			firstKey = slice[0].bid
		}
		leaves = append(leaves, nw.emitBBTLeaf(firstKey, slice))
		if end == len(nw.bbt) {
			break
		}
	}
	return nw.buildUpperBTPages(ptypeBBT, leaves), nil
}

func (nw *ndbWriter) emitBBTLeaf(firstKey uint64, entries []bbtEntry) btKeyPage {
	page := make([]byte, 512)
	for i, e := range entries {
		off := i * 24
		binary.LittleEndian.PutUint64(page[off:off+8], e.bid)
		binary.LittleEndian.PutUint64(page[off+8:off+16], e.ib)
		binary.LittleEndian.PutUint16(page[off+16:off+18], e.cb)
		binary.LittleEndian.PutUint16(page[off+18:off+20], e.cRef)
	}
	return nw.stampBTPage(page, ptypeBBT, len(entries), maxLeafBBTCount, 24, 0, firstKey)
}

func (nw *ndbWriter) buildNBTPages() (btKeyPage, error) {
	var leaves []btKeyPage
	for off := 0; off < len(nw.nbt) || off == 0; off += maxLeafNBTCount {
		end := min(off+maxLeafNBTCount, len(nw.nbt))
		var slice []nbtEntry
		if off < len(nw.nbt) {
			slice = nw.nbt[off:end]
		}
		var firstKey uint64
		if len(slice) > 0 {
			firstKey = uint64(slice[0].nid)
		}
		leaves = append(leaves, nw.emitNBTLeaf(firstKey, slice))
		if end == len(nw.nbt) {
			break
		}
	}
	return nw.buildUpperBTPages(ptypeNBT, leaves), nil
}

func (nw *ndbWriter) emitNBTLeaf(firstKey uint64, entries []nbtEntry) btKeyPage {
	page := make([]byte, 512)
	for i, e := range entries {
		off := i * 32
		binary.LittleEndian.PutUint64(page[off:off+8], uint64(e.nid))
		binary.LittleEndian.PutUint64(page[off+8:off+16], e.bidData)
		binary.LittleEndian.PutUint64(page[off+16:off+24], e.bidSub)
		binary.LittleEndian.PutUint32(page[off+24:off+28], e.nidParent)
	}
	return nw.stampBTPage(page, ptypeNBT, len(entries), maxLeafNBTCount, 32, 0, firstKey)
}

func (nw *ndbWriter) buildUpperBTPages(ptype byte, children []btKeyPage) btKeyPage {
	cur := children
	for level := byte(1); len(cur) > 1; level++ {
		var next []btKeyPage
		for off := 0; off < len(cur); off += maxInterBTCount {
			end := min(off+maxInterBTCount, len(cur))
			page := make([]byte, 512)
			for i, c := range cur[off:end] {
				pos := i * 24
				binary.LittleEndian.PutUint64(page[pos:pos+8], c.key)
				binary.LittleEndian.PutUint64(page[pos+8:pos+16], c.bid)
				binary.LittleEndian.PutUint64(page[pos+16:pos+24], c.ib)
			}
			next = append(next, nw.stampBTPage(page, ptype, end-off, maxInterBTCount, 24, level, cur[off].key))
		}
		cur = next
	}
	return cur[0]
}

func (nw *ndbWriter) stampBTPage(page []byte, ptype byte, cEnt, cMax, cbEnt int, level byte, key uint64) btKeyPage {
	// #nosec G115 -- [MS-PST] BTree page counts fit in 1-byte header fields
	page[488] = byte(cEnt)
	// #nosec G115 -- [MS-PST] BTree page counts fit in 1-byte header fields
	page[489] = byte(cMax)
	// #nosec G115 -- [MS-PST] BTree page counts fit in 1-byte header fields
	page[490] = byte(cbEnt)
	page[491] = level
	bid := nw.allocPageBID()
	ib := nw.allocSpan(512)
	page[496], page[497] = ptype, ptype
	binary.LittleEndian.PutUint16(page[498:500], ComputeSig(ib, bid))
	binary.LittleEndian.PutUint32(page[500:504], ComputeCRC(page[:496]))
	binary.LittleEndian.PutUint64(page[504:512], bid)
	nw.blocks[ib] = page
	return btKeyPage{key: key, bid: bid, ib: ib}
}

func (nw *ndbWriter) buildAMaps() map[uint64][]byte {
	amaps := map[uint64][]byte{}
	count := uint64(1)
	if nw.pos > amapFirstOffset {
		count = (nw.pos-amapFirstOffset)/amapCoverage + 1
	}
	for i := range count {
		base := amapFirstOffset + i*amapCoverage
		page := make([]byte, 512)
		markAMapBits(page, 0, 8) // AMap maps its own 512B page
		if i == 0 {
			markAMapBits(page, 8, 8) // PMap at 0x4600
		}
		for ib, data := range nw.blocks {
			if ib >= base && ib < base+amapCoverage {
				// #nosec G115 -- [MS-PST] AMap slot offset fits in int
				startSlot := int((ib - base) / 64)
				numSlots := len(data) / 64
				markAMapBits(page, startSlot, numSlots)
			}
		}
		page[496], page[497] = ptypeAMap, ptypeAMap
		binary.LittleEndian.PutUint32(page[500:504], ComputeCRC(page[:496]))
		binary.LittleEndian.PutUint64(page[504:512], base)
		amaps[base] = page
	}
	return amaps
}

func markAMapBits(page []byte, startSlot, count int) {
	for s := startSlot; s < startSlot+count && s/8 < 496; s++ {
		page[s/8] |= 1 << uint(s%8)
	}
}

func (nw *ndbWriter) buildHeader(fileEOF uint64, amaps map[uint64][]byte, nbtRoot, bbtRoot btKeyPage) []byte {
	hdr := make([]byte, amapFirstOffset)
	copy(hdr[0:4], []byte(pstMagic))
	copy(hdr[8:10], []byte(pstMagicClient))
	binary.LittleEndian.PutUint16(hdr[10:12], 23)
	binary.LittleEndian.PutUint16(hdr[12:14], 19)
	hdr[14], hdr[15] = 1, 1
	binary.LittleEndian.PutUint64(hdr[0x020:0x028], nw.nextPageBID)
	binary.LittleEndian.PutUint32(hdr[0x028:0x02C], 1)
	for i, nid := range nw.rgnid {
		binary.LittleEndian.PutUint32(hdr[0x02C+i*4:0x030+i*4], nid)
	}
	var lastAMap uint64
	for ib := range amaps {
		lastAMap = max(lastAMap, ib)
	}
	stampUnicodeRoot(hdr[0x0B4:], fileEOF, lastAMap, nbtRoot, bbtRoot)
	for i := 0x100; i < 0x200; i++ {
		hdr[i] = 0xFF
	}
	hdr[0x200] = pstSentinel
	hdr[0x201] = nw.cryptMethod
	binary.LittleEndian.PutUint64(hdr[0x204:0x20C], nw.nextDataBID)
	binary.LittleEndian.PutUint32(hdr[0x20C:0x210], ComputeCRC(hdr[8:8+516]))
	binary.LittleEndian.PutUint32(hdr[4:8], ComputeCRC(hdr[8:8+471]))
	return hdr
}

func stampUnicodeRoot(root []byte, fileEOF, lastAMap uint64, nbtRoot, bbtRoot btKeyPage) {
	binary.LittleEndian.PutUint64(root[4:12], fileEOF)
	binary.LittleEndian.PutUint64(root[12:20], lastAMap)
	binary.LittleEndian.PutUint64(root[36:44], nbtRoot.bid)
	binary.LittleEndian.PutUint64(root[44:52], nbtRoot.ib)
	binary.LittleEndian.PutUint64(root[52:60], bbtRoot.bid)
	binary.LittleEndian.PutUint64(root[60:68], bbtRoot.ib)
	root[68] = 2
}

type writeSpan struct {
	ib   uint64
	data []byte
}

func (nw *ndbWriter) writeStream(fileEOF uint64, hdr []byte, amaps map[uint64][]byte) error {
	spans := make([]writeSpan, 0, len(nw.blocks)+len(amaps)+2)
	spans = append(spans, writeSpan{ib: 0, data: hdr})
	for ib, page := range amaps {
		spans = append(spans, writeSpan{ib: ib, data: page})
		if ((ib-amapFirstOffset)/amapCoverage)%8 == 0 {
			spans = append(spans, writeSpan{ib: ib + 512, data: makePMapPage(ib + 512)})
		}
	}
	for ib, blk := range nw.blocks {
		spans = append(spans, writeSpan{ib: ib, data: blk})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].ib < spans[j].ib })
	return emitSpans(nw.w, spans, fileEOF)
}

func makePMapPage(ib uint64) []byte {
	pmap := make([]byte, 512)
	pmap[496], pmap[497] = ptypePMap, ptypePMap
	binary.LittleEndian.PutUint32(pmap[500:504], ComputeCRC(pmap[:496]))
	binary.LittleEndian.PutUint64(pmap[504:512], ib)
	return pmap
}

func emitSpans(w io.Writer, spans []writeSpan, fileEOF uint64) error {
	var cur uint64
	zero := make([]byte, 4096)
	for _, sp := range spans {
		if sp.ib < cur {
			return fmt.Errorf("pst: overlapping write span at %#x < %#x", sp.ib, cur)
		}
		if err := writeZeroPad(w, zero, sp.ib-cur); err != nil {
			return err
		}
		if _, err := w.Write(sp.data); err != nil {
			return err
		}
		cur = sp.ib + uint64(len(sp.data))
	}
	if fileEOF > cur {
		return writeZeroPad(w, zero, fileEOF-cur)
	}
	return nil
}

func writeZeroPad(w io.Writer, zero []byte, n uint64) error {
	for n > 0 {
		// #nosec G115 -- min with len(zero) bounds result to buffer size
		chunk := min(int(n), len(zero))
		if _, err := w.Write(zero[:chunk]); err != nil {
			return err
		}
		n -= uint64(chunk)
	}
	return nil
}
