package pst

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
)

const (
	pstMagic        = "!BDN"
	pstMagicClient  = "SM"
	pstSentinel     = 0x80
	ptypeBBT        = 0x80
	ptypeNBT        = 0x81
	ptypeAMap       = 0x84
	ptypePMap       = 0x83
	maxPSTBlockSize = 8192
	maxPSTTreeDepth = 16
)

type bbtEntry struct {
	bid  uint64
	ib   uint64
	cb   uint16
	cRef uint16
}

type nbtEntry struct {
	nid       uint32
	bidData   uint64
	bidSub    uint64
	nidParent uint32
}

type slEntry struct {
	nid     uint32
	bidData uint64
	bidSub  uint64
}

type ndbReader struct {
	r           io.ReaderAt
	size        int64
	unicode     bool
	cryptMethod byte
	rootNBTIB   uint64
	rootBBTIB   uint64
	bbt         map[uint64]bbtEntry
	nbt         map[uint32]nbtEntry
	nbtOrder    []nbtEntry
}

func openNDB(r io.ReaderAt, size int64) (*ndbReader, error) {
	if r == nil || size < 512 {
		return nil, fmt.Errorf("pst: invalid input size %d", size)
	}
	hdr := make([]byte, 564)
	readLen := min(len(hdr), int(size))
	if _, err := r.ReadAt(hdr[:readLen], 0); err != nil {
		return nil, fmt.Errorf("pst: read header: %w", err)
	}
	ndb, err := parseHeader(hdr[:readLen], r, size)
	if err != nil {
		return nil, err
	}
	if err := ndb.walkBBT(ndb.rootBBTIB, 0); err != nil {
		return nil, err
	}
	if err := ndb.walkNBT(ndb.rootNBTIB, 0); err != nil {
		return nil, err
	}
	return ndb, nil
}

func parseHeader(hdr []byte, r io.ReaderAt, size int64) (*ndbReader, error) {
	if string(hdr[0:4]) != pstMagic || string(hdr[8:10]) != pstMagicClient {
		return nil, fmt.Errorf("pst: invalid magic bytes")
	}
	wVer := binary.LittleEndian.Uint16(hdr[10:12])
	if wVer == 37 {
		return nil, fmt.Errorf("pst: WIP-protected files (wVer=37) are unsupported")
	}
	if ComputeCRC(hdr[8:8+471]) != binary.LittleEndian.Uint32(hdr[4:8]) {
		return nil, fmt.Errorf("pst: header dwCRCPartial mismatch")
	}
	unicode := wVer >= 23
	if !unicode && wVer != 14 && wVer != 15 {
		return nil, fmt.Errorf("pst: unsupported wVer=%d", wVer)
	}
	ndb := &ndbReader{
		r:       r,
		size:    size,
		unicode: unicode,
		bbt:     map[uint64]bbtEntry{},
		nbt:     map[uint32]nbtEntry{},
	}
	if err := ndb.parseHeaderBody(hdr); err != nil {
		return nil, err
	}
	return ndb, nil
}

func (n *ndbReader) parseHeaderBody(hdr []byte) error {
	if n.unicode {
		if len(hdr) < 528 {
			return fmt.Errorf("pst: truncated Unicode header")
		}
		if ComputeCRC(hdr[8:8+516]) != binary.LittleEndian.Uint32(hdr[0x20C:0x210]) {
			return fmt.Errorf("pst: header dwCRCFull mismatch")
		}
		if hdr[0x200] != pstSentinel {
			return fmt.Errorf("pst: invalid header sentinel %#x", hdr[0x200])
		}
		n.cryptMethod = hdr[0x201]
		n.rootNBTIB = binary.LittleEndian.Uint64(hdr[0x0B4+44 : 0x0B4+52])
		n.rootBBTIB = binary.LittleEndian.Uint64(hdr[0x0B4+60 : 0x0B4+68])
	} else {
		if hdr[0x1CC] != pstSentinel {
			return fmt.Errorf("pst: invalid ANSI header sentinel %#x", hdr[0x1CC])
		}
		n.cryptMethod = hdr[0x1CD]
		n.rootNBTIB = uint64(binary.LittleEndian.Uint32(hdr[0xA4+24 : 0xA4+28]))
		n.rootBBTIB = uint64(binary.LittleEndian.Uint32(hdr[0xA4+32 : 0xA4+36]))
	}
	if n.cryptMethod == 0x10 {
		return fmt.Errorf("pst: encrypted/WIP crypt method %#x unsupported", n.cryptMethod)
	}
	return nil
}

func (n *ndbReader) readPage(ib uint64, wantType byte) ([]byte, error) {
	// #nosec G115 -- n.size is non-negative file size
	if ib+512 > uint64(n.size) {
		return nil, fmt.Errorf("pst: page offset %#x exceeds file size %#x", ib, n.size)
	}
	page := make([]byte, 512)
	// #nosec G115 -- ib+512 <= n.size checked above so ib fits in int64
	if _, err := n.r.ReadAt(page, int64(ib)); err != nil {
		return nil, fmt.Errorf("pst: read page %#x: %w", ib, err)
	}
	if err := n.verifyPageTrailer(page, wantType); err != nil {
		return nil, err
	}
	return page, nil
}

func (n *ndbReader) verifyPageTrailer(page []byte, wantType byte) error {
	tOff := 500
	dataLen := 500
	crcOff := 508
	if n.unicode {
		tOff = 496
		dataLen = 496
		crcOff = 500
	}
	if page[tOff] != wantType || page[tOff+1] != wantType {
		return fmt.Errorf("pst: page type %#x/%#x != want %#x", page[tOff], page[tOff+1], wantType)
	}
	gotCRC := binary.LittleEndian.Uint32(page[crcOff : crcOff+4])
	if gotCRC != ComputeCRC(page[:dataLen]) {
		return fmt.Errorf("pst: page CRC mismatch")
	}
	return nil
}

func (n *ndbReader) pageMeta(page []byte) (cEnt, cbEnt, cLevel int) {
	if n.unicode {
		return int(page[488]), int(page[490]), int(page[491])
	}
	return int(page[496]), int(page[498]), int(page[499])
}

func (n *ndbReader) walkBBT(ib uint64, depth int) error {
	if ib == 0 || depth > maxPSTTreeDepth {
		return fmt.Errorf("pst: invalid BBT page %#x depth %d", ib, depth)
	}
	page, err := n.readPage(ib, ptypeBBT)
	if err != nil {
		return err
	}
	cEnt, cbEnt, cLevel := n.pageMeta(page)
	for i := range cEnt {
		off := i * cbEnt
		if off+cbEnt > 496 {
			return fmt.Errorf("pst: BBT entry %d out of page bounds", i)
		}
		if cLevel > 0 {
			childIB := n.readBTChildIB(page[off : off+cbEnt])
			if err := n.walkBBT(childIB, depth+1); err != nil {
				return err
			}
			continue
		}
		ent := n.parseBBTEntry(page[off : off+cbEnt])
		n.bbt[ent.bid&^uint64(1)] = ent
	}
	return nil
}

func (n *ndbReader) walkNBT(ib uint64, depth int) error {
	if ib == 0 || depth > maxPSTTreeDepth {
		return fmt.Errorf("pst: invalid NBT page %#x depth %d", ib, depth)
	}
	page, err := n.readPage(ib, ptypeNBT)
	if err != nil {
		return err
	}
	cEnt, cbEnt, cLevel := n.pageMeta(page)
	for i := range cEnt {
		off := i * cbEnt
		if off+cbEnt > 496 {
			return fmt.Errorf("pst: NBT entry %d out of page bounds", i)
		}
		if cLevel > 0 {
			childIB := n.readBTChildIB(page[off : off+cbEnt])
			if err := n.walkNBT(childIB, depth+1); err != nil {
				return err
			}
			continue
		}
		ent := n.parseNBTEntry(page[off : off+cbEnt])
		n.nbt[ent.nid] = ent
		n.nbtOrder = append(n.nbtOrder, ent)
	}
	return nil
}

func (n *ndbReader) readBTChildIB(rec []byte) uint64 {
	if n.unicode {
		return binary.LittleEndian.Uint64(rec[16:24])
	}
	return uint64(binary.LittleEndian.Uint32(rec[8:12]))
}

func (n *ndbReader) parseBBTEntry(rec []byte) bbtEntry {
	if n.unicode {
		return bbtEntry{
			bid:  binary.LittleEndian.Uint64(rec[0:8]),
			ib:   binary.LittleEndian.Uint64(rec[8:16]),
			cb:   binary.LittleEndian.Uint16(rec[16:18]),
			cRef: binary.LittleEndian.Uint16(rec[18:20]),
		}
	}
	return bbtEntry{
		bid:  uint64(binary.LittleEndian.Uint32(rec[0:4])),
		ib:   uint64(binary.LittleEndian.Uint32(rec[4:8])),
		cb:   binary.LittleEndian.Uint16(rec[8:10]),
		cRef: binary.LittleEndian.Uint16(rec[10:12]),
	}
}

func (n *ndbReader) parseNBTEntry(rec []byte) nbtEntry {
	if n.unicode {
		return nbtEntry{
			// #nosec G115 -- [MS-PST] NBT NID is 32-bit value stored in 64-bit slot
			nid:       uint32(binary.LittleEndian.Uint64(rec[0:8])),
			bidData:   binary.LittleEndian.Uint64(rec[8:16]),
			bidSub:    binary.LittleEndian.Uint64(rec[16:24]),
			nidParent: binary.LittleEndian.Uint32(rec[24:28]),
		}
	}
	return nbtEntry{
		nid:       binary.LittleEndian.Uint32(rec[0:4]),
		bidData:   uint64(binary.LittleEndian.Uint32(rec[4:8])),
		bidSub:    uint64(binary.LittleEndian.Uint32(rec[8:12])),
		nidParent: binary.LittleEndian.Uint32(rec[12:16]),
	}
}

func (n *ndbReader) readSingleBlock(bid uint64) ([]byte, error) {
	ent, ok := n.bbt[bid&^uint64(1)]
	if !ok {
		return nil, fmt.Errorf("pst: missing BID %#x", bid)
	}
	tSize := 12
	if n.unicode {
		tSize = 16
	}
	blkSize := max(((int(ent.cb)+tSize+63)/64)*64, 64)
	// #nosec G115 -- blkSize <= maxPSTBlockSize and n.size is non-negative
	if blkSize > maxPSTBlockSize || ent.ib+uint64(blkSize) > uint64(n.size) {
		return nil, fmt.Errorf("pst: invalid block %#x bounds", bid)
	}
	raw := make([]byte, blkSize)
	// #nosec G115 -- ent.ib+blkSize <= n.size checked above so ent.ib fits in int64
	if _, err := n.r.ReadAt(raw, int64(ent.ib)); err != nil {
		return nil, fmt.Errorf("pst: read block %#x: %w", bid, err)
	}
	if err := n.verifyBlockCRC(raw, int(ent.cb), tSize); err != nil {
		return nil, err
	}
	payload := bytes.Clone(raw[:ent.cb])
	if (bid & 2) == 0 {
		DecodeBlock(n.cryptMethod, ent.bid, payload)
	}
	return payload, nil
}

func (n *ndbReader) verifyBlockCRC(blk []byte, cb, tSize int) error {
	tOff := len(blk) - tSize
	crcOff := tOff + 8
	if n.unicode {
		crcOff = tOff + 4
	}
	gotCRC := binary.LittleEndian.Uint32(blk[crcOff : crcOff+4])
	if gotCRC != ComputeCRC(blk[:cb]) {
		return fmt.Errorf("pst: block CRC mismatch")
	}
	return nil
}

func (n *ndbReader) readDataStream(bid uint64, depth int) ([]byte, error) {
	if bid == 0 {
		return nil, nil
	}
	if depth > maxPSTTreeDepth {
		return nil, fmt.Errorf("pst: data tree depth exceeded")
	}
	blk, err := n.readSingleBlock(bid)
	if err != nil {
		return nil, err
	}
	if (bid & 2) == 0 {
		return blk, nil
	}
	return n.expandXBlock(blk, depth)
}

func (n *ndbReader) expandXBlock(blk []byte, depth int) ([]byte, error) {
	if len(blk) < 8 || blk[0] != 0x01 || (blk[1] != 0x01 && blk[1] != 0x02) {
		return nil, fmt.Errorf("pst: invalid XBLOCK header")
	}
	cEnt := int(binary.LittleEndian.Uint16(blk[2:4]))
	bidBytes := 4
	if n.unicode {
		bidBytes = 8
	}
	if 8+cEnt*bidBytes > len(blk) {
		return nil, fmt.Errorf("pst: truncated XBLOCK entries")
	}
	var out bytes.Buffer
	for i := range cEnt {
		off := 8 + i*bidBytes
		child := readBIDField(blk[off:off+bidBytes], n.unicode)
		part, err := n.readDataStream(child, depth+1)
		if err != nil {
			return nil, err
		}
		if _, err := out.Write(part); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func (n *ndbReader) readSubnodes(bidSub uint64, depth int) (map[uint32]slEntry, error) {
	out := map[uint32]slEntry{}
	if bidSub == 0 {
		return out, nil
	}
	if depth > maxPSTTreeDepth {
		return nil, fmt.Errorf("pst: subnode tree depth exceeded")
	}
	blk, err := n.readSingleBlock(bidSub)
	if err != nil {
		return nil, err
	}
	return n.parseSubnodeBlock(blk, out, depth)
}

func (n *ndbReader) parseSubnodeBlock(blk []byte, out map[uint32]slEntry, depth int) (map[uint32]slEntry, error) {
	if len(blk) < 4 || blk[0] != 0x02 {
		return nil, fmt.Errorf("pst: invalid subnode block")
	}
	cLevel := blk[1]
	cEnt := int(binary.LittleEndian.Uint16(blk[2:4]))
	hdrSize := 4
	if n.unicode {
		hdrSize = 8
	}
	entSize := n.subnodeEntrySize(cLevel)
	if hdrSize+cEnt*entSize > len(blk) {
		return nil, fmt.Errorf("pst: truncated subnode block")
	}
	for i := range cEnt {
		rec := blk[hdrSize+i*entSize : hdrSize+(i+1)*entSize]
		if cLevel == 0 {
			se := n.parseSLEntry(rec)
			out[se.nid] = se
			continue
		}
		childBID := readBIDField(rec[entSize/2:], n.unicode)
		sub, err := n.readSubnodes(childBID, depth+1)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, sub)
	}
	return out, nil
}

func (n *ndbReader) subnodeEntrySize(cLevel byte) int {
	if cLevel == 0 {
		if n.unicode {
			return 24
		}
		return 12
	}
	if n.unicode {
		return 16
	}
	return 8
}

func (n *ndbReader) parseSLEntry(rec []byte) slEntry {
	if n.unicode {
		return slEntry{
			// #nosec G115 -- [MS-PST] BBT NID is 32-bit value stored in 64-bit slot
			nid:     uint32(binary.LittleEndian.Uint64(rec[0:8])),
			bidData: binary.LittleEndian.Uint64(rec[8:16]),
			bidSub:  binary.LittleEndian.Uint64(rec[16:24]),
		}
	}
	return slEntry{
		nid:     binary.LittleEndian.Uint32(rec[0:4]),
		bidData: uint64(binary.LittleEndian.Uint32(rec[4:8])),
		bidSub:  uint64(binary.LittleEndian.Uint32(rec[8:12])),
	}
}

func readBIDField(b []byte, unicode bool) uint64 {
	if unicode {
		return binary.LittleEndian.Uint64(b[:8])
	}
	return uint64(binary.LittleEndian.Uint32(b[:4]))
}
