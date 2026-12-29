package oab

import (
	"fmt"
	"math"
)

const (
	patchVersionHi   uint32 = 3
	patchVersionLo   uint32 = 2
	patchHeaderBytes        = 28
	patchBlockHdrLen        = 16
	patchTargetMax          = 240 * 1024 // keeps PATCH_BLK size + framing strictly <= oabBlockMax
	lzxdChunkMax            = 32768
	lzxdBlockUncomp         = 3
)

type lzxdBitWriter struct {
	buf      []byte
	word     uint16
	bitsLeft int
}

func newLZXDBitWriter() *lzxdBitWriter {
	return &lzxdBitWriter{bitsLeft: 16}
}

func (w *lzxdBitWriter) writeBit(bit uint32) {
	if bit != 0 {
		w.word |= 1 << (w.bitsLeft - 1)
	}
	w.bitsLeft--
	if w.bitsLeft == 0 {
		w.buf = appendU16(w.buf, w.word)
		w.word = 0
		w.bitsLeft = 16
	}
}

func (w *lzxdBitWriter) writeBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.writeBit((val >> i) & 1)
	}
}

// alignUncompressed writes [1..16] zero bits to advance to a 16-bit word boundary
// as required by [MS-PATCH] §2.3.2.1.
func (w *lzxdBitWriter) alignUncompressed() {
	n := w.bitsLeft
	if n == 0 {
		n = 16
	}
	w.writeBits(0, n)
}

// EncodeLZXDUncompressed encodes targetBlock as [MS-PATCH] LZXD uncompressed chunks
// (Block Type = 3) with E8 call translation disabled.
func EncodeLZXDUncompressed(targetBlock []byte) []byte {
	if len(targetBlock) == 0 {
		return encodeLZXDChunk(nil, true)
	}
	var out []byte
	for off := 0; off < len(targetBlock); off += lzxdChunkMax {
		end := min(off+lzxdChunkMax, len(targetBlock))
		out = append(out, encodeLZXDChunk(targetBlock[off:end], off == 0)...)
	}
	return out
}

func encodeLZXDChunk(chunk []byte, firstChunk bool) []byte {
	bw := newLZXDBitWriter()
	if firstChunk {
		bw.writeBit(0) // E8 translation disabled
	}
	bw.writeBits(lzxdBlockUncomp, 3)
	// #nosec G115 -- len(chunk) is at most 32768
	bw.writeBits(uint32(len(chunk)), 24)
	bw.alignUncompressed()

	body := make([]byte, 0, len(bw.buf)+12+len(chunk)+1)
	body = append(body, bw.buf...)
	body = appendU32(body, 1) // R0
	body = appendU32(body, 1) // R1
	body = appendU32(body, 1) // R2
	body = append(body, chunk...)
	if len(chunk)%2 == 1 {
		body = append(body, 0)
	}
	framed := make([]byte, 0, 2+len(body))
	// #nosec G115 -- chunk size is at most 32768 + 18 framing bytes
	framed = appendU16(framed, uint16(len(body)))
	return append(framed, body...)
}

type lzxdBitReader struct {
	data     []byte
	bytePos  int
	word     uint16
	bitsLeft int
}

func newLZXDBitReader(data []byte) *lzxdBitReader {
	return &lzxdBitReader{data: data}
}

func (r *lzxdBitReader) readBit() (uint32, error) {
	if r.bitsLeft == 0 {
		if r.bytePos+2 > len(r.data) {
			return 0, fmt.Errorf("oab: unexpected EOF reading LZXD bitstream")
		}
		r.word = readU16(r.data[r.bytePos : r.bytePos+2])
		r.bytePos += 2
		r.bitsLeft = 16
	}
	r.bitsLeft--
	return uint32((r.word >> r.bitsLeft) & 1), nil
}

func (r *lzxdBitReader) readBits(n int) (uint32, error) {
	var out uint32
	for range n {
		bit, err := r.readBit()
		if err != nil {
			return 0, err
		}
		out = (out << 1) | bit
	}
	return out, nil
}

func (r *lzxdBitReader) finishPadding() error {
	n := r.bitsLeft
	if n == 0 {
		n = 16
	}
	for range n {
		if _, err := r.readBit(); err != nil {
			return err
		}
	}
	return nil
}

// DecodeLZXDUncompressed decodes LZXD uncompressed chunks ([MS-PATCH] §2.3.2.1).
func DecodeLZXDUncompressed(stream []byte, expectedSize int) ([]byte, error) {
	out := make([]byte, 0, max(expectedSize, 0))
	pos := 0
	for chunkIdx := 0; pos < len(stream); chunkIdx++ {
		if pos+2 > len(stream) {
			return nil, fmt.Errorf("oab: truncated LZXD chunk size at %d", pos)
		}
		chunkLen := int(readU16(stream[pos : pos+2]))
		pos += 2
		if pos+chunkLen > len(stream) {
			return nil, fmt.Errorf("oab: truncated LZXD chunk body at %d", pos)
		}
		raw, err := decodeLZXDChunk(stream[pos:pos+chunkLen], chunkIdx == 0)
		if err != nil {
			return nil, err
		}
		out = append(out, raw...)
		pos += chunkLen
	}
	if len(out) != expectedSize {
		return nil, fmt.Errorf("oab: decoded %d bytes, expected %d", len(out), expectedSize)
	}
	return out, nil
}

func decodeLZXDChunk(chunk []byte, firstChunk bool) ([]byte, error) {
	br := newLZXDBitReader(chunk)
	if firstChunk {
		e8, err := br.readBit()
		if err != nil {
			return nil, err
		}
		if e8 != 0 {
			if _, err := br.readBits(32); err != nil {
				return nil, err
			}
		}
	}
	blkType, err := br.readBits(3)
	if err != nil {
		return nil, err
	}
	if blkType != lzxdBlockUncomp {
		return nil, fmt.Errorf("oab: unsupported LZXD block type %d", blkType)
	}
	blkSize, err := br.readBits(24)
	if err != nil {
		return nil, err
	}
	if err := br.finishPadding(); err != nil {
		return nil, err
	}
	need := br.bytePos + 12 + int(blkSize)
	if len(chunk) < need {
		return nil, fmt.Errorf("oab: LZXD uncompressed chunk truncated")
	}
	return chunk[br.bytePos+12 : need], nil
}

// BuildDiffPatch generates an [MS-OXOAB] §2.10 Differential Patch file
// transforming oldFull into newFull.
func BuildDiffPatch(oldFull, newFull []byte) ([]byte, error) {
	if len(oldFull) < 12 || len(newFull) < 12 {
		return nil, fmt.Errorf("oab: full details files must include 12-byte OAB_HDR")
	}
	blocks := splitPatchRanges(len(oldFull), len(newFull))
	out := make([]byte, 0, patchHeaderBytes+len(newFull)+len(blocks)*64)
	out = appendU32(out, patchVersionHi)
	out = appendU32(out, patchVersionLo)
	out = appendU32(out, oabBlockMax)
	// #nosec G115 -- OAB file lengths fit unsigned 32-bit spec fields
	out = appendU32(out, uint32(len(oldFull)))
	// #nosec G115 -- OAB file lengths fit unsigned 32-bit spec fields
	out = appendU32(out, uint32(len(newFull)))
	out = appendU32(out, oabCRC32(oldFull[12:]))
	out = appendU32(out, oabCRC32(newFull[12:]))

	for i := range blocks {
		b := blocks[i]
		srcBlk := oldFull[b.srcStart:b.srcEnd]
		tgtBlk := newFull[b.tgtStart:b.tgtEnd]
		lzxdData := EncodeLZXDUncompressed(tgtBlk)
		// #nosec G115 -- block sizes bounded by oabBlockMax
		out = appendU32(out, uint32(len(lzxdData)))
		// #nosec G115 -- block sizes bounded by oabBlockMax
		out = appendU32(out, uint32(len(tgtBlk)))
		// #nosec G115 -- block sizes bounded by oabBlockMax
		out = appendU32(out, uint32(len(srcBlk)))
		out = appendU32(out, oabCRC32(tgtBlk))
		out = append(out, lzxdData...)
	}
	return out, nil
}

type patchBlockRange struct {
	srcStart, srcEnd int
	tgtStart, tgtEnd int
}

func splitPatchRanges(srcLen, tgtLen int) []patchBlockRange {
	srcN := (srcLen + patchTargetMax - 1) / patchTargetMax
	tgtN := (tgtLen + patchTargetMax - 1) / patchTargetMax
	n := max(max(srcN, tgtN), 1)
	ranges := make([]patchBlockRange, n)
	for i := range n {
		ranges[i] = patchBlockRange{
			srcStart: (srcLen * i) / n,
			srcEnd:   (srcLen * (i + 1)) / n,
			tgtStart: (tgtLen * i) / n,
			tgtEnd:   (tgtLen * (i + 1)) / n,
		}
	}
	return ranges
}

// ApplyDiffPatch applies an [MS-OXOAB] §2.10 Differential Patch file to oldFull
// and verifies source/target sizes and CRCs.
func ApplyDiffPatch(oldFull, patchBytes []byte) ([]byte, error) {
	if len(oldFull) < 12 || len(patchBytes) < patchHeaderBytes {
		return nil, fmt.Errorf("oab: diff patch input truncated")
	}
	srcSize, tgtSize, tgtCRC, err := validatePatchSource(oldFull, patchBytes[:patchHeaderBytes])
	if err != nil {
		return nil, err
	}
	out, srcConsumed, err := applyPatchBlocks(patchBytes[patchHeaderBytes:], int(tgtSize))
	if err != nil {
		return nil, err
	}
	return finalizePatchedOutput(out, srcConsumed, srcSize, tgtSize, tgtCRC)
}

func validatePatchSource(oldFull, hdr []byte) (srcSize, tgtSize, tgtCRC uint32, err error) {
	srcSize, tgtSize, srcCRC, tgtCRC, err := parsePatchHeader(hdr)
	if err != nil {
		return 0, 0, 0, err
	}
	// #nosec G115 -- OAB file size is bounded well below uint32 max
	if uint32(len(oldFull)) != srcSize || oabCRC32(oldFull[12:]) != srcCRC {
		return 0, 0, 0, fmt.Errorf("oab: source file mismatch for diff patch")
	}
	return srcSize, tgtSize, tgtCRC, nil
}

func finalizePatchedOutput(out []byte, srcConsumed int, srcSize, tgtSize, tgtCRC uint32) ([]byte, error) {
	if srcConsumed != int(srcSize) || len(out) != int(tgtSize) {
		return nil, fmt.Errorf("oab: patch consumed src=%d/%d tgt=%d/%d", srcConsumed, srcSize, len(out), tgtSize)
	}
	if len(out) < 12 || oabCRC32(out[12:]) != tgtCRC {
		return nil, fmt.Errorf("oab: patched target CRC mismatch")
	}
	return out, nil
}

func parsePatchHeader(hdr []byte) (srcSize, tgtSize, srcCRC, tgtCRC uint32, err error) {
	if hi, lo := readU32(hdr[0:4]), readU32(hdr[4:8]); hi != patchVersionHi || lo != patchVersionLo {
		return 0, 0, 0, 0, fmt.Errorf("oab: unsupported patch version %d.%d", hi, lo)
	}
	if blkMax := readU32(hdr[8:12]); blkMax == 0 || blkMax > math.MaxInt32 {
		return 0, 0, 0, 0, fmt.Errorf("oab: invalid patch ulBlockMax %d", blkMax)
	}
	return readU32(hdr[12:16]), readU32(hdr[16:20]), readU32(hdr[20:24]), readU32(hdr[24:28]), nil
}

func applyPatchBlocks(body []byte, capHint int) ([]byte, int, error) {
	out := make([]byte, 0, max(capHint, 0))
	pos := 0
	srcConsumed := 0
	for pos < len(body) {
		if pos+patchBlockHdrLen > len(body) {
			return nil, 0, fmt.Errorf("oab: truncated patch block header at %d", pos)
		}
		patchSize := int(readU32(body[pos : pos+4]))
		targetSize := int(readU32(body[pos+4 : pos+8]))
		srcSize := int(readU32(body[pos+8 : pos+12]))
		wantCRC := readU32(body[pos+12 : pos+16])
		pos += patchBlockHdrLen
		if pos+patchSize > len(body) {
			return nil, 0, fmt.Errorf("oab: truncated patch block payload at %d", pos)
		}
		decoded, err := DecodeLZXDUncompressed(body[pos:pos+patchSize], targetSize)
		if err != nil {
			return nil, 0, err
		}
		if gotCRC := oabCRC32(decoded); gotCRC != wantCRC {
			return nil, 0, fmt.Errorf("oab: patch block CRC %#08x != %#08x", gotCRC, wantCRC)
		}
		out = append(out, decoded...)
		srcConsumed += srcSize
		pos += patchSize
	}
	return out, srcConsumed, nil
}
