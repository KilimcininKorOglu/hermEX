package oab

import (
	"fmt"
	"math"
)

const (
	lzxVersionHi   uint32 = 3
	lzxVersionLo   uint32 = 1
	lzxFlagRaw     uint32 = 0x00000000
	lzxHeaderBytes        = 16
	lzxBlockHdrLen        = 16
)

// WrapLZX wraps an uncompressed OABv4 Full Details or Display Template payload
// into [MS-OXOAB] §2.11 LZX_HDR + 1*LZX_BLK frames using verbatim blocks
// (ulFlags = 0x00000000).
func WrapLZX(uncompressed []byte) []byte {
	out := make([]byte, 0, lzxHeaderBytes+len(uncompressed)+lzxBlockHdrLen)
	out = appendU32(out, lzxVersionHi)
	out = appendU32(out, lzxVersionLo)
	out = appendU32(out, oabBlockMax)
	// #nosec G115 -- bounded file size within 32-bit OAB container spec
	out = appendU32(out, uint32(len(uncompressed)))

	if len(uncompressed) == 0 {
		return appendLZXBlock(out, nil)
	}
	for off := 0; off < len(uncompressed); off += oabBlockMax {
		end := min(off+oabBlockMax, len(uncompressed))
		out = appendLZXBlock(out, uncompressed[off:end])
	}
	return out
}

func appendLZXBlock(dst, blk []byte) []byte {
	// #nosec G115 -- blk length is at most oabBlockMax (256 KiB)
	sz := uint32(len(blk))
	dst = appendU32(dst, lzxFlagRaw)
	dst = appendU32(dst, sz)
	dst = appendU32(dst, sz)
	dst = appendU32(dst, oabCRC32(blk))
	return append(dst, blk...)
}

// UnwrapLZX decodes an uncompressed-block LZX container ([MS-OXOAB] §2.11)
// and validates its target size and per-block CRC-32 checksums.
func UnwrapLZX(compressed []byte) ([]byte, error) {
	targetSize, off, err := parseLZXHeader(compressed)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, targetSize)
	for off < len(compressed) {
		blk, nextOff, err := readLZXBlock(compressed, off)
		if err != nil {
			return nil, err
		}
		out = append(out, blk...)
		off = nextOff
	}
	// #nosec G115 -- LZX output buffer is capped well below uint32 max
	if uint32(len(out)) != targetSize {
		return nil, fmt.Errorf("oab: lzx decoded %d bytes, header expects %d", len(out), targetSize)
	}
	return out, nil
}

func parseLZXHeader(b []byte) (targetSize uint32, off int, err error) {
	if len(b) < lzxHeaderBytes {
		return 0, 0, fmt.Errorf("oab: lzx header truncated (%d bytes)", len(b))
	}
	if hi, lo := readU32(b[0:4]), readU32(b[4:8]); hi != lzxVersionHi || lo != lzxVersionLo {
		return 0, 0, fmt.Errorf("oab: unsupported lzx version %d.%d", hi, lo)
	}
	if blkMax := readU32(b[8:12]); blkMax == 0 || blkMax > math.MaxInt32 {
		return 0, 0, fmt.Errorf("oab: invalid lzx ulBlockMax %d", blkMax)
	}
	return readU32(b[12:16]), lzxHeaderBytes, nil
}

func readLZXBlock(b []byte, off int) ([]byte, int, error) {
	if off+lzxBlockHdrLen > len(b) {
		return nil, 0, fmt.Errorf("oab: lzx block header truncated at %d", off)
	}
	flags := readU32(b[off : off+4])
	compSize := readU32(b[off+4 : off+8])
	uncompSize := readU32(b[off+8 : off+12])
	wantCRC := readU32(b[off+12 : off+16])
	off += lzxBlockHdrLen
	if flags != lzxFlagRaw {
		return nil, 0, fmt.Errorf("oab: unsupported lzx block flags %#x", flags)
	}
	if compSize != uncompSize || int(compSize) > oabBlockMax {
		return nil, 0, fmt.Errorf("oab: invalid raw lzx block sizes %d/%d", compSize, uncompSize)
	}
	if off+int(compSize) > len(b) {
		return nil, 0, fmt.Errorf("oab: lzx block payload truncated at %d", off)
	}
	blk := b[off : off+int(compSize)]
	if gotCRC := oabCRC32(blk); gotCRC != wantCRC {
		return nil, 0, fmt.Errorf("oab: lzx block crc %#08x != %#08x", gotCRC, wantCRC)
	}
	return blk, off + int(compSize), nil
}
