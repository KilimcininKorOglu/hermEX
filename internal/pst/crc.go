// Package pst implements a pure-Go MS-PST (Outlook Personal Folders) codec
// supporting Unicode PST reading/writing and ANSI PST reading.
package pst

var pstCRCTable = makePSTCRCTable()

func makePSTCRCTable() [256]uint32 {
	var tbl [256]uint32
	for i := range 256 {
		c := uint32(i)
		for range 8 {
			if c&1 != 0 {
				c = 0xEDB88320 ^ (c >> 1)
			} else {
				c >>= 1
			}
		}
		tbl[i] = c
	}
	return tbl
}

// ComputeCRC calculates the MS-PST Section 5.3 CRC-32 checksum without initial
// or final complement.
func ComputeCRC(data []byte) uint32 {
	var crc uint32
	for _, b := range data {
		crc = pstCRCTable[(crc^uint32(b))&0xFF] ^ (crc >> 8)
	}
	return crc
}

// ComputeSig calculates the MS-PST Section 5.5 block or page signature.
func ComputeSig(ib, bid uint64) uint16 {
	v := ib ^ bid
	// #nosec G115 -- [MS-PST] ComputeCRC folds 32-bit value to 16-bit XOR checksum
	return uint16(v>>16) ^ uint16(v)
}
