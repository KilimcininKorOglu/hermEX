package oab

import "hash/crc32"

const oabBlockMax = 0x00040000 // 256 KiB ([MS-OXOAB] §2.10.1, §2.11.1)

// oabCRC32 computes the CRC-32 checksum used by [MS-OXOAB] §2: IEEE 802.3
// polynomial 0xEDB88320 seeded with 0xFFFFFFFF without a final XOR inversion.
func oabCRC32(data []byte) uint32 {
	return ^crc32.ChecksumIEEE(data)
}

func appendU16(dst []byte, v uint16) []byte {
	// #nosec G115 -- little-endian uint16 byte extraction
	return append(dst, byte(v), byte(v>>8))
}

func appendU32(dst []byte, v uint32) []byte {
	// #nosec G115 -- little-endian uint32 byte extraction
	return append(dst, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func readU16(b []byte) uint16 {
	return uint16(b[0]) | uint16(b[1])<<8
}

func readU32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func putU32(dst []byte, v uint32) {
	// #nosec G115 -- little-endian uint32 byte extraction
	dst[0] = byte(v)
	// #nosec G115 -- little-endian uint32 byte extraction
	dst[1] = byte(v >> 8)
	// #nosec G115 -- little-endian uint32 byte extraction
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}
