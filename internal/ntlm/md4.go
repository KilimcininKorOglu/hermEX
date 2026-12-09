// Package ntlm implements server-side NTLMv2 authentication and RPC session
// integrity/confidentiality ([MS-NLMP]) plus SPNEGO NTLMSSP token unwrapping.
package ntlm

import (
	"encoding/binary"
	"math/bits"
	"unicode/utf16"
)

// NTHash computes the NT one-way function NTOWFv1 ([MS-NLMP] 3.3.1):
// MD4(UTF-16LE(password)).
func NTHash(password string) [16]byte {
	return MD4Sum(EncodeUTF16LE(password))
}

// EncodeUTF16LE encodes a UTF-8 Go string into little-endian UTF-16 code units.
func EncodeUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

// DecodeUTF16LE decodes little-endian UTF-16 bytes into a Go string.
func DecodeUTF16LE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, n)
	for i := range n {
		units[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(units))
}

// MD4Sum computes the RFC 1320 MD4 message digest required for NTLM NT hashes.
func MD4Sum(data []byte) [16]byte {
	padded := md4Pad(data)
	state := [4]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476}
	for off := 0; off < len(padded); off += 64 {
		md4Block(&state, padded[off:off+64])
	}
	var out [16]byte
	for i, w := range state {
		binary.LittleEndian.PutUint32(out[i*4:], w)
	}
	return out
}

func md4Pad(data []byte) []byte {
	bitLen := uint64(len(data)) * 8
	rem := (len(data) + 1) % 64
	padZeros := (56 - rem + 64) % 64
	out := make([]byte, 0, len(data)+1+padZeros+8)
	out = append(out, data...)
	out = append(out, 0x80)
	out = append(out, make([]byte, padZeros)...)
	return binary.LittleEndian.AppendUint64(out, bitLen)
}

var (
	md4Order1 = [16]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	md4Order2 = [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	md4Order3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
	md4Shift1 = [4]int{3, 7, 11, 19}
	md4Shift2 = [4]int{3, 5, 9, 13}
	md4Shift3 = [4]int{3, 9, 11, 15}
)

func md4Block(state *[4]uint32, blk []byte) {
	var x [16]uint32
	for i := range 16 {
		x[i] = binary.LittleEndian.Uint32(blk[i*4:])
	}
	a, b, c, d := state[0], state[1], state[2], state[3]
	a, b, c, d = md4Round(a, b, c, d, &x, md4Order1, md4Shift1, 0, func(u, v, w uint32) uint32 {
		return (u & v) | (^u & w)
	})
	a, b, c, d = md4Round(a, b, c, d, &x, md4Order2, md4Shift2, 0x5A827999, func(u, v, w uint32) uint32 {
		return (u & v) | (u & w) | (v & w)
	})
	a, b, c, d = md4Round(a, b, c, d, &x, md4Order3, md4Shift3, 0x6ED9EBA1, func(u, v, w uint32) uint32 {
		return u ^ v ^ w
	})
	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d
}

func md4Round(a, b, c, d uint32, x *[16]uint32, order [16]int, shifts [4]int, k uint32, fn func(u, v, w uint32) uint32) (ra, rb, rc, rd uint32) {
	w := [4]uint32{a, b, c, d}
	for i := range 16 {
		p := (4 - (i % 4)) % 4
		u := w[(p+1)%4]
		v := w[(p+2)%4]
		z := w[(p+3)%4]
		sum := w[p] + fn(u, v, z) + x[order[i]] + k
		w[p] = bits.RotateLeft32(sum, shifts[i%4])
	}
	return w[0], w[1], w[2], w[3]
}
