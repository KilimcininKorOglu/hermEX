// Package webauthn implements server-side W3C WebAuthn (Level 2/3), RFC 8949
// CBOR decoding/encoding, and RFC 9052/9053 COSE public key verification using Go
// standard library cryptography primitives.
package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

const (
	maxCBORDepth    = 16
	maxCBORItems    = 4096
	maxCBORBytesLen = 65536
)

// ErrInvalidCBOR indicates malformed or disallowed CBOR input.
var ErrInvalidCBOR = errors.New("webauthn: invalid CBOR")

// DecodeCBOR parses a single complete CBOR item and rejects trailing bytes.
func DecodeCBOR(data []byte) (any, error) {
	val, rest, err := DecodeCBORPrefix(data)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes", ErrInvalidCBOR)
	}
	return val, nil
}

// DecodeCBORPrefix parses the next CBOR item from data and returns any remaining
// bytes, which WebAuthn authData uses because the credential public key sits at
// the end of binary authData (and attestation may trail it).
func DecodeCBORPrefix(data []byte) (any, []byte, error) {
	dec := cborDecoder{buf: data}
	val, err := dec.readItem(0)
	if err != nil {
		return nil, nil, err
	}
	return val, dec.buf[dec.pos:], nil
}

type cborDecoder struct {
	buf   []byte
	pos   int
	items int
}

func (d *cborDecoder) readByte() (byte, error) {
	if d.pos >= len(d.buf) {
		return 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidCBOR)
	}
	b := d.buf[d.pos]
	d.pos++
	return b, nil
}

func (d *cborDecoder) readBytes(n int) ([]byte, error) {
	if n < 0 || n > maxCBORBytesLen || n > len(d.buf)-d.pos {
		return nil, fmt.Errorf("%w: length out of bounds", ErrInvalidCBOR)
	}
	out := make([]byte, n)
	copy(out, d.buf[d.pos:d.pos+n])
	d.pos += n
	return out, nil
}

func (d *cborDecoder) readUint(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := d.readByte()
		return uint64(b), err
	case ai == 25:
		bs, err := d.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(bs)), nil
	case ai == 26:
		bs, err := d.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(bs)), nil
	case ai == 27:
		bs, err := d.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(bs), nil
	default:
		// AI 28..30 reserved, AI 31 indefinite length (forbidden in WebAuthn CTAP2 canonical CBOR).
		return 0, fmt.Errorf("%w: unsupported additional info %d", ErrInvalidCBOR, ai)
	}
}

func (d *cborDecoder) readItem(depth int) (any, error) {
	if depth > maxCBORDepth {
		return nil, fmt.Errorf("%w: nesting limit exceeded", ErrInvalidCBOR)
	}
	d.items++
	if d.items > maxCBORItems {
		return nil, fmt.Errorf("%w: item limit exceeded", ErrInvalidCBOR)
	}
	ib, err := d.readByte()
	if err != nil {
		return nil, err
	}
	major := ib >> 5
	ai := ib & 0x1f
	return d.readMajor(major, ai, depth)
}

func (d *cborDecoder) readMajor(major, ai byte, depth int) (any, error) {
	switch major {
	case 0:
		return d.readUint(ai)
	case 1:
		return d.readNegInt(ai)
	case 2:
		return d.readByteString(ai)
	case 3:
		return d.readTextString(ai)
	case 4:
		return d.readArray(ai, depth)
	case 5:
		return d.readMap(ai, depth)
	case 7:
		return d.readSimple(ai)
	default:
		return nil, fmt.Errorf("%w: unsupported major type %d", ErrInvalidCBOR, major)
	}
}

func (d *cborDecoder) readNegInt(ai byte) (int64, error) {
	v, err := d.readUint(ai)
	if err != nil {
		return 0, err
	}
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("%w: negative integer overflow", ErrInvalidCBOR)
	}
	return -1 - int64(v), nil
}

func (d *cborDecoder) readByteString(ai byte) ([]byte, error) {
	n, err := d.readUint(ai)
	if err != nil {
		return nil, err
	}
	if n > maxCBORBytesLen {
		return nil, fmt.Errorf("%w: byte string too large", ErrInvalidCBOR)
	}
	return d.readBytes(int(n))
}

func (d *cborDecoder) readTextString(ai byte) (string, error) {
	bs, err := d.readByteString(ai)
	if err != nil {
		return "", err
	}
	return string(bs), nil
}

func (d *cborDecoder) readArray(ai byte, depth int) ([]any, error) {
	n, err := d.readUint(ai)
	if err != nil {
		return nil, err
	}
	if n > maxCBORItems {
		return nil, fmt.Errorf("%w: array too large", ErrInvalidCBOR)
	}
	out := make([]any, 0, n)
	for i := uint64(0); i < n; i++ {
		item, err := d.readItem(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (d *cborDecoder) readMap(ai byte, depth int) (map[any]any, error) {
	n, err := d.readUint(ai)
	if err != nil {
		return nil, err
	}
	if n > maxCBORItems {
		return nil, fmt.Errorf("%w: map too large", ErrInvalidCBOR)
	}
	out := make(map[any]any, n)
	for i := uint64(0); i < n; i++ {
		k, err := d.readItem(depth + 1)
		if err != nil {
			return nil, err
		}
		if !isComparableCBORKey(k) {
			return nil, fmt.Errorf("%w: uncomparable map key", ErrInvalidCBOR)
		}
		v, err := d.readItem(depth + 1)
		if err != nil {
			return nil, err
		}
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("%w: duplicate map key", ErrInvalidCBOR)
		}
		out[k] = v
	}
	return out, nil
}

func isComparableCBORKey(k any) bool {
	switch k.(type) {
	case uint64, int64, string, bool:
		return true
	default:
		return false
	}
}

func (d *cborDecoder) readSimple(ai byte) (any, error) {
	switch ai {
	case 20:
		return false, nil
	case 21:
		return true, nil
	case 22:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: unsupported simple value %d", ErrInvalidCBOR, ai)
	}
}

// EncodeCBOR encodes Go primitives (uint64, int64, int, []byte, string, []any,
// map[any]any, map[int64]any, map[string]any, bool) into canonical CBOR bytes.
func EncodeCBOR(v any) ([]byte, error) {
	var out []byte
	return appendCBOR(out, v, 0)
}

func appendCBOR(out []byte, v any, depth int) ([]byte, error) {
	if depth > maxCBORDepth {
		return nil, fmt.Errorf("%w: encode depth exceeded", ErrInvalidCBOR)
	}
	if primitive, ok := appendCBORPrimitive(out, v); ok {
		return primitive, nil
	}
	switch x := v.(type) {
	case []any:
		return appendCBORArray(out, x, depth)
	case map[int64]any:
		return appendCBORIntMap(out, x, depth)
	case map[string]any:
		return appendCBORStringMap(out, x, depth)
	default:
		return nil, fmt.Errorf("%w: unsupported encode type %T", ErrInvalidCBOR, v)
	}
}

func appendCBORPrimitive(out []byte, v any) ([]byte, bool) {
	switch x := v.(type) {
	case uint64:
		return appendCBORHeader(out, 0, x), true
	case int:
		return appendCBORSigned(out, int64(x)), true
	case int64:
		return appendCBORSigned(out, x), true
	case []byte:
		out = appendCBORHeader(out, 2, uint64(len(x)))
		return append(out, x...), true
	case string:
		out = appendCBORHeader(out, 3, uint64(len(x)))
		return append(out, x...), true
	case bool:
		return appendCBORBool(out, x), true
	default:
		return nil, false
	}
}

func appendCBORSigned(out []byte, n int64) []byte {
	if n >= 0 {
		return appendCBORHeader(out, 0, uint64(n))
	}
	return appendCBORHeader(out, 1, uint64(-1-n))
}

func appendCBORBool(out []byte, b bool) []byte {
	if b {
		return append(out, 0xf5)
	}
	return append(out, 0xf4)
}

func appendCBORArray(out []byte, arr []any, depth int) ([]byte, error) {
	out = appendCBORHeader(out, 4, uint64(len(arr)))
	for _, item := range arr {
		var err error
		out, err = appendCBOR(out, item, depth+1)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendCBORIntMap(out []byte, m map[int64]any, depth int) ([]byte, error) {
	keys := make([]int64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Deterministic key ordering by encoded key bytes (CTAP2 canonical CBOR).
	sort.Slice(keys, func(i, j int) bool {
		return cborLess(appendCBORSigned(nil, keys[i]), appendCBORSigned(nil, keys[j]))
	})
	out = appendCBORHeader(out, 5, uint64(len(keys)))
	for _, k := range keys {
		out = appendCBORSigned(out, k)
		var err error
		out, err = appendCBOR(out, m[k], depth+1)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendCBORStringMap(out []byte, m map[string]any, depth int) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return keys[i] < keys[j]
	})
	out = appendCBORHeader(out, 5, uint64(len(keys)))
	for _, k := range keys {
		out = appendCBORHeader(out, 3, uint64(len(k)))
		out = append(out, k...)
		var err error
		out, err = appendCBOR(out, m[k], depth+1)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func cborLess(a, b []byte) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return string(a) < string(b)
}

func appendCBORHeader(out []byte, major byte, val uint64) []byte {
	prefix := major << 5
	switch {
	case val < 24:
		return append(out, prefix|byte(val))
	case val <= math.MaxUint8:
		return append(out, prefix|24, byte(val))
	case val <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, prefix|25), uint16(val))
	case val <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, prefix|26), uint32(val))
	default:
		return binary.BigEndian.AppendUint64(append(out, prefix|27), val)
	}
}

func cborInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), true
		}
	case int:
		return int64(x), true
	}
	return 0, false
}

func cborMapInt(m map[any]any, key int64) (any, bool) {
	if key >= 0 {
		if v, ok := m[uint64(key)]; ok {
			return v, true
		}
		return nil, false
	}
	v, ok := m[key]
	return v, ok
}
