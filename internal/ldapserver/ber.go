// Package ldapserver implements a read-only RFC 4511 LDAPv3 / LDAPS directory
// server backed by hermEX's directory database for PBX, IP phone, and printer GAL exports.
package ldapserver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	defaultMaxMessageBytes = 256 * 1024
	maxBERDepth            = 24

	tagBoolean    byte = 0x01
	tagInteger    byte = 0x02
	tagOctetStr   byte = 0x04
	tagEnumerated byte = 0x0A
	tagSequence   byte = 0x30
	tagSet        byte = 0x31

	appBindRequest       byte = 0x60
	appBindResponse      byte = 0x61
	appUnbindRequest     byte = 0x42
	appSearchRequest     byte = 0x63
	appSearchResultEntry byte = 0x64
	appSearchResultDone  byte = 0x65
	appModifyRequest     byte = 0x66
	appModifyResponse    byte = 0x67
	appAddRequest        byte = 0x68
	appAddResponse       byte = 0x69
	appDelRequest        byte = 0x4A
	appDelResponse       byte = 0x6B
	appModifyDNRequest   byte = 0x6C
	appModifyDNResponse  byte = 0x6D
	appCompareRequest    byte = 0x6E
	appCompareResponse   byte = 0x6F
	appAbandonRequest    byte = 0x50
	appExtendedRequest   byte = 0x77
	appExtendedResponse  byte = 0x78
)

var (
	errBERTruncated = errors.New("ldapserver: truncated BER element")
	errBERTooLarge  = errors.New("ldapserver: BER message exceeds limit")
	errBERIndef     = errors.New("ldapserver: indefinite BER length unsupported")
	errBERDepth     = errors.New("ldapserver: BER nesting too deep")
	errBERType      = errors.New("ldapserver: unexpected BER tag")
)

type berNode struct {
	tag   byte
	value []byte
	items []berNode
}

func readBERPacket(r io.Reader, maxBytes int) (berNode, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxMessageBytes
	}
	var tagBuf [1]byte
	if _, err := io.ReadFull(r, tagBuf[:]); err != nil {
		return berNode{}, err
	}
	length, err := readBERLengthStream(r, maxBytes)
	if err != nil {
		return berNode{}, err
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return berNode{}, err
	}
	return decodeBERNode(tagBuf[0], body, 0)
}

func readBERLengthStream(r io.Reader, maxBytes int) (int, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	if first[0]&0x80 == 0 {
		return checkBERLen(int(first[0]), maxBytes)
	}
	n := int(first[0] & 0x7F)
	if n == 0 {
		return 0, errBERIndef
	}
	if n > 4 {
		return 0, errBERTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, err
	}
	var length uint64
	for _, b := range buf {
		length = (length << 8) | uint64(b)
	}
	// #nosec G115 -- maxBytes is a positive BER decode cap
	if length > uint64(maxBytes) {
		return 0, errBERTooLarge
	}
	return int(length), nil
}

func checkBERLen(length, maxBytes int) (int, error) {
	if length < 0 || length > maxBytes {
		return 0, errBERTooLarge
	}
	return length, nil
}

func decodeBERNode(tag byte, body []byte, depth int) (berNode, error) {
	if depth > maxBERDepth {
		return berNode{}, errBERDepth
	}
	node := berNode{tag: tag, value: body}
	if tag&0x20 == 0 {
		return node, nil
	}
	items, err := decodeBERChildren(body, depth+1)
	if err != nil {
		return berNode{}, err
	}
	node.items = items
	return node, nil
}

func decodeBERChildren(data []byte, depth int) ([]berNode, error) {
	var out []berNode
	pos := 0
	for pos < len(data) {
		tag := data[pos]
		pos++
		length, consumed, err := readBERLengthSlice(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += consumed
		if length > len(data)-pos {
			return nil, errBERTruncated
		}
		child, err := decodeBERNode(tag, data[pos:pos+length], depth)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
		pos += length
	}
	return out, nil
}

func readBERLengthSlice(data []byte) (length, consumed int, err error) {
	if len(data) == 0 {
		return 0, 0, errBERTruncated
	}
	if data[0]&0x80 == 0 {
		return int(data[0]), 1, nil
	}
	n := int(data[0] & 0x7F)
	if n == 0 {
		return 0, 0, errBERIndef
	}
	if n > 4 || len(data) < 1+n {
		return 0, 0, errBERTruncated
	}
	var val uint64
	for i := range n {
		val = (val << 8) | uint64(data[1+i])
	}
	if val > uint64(defaultMaxMessageBytes*4) {
		return 0, 0, errBERTooLarge
	}
	return int(val), 1 + n, nil
}

func (n berNode) asInt() (int64, error) {
	if (n.tag != tagInteger && n.tag != tagEnumerated) || len(n.value) == 0 || len(n.value) > 8 {
		return 0, fmt.Errorf("%w: got 0x%02x", errBERType, n.tag)
	}
	var out int64
	if n.value[0]&0x80 != 0 {
		out = -1
	}
	for _, b := range n.value {
		out = (out << 8) | int64(b)
	}
	return out, nil
}

func (n berNode) asBool() (bool, error) {
	if n.tag != tagBoolean || len(n.value) != 1 {
		return false, errBERType
	}
	return n.value[0] != 0, nil
}

func (n berNode) asString() (string, error) {
	if n.tag != tagOctetStr && n.tag&0xC0 != 0x80 {
		return "", fmt.Errorf("%w: got 0x%02x", errBERType, n.tag)
	}
	return string(n.value), nil
}

func encodeBER(tag byte, content []byte) []byte {
	lenBytes := encodeBERLength(len(content))
	out := make([]byte, 0, 1+len(lenBytes)+len(content))
	out = append(out, tag)
	out = append(out, lenBytes...)
	return append(out, content...)
}

func encodeBERLength(n int) []byte {
	if n < 0x80 {
		// #nosec G115 -- n < 128 short-form BER length
		return []byte{byte(n)}
	}
	var buf [4]byte
	// #nosec G115 -- BER length is non-negative and bounded
	binary.BigEndian.PutUint32(buf[:], uint32(n))
	start := 0
	for start < 3 && buf[start] == 0 {
		start++
	}
	out := make([]byte, 0, 1+(4-start))
	// #nosec G115 -- start is in [0, 3], so 0x80|(4-start) is in [0x81, 0x84]
	out = append(out, byte(0x80|(4-start)))
	return append(out, buf[start:]...)
}

func encodeBERInt(val int64) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], uint64(val))
	start := 0
	for start < 7 {
		if (raw[start] == 0x00 && raw[start+1]&0x80 == 0) ||
			(raw[start] == 0xFF && raw[start+1]&0x80 != 0) {
			start++
			continue
		}
		break
	}
	return encodeBER(tagInteger, raw[start:])
}

func encodeBEREnum(val int) []byte {
	intBytes := encodeBERInt(int64(val))
	intBytes[0] = tagEnumerated
	return intBytes
}

func encodeBEROctet(s string) []byte {
	return encodeBER(tagOctetStr, []byte(s))
}

func encodeLDAPMessage(msgID int64, body []byte) []byte {
	return encodeLDAPMessageWithControls(msgID, body, nil)
}

func encodeLDAPMessageWithControls(msgID int64, body, controls []byte) []byte {
	var inner []byte
	inner = append(inner, encodeBERInt(msgID)...)
	inner = append(inner, body...)
	if len(controls) > 0 {
		inner = append(inner, encodeBER(0xA0, controls)...)
	}
	return encodeBER(tagSequence, inner)
}

func encodeLDAPResultBody(respTag byte, code int, matchedDN, diag string, extra ...[]byte) []byte {
	var inner []byte
	inner = append(inner, encodeBEREnum(code)...)
	inner = append(inner, encodeBEROctet(matchedDN)...)
	inner = append(inner, encodeBEROctet(diag)...)
	for _, ex := range extra {
		inner = append(inner, ex...)
	}
	return encodeBER(respTag, inner)
}
