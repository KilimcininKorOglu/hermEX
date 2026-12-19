package imap

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// mutf7Encoding implements the RFC 3501 §5.1.3 modified UTF-7 base64 alphabet
// (replaces '/' with ',' and omits '=' padding).
var mutf7Encoding = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,").WithPadding(base64.NoPadding)

// encodeMUTF7 converts a UTF-8 mailbox name into RFC 3501 §5.1.3 modified UTF-7.
// Control bytes (<0x80) are left verbatim so cross-protocol literal guards stay intact.
func encodeMUTF7(s string) string {
	var out []byte
	var nonASCII []rune
	flush := func() {
		if len(nonASCII) == 0 {
			return
		}
		out = append(out, '&')
		out = append(out, encodeMUTF7Block(nonASCII)...)
		out = append(out, '-')
		nonASCII = nonASCII[:0]
	}
	for _, r := range s {
		if r < 0x80 {
			flush()
			if r == '&' {
				out = append(out, '&', '-')
			} else {
				out = utf8.AppendRune(out, r)
			}
			continue
		}
		nonASCII = append(nonASCII, r)
	}
	flush()
	return string(out)
}

func encodeMUTF7Block(runes []rune) string {
	u16 := utf16.Encode(runes)
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.BigEndian.PutUint16(buf[i*2:], v)
	}
	return mutf7Encoding.EncodeToString(buf)
}

// decodeMUTF7 decodes an RFC 3501 §5.1.3 modified UTF-7 mailbox name to UTF-8.
func decodeMUTF7(s string) (string, error) {
	var out []byte
	for i := 0; i < len(s); {
		if s[i] != '&' {
			out = append(out, s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], '-')
		if end < 0 {
			return "", fmt.Errorf("%w: unterminated modified UTF-7 sequence", errProtocol)
		}
		seg := s[i+1 : i+1+end]
		if seg == "" {
			out = append(out, '&')
		} else {
			dec, err := decodeMUTF7Block(seg)
			if err != nil {
				return "", err
			}
			out = append(out, dec...)
		}
		i += end + 2
	}
	return string(out), nil
}

func decodeMUTF7Block(seg string) (string, error) {
	raw, err := mutf7Encoding.DecodeString(seg)
	if err != nil || len(raw) == 0 || len(raw)%2 != 0 {
		return "", fmt.Errorf("%w: invalid modified UTF-7 block", errProtocol)
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.BigEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(u16)), nil
}

// mailboxSafeUTF8 reports whether s is valid UTF-8 free of C0, DEL, C1,
// and Unicode line/paragraph separators (RFC 5198 §2 + RFC 6855).
func mailboxSafeUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029
	})
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (c *conn) utf8Mode() bool {
	return c != nil && (c.utf8Accept || c.imap4rev2)
}

func (c *conn) decodeMailboxName(raw string) (string, bool) {
	if c.utf8Mode() {
		return raw, mailboxSafeUTF8(raw)
	}
	decoded := raw
	if strings.Contains(raw, "&") {
		d, err := decodeMUTF7(raw)
		if err != nil {
			return "", false
		}
		decoded = d
	}
	return decoded, mailboxSafeUTF8(decoded)
}

func (c *conn) decodePattern(raw string) (string, bool) {
	if c.utf8Mode() {
		return raw, utf8.ValidString(raw)
	}
	if strings.Contains(raw, "&") {
		d, err := decodeMUTF7(raw)
		if err != nil {
			return "", false
		}
		return d, true
	}
	return raw, true
}

func (c *conn) encodeMailboxName(name string) string {
	if c.utf8Mode() {
		return name
	}
	return encodeMUTF7(name)
}

func (c *conn) wireMailbox(name string) string {
	return c.wireQuoted(c.encodeMailboxName(name))
}

func (c *conn) wireQuoted(s string) string {
	if strings.ContainsAny(s, "\r\n\x00") {
		return literalize(s)
	}
	if isASCII(s) || (c.utf8Mode() && utf8.ValidString(s)) {
		return quoteString(s)
	}
	return literalize(s)
}

func (c *conn) wireString(s string) string {
	if len(s) <= 1024 && !strings.ContainsAny(s, "\r\n\x00") && (isASCII(s) || (c.utf8Mode() && utf8.ValidString(s))) {
		return quoteString(s)
	}
	return literalize(s)
}
