package sieve

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// decodeEncodedCharacters resolves RFC 5228 §2.4.2.4 ${hex:...} and ${unicode:...}
// sequences when "encoded-character" is enabled. Out-of-grammar sequences stay verbatim;
// syntactically well-formed sequences with surrogate or >0x10FFFF code points fail.
func decodeEncodedCharacters(s string) (string, error) {
	if !strings.Contains(s, "${") {
		return s, nil
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			rep, advance, matched, err := tryDecodeSequence(s[i:])
			if err != nil {
				return "", err
			}
			if matched {
				b = append(b, rep...)
				i += advance
				continue
			}
		}
		b = append(b, s[i])
		i++
	}
	return string(b), nil
}

func tryDecodeSequence(rest string) (rep string, advance int, matched bool, err error) {
	end := strings.IndexByte(rest[2:], '}')
	if end < 0 {
		return "", 0, false, nil
	}
	inner := rest[2 : 2+end]
	// RFC 5228 §2.4.2.4: nested ${hex:...} inside inner leaves outer unclosed at inner's '}'
	if strings.Contains(inner, "${") {
		return "", 0, false, nil
	}
	colon := strings.IndexByte(inner, ':')
	if colon < 0 {
		return "", 0, false, nil
	}
	prefix := strings.ToLower(inner[:colon])
	payload := inner[colon+1:]
	switch prefix {
	case "hex":
		out, ok := parseHexOctets(payload)
		if !ok {
			return "", 0, false, nil
		}
		return out, 2 + end + 1, true, nil
	case "unicode":
		out, ok, uerr := parseUnicodeHex(payload)
		if uerr != nil {
			return "", 0, false, uerr
		}
		if !ok {
			return "", 0, false, nil
		}
		return out, 2 + end + 1, true, nil
	default:
		return "", 0, false, nil
	}
}

func parseHexOctets(payload string) (string, bool) {
	fields := splitBlankTokens(payload)
	if len(fields) == 0 {
		return "", false
	}
	out := make([]byte, 0, len(fields))
	for _, f := range fields {
		if len(f) < 1 || len(f) > 2 {
			return "", false
		}
		v, err := strconv.ParseUint(f, 16, 8)
		if err != nil {
			return "", false
		}
		out = append(out, byte(v))
	}
	return string(out), true
}

func parseUnicodeHex(payload string) (string, bool, error) {
	fields := splitBlankTokens(payload)
	if len(fields) == 0 {
		return "", false, nil
	}
	b := make([]byte, 0, len(fields)*4)
	for _, f := range fields {
		if !allHexDigits(f) {
			return "", false, nil
		}
		v, err := strconv.ParseUint(f, 16, 32)
		if err != nil || v > utf8.MaxRune || (v >= 0xD800 && v <= 0xDFFF) {
			return "", false, fmt.Errorf("invalid unicode code point %q", f)
		}
		b = utf8.AppendRune(b, rune(v))
	}
	return string(b), true, nil
}

func allHexDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func splitBlankTokens(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && isSieveBlank(s[i]) {
			i++
		}
		start := i
		for i < len(s) && !isSieveBlank(s[i]) {
			i++
		}
		if i > start {
			out = append(out, s[start:i])
		}
	}
	return out
}

func isSieveBlank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}
