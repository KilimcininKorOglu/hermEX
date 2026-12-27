package imap

import (
	"bytes"
	"io"
	stdmime "mime"
	"regexp"
	"strings"
)

var encodedWordPattern = regexp.MustCompile(`=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=`)

// convertEncodedWordsInHeaders decodes RFC 2047 encoded-words in raw header
// lines and re-encodes them in p.charset per RFC 5259 section 6. Any word whose
// source charset or encoding cannot be decoded is left intact.
func convertEncodedWordsInHeaders(raw string, p convertParams) (string, string) {
	dec := stdmime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			b, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			txt, ok := decodeBytesStrict(b, charset)
			if !ok {
				return nil, errProtocol
			}
			return bytes.NewReader([]byte(txt)), nil
		},
	}
	var errMsg string
	out := encodedWordPattern.ReplaceAllStringFunc(raw, func(token string) string {
		if errMsg != "" {
			return token
		}
		decoded, err := dec.Decode(token)
		if err != nil {
			return token // RFC 5259 §6: leave unrecognized encoded-words intact
		}
		encoded, encodeErr := encodeHeaderWord(decoded, p)
		if encodeErr != "" {
			errMsg = encodeErr
			return token
		}
		return encoded
	})
	if errMsg != "" {
		return "", errMsg
	}
	return out, ""
}

func encodeHeaderWord(decoded string, p convertParams) (string, string) {
	if isASCII(decoded) {
		return decoded, ""
	}
	targetBytes, errMsg := encodeStringStrict(decoded, p.charset, p.replacement, p.hasReplace)
	if errMsg != "" {
		return "", errMsg
	}
	if strings.EqualFold(p.charset, "us-ascii") || strings.EqualFold(p.charset, "ascii") {
		return string(targetBytes), ""
	}
	return formatQEncodedWord(p.charset, targetBytes), ""
}

func formatQEncodedWord(charset string, data []byte) string {
	const hexDigits = "0123456789ABCDEF"
	var b []byte
	b = append(b, "=?"...)
	b = append(b, strings.ToUpper(charset)...)
	b = append(b, "?Q?"...)
	for _, ch := range data {
		b = appendQByte(b, ch, hexDigits)
	}
	b = append(b, "?="...)
	return string(b)
}

func appendQByte(b []byte, ch byte, hexDigits string) []byte {
	if ch == ' ' {
		return append(b, '_')
	}
	if ch >= 0x21 && ch <= 0x7e && ch != '=' && ch != '?' && ch != '_' {
		return append(b, ch)
	}
	return append(b, '=', hexDigits[ch>>4], hexDigits[ch&0x0f])
}
