package textextract

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

type pdfCMap map[uint32]string

func extractPDFText(raw []byte) string {
	if !bytes.Contains(raw[:min(len(raw), 1024)], []byte("%PDF-")) {
		return ""
	}
	// Quick bail-out for encrypted PDFs whose strings are ciphered.
	if bytes.Contains(raw, []byte("/Encrypt")) {
		return ""
	}
	streams := collectPDFStreams(raw)
	if len(streams) == 0 {
		return ""
	}
	cmap := parsePDFCMaps(streams)
	var parts []string
	totalLen := 0
	for _, st := range streams {
		if totalLen >= MaxPDFTextBytes {
			break
		}
		if txt := extractStreamText(st, cmap); txt != "" {
			parts = append(parts, txt)
			totalLen += len(txt) + 1
		}
	}
	return CapUTF8(strings.Join(strings.Fields(strings.Join(parts, " ")), " "), MaxPDFTextBytes)
}

func collectPDFStreams(raw []byte) [][]byte {
	var streams [][]byte
	pos := 0
	for len(streams) < MaxPDFStreams && pos < len(raw) {
		idx := bytes.Index(raw[pos:], []byte("stream"))
		if idx < 0 {
			break
		}
		start := pos + idx + len("stream")
		if start < len(raw) && raw[start] == '\r' {
			start++
		}
		if start >= len(raw) || raw[start] != '\n' {
			pos = start
			continue
		}
		start++
		endRel := bytes.Index(raw[start:], []byte("endstream"))
		if endRel < 0 {
			break
		}
		payload := bytes.TrimRight(raw[start:start+endRel], "\r\n")
		dictWindow := raw[max(0, pos+idx-512) : pos+idx]
		decoded := decodePDFStream(dictWindow, payload)
		if len(decoded) > 0 {
			streams = append(streams, decoded)
		}
		pos = start + endRel + len("endstream")
	}
	return streams
}

func decodePDFStream(dict, payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	if !bytes.Contains(dict, []byte("/FlateDecode")) {
		if len(payload) > MaxPDFStreamBytes {
			return payload[:MaxPDFStreamBytes]
		}
		return payload
	}
	zr, err := zlib.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(zr, int64(MaxPDFStreamBytes)+1))
	if cerr := zr.Close(); cerr != nil && len(data) == 0 {
		return nil
	}
	if err != nil && len(data) == 0 {
		return nil
	}
	if len(data) > MaxPDFStreamBytes {
		data = data[:MaxPDFStreamBytes]
	}
	return data
}

func parsePDFCMaps(streams [][]byte) pdfCMap {
	cmap := make(pdfCMap)
	for _, st := range streams {
		if bytes.Contains(st, []byte("beginbfchar")) || bytes.Contains(st, []byte("beginbfrange")) {
			parseOneCMap(st, cmap)
		}
	}
	return cmap
}

func parseOneCMap(st []byte, cmap pdfCMap) {
	lines := strings.Split(string(st), "\n")
	mode := ""
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		switch trim {
		case "beginbfchar":
			mode = "char"
			continue
		case "beginbfrange":
			mode = "range"
			continue
		case "endbfchar", "endbfrange":
			mode = ""
			continue
		}
		applyCMapLine(mode, trim, cmap)
	}
}

func applyCMapLine(mode, line string, cmap pdfCMap) {
	parts := splitAngleHexTokens(line)
	if mode == "char" && len(parts) >= 2 {
		if src, ok := hexUint32(parts[0]); ok {
			cmap[src] = decodeUTF16BEOrASCII(parts[1])
		}
		return
	}
	if mode == "range" && len(parts) >= 3 {
		applyCMapRange(parts[0], parts[1], parts[2], cmap)
	}
}

func applyCMapRange(loB, hiB, dstB []byte, cmap pdfCMap) {
	lo, ok1 := hexUint32(loB)
	hi, ok2 := hexUint32(hiB)
	dst, ok3 := hexUint32(dstB)
	if !ok1 || !ok2 || !ok3 || hi < lo || hi-lo >= 512 {
		return
	}
	for k := lo; k <= hi; k++ {
		// #nosec G115 -- PDF ToUnicode code point fits in Unicode rune
		cmap[k] = string(rune(dst + (k - lo)))
	}
}

func splitAngleHexTokens(s string) [][]byte {
	var out [][]byte
	for {
		lo := strings.IndexByte(s, '<')
		if lo < 0 {
			return out
		}
		hi := strings.IndexByte(s[lo+1:], '>')
		if hi < 0 {
			return out
		}
		rawHex := strings.Map(stripSpaceRune, s[lo+1:lo+1+hi])
		if len(rawHex)%2 == 1 {
			rawHex += "0"
		}
		if b, err := hex.DecodeString(rawHex); err == nil {
			out = append(out, b)
		}
		s = s[lo+1+hi+1:]
	}
}

func stripSpaceRune(r rune) rune {
	if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
		return -1
	}
	return r
}

func hexUint32(b []byte) (uint32, bool) {
	if len(b) == 0 || len(b) > 4 {
		return 0, false
	}
	var v uint32
	for _, x := range b {
		v = (v << 8) | uint32(x)
	}
	return v, true
}

func extractStreamText(st []byte, cmap pdfCMap) string {
	var parts []string
	totalLen := 0
	pos := 0
	for totalLen < MaxPDFTextBytes && pos < len(st) {
		bt := indexWord(st[pos:], "BT")
		if bt < 0 {
			break
		}
		start := pos + bt + 2
		et := indexWord(st[start:], "ET")
		if et < 0 {
			break
		}
		block := st[start : start+et]
		if txt := parseTextBlock(block, cmap); txt != "" {
			parts = append(parts, txt)
			totalLen += len(txt) + 1
		}
		pos = start + et + 2
	}
	return strings.Join(parts, " ")
}

func indexWord(b []byte, word string) int {
	pos := 0
	w := []byte(word)
	for pos < len(b) {
		idx := bytes.Index(b[pos:], w)
		if idx < 0 {
			return -1
		}
		abs := pos + idx
		leftOK := abs == 0 || isPDFDelim(b[abs-1])
		right := abs + len(w)
		rightOK := right == len(b) || isPDFDelim(b[right])
		if leftOK && rightOK {
			return abs
		}
		pos = abs + len(w)
	}
	return -1
}

func isPDFDelim(c byte) bool {
	return bytes.IndexByte([]byte(" \t\r\n/[]()<>"), c) >= 0
}

func parseTextBlock(block []byte, cmap pdfCMap) string {
	var out []byte
	i := 0
	for i < len(block) && len(out) < MaxPDFTextBytes {
		switch block[i] {
		case '(':
			s, next := parsePDFLiteralString(block, i)
			out = append(out, s...)
			i = next
		case '<':
			if i+1 < len(block) && block[i+1] == '<' {
				i += 2
				continue
			}
			s, next := parsePDFHexString(block, i, cmap)
			out = append(out, s...)
			i = next
		case '\n', '\r':
			out = append(out, ' ')
			i++
		default:
			i = advancePDFToken(block, i, &out)
		}
	}
	return string(out)
}

func advancePDFToken(block []byte, i int, out *[]byte) int {
	if bytes.HasPrefix(block[i:], []byte("TD")) || bytes.HasPrefix(block[i:], []byte("Td")) ||
		bytes.HasPrefix(block[i:], []byte("T*")) || block[i] == '\'' {
		*out = append(*out, ' ')
		return i + 1
	}
	return i + 1
}

func parsePDFLiteralString(b []byte, start int) (string, int) {
	depth := 1
	i := start + 1
	var buf []byte
	for i < len(b) && depth > 0 {
		ch := b[i]
		if ch == '\\' && i+1 < len(b) {
			decoded, next := decodePDFEscape(b, i+1)
			buf = append(buf, decoded...)
			i = next
			continue
		}
		switch ch {
		case '(':
			depth++
			buf = append(buf, ch)
		case ')':
			depth--
			if depth > 0 {
				buf = append(buf, ch)
			}
		default:
			buf = append(buf, ch)
		}
		i++
	}
	return decodeUTF16BEOrASCII(buf), i
}

var pdfSimpleEscapes = map[byte]byte{
	'n': '\n', 'r': '\r', 't': '\t', 'b': ' ', 'f': ' ', '(': '(', ')': ')', '\\': '\\',
}

func decodePDFEscape(b []byte, i int) ([]byte, int) {
	if ch, ok := pdfSimpleEscapes[b[i]]; ok {
		return []byte{ch}, i + 1
	}
	if b[i] == '\r' || b[i] == '\n' {
		if b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n' {
			return nil, i + 2
		}
		return nil, i + 1
	}
	if b[i] >= '0' && b[i] <= '7' {
		return decodePDFOctal(b, i)
	}
	return []byte{b[i]}, i + 1
}

func decodePDFOctal(b []byte, i int) ([]byte, int) {
	end := min(i+3, len(b))
	for k := i; k < end; k++ {
		if b[k] < '0' || b[k] > '7' {
			end = k
			break
		}
	}
	v, err := strconv.ParseUint(string(b[i:end]), 8, 8)
	if err != nil {
		return []byte{b[i]}, i + 1
	}
	return []byte{byte(v)}, end
}

func parsePDFHexString(b []byte, start int, cmap pdfCMap) (string, int) {
	end := bytes.IndexByte(b[start+1:], '>')
	if end < 0 {
		return "", len(b)
	}
	rawHex := strings.Map(stripSpaceRune, string(b[start+1:start+1+end]))
	next := start + 1 + end + 1
	if len(rawHex)%2 == 1 {
		rawHex += "0"
	}
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) == 0 {
		return "", next
	}
	if len(cmap) > 0 {
		if mapped := applyPDFCMap(raw, cmap); mapped != "" {
			return mapped, next
		}
	}
	return decodeUTF16BEOrASCII(raw), next
}

func applyPDFCMap(raw []byte, cmap pdfCMap) string {
	if len(raw)%2 == 0 {
		var out []byte
		matched := false
		for i := 0; i < len(raw); i += 2 {
			code := uint32(raw[i])<<8 | uint32(raw[i+1])
			if s, ok := cmap[code]; ok {
				out = append(out, s...)
				matched = true
			}
		}
		if matched {
			return string(out)
		}
	}
	var out []byte
	matched := false
	for _, x := range raw {
		if s, ok := cmap[uint32(x)]; ok {
			out = append(out, s...)
			matched = true
		}
	}
	if matched {
		return string(out)
	}
	return ""
}

func decodeUTF16BEOrASCII(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16BESlice(b[2:])
	}
	if isLikelyUTF16BE(b) {
		return decodeUTF16BESlice(b)
	}
	var out []byte
	for _, ch := range b {
		if ch >= 0x20 || ch == '\n' || ch == '\r' || ch == '\t' {
			out = append(out, ch)
		}
	}
	return string(out)
}

func decodeUTF16BESlice(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}

func isLikelyUTF16BE(b []byte) bool {
	if len(b) < 2 || len(b)%2 != 0 {
		return false
	}
	if len(b) == 2 {
		v := uint16(b[0])<<8 | uint16(b[1])
		return v >= 0x20 && v != 0xFFFF
	}
	zeros := 0
	for i := 0; i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	return zeros*2 >= len(b)/2
}
