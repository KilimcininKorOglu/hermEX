package oxmsg

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const (
	rtfMagicCompressed   = 0x75465A4C // "LZFu"
	rtfMagicUncompressed = 0x414C454D // "MELA"
	rtfDictSize          = 4096
	maxRTFOutputBytes    = 16 << 20
)

const rtfPrebuf = "{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"

// decompressRTF implements [MS-OXRTFCP] Section 2.1.3.1 decompression.
// Malformed or oversized streams return nil so callers fail open gracefully.
func decompressRTF(src []byte) []byte {
	if len(src) < 16 {
		return nil
	}
	compSize := binary.LittleEndian.Uint32(src[0:4])
	rawSize := binary.LittleEndian.Uint32(src[4:8])
	magic := binary.LittleEndian.Uint32(src[8:12])
	if rawSize == 0 || rawSize > maxRTFOutputBytes {
		return nil
	}
	end := min(int(compSize)+4, len(src))
	if end <= 16 {
		return nil
	}
	payload := src[16:end]
	if magic == rtfMagicUncompressed {
		return bytes.Clone(payload[:min(len(payload), int(rawSize))])
	}
	if magic != rtfMagicCompressed {
		return nil
	}
	return inflateLZFu(payload, int(rawSize))
}

type lzfuDecoder struct {
	dict     []byte
	writeOff int
	out      []byte
	rawSize  int
}

func (d *lzfuDecoder) emit(b byte) {
	d.out = append(d.out, b)
	d.dict[d.writeOff] = b
	d.writeOff = (d.writeOff + 1) & (rtfDictSize - 1)
}

func (d *lzfuDecoder) copyRun(payload []byte, pos int) (nextPos int, stop bool) {
	if pos+1 >= len(payload) {
		return pos, true
	}
	refOff := (int(payload[pos]) << 4) | (int(payload[pos+1]) >> 4)
	length := (int(payload[pos+1]) & 0x0F) + 2
	if refOff == d.writeOff {
		return pos + 2, true
	}
	for k := range length {
		if len(d.out) >= d.rawSize {
			break
		}
		d.emit(d.dict[(refOff+k)&(rtfDictSize-1)])
	}
	return pos + 2, false
}

func inflateLZFu(payload []byte, rawSize int) []byte {
	d := lzfuDecoder{
		dict:     make([]byte, rtfDictSize),
		writeOff: len(rtfPrebuf),
		out:      make([]byte, 0, rawSize),
		rawSize:  rawSize,
	}
	copy(d.dict, rtfPrebuf)
	pos := 0
	for pos < len(payload) && len(d.out) < rawSize {
		flags := payload[pos]
		pos++
		var stop bool
		pos, stop = d.decodeBlock(payload, pos, flags)
		if stop {
			return d.out
		}
	}
	return d.out
}

func (d *lzfuDecoder) decodeBlock(payload []byte, pos int, flags byte) (int, bool) {
	for bit := range 8 {
		if pos >= len(payload) || len(d.out) >= d.rawSize {
			return pos, false
		}
		if (flags & (1 << uint(bit))) == 0 {
			d.emit(payload[pos])
			pos++
			continue
		}
		var stop bool
		pos, stop = d.copyRun(payload, pos)
		if stop {
			return pos, true
		}
	}
	return pos, false
}

// extractTextFromRTF extracts readable text from encapsulated HTML or plain RTF.
func extractTextFromRTF(rtf []byte) (plain, html string) {
	if len(rtf) == 0 {
		return "", ""
	}
	s := string(rtf)
	if strings.Contains(s, `\fromhtml`) {
		if h := extractEncapsulatedHTML(s); h != "" {
			return "", h
		}
	}
	return stripBasicRTF(s), ""
}

type htmlRTFState struct {
	inGroup     int
	skipHTMLTag bool
	out         []byte
}

func (st *htmlRTFState) step(s string, i int) int {
	ch := s[i]
	if ch == '{' {
		st.inGroup++
		if strings.HasPrefix(s[i:], `{\*\htmltag`) {
			st.skipHTMLTag = true
			return skipToSpaceOrClose(s, i)
		}
		return i
	}
	if ch == '}' {
		st.skipHTMLTag = false
		if st.inGroup > 0 {
			st.inGroup--
		}
		return i
	}
	if ch == '\\' {
		adv, txt := consumeRTFControl(s, i)
		st.out = append(st.out, txt...)
		return adv
	}
	if st.skipHTMLTag || (st.inGroup == 1 && ch != '\r' && ch != '\n') {
		st.out = append(st.out, ch)
	}
	return i
}

func extractEncapsulatedHTML(s string) string {
	var st htmlRTFState
	for i := 0; i < len(s); i++ {
		i = st.step(s, i)
	}
	return strings.TrimSpace(string(st.out))
}

func skipToSpaceOrClose(s string, start int) int {
	i := start
	for i < len(s) && s[i] != ' ' && s[i] != '}' {
		i++
	}
	return i
}

func consumeRTFControl(s string, start int) (int, string) {
	if start+1 >= len(s) {
		return start, ""
	}
	next := s[start+1]
	switch next {
	case '\\', '{', '}':
		return start + 1, string(next)
	case '\'':
		return consumeHexEscape(s, start)
	case '\r', '\n':
		return start + 1, "\n"
	default:
		return consumeControlWord(s, start)
	}
}

func consumeHexEscape(s string, start int) (int, string) {
	if start+3 >= len(s) {
		return start + 1, ""
	}
	v, ok := hexPair(s[start+2], s[start+3])
	if !ok {
		return start + 1, ""
	}
	return start + 3, string([]byte{v})
}

func consumeControlWord(s string, start int) (int, string) {
	i := start + 1
	for i < len(s) && isASCIILetter(s[i]) {
		i++
	}
	word := s[start+1 : i]
	for i < len(s) && isControlParamChar(s[i]) {
		i++
	}
	if i < len(s) && s[i] == ' ' {
		i++
	}
	return i - 1, controlWordText(word)
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isControlParamChar(c byte) bool {
	return (c >= '0' && c <= '9') || c == '-'
}

func controlWordText(word string) string {
	switch word {
	case "par", "line":
		return "\n"
	case "tab":
		return "\t"
	default:
		return ""
	}
}

func hexPair(a, b byte) (byte, bool) {
	hi, ok1 := hexNibble(a)
	lo, ok2 := hexNibble(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (hi << 4) | lo, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func stripBasicRTF(s string) string {
	var out []byte
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '{' {
			depth++
			continue
		}
		if ch == '}' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if ch == '\\' {
			adv, txt := consumeRTFControl(s, i)
			i = adv
			if depth <= 1 {
				out = append(out, txt...)
			}
			continue
		}
		if depth <= 1 && ch != '\r' && ch != '\n' {
			out = append(out, ch)
		}
	}
	return strings.TrimSpace(string(out))
}
