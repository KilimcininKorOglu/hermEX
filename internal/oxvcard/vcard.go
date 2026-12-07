package oxvcard

import (
	"io"
	"mime/quotedprintable"
	"slices"
	"strings"
	"unicode/utf8"

	"hermex/internal/mime"
)

// vline is one parsed content line: a property name, its parameters (each a
// list, e.g. TYPE=work,voice), and the raw (still-escaped) value text.
type vline struct {
	name   string
	params map[string][]string
	value  string
}

// vcard is one parsed vCard: its content lines in document order.
type vcard struct {
	lines []vline
}

// parseVCard parses the first BEGIN:VCARD...END:VCARD block in raw.
func parseVCard(raw []byte) (*vcard, error) {
	cards, err := parseAllVCards(raw)
	if err != nil {
		return nil, err
	}
	return cards[0], nil
}

// parseAllVCards parses every complete BEGIN:VCARD...END:VCARD block in raw.
// Lines are unfolded first (RFC 6350 section 3.2). Unclosed blocks before EOF are
// ignored; if no complete non-empty card is present, errNoCard is returned.
func parseAllVCards(raw []byte) ([]*vcard, error) {
	var cards []*vcard
	var cur *vcard
	for _, line := range unfold(raw) {
		if line == "" {
			continue
		}
		name, params, value := splitLine(line)
		upper := strings.ToUpper(name)
		switch {
		case isCardBoundary(upper, "BEGIN", value):
			cur = &vcard{}
		case isCardBoundary(upper, "END", value):
			if cur != nil && len(cur.lines) > 0 {
				cards = append(cards, cur)
			}
			cur = nil
		case cur != nil:
			cur.lines = append(cur.lines, vline{name: upper, params: params, value: decodeValue(params, value)})
		}
	}
	if len(cards) == 0 {
		return nil, errNoCard
	}
	return cards, nil
}

// isCardBoundary reports whether a content line opens or closes a card.
func isCardBoundary(name, boundary, value string) bool {
	return name == boundary && strings.EqualFold(value, "VCARD")
}

// unfold splits raw into logical lines, joining RFC 6350 continuation lines (a
// physical line beginning with a space or tab continues the previous one). A
// vCard 2.1 quoted-printable value that ends in a soft line break ("=") continues
// on the next physical line whatever it starts with. It tolerates both CRLF and LF.
func unfold(raw []byte) []string {
	physical := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var out []string
	for _, p := range physical {
		n := len(out)
		switch {
		case n > 0 && softBreak(out[n-1]):
			out[n-1] = strings.TrimSuffix(out[n-1], "=") + p
		case n > 0 && (strings.HasPrefix(p, " ") || strings.HasPrefix(p, "\t")):
			out[n-1] += p[1:]
		default:
			out = append(out, p)
		}
	}
	return out
}

// softBreak reports whether a logical line is a quoted-printable value cut by a
// soft line break.
func softBreak(line string) bool {
	return strings.HasSuffix(line, "=") && strings.Contains(strings.ToUpper(line), "QUOTED-PRINTABLE")
}

// decodeValue undoes a vCard 2.1 transfer encoding and charset: a
// quoted-printable value is decoded, and its bytes, or those of an 8-bit value,
// are read in the CHARSET the line names ([MS-OXCMAIL] 2.2.3.4.4.2). A base64
// value (a PHOTO) is left for its reader.
func decodeValue(params map[string][]string, value string) string {
	enc := strings.ToUpper(strings.Join(params["ENCODING"], ""))
	charset := strings.Join(params["CHARSET"], "")
	switch {
	case enc == "QUOTED-PRINTABLE":
		b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(value)))
		if err != nil {
			return value
		}
		return mime.DecodeCharset(b, charset)
	case charset != "" && enc == "":
		return mime.DecodeCharset([]byte(value), charset)
	}
	return value
}

// splitLine splits a logical content line into its property name, parameters,
// and raw value. A group prefix ("item1.EMAIL") is dropped. The value is
// everything after the first unquoted colon, left escaped.
func splitLine(line string) (name string, params map[string][]string, value string) {
	colon := indexNameColon(line)
	left, value := line, ""
	if colon >= 0 {
		left, value = line[:colon], line[colon+1:]
	}
	parts := splitParams(left)
	name = parts[0]
	if dot := strings.IndexByte(name, '.'); dot >= 0 { // strip group prefix
		name = name[dot+1:]
	}
	params = map[string][]string{}
	for _, p := range parts[1:] {
		key, val, ok := strings.Cut(p, "=")
		if !ok { // bare parameter is an implicit TYPE
			key, val = "TYPE", p
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		for v := range strings.SplitSeq(val, ",") {
			cleaned := decodeParamValue(strings.Trim(strings.TrimSpace(v), `"`))
			params[key] = append(params[key], cleaned)
		}
	}
	return name, params, value
}

// splitParams splits property name and parameters on unquoted semicolons.
func splitParams(left string) []string {
	var parts []string
	start := 0
	quoted := false
	for i := 0; i < len(left); i++ {
		switch left[i] {
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				parts = append(parts, left[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, left[start:])
}

// decodeParamValue decodes RFC 6868 section 3 caret escapes (^n, ^^, ^') in a
// vCard parameter value.
func decodeParamValue(v string) string {
	if !strings.ContainsRune(v, '^') {
		return v
	}
	var out strings.Builder
	out.Grow(len(v))
	for i := 0; i < len(v); i++ {
		if v[i] == '^' && i+1 < len(v) {
			switch v[i+1] {
			case 'n':
				out.WriteByte('\n')
				i++
				continue
			case '^':
				out.WriteByte('^')
				i++
				continue
			case '\'':
				out.WriteByte('"')
				i++
				continue
			}
		}
		out.WriteByte(v[i])
	}
	return out.String()
}

// indexNameColon returns the index of the colon separating the name/params from
// the value, skipping any colon inside a double-quoted parameter value.
func indexNameColon(line string) int {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			quoted = !quoted
		case ':':
			if !quoted {
				return i
			}
		}
	}
	return -1
}

// types returns the line's TYPE parameter values, lowercased.
func (l vline) types() []string {
	var out []string
	for _, t := range l.params["TYPE"] {
		out = append(out, strings.ToLower(t))
	}
	return out
}

// hasType reports whether the line carries the given TYPE value (case-insensitive).
func (l vline) hasType(t string) bool {
	return slices.Contains(l.types(), t)
}

// text returns the line's value as a single unescaped string.
func (l vline) text() string {
	return unescapeValue(l.value)
}

// components splits a structured value (e.g. N, ADR) into its ";"-separated
// components, each unescaped. Multi-valued components keep their ","-separated
// pieces joined by ", " (sufficient for the contact fields mapped here).
func (l vline) components() []string {
	parts := splitEscaped(l.value, ';')
	out := make([]string, len(parts))
	for i, p := range parts {
		sub := splitEscaped(p, ',')
		for j := range sub {
			sub[j] = unescapeValue(sub[j])
		}
		out[i] = strings.Join(sub, ", ")
	}
	return out
}

// component returns the i-th structured component, or "" when absent.
func (l vline) component(i int) string {
	c := l.components()
	if i < len(c) {
		return c[i]
	}
	return ""
}

// get returns the first line with the given (uppercase) name, or nil.
func (c *vcard) get(name string) *vline {
	for i := range c.lines {
		if c.lines[i].name == name {
			return &c.lines[i]
		}
	}
	return nil
}

// all returns every line with the given (uppercase) name, in document order.
func (c *vcard) all(name string) []vline {
	var out []vline
	for _, l := range c.lines {
		if l.name == name {
			out = append(out, l)
		}
	}
	return out
}

// version returns the VERSION value, or "".
func (c *vcard) version() string {
	if l := c.get("VERSION"); l != nil {
		return strings.TrimSpace(l.text())
	}
	return ""
}

// splitEscaped splits s on the given separator, honoring backslash escapes so an
// escaped separator (e.g. "\,") does not split.
func splitEscaped(s string, sep byte) []string {
	var out []string
	var cur []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			cur = append(cur, s[i], s[i+1])
			i++
			continue
		}
		if s[i] == sep {
			out = append(out, string(cur))
			cur = cur[:0]
			continue
		}
		cur = append(cur, s[i])
	}
	return append(out, string(cur))
}

// unescapeValue reverses RFC 6350 value escaping: \n/\N is a newline, and any
// other escaped character (\\ \, \;) stands for itself.
func unescapeValue(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'n' || s[i+1] == 'N' {
				out = append(out, '\n')
			} else {
				out = append(out, s[i+1])
			}
			i++
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

// escapeValue applies RFC 6350 value escaping to a single component value.
func escapeValue(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', ',', ';':
			out = append(out, '\\', s[i])
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			// drop bare CR; the \n handling carries the line break
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

// builder accumulates content lines for serialization, in vCard 3.0 when v3 is
// set and 4.0 otherwise.
type builder struct {
	buf []byte
	v3  bool
}

// version is the VERSION value the builder writes.
func (b *builder) version() string {
	if b.v3 {
		return "3.0"
	}
	return "4.0"
}

// imType is the property an instant-messaging address is written under: IMPP in
// 4.0, and in 3.0, which has no IM property, the X-MS-IMADDRESS extension
// [MS-OXVCARD] 2.1.3.9.4 names.
func (b *builder) imType() string {
	if b.v3 {
		return "X-MS-IMADDRESS"
	}
	return "IMPP"
}

// add writes one content line "NAME[;params]:value", value already escaped, then
// folds it to 75 octets per RFC 6350 §3.2.
func (b *builder) add(line string) {
	fold(&b.buf, line)
}

// line writes a simple "NAME:value" line with the value escaped.
func (b *builder) line(name, value string) {
	b.add(name + ":" + escapeValue(value))
}

// fold writes s to buf as one logical line, breaking physical lines at 75 octets
// (or 74 octets on continuation lines so leading space + content stays <= 75) on
// UTF-8 rune boundaries per RFC 6350 section 3.2, terminated by CRLF.
func fold(buf *[]byte, s string) {
	limit := 75
	for len(s) > limit {
		cut := utf8Cut(s, limit)
		*buf = append(*buf, s[:cut]...)
		*buf = append(*buf, "\r\n "...)
		s = s[cut:]
		limit = 74
	}
	*buf = append(*buf, s...)
	*buf = append(*buf, "\r\n"...)
}

// utf8Cut returns the largest byte offset <= maxBytes that starts a UTF-8 rune
// so multi-byte characters are never split across folded lines.
func utf8Cut(s string, maxBytes int) int {
	if len(s) <= maxBytes {
		return len(s)
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		return len(s)
	}
	return cut
}
