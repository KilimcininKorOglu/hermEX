package transportrule

import (
	"bytes"
	stdmime "mime"
	"strings"

	"hermex/internal/directory"
)

// LoopHeaderName stamps internal redirect/bcc loop prevention markers on
// rule-redirected messages so external hops cannot loop indefinitely.
const LoopHeaderName = "X-HermEX-Transport-Redirect"

// ApplyHeaders prepends RFC 5293 addheader fields to raw without touching the
// MIME body or existing trace headers. Non-ASCII header values are RFC 2047
// Q-encoded, and control characters (CR/LF/NUL) are stripped defensively.
func ApplyHeaders(raw []byte, ops []directory.HeaderOp) []byte {
	if len(ops) == 0 {
		return raw
	}
	eol := detectEOL(raw)
	var prefix []byte
	for i := range ops {
		line := formatHeaderLine(ops[i].Name, ops[i].Value, eol)
		if line != "" {
			prefix = append(prefix, line...)
		}
	}
	if len(prefix) == 0 {
		return raw
	}
	out := make([]byte, 0, len(prefix)+len(raw))
	out = append(out, prefix...)
	out = append(out, raw...)
	return out
}

// StampLoopHeader adds LoopHeaderName naming addr if valid and non-empty.
func StampLoopHeader(raw []byte, addr string) []byte {
	clean := sanitizeHeaderText(strings.ToLower(strings.TrimSpace(addr)))
	if clean == "" {
		return raw
	}
	eol := detectEOL(raw)
	line := LoopHeaderName + ": " + clean + eol
	out := make([]byte, 0, len(line)+len(raw))
	out = append(out, line...)
	out = append(out, raw...)
	return out
}

// StripInternalHeaders removes any X-HermEX-Transport-* header fields (including
// folded continuation lines) from raw's header block while leaving other headers
// and the message body byte-identical. Unauthenticated intake calls it so external
// senders cannot spoof internal loop-guard headers to bypass redirect or bcc rules.
func StripInternalHeaders(raw []byte) []byte {
	const prefix = "x-hermex-transport-"
	var out []byte
	copied := false
	i := 0
	for i < len(raw) {
		next := lineEnd(raw, i)
		line := raw[i:next]
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if !copied {
				return raw
			}
			out = append(out, raw[i:]...)
			return out
		}
		if hasFoldPrefixFolded(trimmed, prefix) {
			if !copied {
				out = append([]byte(nil), raw[:i]...)
				copied = true
			}
			i = foldedHeaderEnd(raw, next)
			continue
		}
		if copied {
			out = append(out, line...)
		}
		i = next
	}
	if !copied {
		return raw
	}
	return out
}

func hasFoldPrefixFolded(trimmedLine []byte, lowerPrefix string) bool {
	if len(trimmedLine) < len(lowerPrefix) {
		return false
	}
	return strings.HasPrefix(strings.ToLower(string(trimmedLine[:len(lowerPrefix)])), lowerPrefix)
}

func lineEnd(raw []byte, i int) int {
	for i < len(raw) && raw[i] != '\n' {
		i++
	}
	if i < len(raw) {
		i++
	}
	return i
}

func foldedHeaderEnd(raw []byte, end int) int {
	for end < len(raw) && (raw[end] == ' ' || raw[end] == '\t') {
		end = lineEnd(raw, end)
	}
	return end
}

func formatHeaderLine(name, value, eol string) string {
	name = sanitizeHeaderText(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	cleanVal := sanitizeHeaderText(strings.TrimSpace(value))
	if needsRFC2047(cleanVal) {
		cleanVal = stdmime.QEncoding.Encode("utf-8", cleanVal)
	}
	return name + ": " + cleanVal + eol
}

func sanitizeHeaderText(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
}

func needsRFC2047(s string) bool {
	for i := range len(s) {
		if s[i] > 126 {
			return true
		}
	}
	return false
}

func detectEOL(raw []byte) string {
	if i := bytes.IndexByte(raw, '\n'); i > 0 && raw[i-1] == '\r' {
		return "\r\n"
	}
	if bytes.Contains(raw, []byte("\r\n")) {
		return "\r\n"
	}
	if bytes.Contains(raw, []byte("\n")) {
		return "\n"
	}
	return "\r\n"
}
