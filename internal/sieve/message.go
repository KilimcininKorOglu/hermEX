package sieve

import (
	"bytes"
	"io"
	stdmime "mime"
	"net/mail"
	"strings"
)

type headerField struct {
	name string
	val  string
}

type parsedMessage struct {
	headers     []headerField
	body        []byte
	hasBody     bool
	headerDirty bool
	hasCRLF     bool
}

func parseRawMessage(raw []byte) parsedMessage {
	hdrBytes, bodyBytes, hasBody, hasCRLF := splitHeaderAndBody(raw)
	fields := parseHeaderFields(string(hdrBytes))
	return parsedMessage{
		headers: fields,
		body:    bodyBytes,
		hasBody: hasBody,
		hasCRLF: hasCRLF,
	}
}

func splitHeaderAndBody(raw []byte) (hdr, body []byte, hasBody, hasCRLF bool) {
	hasCRLF = bytes.Contains(raw, []byte("\r\n"))
	if before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		return before, after, true, true
	}
	if before, after, ok := bytes.Cut(raw, []byte("\n\n")); ok {
		return before, after, true, hasCRLF
	}
	return raw, nil, false, hasCRLF
}

func parseHeaderFields(rawHdr string) []headerField {
	norm := strings.ReplaceAll(rawHdr, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	var out []headerField
	for _, line := range lines {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].val += " " + strings.TrimSpace(line)
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if !validHeaderFieldName(name) {
			continue
		}
		val := strings.TrimSpace(line[colon+1:])
		out = append(out, headerField{name: name, val: val})
	}
	return out
}

func validHeaderFieldName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 33 || c > 126 || c == ':' {
			return false
		}
	}
	return true
}

func (m *parsedMessage) serialize() []byte {
	eol := "\r\n"
	if !m.hasCRLF {
		eol = "\n"
	}
	b := make([]byte, 0, len(m.body)+len(m.headers)*48)
	for _, h := range m.headers {
		b = append(b, h.name...)
		b = append(b, ':', ' ')
		b = append(b, h.val...)
		b = append(b, eol...)
	}
	b = append(b, eol...)
	b = append(b, m.body...)
	return b
}

func (m *parsedMessage) matchingHeaders(names []string, idx int, fromLast bool) []string {
	var rawVals []string
	for _, h := range m.headers {
		if containsFold(names, h.name) {
			rawVals = append(rawVals, decodeRFC2047(h.val))
		}
	}
	if idx > 0 {
		rawVals = selectByIndex(rawVals, idx, fromLast)
	}
	return rawVals
}

func selectByIndex(vals []string, idx int, fromLast bool) []string {
	if idx <= 0 || idx > len(vals) {
		return nil
	}
	if fromLast {
		return []string{vals[len(vals)-idx]}
	}
	return []string{vals[idx-1]}
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

var rfc2047Decoder = stdmime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		return input, nil
	},
}

func decodeRFC2047(s string) string {
	if !strings.Contains(s, "=?") {
		return s
	}
	dec, err := rfc2047Decoder.DecodeHeader(s)
	if err != nil {
		return s
	}
	return dec
}

var addressHeadersAllowed = map[string]bool{
	"from": true, "to": true, "cc": true, "bcc": true,
	"sender": true, "reply-to": true, "resent-from": true,
	"resent-to": true, "resent-cc": true, "resent-bcc": true,
	"resent-sender": true, "delivered-to": true, "return-path": true,
}

func extractAddresses(vals []string) []string {
	var out []string
	for _, v := range vals {
		if list, err := mail.ParseAddressList(v); err == nil {
			for _, a := range list {
				if a.Address != "" {
					out = append(out, a.Address)
				}
			}
			continue
		}
		if a, err := mail.ParseAddress(v); err == nil && a.Address != "" {
			out = append(out, a.Address)
		}
	}
	return out
}

func extractAddressPart(addr, part string, plusEnabled bool) (string, bool) {
	addr = stripSourceRoute(strings.TrimSpace(addr))
	if addr == "" {
		return "", true
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		if part == "all" || part == "" {
			return addr, true
		}
		return "", false
	}
	local := addr[:at]
	domain := addr[at+1:]
	return selectAddressPart(addr, local, domain, part, plusEnabled)
}

func selectAddressPart(full, local, domain, part string, plusEnabled bool) (string, bool) {
	switch strings.ToLower(part) {
	case "", "all":
		return full, true
	case "localpart":
		return local, true
	case "domain":
		return domain, true
	case "user":
		if plusEnabled {
			if before, _, ok := strings.Cut(local, "+"); ok {
				return before, true
			}
		}
		return local, true
	case "detail":
		if !plusEnabled {
			return "", false
		}
		plus := strings.IndexByte(local, '+')
		if plus < 0 {
			return "", false
		}
		return local[plus+1:], true
	default:
		return "", false
	}
}

func stripSourceRoute(addr string) string {
	if strings.HasPrefix(addr, "<") && strings.HasSuffix(addr, ">") {
		addr = addr[1 : len(addr)-1]
	}
	if strings.HasPrefix(addr, "@") {
		if colon := strings.IndexByte(addr, ':'); colon >= 0 {
			return addr[colon+1:]
		}
	}
	return addr
}

func validateSieveEmailAddr(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	if strings.ContainsAny(addr, "\r\n") {
		return false
	}
	a, err := mail.ParseAddress(addr)
	return err == nil && a.Address != "" && strings.Contains(a.Address, "@")
}
