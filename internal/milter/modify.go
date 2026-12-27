package milter

import (
	"bytes"
	"strings"

	gomilter "github.com/d--j/go-milter"
)

type headerEntry struct {
	name  string
	value string
}

// splitMessage splits raw RFC 5322 bytes into ordered header entries (supporting
// folded continuation lines) and the raw message body after the blank separator.
func splitMessage(raw []byte) (headers []headerEntry, body []byte) {
	hdrBlock, bodyBlock := splitHeaderAndBodyBytes(raw)
	if len(hdrBlock) == 0 {
		return nil, bodyBlock
	}
	lines := splitCRLFOrLF(hdrBlock)
	headers = parseHeaderLines(lines)
	return headers, bodyBlock
}

func splitHeaderAndBodyBytes(raw []byte) (hdrBlock, body []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, nil
}

func splitCRLFOrLF(block []byte) []string {
	rawLines := bytes.Split(block, []byte("\n"))
	out := make([]string, 0, len(rawLines))
	for _, l := range rawLines {
		out = append(out, strings.TrimSuffix(string(l), "\r"))
	}
	return out
}

func parseHeaderLines(lines []string) []headerEntry {
	var out []headerEntry
	for _, line := range lines {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].value += "\r\n" + line
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		out = append(out, headerEntry{name: name, value: val})
	}
	return out
}

func joinMessage(headers []headerEntry, body []byte) []byte {
	raw := make([]byte, 0, len(body)+len(headers)*48+4)
	for _, h := range headers {
		raw = append(raw, h.name...)
		raw = append(raw, ':')
		raw = append(raw, h.value...)
		raw = append(raw, '\r', '\n')
	}
	raw = append(raw, '\r', '\n')
	raw = append(raw, body...)
	return raw
}

func sanitizeHeaderValue(v string) string {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "\r\n")
	return v
}

func sanitizeHeaderName(name string) string {
	name = strings.ReplaceAll(name, "\r", "")
	name = strings.ReplaceAll(name, "\n", "")
	return strings.TrimSpace(name)
}

func applyModifyActions(res *EvalResult, headers []headerEntry, body []byte, acts []gomilter.ModifyAction, allowed gomilter.OptAction) ([]headerEntry, []byte) {
	bodyReplaced := false
	var newBody []byte
	for i := range acts {
		act := acts[i]
		if !modifyActionAllowed(act.Type, allowed) {
			continue
		}
		headers, newBody, bodyReplaced = applyOneModifyAction(res, headers, newBody, bodyReplaced, act)
	}
	if bodyReplaced {
		body = newBody
	}
	return headers, body
}

func modifyActionAllowed(typ gomilter.ModifyActionType, allowed gomilter.OptAction) bool {
	switch typ {
	case gomilter.ActionAddHeader, gomilter.ActionInsertHeader:
		return allowed&gomilter.OptAddHeader != 0
	case gomilter.ActionChangeHeader:
		return allowed&gomilter.OptChangeHeader != 0
	case gomilter.ActionReplaceBody:
		return allowed&gomilter.OptChangeBody != 0
	case gomilter.ActionAddRcpt:
		return allowed&(gomilter.OptAddRcpt|gomilter.OptAddRcptWithArgs) != 0
	case gomilter.ActionDelRcpt:
		return allowed&gomilter.OptRemoveRcpt != 0
	case gomilter.ActionQuarantine:
		return allowed&gomilter.OptQuarantine != 0
	case gomilter.ActionChangeFrom:
		return allowed&gomilter.OptChangeFrom != 0
	default:
		return false
	}
}

func applyOneModifyAction(res *EvalResult, headers []headerEntry, newBody []byte, bodyReplaced bool, act gomilter.ModifyAction) ([]headerEntry, []byte, bool) {
	switch act.Type {
	case gomilter.ActionAddHeader:
		return appendHeader(headers, act.HeaderName, act.HeaderValue), newBody, bodyReplaced
	case gomilter.ActionInsertHeader:
		return insertHeaderAt(headers, int(act.HeaderIndex), act.HeaderName, act.HeaderValue), newBody, bodyReplaced
	case gomilter.ActionChangeHeader:
		return changeHeaderAt(headers, act.HeaderName, int(act.HeaderIndex), act.HeaderValue), newBody, bodyReplaced
	case gomilter.ActionReplaceBody:
		return headers, append(newBody, act.Body...), true
	default:
		applyEnvelopeModifyAction(res, act)
		return headers, newBody, bodyReplaced
	}
}

func applyEnvelopeModifyAction(res *EvalResult, act gomilter.ModifyAction) {
	switch act.Type {
	case gomilter.ActionAddRcpt:
		if addr := trimAngleAddr(act.Rcpt); addr != "" {
			res.AddRecipients = append(res.AddRecipients, addr)
		}
	case gomilter.ActionDelRcpt:
		if addr := trimAngleAddr(act.Rcpt); addr != "" {
			res.DelRecipients = append(res.DelRecipients, addr)
		}
	case gomilter.ActionQuarantine:
		res.Quarantined = true
		res.QuarantineReason = strings.TrimSpace(act.Reason)
	case gomilter.ActionChangeFrom:
		res.ChangeFrom = trimAngleAddr(act.From)
	}
}

func appendHeader(headers []headerEntry, name, val string) []headerEntry {
	n := sanitizeHeaderName(name)
	if n == "" {
		return headers
	}
	return append(headers, headerEntry{name: n, value: formatMilterHeaderValue(val)})
}

func insertHeaderAt(headers []headerEntry, idx int, name, val string) []headerEntry {
	n := sanitizeHeaderName(name)
	if n == "" {
		return headers
	}
	entry := headerEntry{name: n, value: formatMilterHeaderValue(val)}
	if idx <= 0 {
		return append([]headerEntry{entry}, headers...)
	}
	if idx >= len(headers) {
		return append(headers, entry)
	}
	out := make([]headerEntry, 0, len(headers)+1)
	out = append(out, headers[:idx]...)
	out = append(out, entry)
	out = append(out, headers[idx:]...)
	return out
}

func changeHeaderAt(headers []headerEntry, name string, oneBasedIdx int, val string) []headerEntry {
	target := strings.ToLower(sanitizeHeaderName(name))
	if target == "" || oneBasedIdx < 1 {
		return headers
	}
	seen := 0
	for i := range headers {
		if strings.ToLower(strings.TrimSpace(headers[i].name)) != target {
			continue
		}
		seen++
		if seen != oneBasedIdx {
			continue
		}
		if val == "" {
			return append(headers[:i], headers[i+1:]...)
		}
		headers[i].value = formatMilterHeaderValue(val)
		return headers
	}
	return headers
}

func formatMilterHeaderValue(val string) string {
	v := sanitizeHeaderValue(val)
	if v != "" && v[0] != ' ' && v[0] != '\t' {
		return " " + v
	}
	return v
}

func trimAngleAddr(raw string) string {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") && len(t) >= 2 {
		t = t[1 : len(t)-1]
	}
	return strings.TrimSpace(t)
}
