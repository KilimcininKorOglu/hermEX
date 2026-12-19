package voting

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/textproto"
	"strings"
)

// Fallback MIME headers emitted alongside plain MIME messages so non-TNEF
// recipients and Webmail clients still see voting buttons and responses.
const (
	HeaderOptions  = "X-Hermex-Voting-Options"
	HeaderBehavior = "X-Hermex-Voting-Behavior"
	HeaderResponse = "X-Hermex-Voting-Response"

	maxHeaderEncodedLen = 4096
)

// EncodeOptionsHeader encodes option labels safely for an ASCII mail header.
func EncodeOptionsHeader(opts []Option) string {
	labels := make([]string, 0, len(opts))
	for i := range opts {
		labels = append(labels, opts[i].Label)
	}
	raw, err := json.Marshal(labels)
	if err != nil {
		return ""
	}
	return "b64:" + base64.RawURLEncoding.EncodeToString(raw)
}

// ParseOptionsHeader parses X-Hermex-Voting-Options (b64 JSON array or legacy semicolon list).
func ParseOptionsHeader(val string, behavior uint32) []Option {
	v := strings.TrimSpace(val)
	if v == "" || len(v) > maxHeaderEncodedLen || strings.ContainsAny(v, "\r\n") {
		return nil
	}
	if enc, ok := strings.CutPrefix(v, "b64:"); ok {
		return parseBase64Options(enc, behavior)
	}
	parts := strings.Split(v, ";")
	opts, err := NormalizeOptions(parts, behavior, 20, 100)
	if err != nil {
		return nil
	}
	return opts
}

func parseBase64Options(enc string, behavior uint32) []Option {
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil
	}
	var labels []string
	if err := json.Unmarshal(raw, &labels); err != nil {
		return nil
	}
	opts, err := NormalizeOptions(labels, behavior, 20, 100)
	if err != nil {
		return nil
	}
	return opts
}

// EncodeResponseHeader encodes a voting response label for X-Hermex-Voting-Response.
func EncodeResponseHeader(label string) string {
	clean := strings.TrimSpace(label)
	if clean == "" || strings.ContainsAny(clean, "\r\n\x00") {
		return ""
	}
	return "b64:" + base64.RawURLEncoding.EncodeToString([]byte(clean))
}

// ParseResponseHeader decodes X-Hermex-Voting-Response safely.
func ParseResponseHeader(val string) string {
	v := strings.TrimSpace(val)
	if v == "" || len(v) > maxHeaderEncodedLen || strings.ContainsAny(v, "\r\n") {
		return ""
	}
	if enc, ok := strings.CutPrefix(v, "b64:"); ok {
		raw, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			return ""
		}
		v = string(raw)
	}
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}

// AppendHeaders inserts sanitized voting headers right before the header/body separator.
func AppendHeaders(raw []byte, headers textproto.MIMEHeader) []byte {
	var block []byte
	for key, vals := range headers {
		for i := range vals {
			if vals[i] == "" || strings.ContainsAny(vals[i], "\r\n") {
				continue
			}
			block = append(block, key...)
			block = append(block, ':', ' ')
			block = append(block, vals[i]...)
			block = append(block, '\r', '\n')
		}
	}
	if len(block) == 0 {
		return raw
	}
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		out := make([]byte, 0, len(raw)+len(block))
		out = append(out, raw[:idx+2]...)
		out = append(out, block...)
		out = append(out, raw[idx+2:]...)
		return out
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		lfBlock := bytes.ReplaceAll(block, []byte("\r\n"), []byte("\n"))
		out := make([]byte, 0, len(raw)+len(lfBlock))
		out = append(out, raw[:idx+1]...)
		out = append(out, lfBlock...)
		out = append(out, raw[idx+1:]...)
		return out
	}
	return raw
}

// StripHeaders removes existing X-Hermex-Voting-* headers to prevent sender spoofing.
func StripHeaders(raw []byte) []byte {
	sep := []byte("\r\n\r\n")
	idx := bytes.Index(raw, sep)
	if idx < 0 {
		return raw
	}
	head := bytes.Split(raw[:idx], []byte("\r\n"))
	kept := make([][]byte, 0, len(head))
	for i := range head {
		low := strings.ToLower(string(head[i]))
		if strings.HasPrefix(low, "x-hermex-voting-") {
			continue
		}
		kept = append(kept, head[i])
	}
	out := make([]byte, 0, len(raw))
	out = append(out, bytes.Join(kept, []byte("\r\n"))...)
	out = append(out, raw[idx:]...)
	return out
}

// AddVotingHeaders injects voting option headers onto a plain MIME copy.
func AddVotingHeaders(raw []byte, opts []Option) []byte {
	if len(opts) == 0 {
		return raw
	}
	h := textproto.MIMEHeader{}
	h.Set(HeaderOptions, EncodeOptionsHeader(opts))
	h.Set(HeaderBehavior, BehaviorString(opts[0].SendBehavior))
	return AppendHeaders(StripHeaders(raw), h)
}

// AddResponseHeader injects X-Hermex-Voting-Response onto a plain MIME reply copy.
func AddResponseHeader(raw []byte, label string) []byte {
	enc := EncodeResponseHeader(label)
	if enc == "" {
		return raw
	}
	h := textproto.MIMEHeader{}
	h.Set(HeaderResponse, enc)
	return AppendHeaders(StripHeaders(raw), h)
}
