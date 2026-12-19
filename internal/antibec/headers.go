package antibec

import (
	"bytes"
	"html"
	"mime"
	"net/mail"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/transportrule"
)

// Server-stamped security header names (stripped on unauthenticated intake).
const (
	HeaderExternal  = "X-Hermex-External"
	HeaderBECAlert  = "X-Hermex-BEC-Alert"
	HeaderBECReason = "X-Hermex-BEC-Reason"
	HeaderBECTarget = "X-Hermex-BEC-Target"
	HeaderBECAction = "X-Hermex-BEC-Action"

	externalBannerRuleID = 990001
	becBannerRuleID      = 990002

	// DefaultExternalBannerText is prepended when external_banner_enabled is true and custom text is empty.
	DefaultExternalBannerText = "CAUTION: This email originated from outside your organization. Do not click links or open attachments unless you recognize the sender."
	// DefaultExternalBannerHTML is prepended when external_banner_enabled is true and custom HTML is empty.
	DefaultExternalBannerHTML = `<div style="background:#fff7ed;border-left:4px solid #f59e0b;color:#7c2d12;padding:8px 12px;margin:0 0 12px 0;font-family:sans-serif;font-size:13px;"><strong>EXTERNAL:</strong> This email originated from outside your organization. Do not click links or open attachments unless you recognize the sender.</div>`
)

// SecurityHeaders holds the parsed server-stamped External/Anti-BEC header fields.
type SecurityHeaders struct {
	External  bool   `json:"external"`
	BECAlert  string `json:"bec_alert,omitempty"`
	BECReason string `json:"bec_reason,omitempty"`
	BECTarget string `json:"bec_target,omitempty"`
	BECAction string `json:"bec_action,omitempty"`
}

// StripUntrustedHeaders removes any X-Hermex-External* or X-Hermex-BEC-* headers
// (including folded continuation lines) from raw's header block without altering
// the message body.
func StripUntrustedHeaders(raw []byte) []byte {
	var out []byte
	copied := false
	i := 0
	for i < len(raw) {
		next := nextLineEnd(raw, i)
		line := raw[i:next]
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if !copied {
				return raw
			}
			out = append(out, raw[i:]...)
			return out
		}
		if isUntrustedSecurityHeader(trimmed) {
			if !copied {
				out = append([]byte(nil), raw[:i]...)
				copied = true
			}
			i = skipFoldedLines(raw, next)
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

func isUntrustedSecurityHeader(trimmedLine []byte) bool {
	lower := strings.ToLower(string(trimmedLine))
	return strings.HasPrefix(lower, "x-hermex-external") || strings.HasPrefix(lower, "x-hermex-bec-")
}

func nextLineEnd(raw []byte, i int) int {
	for i < len(raw) && raw[i] != '\n' {
		i++
	}
	if i < len(raw) {
		i++
	}
	return i
}

func skipFoldedLines(raw []byte, end int) int {
	for end < len(raw) && (raw[end] == ' ' || raw[end] == '\t') {
		end = nextLineEnd(raw, end)
	}
	return end
}

// StampHeaders prepends trusted X-Hermex-External and X-Hermex-BEC-* headers
// according to res, stripping any prior spoofed copies first.
func StampHeaders(raw []byte, res EvalResult) []byte {
	clean := StripUntrustedHeaders(raw)
	var ops []directory.HeaderOp
	if res.StampExternal {
		ops = append(ops, directory.HeaderOp{Name: HeaderExternal, Value: "true"})
	}
	if res.BECMatched {
		ops = append(ops, directory.HeaderOp{Name: HeaderBECAlert, Value: res.MatchType})
		if res.Reason != "" {
			ops = append(ops, directory.HeaderOp{Name: HeaderBECReason, Value: res.Reason})
		}
		if res.MatchedTarget != "" {
			ops = append(ops, directory.HeaderOp{Name: HeaderBECTarget, Value: res.MatchedTarget})
		}
		if res.Action != "" {
			ops = append(ops, directory.HeaderOp{Name: HeaderBECAction, Value: res.Action})
		}
	}
	if len(ops) == 0 {
		return clean
	}
	return transportrule.ApplyHeaders(clean, ops)
}

// ApplyBanners prepends optional external and/or Anti-BEC warning banners to
// plain/HTML bodies using transportrule.ApplyDisclaimers with ignore fallback so
// S/MIME and OpenPGP signed/encrypted payloads stay intact.
func ApplyBanners(raw []byte, sender string, pol directory.AntiBECPolicy, res EvalResult) []byte {
	var disclaimers []directory.AppliedDisclaimer
	if res.BECMatched && (res.Action == directory.AntiBECActionTag || res.Action == directory.AntiBECActionJunk) {
		reasonText := strings.TrimSpace(res.Reason)
		if reasonText == "" {
			reasonText = "Potential impersonation or lookalike sender detected."
		}
		disclaimers = append(disclaimers, directory.AppliedDisclaimer{
			RuleID:   becBannerRuleID,
			RuleName: "Anti-BEC Alert",
			Op: directory.DisclaimerOp{
				Location:       directory.DisclaimerPrepend,
				Text:           "WARNING (Potential Impersonation / Spoofing): " + reasonText,
				HTML:           `<div style="background:#fef2f2;border-left:4px solid #dc2626;color:#7f1d1d;padding:8px 12px;margin:0 0 12px 0;font-family:sans-serif;font-size:13px;"><strong>WARNING:</strong> ` + html.EscapeString(reasonText) + `</div>`,
				FallbackAction: directory.DisclaimerFallbackIgnore,
			},
		})
	} else if res.ApplyBanner {
		extHTML := strings.TrimSpace(pol.ExternalBannerHTML)
		if extHTML == "" {
			extHTML = DefaultExternalBannerHTML
		}
		extText := strings.TrimSpace(pol.ExternalBannerText)
		if extText == "" {
			extText = DefaultExternalBannerText
		}
		disclaimers = append(disclaimers, directory.AppliedDisclaimer{
			RuleID:   externalBannerRuleID,
			RuleName: "External Sender Banner",
			Op: directory.DisclaimerOp{
				Location:       directory.DisclaimerPrepend,
				Text:           extText,
				HTML:           extHTML,
				FallbackAction: directory.DisclaimerFallbackIgnore,
			},
		})
	}
	if len(disclaimers) == 0 {
		return raw
	}
	return transportrule.ApplyDisclaimers(raw, sender, nil, disclaimers).Raw
}

// PrependSubjectPrefix prepends prefix to raw's Subject header (idempotently,
// decoding RFC 2047 words for the duplicate check and re-encoding non-ASCII output).
func PrependSubjectPrefix(raw []byte, prefix string) []byte {
	cleanPrefix := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(prefix))
	if cleanPrefix == "" {
		return raw
	}
	eol := detectMessageEOL(raw)
	hdrEnd := findHeaderBlockEnd(raw)
	hdrBlock := raw[:hdrEnd]
	body := raw[hdrEnd:]
	if nextHdr, changed := rewriteSubjectLine(hdrBlock, cleanPrefix, eol); changed {
		out := make([]byte, 0, len(nextHdr)+len(body))
		out = append(out, nextHdr...)
		out = append(out, body...)
		return out
	}
	return raw
}

func rewriteSubjectLine(hdrBlock []byte, prefix, eol string) ([]byte, bool) {
	i := 0
	for i < len(hdrBlock) {
		next := nextLineEnd(hdrBlock, i)
		line := hdrBlock[i:next]
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			break
		}
		if strings.HasPrefix(strings.ToLower(string(trimmed)), "subject:") {
			end := skipFoldedLines(hdrBlock, next)
			updated, changed := buildPrefixedSubjectHeader(hdrBlock[i:end], prefix, eol)
			if !changed {
				return hdrBlock, false
			}
			out := make([]byte, 0, len(hdrBlock)-int(end-i)+len(updated))
			out = append(out, hdrBlock[:i]...)
			out = append(out, updated...)
			out = append(out, hdrBlock[end:]...)
			return out, true
		}
		i = next
	}
	return hdrBlock, false
}

func buildPrefixedSubjectHeader(orig []byte, prefix, eol string) ([]byte, bool) {
	flat := strings.ReplaceAll(strings.ReplaceAll(string(orig), "\r\n", " "), "\n", " ")
	name, after, ok := strings.Cut(flat, ":")
	if !ok || strings.TrimSpace(name) == "" {
		return orig, false
	}
	val := strings.TrimSpace(after)
	decoded := strings.TrimSpace(decodeHeaderText(val))
	if strings.HasPrefix(strings.ToLower(decoded), strings.ToLower(prefix)) {
		return orig, false
	}
	joined := prefix
	if decoded != "" {
		joined = prefix + " " + decoded
	}
	if needsQEncoding(joined) {
		joined = mime.QEncoding.Encode("utf-8", joined)
	}
	return []byte("Subject: " + joined + eol), true
}

func needsQEncoding(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func detectMessageEOL(raw []byte) string {
	if bytes.Contains(raw, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

func findHeaderBlockEnd(raw []byte) int {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return idx
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return idx
	}
	return len(raw)
}

// ExtractSecurityHeaders reads server-stamped External and Anti-BEC headers
// from a raw RFC 5322 message for protocol/API display.
func ExtractSecurityHeaders(raw []byte) SecurityHeaders {
	var out SecurityHeaders
	if len(raw) == 0 {
		return out
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out
	}
	extVal := strings.ToLower(strings.TrimSpace(msg.Header.Get(HeaderExternal)))
	out.External = extVal == "true" || extVal == "1" || extVal == "yes"
	out.BECAlert = strings.TrimSpace(decodeHeaderText(msg.Header.Get(HeaderBECAlert)))
	out.BECReason = strings.TrimSpace(decodeHeaderText(msg.Header.Get(HeaderBECReason)))
	out.BECTarget = strings.TrimSpace(decodeHeaderText(msg.Header.Get(HeaderBECTarget)))
	out.BECAction = strings.TrimSpace(decodeHeaderText(msg.Header.Get(HeaderBECAction)))
	return out
}
