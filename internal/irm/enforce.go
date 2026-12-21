package irm

import (
	"bytes"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// ExtractFromHeaders reads canonical X-Hermex-IRM-* headers from raw MIME.
func ExtractFromHeaders(raw []byte) Metadata {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Metadata{}
	}
	meta := Metadata{
		TemplateUUID: strings.TrimSpace(msg.Header.Get(HeaderTemplate)),
		Owner:        strings.TrimSpace(msg.Header.Get(HeaderOwner)),
	}
	if exp, ok := parseExpiryTime(msg.Header.Get(HeaderExpires)); ok {
		meta.ExpiresAt = exp
	}
	return meta
}

// StripClientIRMHeaders removes all X-Hermex-IRM-* headers (including folded
// continuation lines) while preserving the rest of the message untouched.
func StripClientIRMHeaders(raw []byte) []byte {
	hdr, body := splitHeaderBody(raw)
	sep := lineSeparator(raw)
	var kept [][]byte
	skipping := false
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		trimmed := bytes.TrimRight(line, "\r")
		if skipping && isFoldedLine(trimmed) {
			continue
		}
		skipping = false
		if isIRMHeaderLine(trimmed) {
			skipping = true
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return append(bytes.Clone(body), []byte{}...)
	}
	out := bytes.Join(kept, []byte("\n"))
	if len(body) == 0 {
		return out
	}
	if len(sep) == 0 {
		return append(out, body...)
	}
	return append(out, body...)
}

// StampMIMEHeaders strips any client-supplied X-Hermex-IRM-* headers and
// prepends verified server-generated IRM policy headers.
func StampMIMEHeaders(raw []byte, tpl directory.IRMTemplate, owner string, expiresAt time.Time) []byte {
	clean := StripClientIRMHeaders(raw)
	sep := lineSeparator(clean)
	if sep == "" {
		sep = "\r\n"
	}
	var b []byte
	writeHeader(&b, HeaderTemplate, sanitizeWatermarkToken(tpl.TemplateUUID), sep)
	if cleanOwner := sanitizeWatermarkToken(owner); cleanOwner != "" {
		writeHeader(&b, HeaderOwner, cleanOwner, sep)
	}
	if !expiresAt.IsZero() {
		writeHeader(&b, HeaderExpires, expiresAt.UTC().Format(time.RFC3339), sep)
	}
	writeHeader(&b, HeaderPolicy, buildPolicySummary(tpl), sep)
	return append(b, clean...)
}

func writeHeader(b *[]byte, name, value, sep string) {
	*b = append(*b, name...)
	*b = append(*b, ": "...)
	*b = append(*b, value...)
	*b = append(*b, sep...)
}

func buildPolicySummary(tpl directory.IRMTemplate) string {
	var flags []string
	appendFlag := func(ok bool, name string) {
		if ok {
			flags = append(flags, name+"=1")
			return
		}
		flags = append(flags, name+"=0")
	}
	appendFlag(tpl.ForwardAllowed, "forward")
	appendFlag(tpl.ReplyAllowed, "reply")
	appendFlag(tpl.ReplyAllAllowed, "reply_all")
	appendFlag(tpl.PrintAllowed, "print")
	appendFlag(tpl.ExtractAllowed, "extract")
	appendFlag(tpl.ExportAllowed, "export")
	appendFlag(tpl.EditAllowed, "edit")
	appendFlag(tpl.ModifyRecipientsAllowed, "modify_recipients")
	appendFlag(tpl.ProgrammaticAccessAllowed, "programmatic")
	return strings.Join(flags, "; ")
}

// CheckAction reports whether action is permitted by lic, returning
// ErrIRMExpired or ErrIRMProhibited on denial.
func CheckAction(lic License, action Action) error {
	if !lic.Protected || lic.IsOwner {
		return nil
	}
	if lic.Expired {
		return ErrIRMExpired
	}
	if actionAllowed(lic, action) {
		return nil
	}
	return ErrIRMProhibited
}

func actionAllowed(lic License, action Action) bool {
	switch action {
	case ActionReply:
		return lic.ReplyAllowed
	case ActionReplyAll:
		return lic.ReplyAllAllowed
	case ActionForward:
		return lic.ForwardAllowed
	case ActionEdit:
		return lic.EditAllowed
	case ActionModifyRecipients:
		return lic.ModifyRecipientsAllowed
	case ActionExtract:
		return lic.ExtractAllowed
	case ActionPrint:
		return lic.PrintAllowed
	case ActionExport, ActionRemoveProtection:
		return lic.ExportAllowed
	default:
		return false
	}
}

// CheckResponseRecipients enforces the [MS-ASRM] section 3.2.5.1 recipient matrix
// for reply/reply-all/forward requests against an IRM-protected source message.
func CheckResponseRecipients(lic License, isForward bool, origSender string, origRecipients, newRecipients []string) error {
	if !lic.Protected || lic.IsOwner {
		return nil
	}
	if lic.Expired {
		return ErrIRMExpired
	}
	if isForward {
		return CheckAction(lic, ActionForward)
	}
	if lic.ForwardAllowed && lic.ModifyRecipientsAllowed {
		return nil
	}
	return checkReplyRecipientSet(lic, origSender, origRecipients, newRecipients)
}

func checkReplyRecipientSet(lic License, origSender string, origRecipients, newRecipients []string) error {
	if !lic.ReplyAllowed && !lic.ReplyAllAllowed {
		return ErrIRMProhibited
	}
	if len(newRecipients) == 0 {
		return ErrIRMProhibited
	}
	if lic.ModifyRecipientsAllowed {
		return nil
	}
	if replyPolicyPermits(lic, origSender, origRecipients, newRecipients) {
		return nil
	}
	return ErrIRMProhibited
}

func replyPolicyPermits(lic License, origSender string, origRecipients, newRecipients []string) bool {
	if lic.ReplyAllowed && matchesSenderOnly(origSender, newRecipients) {
		return true
	}
	return lic.ReplyAllAllowed && matchesOriginalSet(origSender, origRecipients, newRecipients)
}

func matchesSenderOnly(origSender string, newRecipients []string) bool {
	sender := strings.ToLower(strings.TrimSpace(origSender))
	if sender == "" || len(newRecipients) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(newRecipients[0]), sender)
}

func matchesOriginalSet(origSender string, origRecipients, newRecipients []string) bool {
	allowed := map[string]bool{}
	if s := strings.ToLower(strings.TrimSpace(origSender)); s != "" {
		allowed[s] = true
	}
	for i := range origRecipients {
		if a := strings.ToLower(strings.TrimSpace(origRecipients[i])); a != "" {
			allowed[a] = true
		}
	}
	if len(allowed) == 0 {
		return false
	}
	for i := range newRecipients {
		addr := strings.ToLower(strings.TrimSpace(newRecipients[i]))
		if addr == "" || !allowed[addr] {
			return false
		}
	}
	return true
}

// ShouldProtectClassicProtocol reports whether IMAP, POP3, or JMAP must serve
// the protected placeholder notice instead of the raw message body and attachments.
func ShouldProtectClassicProtocol(p Provider, st *objectstore.Store, msgID int64, raw []byte, viewer string, now time.Time) (License, bool) {
	lic, ok := ResolveMessageLicense(p, st, msgID, raw, viewer, now)
	if !ok || !lic.EnforceClassic || lic.IsOwner {
		return License{}, false
	}
	if lic.Expired || !lic.ExportAllowed || !lic.ProgrammaticAccessAllowed {
		return lic, true
	}
	return License{}, false
}

// splitHeaderBody splits raw RFC 5322 bytes into header and body (including the
// blank separator line).
func splitHeaderBody(raw []byte) (hdr, body []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx:]
	}
	return raw, nil
}

func lineSeparator(raw []byte) string {
	if bytes.Contains(raw, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

func isFoldedLine(trimmed []byte) bool {
	return len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\t')
}

func isIRMHeaderLine(trimmed []byte) bool {
	if isFoldedLine(trimmed) {
		return false
	}
	name, _, ok := bytes.Cut(trimmed, []byte(":"))
	if !ok {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(string(name)))
	return strings.HasPrefix(low, "x-hermex-irm-")
}
