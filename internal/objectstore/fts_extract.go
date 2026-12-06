package objectstore

import (
	"slices"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
	"hermex/internal/textextract"
)

type ftsDoc struct {
	Subject    string
	Sender     string
	RcptTo     string
	RcptCc     string
	RcptBcc    string
	Body       string
	Categories string
	AttNames   string
	AttText    string
}

func buildFTSDoc(msg *oxcmail.Message, categories []string) ftsDoc {
	if msg == nil {
		return ftsDoc{Categories: strings.Join(categories, "\n")}
	}
	to, cc, bcc := ftsRecipients(msg.Props, msg.Recipients)
	return ftsDoc{
		Subject:    projectSubject(msg.Props),
		Sender:     ftsSender(msg.Props),
		RcptTo:     to,
		RcptCc:     cc,
		RcptBcc:    bcc,
		Body:       ftsBody(msg.Props),
		Categories: strings.Join(categories, "\n"),
		AttNames:   ftsAttachNames(msg.Attachments),
		AttText:    ftsAttachText(msg.Attachments),
	}
}

func ftsSender(props mapi.PropertyValues) string {
	var parts []string
	for _, tag := range []mapi.PropTag{
		mapi.PrSentRepresentingName,
		mapi.PrSentRepresentingSmtpAddress,
		mapi.PrSentRepresentingEmailAddress,
		mapi.PrSenderName,
		mapi.PrSenderSmtpAddress,
		mapi.PrSenderEmailAddress,
	} {
		if s, ok := stringProp(props, tag); ok && strings.TrimSpace(s) != "" {
			if !slices.Contains(parts, s) {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, " ")
}

func ftsRecipients(props mapi.PropertyValues, recips []mapi.PropertyValues) (string, string, string) {
	var toParts, ccParts, bccParts []string
	for _, r := range recips {
		entry := formatRecipientEntry(r)
		if entry == "" {
			continue
		}
		switch recipientTypeInt(r) {
		case mapi.RecipCc:
			ccParts = append(ccParts, entry)
		case mapi.RecipBcc:
			bccParts = append(bccParts, entry)
		default:
			toParts = append(toParts, entry)
		}
	}
	toParts = appendDisplayProp(toParts, props, mapi.PrDisplayTo)
	ccParts = appendDisplayProp(ccParts, props, mapi.PrDisplayCc)
	bccParts = appendDisplayProp(bccParts, props, mapi.PropTag(0x0E02001F))
	return strings.Join(toParts, " "), strings.Join(ccParts, " "), strings.Join(bccParts, " ")
}

func formatRecipientEntry(r mapi.PropertyValues) string {
	name, _ := stringProp(r, mapi.PrDisplayName)
	addr, _ := stringProp(r, mapi.PrSmtpAddress)
	if addr == "" {
		addr, _ = stringProp(r, mapi.PrEmailAddress)
	}
	return strings.TrimSpace(name + " " + addr)
}

func appendDisplayProp(dst []string, props mapi.PropertyValues, tag mapi.PropTag) []string {
	if v, ok := stringProp(props, tag); ok && strings.TrimSpace(v) != "" {
		return append(dst, v)
	}
	return dst
}

func recipientTypeInt(r mapi.PropertyValues) int {
	v, ok := r.Get(mapi.PrRecipientType)
	if !ok {
		return mapi.RecipTo
	}
	if t, ok := v.(int32); ok {
		return int(t)
	}
	return mapi.RecipTo
}

func ftsBody(props mapi.PropertyValues) string {
	plain, _ := stringProp(props, mapi.PrBody)
	if strings.TrimSpace(plain) == "" {
		if v, ok := props.Get(mapi.PrHTML); ok {
			if b, ok := v.([]byte); ok {
				plain = textextract.StripHTML(string(b))
			}
		}
	}
	return textextract.CapUTF8(strings.Join(strings.Fields(plain), " "), textextract.MaxTotalMessageTextBytes)
}

func ftsAttachNames(atts []oxcmail.Attachment) string {
	var names []string
	for _, att := range atts {
		if isInlineMHTMLAttachment(att) {
			continue
		}
		if name := attachmentName(att.Props); name != "" {
			names = append(names, name)
		}
	}
	return strings.Join(names, "\n")
}

func ftsAttachText(atts []oxcmail.Attachment) string {
	budget := textextract.NewBudget()
	var parts []string
	total := 0
	for _, att := range atts {
		if total >= textextract.MaxTotalMessageTextBytes {
			break
		}
		if isInlineMHTMLAttachment(att) {
			continue
		}
		if txt := extractOneAttachmentText(att, budget); txt != "" {
			parts = append(parts, txt)
			total += len(txt) + 1
		}
	}
	return textextract.CapUTF8(strings.Join(parts, "\n"), textextract.MaxTotalMessageTextBytes)
}

func extractOneAttachmentText(att oxcmail.Attachment, budget *textextract.Budget) string {
	data, ok := attachmentBytes(att.Props)
	if !ok {
		return ""
	}
	name := attachmentName(att.Props)
	ct, _ := stringProp(att.Props, mapi.PrAttachMimeTag)
	if method, ok := att.Props.Get(mapi.PrAttachMethod); ok {
		if m, ok := method.(int32); ok && m == int32(mapi.AttachEmbeddedMsg) && name == "" {
			name = "embedded.eml"
			ct = "message/rfc822"
		}
	}
	return textextract.ExtractAttachment(name, ct, data, budget)
}

func isInlineMHTMLAttachment(att oxcmail.Attachment) bool {
	v, ok := att.Props.Get(mapi.PrAttachFlags)
	if !ok {
		return false
	}
	f, ok := v.(int32)
	return ok && f&mapi.AttMhtmlRef != 0
}

func attachmentName(props mapi.PropertyValues) string {
	if s, ok := stringProp(props, mapi.PrAttachLongFilename); ok && s != "" {
		return s
	}
	s, _ := stringProp(props, mapi.PrAttachFilename)
	return s
}

func attachmentBytes(props mapi.PropertyValues) ([]byte, bool) {
	v, ok := props.Get(mapi.PrAttachDataBin)
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok && len(b) > 0
}
