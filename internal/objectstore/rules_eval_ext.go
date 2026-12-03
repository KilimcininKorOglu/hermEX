package objectstore

import (
	"bufio"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// KeywordsPropTagExisting resolves the existing named Keywords property tag without creating it.
func (s *Store) KeywordsPropTagExisting() (mapi.PropTag, bool, error) {
	return s.namedProptag(mapi.NameKeywords, mapi.PtMvUnicode, false)
}

// FlagRequestPropTag resolves (creating if needed) the named FlagRequest property tag.
func (s *Store) FlagRequestPropTag() (mapi.PropTag, error) {
	tag, created, err := s.namedProptag(mapi.NameFlagRequest, mapi.PtUnicode, true)
	if err != nil {
		return 0, err
	}
	if !created && tag == 0 {
		return 0, ErrNotFound
	}
	return tag, nil
}

// FlagRequestPropTagExisting resolves the existing named FlagRequest property tag without creating it.
func (s *Store) FlagRequestPropTagExisting() (mapi.PropTag, bool, error) {
	return s.namedProptag(mapi.NameFlagRequest, mapi.PtUnicode, false)
}

func (s *Store) injectRuleEvalProps(m MessageInfo, props *mapi.PropertyValues, oofActive bool, ownerAddrs []string) error {
	// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
	props.Set(mapi.PrMessageSize, int32(m.Size))
	if oofActive {
		props.Set(mapi.PrOOFState, true)
	}
	if err := s.injectComputedAttachFlag(m.ID, props); err != nil {
		return err
	}
	if !props.Has(mapi.PrMessageDeliveryTime) && !m.InternalDate.IsZero() {
		props.Set(mapi.PrMessageDeliveryTime, mapi.UnixToNTTime(m.InternalDate))
	}
	injectMessageClassEvalFlags(props)
	return s.injectRecipientEvalProps(m.ID, props, ownerAddrs)
}

func (s *Store) injectComputedAttachFlag(messageID int64, props *mapi.PropertyValues) error {
	comp, err := s.MessageComputedProps(messageID, mapi.PrHasAttachments)
	if err != nil {
		return err
	}
	if v, ok := comp.Get(mapi.PrHasAttachments); ok {
		props.Set(mapi.PrHasAttachments, v)
		return nil
	}
	props.Set(mapi.PrHasAttachments, false)
	return nil
}

func injectMessageClassEvalFlags(props *mapi.PropertyValues) {
	hdr := parseTransportHeader(props)
	autoSub := strings.ToLower(strings.TrimSpace(hdr.Get("Auto-Submitted")))
	if !props.Has(mapi.PrAutoForwarded) {
		isFwd := strings.Contains(autoSub, "auto-forwarded") || strings.TrimSpace(hdr.Get("X-HermEX-Forwarded")) != ""
		props.Set(mapi.PrAutoForwarded, isFwd)
	}
	class := strings.ToLower(strings.TrimSpace(propOr(*props, mapi.PrMessageClass, "")))
	isReply := strings.HasPrefix(class, "ipm.note.rules.ooftemplate") || autoSubmittedKind(autoSub) == "auto-replied"
	props.Set(mapi.PrAutoReply, isReply)
	props.Set(mapi.PrMessageEncrypted, isEncryptedMessageClass(class))
}

func parseTransportHeader(props *mapi.PropertyValues) textproto.MIMEHeader {
	rawHdr := propOr(*props, mapi.PrTransportMessageHeaders, "")
	if rawHdr == "" {
		return textproto.MIMEHeader{}
	}
	trimmed := strings.TrimRight(strings.ReplaceAll(rawHdr, "\r\n", "\n"), "\n") + "\n\n"
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(trimmed)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return textproto.MIMEHeader{}
	}
	return hdr
}

func autoSubmittedKind(val string) string {
	if i := strings.IndexAny(val, " ;("); i >= 0 {
		val = val[:i]
	}
	return strings.ToLower(strings.TrimSpace(val))
}

func isEncryptedMessageClass(class string) bool {
	if class == "ipm.note.smime" {
		return true
	}
	if strings.HasPrefix(class, "ipm.note.smime.") && !strings.HasPrefix(class, "ipm.note.smime.multipartsigned") {
		return true
	}
	return strings.HasPrefix(class, "ipm.note.gpgol.multipartencrypted") || strings.HasPrefix(class, "ipm.note.gpgol.encrypted")
}

func (s *Store) injectRecipientEvalProps(messageID int64, props *mapi.PropertyValues, ownerAddrs []string) error {
	recips, err := s.loadRuleRecipients(messageID)
	if err != nil {
		return err
	}
	ownerSet := normalizeAddrSet(ownerAddrs)
	addrs, toMe, ccMe, onlyToMe := evalRecipientFacts(recips, ownerSet)
	props.Set(mapi.PrRecipientSmtpAddrs, addrs)
	if len(ownerSet) > 0 {
		props.Set(mapi.PrMessageToMe, toMe)
		props.Set(mapi.PrMessageCcMe, ccMe)
		props.Set(mapi.PrMessageRecipMe, toMe || ccMe)
		props.Set(mapi.PrMessageOnlyToMe, onlyToMe)
	}
	return nil
}

func (s *Store) loadRuleRecipients(messageID int64) ([]mapi.PropertyValues, error) {
	rids, err := s.objChildIDs(`SELECT recipient_id FROM recipients WHERE message_id=? ORDER BY recipient_id`, messageID)
	if err != nil {
		return nil, err
	}
	recips := make([]mapi.PropertyValues, 0, len(rids))
	for _, rid := range rids {
		rp, err := s.GetRecipientProperties(rid)
		if err != nil {
			return nil, err
		}
		recips = append(recips, rp)
	}
	return recips, nil
}

func normalizeAddrSet(addrs []string) map[string]bool {
	out := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if norm := strings.ToLower(strings.TrimSpace(a)); norm != "" {
			out[norm] = true
		}
	}
	return out
}

func evalRecipientFacts(recips []mapi.PropertyValues, ownerSet map[string]bool) (addrs []string, toMe, ccMe, onlyToMe bool) {
	seen := make(map[string]bool, len(recips))
	var toTotal, toOwner int
	for _, r := range recips {
		addr := recipientAddress(r)
		if addr == "" {
			continue
		}
		kind := propOr[int32](r, mapi.PrRecipientType, mapi.RecipTo)
		if kind != mapi.RecipTo && kind != mapi.RecipCc {
			continue
		}
		if !seen[addr] {
			seen[addr] = true
			addrs = append(addrs, addr)
		}
		if kind == mapi.RecipTo {
			toTotal++
			if ownerSet[addr] {
				toMe = true
				toOwner++
			}
		} else if ownerSet[addr] {
			ccMe = true
		}
	}
	onlyToMe = toTotal > 0 && toTotal == toOwner
	return addrs, toMe, ccMe, onlyToMe
}

func (s *Store) collectReplyRuleAction(data any, eff *InboxRuleActions) {
	ra, ok := data.(mapi.ReplyAction)
	if !ok || ra.TemplateMessageID == 0 {
		return
	}
	// #nosec G115 -- template message ids fit within signed 64-bit SQLite integer ids
	tpl, err := s.OpenMessage(int64(ra.TemplateMessageID))
	if err != nil {
		return
	}
	subj := strings.TrimSpace(propOr(tpl.Props, mapi.PrSubject, ""))
	body := strings.TrimSpace(propOr(tpl.Props, mapi.PrBody, ""))
	if subj == "" && body == "" {
		return
	}
	eff.AutoReplies = append(eff.AutoReplies, AutoReplyRequest{Subject: subj, Message: body})
}

func (s *Store) applyCategoryMerge(messageID int64, tv *mapi.TaggedPropVal) error {
	added, ok := tv.Value.([]string)
	if !ok {
		return nil
	}
	kwTag, exists, err := s.KeywordsPropTagExisting()
	if err != nil || !exists || tv.Tag != kwTag {
		return err
	}
	cur, err := s.GetCategories(messageID)
	if err != nil {
		return err
	}
	tv.Value = mergeCategoryLists(cur, added)
	return nil
}

func mergeCategoryLists(existing, added []string) []string {
	out := slices.Clone(existing)
	seen := make(map[string]bool, len(existing)+len(added))
	for _, c := range existing {
		seen[strings.ToLower(strings.TrimSpace(c))] = true
	}
	for _, c := range added {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if !seen[key] {
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func boolPropEquals(tag mapi.PropTag, want bool) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopEQ,
		PropTag: tag,
		PropVal: mapi.TaggedPropVal{Tag: tag, Value: want},
	}}
}

// RuleHasAttachments matches messages that have at least one non-inline attachment.
func RuleHasAttachments() mapi.Restriction { return boolPropEquals(mapi.PrHasAttachments, true) }

// RuleAutoForwarded matches messages automatically forwarded by an agent.
func RuleAutoForwarded() mapi.Restriction { return boolPropEquals(mapi.PrAutoForwarded, true) }

// RuleAutoReply matches MAPI OOF templates and RFC 3834 auto-replied messages.
func RuleAutoReply() mapi.Restriction { return boolPropEquals(mapi.PrAutoReply, true) }

// RuleEncrypted matches S/MIME or OpenPGP encrypted messages.
func RuleEncrypted() mapi.Restriction { return boolPropEquals(mapi.PrMessageEncrypted, true) }

// RuleSentToMe matches when an owner address appears in ToRecipients.
func RuleSentToMe() mapi.Restriction { return boolPropEquals(mapi.PrMessageToMe, true) }

// RuleSentCcMe matches when an owner address appears in CcRecipients.
func RuleSentCcMe() mapi.Restriction { return boolPropEquals(mapi.PrMessageCcMe, true) }

// RuleSentToOrCcMe matches when an owner address appears in To or Cc.
func RuleSentToOrCcMe() mapi.Restriction { return boolPropEquals(mapi.PrMessageRecipMe, true) }

// RuleSentOnlyToMe matches when the owner is the sole To recipient.
func RuleSentOnlyToMe() mapi.Restriction { return boolPropEquals(mapi.PrMessageOnlyToMe, true) }

// RuleNotSentToMe matches when no owner address appears in ToRecipients.
func RuleNotSentToMe() mapi.Restriction { return boolPropEquals(mapi.PrMessageToMe, false) }

// RuleMessageClassPrefix matches messages whose message class starts with prefix (case-insensitive).
func RuleMessageClassPrefix(prefix string) mapi.Restriction {
	return contentMatchKind(mapi.PrMessageClass, mapi.PrMessageClass, flPrefix|flIgnoreCase, prefix)
}

// RuleMessageClassEquals matches messages whose message class equals class (case-insensitive).
func RuleMessageClassEquals(class string) mapi.Restriction {
	return contentMatchKind(mapi.PrMessageClass, mapi.PrMessageClass, flFullString|flIgnoreCase, class)
}

// RuleSenderAddress matches messages whose sender SMTP address equals addr (case-insensitive).
func RuleSenderAddress(addr string) mapi.Restriction {
	return contentMatchKind(mapi.PrSenderSmtpAddress, mapi.PrSenderSmtpAddress, flFullString|flIgnoreCase, addr)
}

// RuleRecipientAddress matches messages addressed to addr in To or Cc (case-insensitive).
func RuleRecipientAddress(addr string) mapi.Restriction {
	return contentMatchKind(mapi.PrRecipientSmtpAddrs, mapi.PrRecipientSmtpAddrs.WithType(mapi.PtUnicode), flFullString|flIgnoreCase, addr)
}

func contentMatchKind(propTag, valTag mapi.PropTag, fuzzy uint32, text string) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: fuzzy,
		PropTag:    propTag,
		PropVal:    mapi.TaggedPropVal{Tag: valTag, Value: text},
	}}
}

// RuleDateFrom matches messages delivered at or after t.
func RuleDateFrom(t time.Time) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopGE,
		PropTag: mapi.PrMessageDeliveryTime,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrMessageDeliveryTime, Value: mapi.UnixToNTTime(t)},
	}}
}

// RuleDateTo matches messages delivered at or before t.
func RuleDateTo(t time.Time) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopLE,
		PropTag: mapi.PrMessageDeliveryTime,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrMessageDeliveryTime, Value: mapi.UnixToNTTime(t)},
	}}
}

// RuleSizeAtMost matches messages of at most bytes size.
func RuleSizeAtMost(bytes int) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopLE,
		PropTag: mapi.PrMessageSize,
		// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrMessageSize, Value: int32(bytes)},
	}}
}

// RuleCategoryIs matches messages stamped with category cat under Keywords tag.
func RuleCategoryIs(tag mapi.PropTag, cat string) mapi.Restriction {
	return contentMatchKind(tag, tag.WithType(mapi.PtUnicode), flFullString|flIgnoreCase, cat)
}

// RuleFlagRequestIs matches messages whose PidLidFlagRequest equals text (case-insensitive).
func RuleFlagRequestIs(tag mapi.PropTag, text string) mapi.Restriction {
	return contentMatchKind(tag, tag, flFullString|flIgnoreCase, text)
}

// RulePermanentDeleteAction bypasses Deleted Items and soft-deletes to Recoverable Items.
func RulePermanentDeleteAction() mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpDelete, Flags: mapi.DeleteFlagPermanent}
}

// RuleForwardWithFlavorAction forwards/redirects with an explicit MS-OXORULE ActionFlavor.
func RuleForwardWithFlavorAction(flavor uint32, recips []mapi.RecipientBlock) mapi.ActionBlock {
	return mapi.ActionBlock{
		Type:   mapi.OpForward,
		Flavor: flavor,
		Data:   mapi.ForwardDelegateAction{Recipients: recips},
	}
}

// RuleReplyTemplateAction sends a server reply populated from the stored template message.
func RuleReplyTemplateAction(folderID, messageID int64) mapi.ActionBlock {
	return mapi.ActionBlock{
		Type: mapi.OpReply,
		Data: mapi.ReplyAction{
			// #nosec G115 -- folder and message ids fit within 64-bit MAPI EIDs
			TemplateFolderID: mapi.EID(folderID),
			// #nosec G115 -- folder and message ids fit within 64-bit MAPI EIDs
			TemplateMessageID: mapi.EID(messageID),
		},
	}
}

// RuleNoopAction is a non-acting deferred placeholder used when StopProcessingRules is the sole action.
func RuleNoopAction() mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpDeferAction, Data: []byte{deferKindNoop}}
}
