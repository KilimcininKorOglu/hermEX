package ews

import (
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

type forwardActionSpec struct {
	fieldURI string
	flavor   uint32
	get      func(*ruleActions) []ruleEmailAddress
	set      func(*ruleActions, []ruleEmailAddress)
}

var forwardActionTable = []forwardActionSpec{
	{
		fieldURI: "Action:ForwardAsAttachmentToRecipients",
		flavor:   mapi.ForwardFlavorAttachment,
		get:      func(a *ruleActions) []ruleEmailAddress { return a.ForwardAsAttachmentToRecipients },
		set:      func(a *ruleActions, r []ruleEmailAddress) { a.ForwardAsAttachmentToRecipients = r },
	},
	{
		fieldURI: "Action:ForwardToRecipients",
		flavor:   0,
		get:      func(a *ruleActions) []ruleEmailAddress { return a.ForwardToRecipients },
		set:      func(a *ruleActions, r []ruleEmailAddress) { a.ForwardToRecipients = r },
	},
	{
		fieldURI: "Action:RedirectToRecipients",
		flavor:   mapi.ForwardFlavorRedirect,
		get:      func(a *ruleActions) []ruleEmailAddress { return a.RedirectToRecipients },
		set:      func(a *ruleActions, r []ruleEmailAddress) { a.RedirectToRecipients = r },
	},
}

// --- Action write path (wire RuleActions -> store RULE_ACTIONS) ---

func blocksFromActions(tags *ruleNamedTags, a ruleActions, index int) (mapi.RuleActions, bool, ruleOperationError, bool) {
	if opErr, ok := checkUnsupportedActions(a, index); !ok {
		return mapi.RuleActions{}, false, opErr, false
	}
	var blocks []mapi.ActionBlock
	if b, opErr, ok := buildStorageAndTagActionBlocks(tags, a, index); !ok {
		return mapi.RuleActions{}, false, opErr, false
	} else {
		blocks = append(blocks, b...)
	}
	if b, opErr, ok := buildFolderActionBlocks(tags.store, a, index); !ok {
		return mapi.RuleActions{}, false, opErr, false
	} else {
		blocks = append(blocks, b...)
	}
	if b, opErr, ok := buildOutboundActionBlocks(tags.store, a, index); !ok {
		return mapi.RuleActions{}, false, opErr, false
	} else {
		blocks = append(blocks, b...)
	}
	if len(blocks) == 0 && !a.StopProcessingRules {
		return mapi.RuleActions{}, false, ruleOpError(index, "Actions", "MissingAction", "a rule must have at least one action"), false
	}
	if len(blocks) == 0 {
		blocks = append(blocks, objectstore.RuleNoopAction())
	}
	return mapi.RuleActions{Blocks: blocks}, a.StopProcessingRules, ruleOperationError{}, true
}

func checkUnsupportedActions(a ruleActions, index int) (ruleOperationError, bool) {
	if len(a.SendSMSAlertToRecipients) > 0 {
		return ruleOpError(index, "Action:SendSMSAlertToRecipients", "UnsupportedRule", "SMS alerts are not supported"), false
	}
	if len(a.Unknown) > 0 {
		return ruleOpError(index, "Action:"+a.Unknown[0].XMLName.Local, "UnsupportedRule", "rule action is not supported"), false
	}
	return ruleOperationError{}, true
}

func buildStorageAndTagActionBlocks(tags *ruleNamedTags, a ruleActions, index int) ([]mapi.ActionBlock, ruleOperationError, bool) {
	var blocks []mapi.ActionBlock
	if len(a.AssignCategories) > 0 {
		if opErr, ok := requireNonEmptyStrings(a.AssignCategories, "Action:AssignCategories", index); !ok {
			return nil, opErr, false
		}
		kwTag, err := tags.ensureKeywordsTag()
		if err != nil {
			return nil, ruleOpError(index, "Action:AssignCategories", "UnexpectedError", "could not resolve category tag"), false
		}
		blocks = append(blocks, objectstore.RuleTagAction(kwTag, a.AssignCategories...))
	}
	if a.MarkImportance != "" {
		level, ok := importanceLevel(a.MarkImportance)
		if !ok {
			return nil, ruleOpError(index, "Action:MarkImportance", "InvalidValue", "invalid MarkImportance value"), false
		}
		// #nosec G115 -- Importance constants fit in int32
		blocks = append(blocks, objectstore.RuleSetPropAction(mapi.PrImportance, int32(level)))
	}
	if a.MarkAsRead {
		blocks = append(blocks, objectstore.RuleMarkReadAction())
	}
	if a.Delete {
		blocks = append(blocks, objectstore.RuleDeleteAction())
	}
	if a.PermanentDelete {
		blocks = append(blocks, objectstore.RulePermanentDeleteAction())
	}
	return blocks, ruleOperationError{}, true
}

func buildFolderActionBlocks(st *objectstore.Store, a ruleActions, index int) ([]mapi.ActionBlock, ruleOperationError, bool) {
	var blocks []mapi.ActionBlock
	if a.CopyToFolder != nil {
		fid, opErr, ok := resolveExistingActionFolder(st, *a.CopyToFolder, "Action:CopyToFolder", index)
		if !ok {
			return nil, opErr, false
		}
		blocks = append(blocks, objectstore.RuleCopyAction(fid))
	}
	if a.MoveToFolder != nil {
		fid, opErr, ok := resolveExistingActionFolder(st, *a.MoveToFolder, "Action:MoveToFolder", index)
		if !ok {
			return nil, opErr, false
		}
		blocks = append(blocks, objectstore.RuleMoveAction(fid))
	}
	return blocks, ruleOperationError{}, true
}

func resolveExistingActionFolder(st *objectstore.Store, t targetFolder, fieldURI string, index int) (int64, ruleOperationError, bool) {
	fid, mb, code := resolveFolderRef(t)
	if code != "" {
		return 0, ruleOpError(index, fieldURI, code, "invalid target folder"), false
	}
	if mb != "" {
		return 0, ruleOpError(index, fieldURI, "InvalidFolderId", "cross-mailbox rule folders are not supported"), false
	}
	if st == nil {
		return fid, ruleOperationError{}, true
	}
	exists, err := st.FolderExists(fid)
	if err != nil {
		return 0, ruleOpError(index, fieldURI, "UnexpectedError", "could not inspect target folder"), false
	}
	if !exists {
		return 0, ruleOpError(index, fieldURI, "FolderDoesNotExist", "target folder does not exist"), false
	}
	return fid, ruleOperationError{}, true
}

func resolveFolderRef(t targetFolder) (fid int64, mailbox, errCode string) {
	if t.FolderID != nil && t.FolderID.ID != "" {
		id, mb, err := oxews.DecodeFolderID(t.FolderID.ID)
		if err != nil {
			return 0, "", "InvalidFolderId"
		}
		return id, mb, ""
	}
	if t.Distinguished != nil && t.Distinguished.ID != "" {
		id, ok := distinguishedFolders[strings.ToLower(t.Distinguished.ID)]
		if !ok {
			return 0, "", "FolderDoesNotExist"
		}
		return id, refMailbox(t.Distinguished.Mailbox), ""
	}
	return 0, "", "MissingParameter"
}

func buildOutboundActionBlocks(st *objectstore.Store, a ruleActions, index int) ([]mapi.ActionBlock, ruleOperationError, bool) {
	var blocks []mapi.ActionBlock
	for _, spec := range forwardActionTable {
		list := spec.get(&a)
		if len(list) == 0 {
			continue
		}
		recips, opErr, ok := recipientBlocksFromWire(list, spec.fieldURI, index)
		if !ok {
			return nil, opErr, false
		}
		blocks = append(blocks, objectstore.RuleForwardWithFlavorAction(spec.flavor, recips))
	}
	if a.ServerReplyWithMessage != nil {
		id, err := oxews.DecodeItemID(strings.TrimSpace(a.ServerReplyWithMessage.ID))
		if err != nil || id.Mailbox != "" {
			return nil, ruleOpError(index, "Action:ServerReplyWithMessage", "InvalidValue", "invalid template ItemId"), false
		}
		if st != nil {
			if msg, err := st.OpenMessage(id.MessageID); err != nil || msg == nil {
				return nil, ruleOpError(index, "Action:ServerReplyWithMessage", "InvalidValue", "reply template message does not exist"), false
			}
		}
		blocks = append(blocks, objectstore.RuleReplyTemplateAction(id.FolderID, id.MessageID))
	}
	return blocks, ruleOperationError{}, true
}

func recipientBlocksFromWire(list []ruleEmailAddress, fieldURI string, index int) ([]mapi.RecipientBlock, ruleOperationError, bool) {
	blocks := make([]mapi.RecipientBlock, 0, len(list))
	for _, ea := range list {
		entry, opErr, ok := validateEmailEntry(ea, fieldURI, index)
		if !ok {
			return nil, opErr, false
		}
		props := []mapi.TaggedPropVal{{Tag: mapi.PrSmtpAddress, Value: entry.addr}}
		if entry.name != "" {
			props = append(props, mapi.TaggedPropVal{Tag: mapi.PrDisplayName, Value: entry.name})
		}
		blocks = append(blocks, mapi.RecipientBlock{PropVals: props})
	}
	return blocks, ruleOperationError{}, true
}

// --- Action read path (store RULE_ACTIONS -> wire RuleActions) ---

func actionsFromBlocks(tags *ruleNamedTags, a mapi.RuleActions, stopProcessing bool) (ruleActions, bool) {
	out := ruleActions{StopProcessingRules: stopProcessing}
	for _, b := range a.Blocks {
		if !applyActionBlockToWire(tags, &out, b) {
			return ruleActions{}, false
		}
	}
	return out, true
}

func applyActionBlockToWire(tags *ruleNamedTags, out *ruleActions, b mapi.ActionBlock) bool {
	switch b.Type {
	case mapi.OpMarkAsRead:
		out.MarkAsRead = true
		return true
	case mapi.OpDelete:
		return applyDeleteBlockToWire(out, b.Flags)
	case mapi.OpMove, mapi.OpCopy:
		return applyMoveCopyBlockToWire(out, b)
	case mapi.OpTag:
		return applyTagBlockToWire(tags, out, b.Data)
	case mapi.OpForward:
		return applyForwardBlockToWire(out, b)
	case mapi.OpReply:
		return applyReplyBlockToWire(tags.store, out, b.Data)
	case mapi.OpDeferAction:
		return isNoopDeferBlock(b.Data)
	}
	return false
}

func applyDeleteBlockToWire(out *ruleActions, flags uint32) bool {
	if flags&mapi.DeleteFlagPermanent != 0 {
		out.PermanentDelete = true
	} else {
		out.Delete = true
	}
	return true
}

func isNoopDeferBlock(data any) bool {
	payload, ok := data.([]byte)
	return ok && len(payload) == 1 && payload[0] == 'N'
}

func applyMoveCopyBlockToWire(out *ruleActions, b mapi.ActionBlock) bool {
	mc, ok := b.Data.(mapi.MoveCopyAction)
	if !ok {
		return false
	}
	svr, ok := mc.FolderEID.(mapi.SVREID)
	if !ok {
		return false
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	tf := &targetFolder{FolderID: &oxews.FolderID{ID: oxews.EncodeFolderID(int64(svr.FolderID))}}
	if b.Type == mapi.OpCopy {
		out.CopyToFolder = tf
	} else {
		out.MoveToFolder = tf
	}
	return true
}

func applyTagBlockToWire(tags *ruleNamedTags, out *ruleActions, data any) bool {
	tv, ok := data.(mapi.TaggedPropVal)
	if !ok {
		return false
	}
	if tags.hasKw && tv.Tag == tags.kwTag {
		cats, ok := tv.Value.([]string)
		if ok {
			out.AssignCategories = append(out.AssignCategories, cats...)
		}
		return ok
	}
	if tv.Tag == mapi.PrImportance {
		lvl, ok := tv.Value.(int32)
		if !ok {
			return false
		}
		out.MarkImportance = importanceWire(int(lvl))
		return out.MarkImportance != ""
	}
	return false
}

func applyForwardBlockToWire(out *ruleActions, b mapi.ActionBlock) bool {
	if b.Flavor&mapi.ForwardFlavorSMS != 0 {
		return false
	}
	fd, ok := b.Data.(mapi.ForwardDelegateAction)
	if !ok {
		return false
	}
	addrs := make([]ruleEmailAddress, 0, len(fd.Recipients))
	for _, rb := range fd.Recipients {
		ea := recipientBlockToWire(rb)
		if ea.EmailAddress != "" {
			addrs = append(addrs, ea)
		}
	}
	if len(addrs) == 0 {
		return false
	}
	for _, spec := range forwardActionTable {
		if b.Flavor == spec.flavor {
			spec.set(out, append(spec.get(out), addrs...))
			return true
		}
	}
	// PreserveSender / NoChange variants without AT/TM default to ForwardToRecipients.
	out.ForwardToRecipients = append(out.ForwardToRecipients, addrs...)
	return true
}

func recipientBlockToWire(rb mapi.RecipientBlock) ruleEmailAddress {
	var ea ruleEmailAddress
	for _, pv := range rb.PropVals {
		switch pv.Tag {
		case mapi.PrSmtpAddress:
			if s, ok := pv.Value.(string); ok {
				ea.EmailAddress = s
			}
		case mapi.PrDisplayName:
			if s, ok := pv.Value.(string); ok {
				ea.Name = s
			}
		}
	}
	if ea.EmailAddress != "" {
		ea.RoutingType = "SMTP"
	}
	return ea
}

func applyReplyBlockToWire(st *objectstore.Store, out *ruleActions, data any) bool {
	ra, ok := data.(mapi.ReplyAction)
	if !ok || ra.TemplateMessageID == 0 {
		return false
	}
	// #nosec G115 -- stored folder and message ids fit in signed 64-bit SQLite ids
	fid, mid := int64(ra.TemplateFolderID), int64(ra.TemplateMessageID)
	uid, found, err := st.MessageUIDByID(fid, mid)
	if err != nil {
		return false
	}
	if !found {
		uid = 0
	}
	itemID := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: mid, UID: uid})
	out.ServerReplyWithMessage = &itemIDAttr{ID: itemID}
	return true
}
