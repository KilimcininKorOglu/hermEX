package activesync

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/wbxml"
)

const (
	syncStatusProtocolError      = 6
	syncStatusInvalidRecipients  = 183
	syncStatusSubmissionFailed   = 120
	syncStatusIRMDisabled        = 168
	syncStatusInvalidIRMTemplate = 169
)

type draftContext struct {
	srv      *Server
	r        *http.Request
	sess     *session
	sessUser string
	st       *objectstore.Store
	folderID int64
	collID   string
	cstate   *collectionState
	protocol string
}

func createDraftRecord(ctx draftContext, clientID string, data *wbxml.Node) (string, objectstore.MessageInfo, []string, *wbxml.Node) {
	msg, addedClients, valid := buildDraftAddMessage(ctx, data)
	if !valid {
		return "", objectstore.MessageInfo{}, nil, draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError)
	}
	raw, err := oxcmail.Export(msg, oxcmail.Options{})
	if err != nil {
		return "", objectstore.MessageInfo{}, nil, draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusCannotComplete)
	}
	flags := int64(objectstore.FlagDraft | objectstore.FlagSeen)
	if data.ChildText(wbxml.EMRead) == "0" {
		flags = objectstore.FlagDraft
	}
	info, err := ctx.st.AppendMessage(ctx.folderID, raw, time.Now().UTC(), flags)
	if err != nil {
		return "", objectstore.MessageInfo{}, nil, draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusCannotComplete)
	}
	return strconv.FormatUint(uint64(info.UID), 10), info, addedClients, nil
}

func applyMailAddCommand(ctx draftContext, cmd *wbxml.Node) *wbxml.Node {
	if cmd.ChildText(wbxml.ASClass) == syncClassSMS {
		return applySMSAddCommand(ctx, cmd)
	}
	return applyDraftMailAdd(ctx, cmd)
}

func applyDraftMailAdd(ctx draftContext, cmd *wbxml.Node) *wbxml.Node {
	clientID := cmd.ChildText(wbxml.ASClientID)
	data := cmd.Child(wbxml.ASData)
	if ctx.folderID != int64(mapi.PrivateFIDDraft) || ctx.protocol < "16.0" || clientID == "" || data == nil {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError)
	}
	if refusal := refuseAddWhenFull(ctx.st, cmd); refusal != nil {
		return refusal
	}
	sid, info, addedClients, errResp := createDraftRecord(ctx, clientID, data)
	if errResp != nil {
		return errResp
	}
	if ok, metaErr := applyPostDraftCreateMeta(ctx, info.ID, data); !ok || metaErr != nil {
		if delErr := ctx.st.DeleteMessage(ctx.folderID, info.UID); delErr != nil {
			ctx.st.LogSwallowedError("activesync.draft-rollback", delErr)
		}
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError)
	}
	return finishDraftAdd(ctx, cmd, data, clientID, sid, info, addedClients)
}

func finishDraftAdd(ctx draftContext, cmd, data *wbxml.Node, clientID, sid string, info objectstore.MessageInfo, addedClients []string) *wbxml.Node {
	recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, info.ID, info.Flags)
	if cmd.Child(wbxml.EM2Send) != nil {
		status := sendStoredDraft(ctx, info.UID, sid)
		if status != syncStatusOK {
			return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, status)
		}
		return wbxml.Elem(wbxml.ASAdd,
			wbxml.Str(wbxml.ASClientID, clientID),
			wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
		)
	}
	children := []*wbxml.Node{
		wbxml.Str(wbxml.ASClientID, clientID),
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
	}
	if appResp := buildDraftAttachResponse(ctx.collID, sid, addedClients, 0); appResp != nil {
		children = append(children, appResp)
	}
	return wbxml.Elem(wbxml.ASAdd, children...)
}

func applyMailDraftChange(ctx draftContext, sid string, uid uint32, cmd *wbxml.Node) (resp *wbxml.Node, becameRead int64, ok bool) {
	info, err := ctx.st.MessageByUID(ctx.folderID, uid)
	if err != nil {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusObjectNotFound), 0, false
	}
	data := cmd.Child(wbxml.ASData)
	var addedClients []string
	var startAttachIdx int
	if data != nil {
		var status int
		addedClients, startAttachIdx, status = updateDraftContent(ctx, uid, info, data)
		if status != syncStatusOK {
			return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, status), 0, false
		}
		if refreshed, rerr := ctx.st.MessageByUID(ctx.folderID, uid); rerr == nil {
			info = refreshed
		}
	}
	if cmd.Child(wbxml.EM2Send) != nil {
		status := sendStoredDraft(ctx, uid, sid)
		if status != syncStatusOK {
			return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, status), 0, false
		}
		return wbxml.Elem(wbxml.ASChange,
			wbxml.Str(wbxml.ASServerID, sid),
			wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
		), 0, true
	}
	recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, info.ID, info.Flags)
	if appResp := buildDraftAttachResponse(ctx.collID, sid, addedClients, startAttachIdx); appResp != nil {
		return wbxml.Elem(wbxml.ASChange,
			wbxml.Str(wbxml.ASServerID, sid),
			wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
			appResp,
		), 0, true
	}
	return nil, 0, true
}

func updateDraftContent(ctx draftContext, uid uint32, info objectstore.MessageInfo, data *wbxml.Node) (added []string, startIdx int, status int) {
	if !validateDraftMetaInputs(data) {
		return nil, 0, syncStatusProtocolError
	}
	msg, err := ctx.st.OpenMessage(info.ID)
	if err != nil {
		return nil, 0, syncStatusObjectNotFound
	}
	beforeCount := countNormalAttachments(msg)
	added, ok := applyDraftDataToMessage(ctx.sessUser, msg, data)
	if !ok {
		return nil, 0, syncStatusProtocolError
	}
	newFlags := applyReadBit(info.Flags, data.ChildText(wbxml.EMRead))
	if updatedInfo, err := ctx.st.UpdateDraftMessageInPlace(ctx.folderID, uid, msg, newFlags|objectstore.FlagDraft); err != nil || updatedInfo.UID == 0 {
		return nil, 0, syncStatusCannotComplete
	}
	if ok, merr := applyPostDraftCreateMeta(ctx, info.ID, data); !ok || merr != nil {
		return nil, 0, syncStatusProtocolError
	}
	return added, beforeCount - deletedAttachmentOffset(msg, beforeCount, data), syncStatusOK
}

func deletedAttachmentOffset(msg *oxcmail.Message, before int, data *wbxml.Node) int {
	after := countNormalAttachments(msg)
	if after < before {
		return before - after
	}
	return 0
}

func buildDraftAddMessage(ctx draftContext, data *wbxml.Node) (*oxcmail.Message, []string, bool) {
	if !validateDraftMetaInputs(data) {
		return nil, nil, false
	}
	msg := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrSenderName, Value: ctx.sessUser},
			{Tag: mapi.PrSenderSmtpAddress, Value: ctx.sessUser},
			{Tag: mapi.PrSentRepresentingName, Value: ctx.sessUser},
			{Tag: mapi.PrSentRepresentingSmtpAddress, Value: ctx.sessUser},
			{Tag: mapi.PrMessageClass, Value: messageClassNote},
		},
	}
	added, ok := applyDraftDataToMessage(ctx.sessUser, msg, data)
	if !ok {
		return nil, nil, false
	}
	return msg, added, true
}

func validateDraftMetaInputs(data *wbxml.Node) bool {
	impVal, hasImp, impOK := parseEmailImportance(data)
	if !impOK || (hasImp && impVal < 0) {
		return false
	}
	if fn := data.Child(wbxml.EMFlag); fn != nil {
		flg, clearFlag, flagOK := parseAndValidateEmailFlag(fn)
		return flagOK && (clearFlag || flg.Status != objectstore.FlagStatusNone)
	}
	return true
}

func applyPostDraftCreateMeta(ctx draftContext, msgID int64, data *wbxml.Node) (bool, error) {
	ok, err := applyMailMetadataEdit(ctx.st, msgID, data, ctx.srv.IRM, ctx.sessUser)
	if !ok || err != nil {
		return ok, err
	}
	if tplID := strings.TrimSpace(data.ChildText(wbxml.RMTemplateID)); tplID != "" {
		if err := setMessageIRMTemplate(ctx.st, msgID, tplID); err != nil {
			return false, err
		}
	}
	return true, nil
}

func applyDraftDataToMessage(sessUser string, msg *oxcmail.Message, data *wbxml.Node) ([]string, bool) {
	if subjNode := data.Child(wbxml.EMSubject); subjNode != nil {
		msg.Props.Set(mapi.PrSubject, subjNode.Text)
		msg.Props.Set(mapi.PrSubjectPrefix, "")
		msg.Props.Set(mapi.PrNormalizedSubject, subjNode.Text)
	}
	if fromNode := data.Child(wbxml.EMFrom); fromNode != nil && strings.TrimSpace(fromNode.Text) != "" {
		addr, ok := parseSingleAddress(fromNode.Text)
		if !ok {
			return nil, false
		}
		name := addr.Name
		if name == "" {
			name = addr.Address
		}
		msg.Props.Set(mapi.PrSentRepresentingName, name)
		msg.Props.Set(mapi.PrSentRepresentingSmtpAddress, addr.Address)
	} else if !msg.Props.Has(mapi.PrSentRepresentingSmtpAddress) {
		msg.Props.Set(mapi.PrSentRepresentingName, sessUser)
		msg.Props.Set(mapi.PrSentRepresentingSmtpAddress, sessUser)
	}
	if !applyDraftRecipients(msg, data) {
		return nil, false
	}
	applyDraftBody(msg, data)
	return applyDraftAttachments(msg, data)
}

func parseSingleAddress(raw string) (*mail.Address, bool) {
	a, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || a.Address == "" {
		return nil, false
	}
	return a, true
}

func applyDraftRecipients(msg *oxcmail.Message, data *wbxml.Node) bool {
	specs := []struct {
		tag wbxml.Tag
		typ int32
	}{
		{wbxml.EMTo, int32(mapi.RecipTo)},
		{wbxml.EMCc, int32(mapi.RecipCc)},
		{wbxml.EM2Bcc, int32(mapi.RecipBcc)},
	}
	for _, sp := range specs {
		node := data.Child(sp.tag)
		if node == nil {
			continue
		}
		parsed, ok := parseRecipientList(node.Text, sp.typ)
		if !ok {
			return false
		}
		msg.Recipients = replaceRecipientsOfType(msg.Recipients, sp.typ, parsed)
	}
	return true
}

func parseRecipientList(raw string, typ int32) ([]mapi.PropertyValues, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	list, err := mail.ParseAddressList(trimmed)
	if err != nil {
		return nil, false
	}
	out := make([]mapi.PropertyValues, 0, len(list))
	for _, a := range list {
		name := a.Name
		if name == "" {
			name = a.Address
		}
		out = append(out, mapi.PropertyValues{
			{Tag: mapi.PrDisplayName, Value: name},
			{Tag: mapi.PrSmtpAddress, Value: a.Address},
			{Tag: mapi.PrRecipientType, Value: typ},
		})
	}
	return out, true
}

func replaceRecipientsOfType(existing []mapi.PropertyValues, typ int32, added []mapi.PropertyValues) []mapi.PropertyValues {
	kept := make([]mapi.PropertyValues, 0, len(existing)+len(added))
	for _, r := range existing {
		if v, ok := r.Get(mapi.PrRecipientType); ok {
			if rt, ok := v.(int32); ok && rt == typ {
				continue
			}
		}
		kept = append(kept, r)
	}
	return append(kept, added...)
}

func applyDraftBody(msg *oxcmail.Message, data *wbxml.Node) {
	body := data.Child(wbxml.ABBody)
	if body == nil {
		return
	}
	raw := body.ChildText(wbxml.ABData)
	if raw == "" {
		if dn := body.Child(wbxml.ABData); dn != nil && len(dn.Opaque) > 0 {
			raw = string(dn.Opaque)
		}
	}
	typ, err := strconv.Atoi(strings.TrimSpace(body.ChildText(wbxml.ABType)))
	if err != nil {
		typ = bodyTypePlain
	}
	switch typ {
	case bodyTypeHTML:
		msg.Props.Set(mapi.PrHTML, []byte(raw))
	case bodyTypeMIME:
		if parsed, impErr := oxcmail.Import([]byte(raw), oxcmail.Options{}); impErr == nil {
			*msg = *parsed
		}
	default:
		msg.Props.Set(mapi.PrBody, raw)
	}
}

func applyDraftAttachments(msg *oxcmail.Message, data *wbxml.Node) ([]string, bool) {
	atts := data.Child(wbxml.ABAttachments)
	if atts == nil {
		return nil, true
	}
	var addedClientIDs []string
	for _, ch := range atts.Children {
		switch ch.Tag {
		case wbxml.ABDelete:
			if !deleteDraftAttachment(msg, ch.ChildText(wbxml.ABFileReference)) {
				return nil, false
			}
		case wbxml.ABAdd:
			cid, ok := addDraftAttachment(msg, ch)
			if !ok {
				return nil, false
			}
			addedClientIDs = append(addedClientIDs, cid)
		}
	}
	return addedClientIDs, true
}

func deleteDraftAttachment(msg *oxcmail.Message, ref string) bool {
	collID, srvID, idx, ok := parseFileRef(ref)
	if !ok || collID == "" || srvID == "" {
		return false
	}
	normalIdx := 0
	for i, att := range msg.Attachments {
		if isInlineMhtmlAtt(att) {
			continue
		}
		if normalIdx == idx {
			msg.Attachments = append(msg.Attachments[:i], msg.Attachments[i+1:]...)
			return true
		}
		normalIdx++
	}
	return false
}

func addDraftAttachment(msg *oxcmail.Message, ch *wbxml.Node) (string, bool) {
	cid := ch.ChildText(wbxml.ABClientId)
	contentB64 := ch.ChildText(wbxml.ABContent)
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(contentB64))
	if err != nil && contentB64 != "" {
		return "", false
	}
	if len(payload) == 0 {
		if cn := ch.Child(wbxml.ABContent); cn != nil && len(cn.Opaque) > 0 {
			payload = cn.Opaque
		}
	}
	name := strings.TrimSpace(ch.ChildText(wbxml.ABAttDisplayName))
	if name == "" {
		name = "attachment.bin"
	}
	ct := strings.TrimSpace(ch.ChildText(wbxml.ABContentType))
	if ct == "" {
		ct = "application/octet-stream"
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrAttachFilename, Value: name},
		{Tag: mapi.PrAttachLongFilename, Value: name},
		{Tag: mapi.PrAttachMimeTag, Value: ct},
		{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
		{Tag: mapi.PrAttachDataBin, Value: payload},
	}
	if contentID := strings.TrimSpace(ch.ChildText(wbxml.ABContentId)); contentID != "" {
		props.Set(mapi.PrAttachContentID, contentID)
	}
	if ch.ChildText(wbxml.ABIsInline) == "1" {
		props.Set(mapi.PrAttachFlags, int32(mapi.AttMhtmlRef))
	}
	msg.Attachments = append(msg.Attachments, oxcmail.Attachment{Props: props})
	return cid, true
}

func isInlineMhtmlAtt(att oxcmail.Attachment) bool {
	v, ok := att.Props.Get(mapi.PrAttachFlags)
	if !ok {
		return false
	}
	f, ok := v.(int32)
	return ok && f&mapi.AttMhtmlRef != 0
}

func countNormalAttachments(msg *oxcmail.Message) int {
	n := 0
	for _, att := range msg.Attachments {
		if !isInlineMhtmlAtt(att) {
			n++
		}
	}
	return n
}

func buildDraftAttachResponse(collID, sid string, clientIDs []string, startIdx int) *wbxml.Node {
	if len(clientIDs) == 0 {
		return nil
	}
	if startIdx < 0 {
		startIdx = 0
	}
	items := make([]*wbxml.Node, 0, len(clientIDs))
	for i, cid := range clientIDs {
		items = append(items, wbxml.Elem(wbxml.ABAttachment,
			wbxml.Str(wbxml.ABClientId, cid),
			wbxml.Str(wbxml.ABFileReference, fileRef(collID, sid, startIdx+i)),
		))
	}
	return wbxml.Elem(wbxml.ASData, wbxml.Elem(wbxml.ABAttachments, items...))
}

func sendStoredDraft(ctx draftContext, uid uint32, sid string) int {
	raw, err := ctx.st.GetMessageRaw(ctx.folderID, uid)
	if err != nil {
		return syncStatusObjectNotFound
	}
	recipients := recipientsOf(raw)
	if len(recipients) == 0 {
		return syncStatusInvalidRecipients
	}
	if !ctx.srv.authorizedFromReq(ctx.r, ctx.sessUser, raw) {
		return syncStatusProtocolError
	}
	unresolved, keepOwnCopy, err := mta.SendAndRelay(ctx.srv.accounts, ctx.srv.Spool, ctx.sessUser, recipients, stripBcc(raw), time.Now())
	if err != nil {
		return syncStatusSubmissionFailed
	}
	logDraftUnresolved(ctx.srv.Logger, ctx.sessUser, unresolved)
	if keepOwnCopy {
		sentRaw := ensureSentDraftCopy(raw)
		if sentInfo, appErr := ctx.st.AppendMessage(int64(mapi.PrivateFIDSentItems), sentRaw, time.Now().UTC(), objectstore.FlagSeen); appErr != nil || sentInfo.ID == 0 {
			ctx.st.LogSwallowedError("activesync.draft-sent-copy", appErr)
		}
	}
	if delErr := ctx.st.DeleteMessage(ctx.folderID, uid); delErr != nil {
		ctx.st.LogSwallowedError("activesync.draft-delete", delErr)
	}
	delete(ctx.cstate.Items, sid)
	delete(ctx.cstate.ItemVersions, sid)
	return syncStatusOK
}

func logDraftUnresolved(logger *logging.Logger, user string, unresolved []string) {
	if logger == nil || len(unresolved) == 0 {
		return
	}
	logger.Emit(logging.Event{
		Level:     logging.LevelInfo,
		Subsystem: logging.ActiveSync,
		Name:      "draft.send.unresolved",
		User:      user,
		Fields:    logging.Fields{"count": len(unresolved)},
	})
}

func ensureSentDraftCopy(raw []byte) []byte {
	return bytes.ReplaceAll(raw, []byte("\r\nX-Unsent: 1\r\n"), []byte("\r\n"))
}

func draftErrorResp(cmdTag, idTag wbxml.Tag, id string, status int) *wbxml.Node {
	return wbxml.Elem(cmdTag,
		wbxml.Str(idTag, id),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(status)),
	)
}

func applyReadBit(cur int64, readVal string) int64 {
	switch readVal {
	case "1":
		return cur | objectstore.FlagSeen
	case "0":
		return cur &^ objectstore.FlagSeen
	}
	return cur
}

func recordMailSnapshot(st *objectstore.Store, folderID int64, cstate *collectionState, sid string, msgID int64, flags int64) {
	if cstate.Items == nil {
		cstate.Items = map[string]int64{}
	}
	if cstate.ItemVersions == nil {
		cstate.ItemVersions = map[string]uint64{}
	}
	cstate.Items[sid] = flags
	if cns, err := st.FolderMessageChangeNumbers(folderID); err == nil {
		if cn, ok := cns[msgID]; ok {
			cstate.ItemVersions[sid] = cn
		}
	}
}
