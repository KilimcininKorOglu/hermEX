package ews

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

func decodeMimeContent(mc *oxews.MimeContent) ([]byte, string) {
	if mc == nil {
		return nil, "ErrorMimeContentInvalidBase64String"
	}
	raw, ok := decodeMimeBase64(mc.Content)
	if !ok {
		return nil, "ErrorMimeContentInvalidBase64String"
	}
	return raw, ""
}

func parseMimeHeaders(raw []byte) (from string, recips []string, err error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", nil, err
	}
	if fromHdr := strings.TrimSpace(msg.Header.Get("From")); fromHdr != "" {
		addrs, addrErr := mail.ParseAddressList(fromHdr)
		if addrErr != nil || len(addrs) != 1 {
			return "", nil, errors.New("invalid From header")
		}
		from = strings.TrimSpace(addrs[0].Address)
	}
	for _, hdr := range []string{"To", "Cc", "Bcc"} {
		val := strings.TrimSpace(msg.Header.Get(hdr))
		if val == "" {
			continue
		}
		addrs, addrErr := mail.ParseAddressList(val)
		if addrErr != nil {
			return "", nil, addrErr
		}
		for _, a := range addrs {
			if addr := strings.TrimSpace(a.Address); addr != "" {
				recips = append(recips, addr)
			}
		}
	}
	return from, recips, nil
}

// stripTopLevelBcc removes only top-level Bcc header lines without touching any
// body bytes, keeping S/MIME multipart/signed signatures and encrypted blobs intact.
func stripTopLevelBcc(raw []byte) []byte {
	hdrEnd, sepLen, nl := findHeaderBoundary(raw)
	if hdrEnd < 0 {
		return raw
	}
	filtered := filterHeaderLines(string(raw[:hdrEnd]), nl)
	out := make([]byte, 0, len(filtered)+len(raw)-hdrEnd)
	out = append(out, filtered...)
	out = append(out, raw[hdrEnd:hdrEnd+sepLen]...)
	out = append(out, raw[hdrEnd+sepLen:]...)
	return out
}

func findHeaderBoundary(raw []byte) (idx, sepLen int, nl string) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return i, 4, "\r\n"
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return i, 2, "\n"
	}
	return -1, 0, "\r\n"
}

func filterHeaderLines(headerText, nl string) string {
	lines := strings.Split(strings.ReplaceAll(headerText, "\r\n", "\n"), "\n")
	var kept []string
	skippingBcc := false
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if !skippingBcc {
				kept = append(kept, line)
			}
			continue
		}
		skippingBcc = len(line) >= 4 && strings.EqualFold(line[:4], "bcc:")
		if !skippingBcc {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, nl)
}

func resolveMessageSaveFolder(st *objectstore.Store, refs folderRefs, disp string) (fid int64, explicit bool, code string) {
	targets := resolveTargets(refs)
	if len(targets) == 0 {
		if disp == "SaveOnly" {
			return int64(mapi.PrivateFIDDraft), false, ""
		}
		return int64(mapi.PrivateFIDSentItems), false, ""
	}
	t := targets[0]
	if !t.ok || t.mailbox != "" {
		return 0, true, "ErrorFolderNotFound"
	}
	if _, err := st.GetFolderProperties(t.fid, mapi.PrDisplayName); err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return 0, true, "ErrorFolderNotFound"
		}
		return 0, true, "ErrorInternalServerError"
	}
	return t.fid, true, ""
}

func (s *Server) authorizeMimeSender(sess *session, xmlFrom, mimeFrom string, send bool) string {
	xf := strings.TrimSpace(xmlFrom)
	mf := strings.TrimSpace(mimeFrom)
	if !send && xf == "" {
		return ""
	}
	if xf != "" && mf != "" && !strings.EqualFold(xf, mf) {
		return "ErrorSendAsDenied"
	}
	candidate := xf
	if candidate == "" {
		candidate = mf
	}
	_, _, ok := s.resolveSender(sess.user, candidate)
	if !ok {
		return "ErrorSendAsDenied"
	}
	return ""
}

func mergeRecipients(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, r := range list {
			addr := strings.TrimSpace(r)
			key := strings.ToLower(addr)
			if addr == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, addr)
		}
	}
	return out
}

func (s *Server) createMessageFromMime(st *objectstore.Store, sess *session, m createMessage,
	refs folderRefs, disp string, send, save bool) itemResponseMessage {
	raw, code := decodeMimeContent(m.MimeContent)
	if code != "" {
		return itemError(code)
	}
	mimeFrom, mimeRecips, err := parseMimeHeaders(raw)
	if err != nil {
		return itemError("ErrorMimeContentConversionFailed")
	}
	if code := s.authorizeMimeSender(sess, m.From.Mailbox.EmailAddress, mimeFrom, send); code != "" {
		return itemError(code)
	}
	ext, code := extendedValues(st, m.Extended)
	if code != "" {
		return itemError(code)
	}
	saveFID, explicitFolder, folderCode := resolveMessageSaveFolder(st, refs, disp)
	if save && folderCode != "" {
		return itemError(folderCode)
	}
	if send {
		if rm, handled := s.tryMimeRecall(st, sess, m, ext, raw, mimeFrom, mimeRecips); handled {
			return rm
		}
	}
	keepCopy, sendCode := s.relayMimeIfRequested(sess, m, mimeRecips, raw, send, save)
	if sendCode != "" {
		return itemError(sendCode)
	}
	return saveMimeCreatedCopy(st, saveFID, explicitFolder, raw, disp, m, ext, send, keepCopy)
}

func saveMimeCreatedCopy(st *objectstore.Store, fid int64, explicit bool, raw []byte, disp string,
	m createMessage, ext mapi.PropertyValues, send, keepCopy bool) itemResponseMessage {
	rm := itemResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Items: &itemsWrap{}}
	if !keepCopy {
		return rm
	}
	if err := fileRawMessage(st, fid, explicit, raw, disp, m, ext, rm.Items); err != nil {
		if !send {
			return itemError("ErrorItemSave")
		}
		st.LogSwallowedError("ews.file_sent_mime_copy", err)
	}
	return rm
}

func (s *Server) relayMimeIfRequested(sess *session, m createMessage, mimeRecips []string, raw []byte, send, save bool) (keepCopy bool, code string) {
	if !send {
		return save, ""
	}
	recips := mergeRecipients(mimeRecips, recipientEmails(m))
	if len(recips) == 0 {
		return false, "ErrorInvalidRecipients"
	}
	_, keepOwnCopy, err := mta.SendAndRelay(s.accounts, s.Spool, sess.user, recips, stripTopLevelBcc(raw), time.Now())
	if err != nil {
		return false, "ErrorInternalServerError"
	}
	return save && keepOwnCopy, ""
}

func fileRawMessage(st *objectstore.Store, fid int64, explicit bool, raw []byte, disp string,
	m createMessage, ext mapi.PropertyValues, items *itemsWrap) error {
	var flags int64
	if disp == "SaveOnly" && (!explicit || fid == int64(mapi.PrivateFIDDraft)) {
		flags |= objectstore.FlagDraft
	}
	if disp != "SaveOnly" || (m.IsRead != nil && *m.IsRead) {
		flags |= objectstore.FlagSeen
	}
	info, err := st.AppendMessage(fid, raw, time.Now(), flags)
	if err != nil {
		return err
	}
	if err := applyCreatedMessageOverlays(st, info.ID, m, ext); err != nil {
		return err
	}
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: info.ID, UID: info.UID})
	items.Messages = []oxews.Message{{ItemID: oxews.ItemIDElem{ID: id, ChangeKey: changeKey(st, info.ID)}}}
	return nil
}

func applyCreatedMessageOverlays(st *objectstore.Store, msgID int64, m createMessage, ext mapi.PropertyValues) error {
	set := append(mapi.PropertyValues(nil), ext...)
	if m.ItemClass != "" {
		set.Set(mapi.PrMessageClass, m.ItemClass)
	}
	if m.Importance != "" {
		if v, ok := importanceValues[m.Importance]; ok {
			set.Set(mapi.PrImportance, v)
		}
	}
	if m.Sensitivity != "" {
		if v, ok := sensitivityValues[m.Sensitivity]; ok {
			set.Set(mapi.PrSensitivity, v)
		}
	}
	if len(set) > 0 {
		if err := st.ModifyMessageProperties(msgID, set); err != nil {
			return err
		}
	}
	if len(m.Categories.String) > 0 {
		return st.SetCategories(msgID, m.Categories.String)
	}
	return nil
}

func findMimeSetField(fields []setItemField) (*oxews.MimeContent, bool) {
	for _, sf := range fields {
		if sf.FieldURI.URI == "item:MimeContent" {
			return sf.Message.MimeContent, true
		}
	}
	return nil, false
}

func updateMessageFromMime(st *objectstore.Store, id oxews.ItemID, mc *oxews.MimeContent, ext extUpdate) (objectstore.MessageInfo, string) {
	info, err := st.MessageByUID(id.FolderID, id.UID)
	if err != nil {
		return objectstore.MessageInfo{}, "ErrorItemNotFound"
	}
	if info.Flags&objectstore.FlagDraft == 0 && id.FolderID != int64(mapi.PrivateFIDDraft) {
		return objectstore.MessageInfo{}, "ErrorInvalidPropertyUpdateSentMessage"
	}
	raw, code := decodeMimeContent(mc)
	if code != "" {
		return objectstore.MessageInfo{}, code
	}
	_, _, parseErr := parseMimeHeaders(raw)
	if parseErr != nil {
		return objectstore.MessageInfo{}, "ErrorMimeContentConversionFailed"
	}
	newInfo, err := st.AppendMessage(id.FolderID, raw, time.Now(), info.Flags)
	if err != nil {
		return objectstore.MessageInfo{}, "ErrorItemSave"
	}
	if !ext.empty() {
		updated, err := storeExtendedUpdate(st, newInfo, ext)
		if err != nil {
			return objectstore.MessageInfo{}, "ErrorItemSave"
		}
		newInfo = updated
	}
	if err := st.DeleteMessage(id.FolderID, id.UID); err != nil {
		st.LogSwallowedError("ews.mime_update_delete_old", err)
	}
	return newInfo, ""
}

func storeExtendedUpdate(st *objectstore.Store, info objectstore.MessageInfo, ext extUpdate) (objectstore.MessageInfo, error) {
	if err := st.ModifyMessageProperties(info.ID, ext.set, ext.remove...); err != nil {
		return info, err
	}
	return st.ReindexMessage(info.ID)
}

func exportCalendarMime(st *objectstore.Store, msg *oxcmail.Message) *oxews.MimeContent {
	ical, _, err := seriesICal(st, msg)
	if err != nil || len(ical) == 0 {
		return nil
	}
	return &oxews.MimeContent{
		CharacterSet: "UTF-8",
		Content:      base64.StdEncoding.EncodeToString(ical),
	}
}

func exportTaskMime(st *objectstore.Store, msg *oxcmail.Message) *oxews.MimeContent {
	raw, err := oxcmail.Export(msg, st.ExportOptions())
	if err != nil || len(raw) == 0 {
		return nil
	}
	return &oxews.MimeContent{
		CharacterSet: "UTF-8",
		Content:      base64.StdEncoding.EncodeToString(raw),
	}
}
