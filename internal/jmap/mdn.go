package jmap

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/sendas"
)

func handleMDNSend(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	sent := map[string]any{}
	notSent := map[string]SetError{}
	reqs, _ := args["send"].(map[string]any)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notSent[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		sendOneMDN(ctx, st, reqAcct, cid, obj, sent, notSent)
	}
	applyMDNPostEffects(ctx, st, reqAcct, args, len(sent) > 0)
	return "MDN/send", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"sent":      sent,
		"notSent":   notSent,
	}, nil
}

func sendOneMDN(
	ctx *methodCtx,
	st *objectstore.Store,
	reqAcct, cid string,
	obj map[string]any,
	sent map[string]any,
	notSent map[string]SetError,
) {
	forEmailID := asString(obj["forEmailId"])
	fromAddr := resolveMDNSender(ctx, st, asString(obj["identityId"]))
	rep, snd, grant := sendas.Resolve(ctx.srv.accounts, ctx.caller.email, fromAddr)
	if grant == sendas.GrantNone || rep == "" || snd == "" {
		notSent[cid] = SetError{Type: "forbiddenFrom", Description: "unauthorized MDN sender"}
		return
	}
	targetMsg, origMsgID, toAddr, rawOrig, serr := resolveMDNTarget(ctx, st, reqAcct, forEmailID)
	if serr != nil {
		notSent[cid] = *serr
		return
	}
	params := buildCustomMDNParams(fromAddr, toAddr, origMsgID, rawOrig, obj)
	if err := mta.SendCustomMDN(ctx.srv.accounts, ctx.srv.spool, params, time.Now()); err != nil {
		notSent[cid] = SetError{Type: "serverFail", Description: err.Error()}
		return
	}
	markMDNSent(ctx, st, targetMsg.ID, forEmailID)
	ctx.created[cid] = forEmailID
	sent[cid] = serializeSentMDN(params, forEmailID)
}

func resolveMDNSender(ctx *methodCtx, st *objectstore.Store, identID string) string {
	if identID == "" {
		return ctx.caller.email
	}
	idents := buildIdentities(ctx, st)
	for i := range idents {
		if idents[i].ID == identID {
			return idents[i].Email
		}
	}
	return ctx.caller.email
}

func resolveMDNTarget(
	ctx *methodCtx,
	st *objectstore.Store,
	reqAcct, forEmailID string,
) (objectstore.MessageInfo, string, string, []byte, *SetError) {
	fid, uid, ok := parseEmailID(forEmailID)
	if !ok {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "invalidProperties", Description: "forEmailId required"}
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsReadAny) {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "forbidden"}
	}
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "notFound"}
	}
	already, kerr := st.HasJMAPKeyword(info.ID, "$mdnsent")
	if kerr == nil && already {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "mdnAlreadySent", Description: "MDN already sent for email"}
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "notFound"}
	}
	origMsgID, toAddr := extractMDNHeaders(raw)
	if toAddr == "" {
		return objectstore.MessageInfo{}, "", "", nil, &SetError{Type: "invalidProperties", Description: "no Disposition-Notification-To or sender address"}
	}
	return info, origMsgID, toAddr, raw, nil
}

func extractMDNHeaders(raw []byte) (string, string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", ""
	}
	origMsgID := strings.TrimSpace(msg.Header.Get("Message-ID"))
	for _, hdr := range []string{"Disposition-Notification-To", "Reply-To", "Return-Path", "From"} {
		if list, lerr := msg.Header.AddressList(hdr); lerr == nil && len(list) > 0 && list[0].Address != "" {
			return origMsgID, list[0].Address
		}
	}
	return origMsgID, ""
}

func buildCustomMDNParams(fromAddr, toAddr, origMsgID string, rawOrig []byte, obj map[string]any) mta.CustomMDNParams {
	p := mta.CustomMDNParams{
		From:              fromAddr,
		To:                toAddr,
		Subject:           asString(obj["subject"]),
		TextBody:          asString(obj["textBody"]),
		ReportingUA:       asString(obj["reportingUA"]),
		FinalRecipient:    asString(obj["finalRecipient"]),
		OriginalRecipient: asString(obj["originalRecipient"]),
		OriginalMessageID: origMsgID,
		ExtensionFields:   extractStringMap(obj["extensionFields"]),
	}
	if disp, ok := obj["disposition"].(map[string]any); ok {
		p.ActionMode = asString(disp["actionMode"])
		p.SendingMode = asString(disp["sendingMode"])
		p.DispositionType = asString(disp["type"])
	}
	if inc, _ := asBool(obj["includeOriginalMessage"]); inc {
		p.OriginalMessage = rawOrig
	}
	return p
}

func extractStringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, rawVal := range m {
		if s := asString(rawVal); s != "" {
			out[k] = s
		}
	}
	return out
}

func markMDNSent(ctx *methodCtx, st *objectstore.Store, msgID int64, emailID string) {
	if err := st.AddJMAPKeyword(msgID, "$mdnsent"); err != nil {
		ctx.srv.logErr("jmap.mdn_keyword", err)
	}
	if err := mta.ConsumeReceiptRequest(st, msgID); err != nil {
		ctx.srv.logErr("jmap.mdn_consume", err)
	}
	recordChange(st, "Email", emailID, "update")
}

func serializeSentMDN(p mta.CustomMDNParams, forEmailID string) map[string]any {
	finalRcpt := p.FinalRecipient
	if finalRcpt == "" {
		finalRcpt = p.From
	}
	return map[string]any{
		"forEmailId":        forEmailID,
		"finalRecipient":    finalRcpt,
		"originalMessageId": p.OriginalMessageID,
	}
}

func applyMDNPostEffects(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, anySent bool) {
	if !anySent {
		return
	}
	if upd, ok := args["onSuccessUpdateEmail"].(map[string]any); ok {
		for k, patchRaw := range upd {
			resolvedID := strings.TrimPrefix(k, "#")
			target := resolvedID
			if mapped, ok := ctx.created[resolvedID]; ok {
				target = mapped
			}
			updateEmails(ctx, st, reqAcct, map[string]any{"update": map[string]any{target: patchRaw}}, map[string]any{}, map[string]SetError{})
		}
	}
}

func handleMDNParse(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	blobIDs := stringSlice(args["blobIds"])
	parsed := map[string]any{}
	var notParsable []string
	var notFound []string
	for i := range blobIDs {
		raw, _, err := loadBlobContent(st, blobIDs[i])
		if err != nil {
			notFound = append(notFound, blobIDs[i])
			continue
		}
		res, ok := parseMDNReport(raw)
		if !ok {
			notParsable = append(notParsable, blobIDs[i])
			continue
		}
		parsed[blobIDs[i]] = res
	}
	return "MDN/parse", map[string]any{
		"accountId":   resolvedAccountID(ctx.caller, reqAcct),
		"parsed":      parsed,
		"notParsable": nonNilStrings(notParsable),
		"notFound":    nonNilStrings(notFound),
	}, nil
}

func parseMDNReport(raw []byte) (map[string]any, bool) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	mt, params, merr := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if merr != nil || mt != "multipart/report" || !strings.EqualFold(params["report-type"], "disposition-notification") {
		return nil, false
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, false
	}
	mr := multipart.NewReader(msg.Body, boundary)
	textBody, notifFields, foundNotif := readMDNReportParts(mr)
	if !foundNotif {
		return nil, false
	}
	out := map[string]any{
		"subject":           decodeRFC2047(msg.Header.Get("Subject")),
		"textBody":          textBody,
		"reportingUA":       notifFields["reporting-ua"],
		"finalRecipient":    trimMDNAddrType(notifFields["final-recipient"]),
		"originalRecipient": trimMDNAddrType(notifFields["original-recipient"]),
		"originalMessageId": notifFields["original-message-id"],
		"disposition":       parseMDNDisposition(notifFields["disposition"]),
	}
	if ext := extractMDNExt(notifFields); len(ext) > 0 {
		out["extensionFields"] = ext
	}
	return out, true
}

func readMDNReportParts(mr *multipart.Reader) (string, map[string]string, bool) {
	var textBody string
	fields := map[string]string{}
	foundNotif := false
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		b, rerr := io.ReadAll(part)
		if cerr := part.Close(); cerr != nil {
			rerr = cerr
		}
		if rerr != nil {
			continue
		}
		pmt, _, perr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if perr != nil {
			continue
		}
		if pmt == "text/plain" && textBody == "" {
			textBody = string(b)
		} else if pmt == "message/disposition-notification" {
			foundNotif = true
			parseNotificationKV(string(b), fields)
		}
	}
	return textBody, fields, foundNotif
}

func parseNotificationKV(body string, out map[string]string) {
	for line := range strings.SplitSeq(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if key != "" {
			out[key] = strings.TrimSpace(v)
		}
	}
}

func trimMDNAddrType(v string) string {
	if _, right, ok := strings.Cut(v, ";"); ok {
		return strings.TrimSpace(right)
	}
	return strings.TrimSpace(v)
}

func parseMDNDisposition(raw string) map[string]string {
	modePart, typePart, ok := strings.Cut(raw, ";")
	if !ok {
		return map[string]string{"actionMode": "", "sendingMode": "", "type": strings.TrimSpace(raw)}
	}
	action, sending, _ := strings.Cut(strings.TrimSpace(modePart), "/")
	return map[string]string{
		"actionMode":  strings.TrimSpace(action),
		"sendingMode": strings.TrimSpace(sending),
		"type":        strings.TrimSpace(typePart),
	}
}

func extractMDNExt(fields map[string]string) map[string]string {
	known := map[string]bool{
		"reporting-ua": true, "final-recipient": true,
		"original-recipient": true, "original-message-id": true,
		"disposition": true, "mdn-gateway": true, "error": true,
	}
	var out map[string]string
	for k, v := range fields {
		if !known[k] {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}
