package jmap

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func handleEmailSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Email")
	createdMap := map[string]any{}
	notCreated := map[string]SetError{}
	updatedMap := map[string]any{}
	notUpdated := map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createEmails(ctx, st, args, createdMap, notCreated)
	updateEmails(st, args, updatedMap, notUpdated)
	destroyed := destroyEmails(st, args, notDestroyed)

	return "Email/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "Email"),
		"created":      createdMap,
		"notCreated":   notCreated,
		"updated":      updatedMap,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createEmails(ctx *methodCtx, st *objectstore.Store, args map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs, ok := args["create"].(map[string]any)
	if !ok {
		return
	}
	for clientID, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[clientID] = SetError{Type: "invalidArguments"}
			continue
		}
		targetFID, serr := firstTargetMailbox(obj["mailboxIds"])
		if serr != nil {
			notCreated[clientID] = *serr
			continue
		}
		rawBytes, err := assembleJMAPEmail(ctx, st, obj)
		if err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		flags := mapKeywords(obj["keywords"])
		info, err := st.AppendMessage(targetFID, rawBytes, time.Now(), flags)
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		id := formatEmailID(targetFID, info.UID)
		ctx.created[clientID] = id
		recordChange(st, "Email", id, "create")
		created[clientID] = map[string]any{
			"id":       id,
			"blobId":   "e:" + formatInt(targetFID) + ":" + formatInt(int64(info.UID)),
			"threadId": threadKeyForSubject(asString(obj["subject"]), "", ""),
			"size":     len(rawBytes),
		}
	}
}

func firstTargetMailbox(v any) (int64, *SetError) {
	m, ok := v.(map[string]any)
	if !ok {
		if mb, ok2 := v.(map[string]bool); ok2 {
			for k, active := range mb {
				if active {
					if fid, valid := parseMailboxID(k); valid {
						return fid, nil
					}
				}
			}
		}
		return 0, &SetError{Type: "invalidProperties", Description: "mailboxIds required"}
	}
	for k, flag := range m {
		if b, ok := flag.(bool); ok && b {
			if fid, valid := parseMailboxID(k); valid {
				return fid, nil
			}
		}
	}
	return 0, &SetError{Type: "invalidProperties", Description: "valid mailboxIds entry required"}
}

func assembleJMAPEmail(ctx *methodCtx, st *objectstore.Store, obj map[string]any) ([]byte, error) {
	fromAddr := extractFirstAddr(obj["from"], ctx.caller.email)
	toAddrs := extractAddrStrings(obj["to"])
	ccAddrs := extractAddrStrings(obj["cc"])
	bccAddrs := extractAddrStrings(obj["bcc"])

	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Note")
	props.Set(mapi.PrSentRepresentingSmtpAddress, fromAddr)
	props.Set(mapi.PrSentRepresentingEmailAddress, fromAddr)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	props.Set(mapi.PrSenderSmtpAddress, ctx.caller.email)
	props.Set(mapi.PrSenderEmailAddress, ctx.caller.email)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	props.Set(mapi.PrSubject, asString(obj["subject"]))
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(time.Now()))
	props.Set(mapi.PrInternetMessageID, "<"+newBlobID()+"@"+ctx.srv.hostname+">")

	textBody, htmlBody := extractJMAPBodies(obj)
	if htmlBody != "" {
		props.Set(mapi.PrHTML, []byte(htmlBody))
	}
	if textBody != "" {
		props.Set(mapi.PrBody, textBody)
	}
	msg := &oxcmail.Message{Props: props}
	msg.Recipients = append(buildRecips(toAddrs, mapi.RecipTo), buildRecips(ccAddrs, mapi.RecipCc)...)
	msg.Recipients = append(msg.Recipients, buildRecips(bccAddrs, mapi.RecipBcc)...)
	atts, err := collectJMAPAttachments(st, obj["attachments"])
	if err != nil {
		return nil, err
	}
	msg.Attachments = atts
	return oxcmail.Export(msg, oxcmail.Options{})
}

func extractFirstAddr(v any, def string) string {
	addrs := extractAddrStrings(v)
	if len(addrs) > 0 && addrs[0] != "" {
		return addrs[0]
	}
	return def
}

func extractAddrStrings(v any) []string {
	var out []string
	switch list := v.(type) {
	case []any:
		for i := range list {
			if m, ok := list[i].(map[string]any); ok {
				if addr := strings.TrimSpace(asString(m["email"])); addr != "" {
					out = append(out, addr)
				}
			}
		}
	case []map[string]string:
		for i := range list {
			if addr := strings.TrimSpace(list[i]["email"]); addr != "" {
				out = append(out, addr)
			}
		}
	}
	return out
}

func buildRecips(addrs []string, rtype int32) []mapi.PropertyValues {
	out := make([]mapi.PropertyValues, 0, len(addrs))
	for i := range addrs {
		var p mapi.PropertyValues
		p.Set(mapi.PrRecipientType, rtype)
		p.Set(mapi.PrAddrType, "SMTP")
		p.Set(mapi.PrEmailAddress, addrs[i])
		p.Set(mapi.PrSmtpAddress, addrs[i])
		out = append(out, p)
	}
	return out
}

func extractJMAPBodies(obj map[string]any) (string, string) {
	vals, _ := obj["bodyValues"].(map[string]any)
	text := readPartBody(vals, obj["textBody"])
	html := readPartBody(vals, obj["htmlBody"])
	return text, html
}

func readPartBody(vals map[string]any, refsRaw any) string {
	if len(vals) == 0 {
		return ""
	}
	partID := firstPartID(refsRaw)
	if partID == "" {
		return ""
	}
	entry, ok := vals[partID].(map[string]any)
	if !ok {
		return ""
	}
	return asString(entry["value"])
}

func firstPartID(raw any) string {
	switch x := raw.(type) {
	case []any:
		if len(x) > 0 {
			if m, ok := x[0].(map[string]any); ok {
				return asString(m["partId"])
			}
		}
	case []map[string]string:
		if len(x) > 0 {
			return x[0]["partId"]
		}
	}
	return ""
}

func collectJMAPAttachments(st *objectstore.Store, rawAtts any) ([]oxcmail.Attachment, error) {
	arr, ok := rawAtts.([]any)
	if !ok {
		return nil, nil
	}
	var out []oxcmail.Attachment
	for i := range arr {
		m, ok := arr[i].(map[string]any)
		if !ok {
			continue
		}
		bid := asString(m["blobId"])
		data, ctype, err := loadBlobContent(st, bid)
		if err != nil {
			return nil, fmt.Errorf("missing attachment blob %s", bid)
		}
		var p mapi.PropertyValues
		p.Set(mapi.PrAttachMethod, int32(mapi.AttachByValue))
		p.Set(mapi.PrAttachDataBin, data)
		if t := asString(m["type"]); t != "" {
			p.Set(mapi.PrAttachMimeTag, t)
		} else {
			p.Set(mapi.PrAttachMimeTag, ctype)
		}
		if name := asString(m["name"]); name != "" {
			p.Set(mapi.PrAttachLongFilename, name)
		}
		out = append(out, oxcmail.Attachment{Props: p})
	}
	return out, nil
}

func updateEmails(st *objectstore.Store, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, ok := args["update"].(map[string]any)
	if !ok {
		return
	}
	for id, rawPatch := range reqs {
		fid, uid, valid := parseEmailID(id)
		if !valid {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		patch, ok := rawPatch.(map[string]any)
		if !ok {
			notUpdated[id] = SetError{Type: "invalidArguments"}
			continue
		}
		info, err := st.MessageByUID(fid, uid)
		if err != nil {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		newFlags := applyKeywordPatch(flagsToKeywords(info.Flags), patch)
		if newFlags != info.Flags {
			if err := st.SetMessageFlags(fid, uid, newFlags); err != nil {
				notUpdated[id] = SetError{Type: "serverFail"}
				continue
			}
		}
		newID := id
		if dstFID, wantMove := extractPatchMailbox(patch, fid); wantMove {
			moved, err := st.MoveMessage(fid, uid, dstFID)
			if err != nil {
				notUpdated[id] = SetError{Type: "invalidProperties", Description: err.Error()}
				continue
			}
			newID = formatEmailID(dstFID, moved.UID)
		}
		recordChange(st, "Email", newID, "update")
		updated[id] = nil
	}
}

func applyKeywordPatch(cur map[string]bool, patch map[string]any) int64 {
	if fullKW, hasFull := patch["keywords"].(map[string]any); hasFull {
		replaced := map[string]bool{}
		for k, v := range fullKW {
			if b, ok := v.(bool); ok && b {
				replaced[k] = true
			}
		}
		return keywordsToFlags(replaced)
	}
	for k, v := range patch {
		if !strings.HasPrefix(k, "keywords/") {
			continue
		}
		kwName := strings.TrimPrefix(k, "keywords/")
		if b, ok := v.(bool); ok && b {
			cur[kwName] = true
		} else {
			delete(cur, kwName)
		}
	}
	return keywordsToFlags(cur)
}

func extractPatchMailbox(patch map[string]any, curFID int64) (int64, bool) {
	if mbMap, ok := patch["mailboxIds"].(map[string]any); ok {
		for k, v := range mbMap {
			if b, isB := v.(bool); isB && b {
				if fid, valid := parseMailboxID(k); valid && fid != curFID {
					return fid, true
				}
			}
		}
	}
	return 0, false
}

func destroyEmails(st *objectstore.Store, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		fid, uid, ok := parseEmailID(ids[i])
		if !ok {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		if err := st.SoftDeleteMessage(fid, uid); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "Email", ids[i], "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func handleEmailCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	fromAcct := resolvedAccountID(ctx.caller, asString(args["fromAccountId"]))
	toAcct := resolvedAccountID(ctx.caller, asString(args["accountId"]))
	if asString(args["fromAccountId"]) != fromAcct || asString(args["accountId"]) != toAcct {
		return "", nil, &SetError{Type: "accountNotFound", Description: "unknown or unauthorized accountId"}
	}
	if fromAcct != toAcct {
		return copyCrossAccountEmails(ctx, fromAcct, toAcct, args)
	}
	resName, resArgs, err := handleEmailImport(ctx, args)
	if err != nil || resName == "" {
		return resName, resArgs, err
	}
	return "Email/copy", resArgs, nil
}

func handleEmailImport(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Email")
	reqs, ok := args["emails"].(map[string]any)
	if !ok {
		reqs, _ = args["create"].(map[string]any)
	}
	created := map[string]any{}
	notCreated := map[string]SetError{}
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		importOneEmail(ctx, st, cid, obj, created, notCreated)
	}
	return "Email/import", map[string]any{
		"accountId":  resolvedAccountID(ctx.caller, reqAcct),
		"oldState":   oldState,
		"newState":   stateToken(st, "Email"),
		"created":    created,
		"notCreated": notCreated,
	}, nil
}

func importOneEmail(ctx *methodCtx, st *objectstore.Store, cid string, obj map[string]any, created map[string]any, notCreated map[string]SetError) {
	dstFID, serr := firstTargetMailbox(obj["mailboxIds"])
	if serr != nil {
		notCreated[cid] = *serr
		return
	}
	raw, _, err := loadBlobContent(st, asString(obj["blobId"]))
	if err != nil {
		notCreated[cid] = SetError{Type: "blobNotFound"}
		return
	}
	flags := mapKeywords(obj["keywords"])
	info, err := st.AppendMessage(dstFID, raw, time.Now(), flags)
	if err != nil {
		notCreated[cid] = SetError{Type: "serverFail"}
		return
	}
	id := formatEmailID(dstFID, info.UID)
	ctx.created[cid] = id
	recordChange(st, "Email", id, "create")
	created[cid] = map[string]any{
		"id":     id,
		"blobId": "e:" + formatInt(dstFID) + ":" + formatInt(int64(info.UID)),
		"size":   len(raw),
	}
}

func mapKeywords(v any) int64 {
	m, ok := v.(map[string]any)
	if !ok {
		return 0
	}
	kw := map[string]bool{}
	for k, rawB := range m {
		if b, isB := rawB.(bool); isB && b {
			kw[k] = true
		}
	}
	return keywordsToFlags(kw)
}
