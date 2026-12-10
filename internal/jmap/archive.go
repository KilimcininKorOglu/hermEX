package jmap

import (
	"errors"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func (s *Server) resolveArchiveForUser(user string) (directory.ArchiveInfo, bool) {
	for _, candidate := range []any{s.accounts, s.auth, s.dir} {
		ar, ok := candidate.(directory.ArchiveResolver)
		if !ok {
			continue
		}
		info, found, err := ar.GetArchiveInfo(user)
		if err == nil && found && info.Enabled && info.Maildir != "" {
			return info, true
		}
		return directory.ArchiveInfo{}, false
	}
	return directory.ArchiveInfo{}, false
}

func archiveAccountCapabilities(base map[string]any) map[string]any {
	out := make(map[string]any, 4)
	for _, k := range []string{CapCore, CapMail, CapQuota, CapBlob} {
		if v, ok := base[k]; ok {
			out[k] = v
		}
	}
	return out
}

func buildArchiveQuota(usedBytes, hardBytes int64) []map[string]any {
	q := map[string]any{
		"id":           "q-mail",
		"resourceType": "octets",
		"used":         usedBytes,
		"scope":        "account",
		"name":         "Archive Storage",
		"types":        []string{"Email"},
	}
	if hardBytes > 0 {
		q["hardLimit"] = hardBytes
	}
	return []map[string]any{q}
}

func copyCrossAccountEmails(ctx *methodCtx, fromAcct, toAcct string, args map[string]any) (string, any, *SetError) {
	srcSt, serr := ctx.srv.openStoreForAccount(ctx.caller, fromAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, srcSt)

	dstSt, serr := ctx.srv.openStoreForAccount(ctx.caller, toAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, dstSt)

	oldState := stateToken(dstSt, "Email")
	destroyOrig, _ := asBool(args["onSuccessDestroyOriginal"])
	dstQuotaBytes := destinationQuotaBytes(ctx.caller, toAcct, dstSt)

	created := map[string]any{}
	notCreated := map[string]SetError{}
	if reqs, ok := args["create"].(map[string]any); ok {
		for cid, rawObj := range reqs {
			copyOneCrossAccountEmail(ctx, srcSt, dstSt, cid, rawObj, destroyOrig, dstQuotaBytes, created, notCreated)
		}
	}
	return "Email/copy", map[string]any{
		"fromAccountId": fromAcct,
		"accountId":     toAcct,
		"oldState":      oldState,
		"newState":      stateToken(dstSt, "Email"),
		"created":       created,
		"notCreated":    notCreated,
	}, nil
}

func destinationQuotaBytes(c caller, toAcct string, dstSt *objectstore.Store) int64 {
	if c.archiveAccountID != "" && toAcct == c.archiveAccountID {
		return c.archiveQuotaBytes
	}
	limits, err := dstSt.GetQuota()
	if err != nil || limits.ReceiveKB == 0 {
		return 0
	}
	return int64(limits.ReceiveKB) * 1024
}

func copyOneCrossAccountEmail(
	ctx *methodCtx,
	srcSt, dstSt *objectstore.Store,
	cid string,
	rawObj any,
	destroyOrig bool,
	dstQuotaBytes int64,
	created map[string]any,
	notCreated map[string]SetError,
) {
	obj, ok := rawObj.(map[string]any)
	if !ok {
		notCreated[cid] = SetError{Type: "invalidArguments"}
		return
	}
	srcFID, srcUID, ok := parseEmailID(asString(obj["id"]))
	if !ok {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	dstFID, serr := firstTargetMailbox(obj["mailboxIds"])
	if serr != nil {
		notCreated[cid] = *serr
		return
	}
	srcMsg, err := srcSt.MessageByUID(srcFID, srcUID)
	if err != nil {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	info, err := transferCrossStoreMessage(srcSt, dstSt, srcFID, dstFID, srcMsg, destroyOrig, dstQuotaBytes)
	if err != nil {
		notCreated[cid] = crossCopySetError(err)
		return
	}
	id := formatEmailID(dstFID, info.UID)
	ctx.created[cid] = id
	recordChange(dstSt, "Email", id, "create")
	if destroyOrig {
		recordChange(srcSt, "Email", asString(obj["id"]), "destroy")
	}
	created[cid] = map[string]any{
		"id":       id,
		"blobId":   "e:" + formatInt(dstFID) + ":" + formatInt(int64(info.UID)),
		"threadId": threadKeyForSubject(info.Subject, "", ""),
		"size":     info.Size,
	}
}

func transferCrossStoreMessage(
	srcSt, dstSt *objectstore.Store,
	srcFID, dstFID int64,
	srcMsg objectstore.MessageInfo,
	destroyOrig bool,
	dstQuotaBytes int64,
) (objectstore.MessageInfo, error) {
	if destroyOrig {
		return objectstore.MoveMessageCrossStore(srcSt, dstSt, srcFID, srcMsg.ID, dstFID, dstQuotaBytes)
	}
	if dstQuotaBytes > 0 {
		used, err := dstSt.MailboxSize()
		if err != nil {
			return objectstore.MessageInfo{}, err
		}
		if used+srcMsg.Size > dstQuotaBytes {
			return objectstore.MessageInfo{}, objectstore.ErrQuotaExceeded
		}
	}
	return objectstore.CopyMessageCrossStore(srcSt, dstSt, srcFID, srcMsg.ID, dstFID)
}

func crossCopySetError(err error) SetError {
	if errors.Is(err, objectstore.ErrQuotaExceeded) {
		return SetError{Type: "overQuota", Description: "destination quota exceeded"}
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		return SetError{Type: "notFound"}
	}
	return SetError{Type: "serverFail", Description: err.Error()}
}
