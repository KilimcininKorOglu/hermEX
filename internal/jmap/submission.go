package jmap

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/sendas"
)

func newSubmissionID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "sub-" + formatInt(time.Now().UnixNano())
	}
	return "sub-" + hex.EncodeToString(buf[:])
}

func handleSubmissionGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := st.ListJMAPSubmissions()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	list, nf := filterSubmissions(all, reqIDs)
	return "EmailSubmission/get", map[string]any{
		"accountId": ctx.caller.accountID,
		"state":     stateToken(st, "EmailSubmission"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func filterSubmissions(all []objectstore.JMAPSubmission, reqIDs []string) ([]map[string]any, []string) {
	byID := map[string]objectstore.JMAPSubmission{}
	for i := range all {
		byID[all[i].ID] = all[i]
	}
	var out []map[string]any
	var nf []string
	if len(reqIDs) == 0 {
		for i := range all {
			out = append(out, serializeSubmission(all[i]))
		}
		if out == nil {
			out = []map[string]any{}
		}
		return out, nil
	}
	for i := range reqIDs {
		sub, ok := byID[reqIDs[i]]
		if !ok {
			nf = append(nf, reqIDs[i])
			continue
		}
		out = append(out, serializeSubmission(sub))
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func serializeSubmission(sub objectstore.JMAPSubmission) map[string]any {
	var rcpts []string
	if err := json.Unmarshal([]byte(sub.EnvelopeToJSON), &rcpts); err != nil {
		rcpts = nil
	}
	rcptObjs := make([]map[string]string, 0, len(rcpts))
	for i := range rcpts {
		rcptObjs = append(rcptObjs, map[string]string{"email": rcpts[i]})
	}
	var ds any
	if err := json.Unmarshal([]byte(sub.DeliveryStatusJSON), &ds); err != nil {
		ds = map[string]any{}
	}
	return map[string]any{
		"id":         sub.ID,
		"identityId": sub.IdentityID,
		"emailId":    sub.EmailID,
		"threadId":   sub.ThreadID,
		"envelope": map[string]any{
			"mailFrom": map[string]string{"email": sub.EnvelopeFrom},
			"rcptTo":   rcptObjs,
		},
		"sendAt":         time.Unix(sub.SendAt, 0).UTC().Format("2006-01-02T15:04:05Z"),
		"undoStatus":     sub.UndoStatus,
		"deliveryStatus": ds,
	}
}

func handleSubmissionChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "EmailSubmission")
}

func handleSubmissionQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := st.ListJMAPSubmissions()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	ids := make([]string, len(all))
	for i := range all {
		ids[i] = all[i].ID
	}
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "EmailSubmission/query", map[string]any{
		"accountId":           ctx.caller.accountID,
		"queryState":          stateToken(st, "EmailSubmission"),
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleSubmissionQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	return "EmailSubmission/queryChanges", map[string]any{
		"accountId":     ctx.caller.accountID,
		"oldQueryState": asString(args["sinceQueryState"]),
		"newQueryState": stateToken(st, "EmailSubmission"),
		"removed":       []string{},
		"added":         []any{},
		"total":         0,
	}, nil
}

func handleSubmissionSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "EmailSubmission")
	createdMap := map[string]any{}
	notCreated := map[string]SetError{}
	if reqs, ok := args["create"].(map[string]any); ok {
		for cid, rawObj := range reqs {
			obj, ok := rawObj.(map[string]any)
			if !ok {
				notCreated[cid] = SetError{Type: "invalidArguments"}
				continue
			}
			createOneSubmission(ctx, st, cid, obj, createdMap, notCreated)
		}
	}
	applySubmissionPostEffects(ctx, st, args, len(createdMap) > 0)
	return "EmailSubmission/set", map[string]any{
		"accountId":    ctx.caller.accountID,
		"oldState":     oldState,
		"newState":     stateToken(st, "EmailSubmission"),
		"created":      createdMap,
		"notCreated":   notCreated,
		"updated":      map[string]any{},
		"notUpdated":   map[string]SetError{},
		"destroyed":    []string{},
		"notDestroyed": map[string]SetError{},
	}, nil
}

func createOneSubmission(ctx *methodCtx, st *objectstore.Store, cid string, obj map[string]any, created map[string]any, notCreated map[string]SetError) {
	emailID := asString(obj["emailId"])
	fid, uid, ok := parseEmailID(emailID)
	if !ok {
		notCreated[cid] = SetError{Type: "notFound", Description: "invalid emailId"}
		return
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		notCreated[cid] = SetError{Type: "notFound", Description: "email not found"}
		return
	}
	mailFrom, rcpts, ok := extractSubmissionEnvelope(ctx, raw, obj)
	if !ok {
		notCreated[cid] = SetError{Type: "forbiddenFrom", Description: "sender identity or recipients refused"}
		return
	}
	now := time.Now()
	_, keepOwn, serr := mta.SendAndRelayWithDLP(ctx.srv.accounts, ctx.srv.spool, ctx.caller.email, rcpts, raw, now, mta.DLPSendOptions{})
	if serr != nil {
		notCreated[cid] = SetError{Type: "forbiddenFrom", Description: serr.Error()}
		return
	}
	if keepOwn {
		if _, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, now, objectstore.FlagSeen); err != nil {
			ctx.srv.logErr("jmap.sent_copy", err)
		}
	}
	persistCreatedSubmission(ctx, st, cid, obj, emailID, mailFrom, rcpts, now, created)
}

func extractSubmissionEnvelope(ctx *methodCtx, raw []byte, obj map[string]any) (string, []string, bool) {
	mailFrom, rcpts := readExplicitEnvelope(ctx.caller.email, obj)
	if !authorizeSenderIdentity(ctx, extractRawFromAddress(raw)) || !authorizeSenderIdentity(ctx, mailFrom) {
		return "", nil, false
	}
	if len(rcpts) == 0 {
		rcpts = extractRawRecipients(raw)
	}
	if len(rcpts) == 0 {
		return "", nil, false
	}
	return mailFrom, rcpts, true
}

func readExplicitEnvelope(defFrom string, obj map[string]any) (string, []string) {
	mailFrom := defFrom
	env, ok := obj["envelope"].(map[string]any)
	if !ok {
		return mailFrom, nil
	}
	if mf, ok2 := env["mailFrom"].(map[string]any); ok2 {
		if em := strings.TrimSpace(asString(mf["email"])); em != "" {
			mailFrom = em
		}
	}
	var rcpts []string
	if rt, ok2 := env["rcptTo"].([]any); ok2 {
		for i := range rt {
			if entry, ok3 := rt[i].(map[string]any); ok3 {
				if em := strings.TrimSpace(asString(entry["email"])); em != "" {
					rcpts = append(rcpts, em)
				}
			}
		}
	}
	return mailFrom, rcpts
}

func authorizeSenderIdentity(ctx *methodCtx, addr string) bool {
	if addr == "" {
		return true
	}
	rep, snd, grant := sendas.Resolve(ctx.srv.accounts, ctx.caller.email, addr)
	return grant != sendas.GrantNone && rep != "" && snd != ""
}

func extractRawFromAddress(raw []byte) string {
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return ""
	}
	if list, err := msg.Header.AddressList("From"); err == nil && len(list) > 0 {
		return list[0].Address
	}
	return ""
}

func extractRawRecipients(raw []byte) []string {
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return nil
	}
	var out []string
	for _, hdr := range []string{"To", "Cc", "Bcc"} {
		if list, err := msg.Header.AddressList(hdr); err == nil {
			for i := range list {
				out = append(out, list[i].Address)
			}
		}
	}
	return out
}

func persistCreatedSubmission(ctx *methodCtx, st *objectstore.Store, cid string, obj map[string]any, emailID, mailFrom string, rcpts []string, now time.Time, created map[string]any) {
	subID := newSubmissionID()
	toBytes, err := json.Marshal(rcpts)
	if err != nil {
		toBytes = []byte("[]")
	}
	dsMap := map[string]any{}
	for i := range rcpts {
		dsMap[rcpts[i]] = map[string]string{"smtpReply": "250 2.0.0 OK", "delivered": "yes", "displayed": "unknown"}
	}
	dsBytes, err := json.Marshal(dsMap)
	if err != nil {
		dsBytes = []byte("{}")
	}
	rec := objectstore.JMAPSubmission{
		ID:                 subID,
		IdentityID:         asString(obj["identityId"]),
		EmailID:            emailID,
		ThreadID:           "",
		EnvelopeFrom:       mailFrom,
		EnvelopeToJSON:     string(toBytes),
		SendAt:             now.Unix(),
		UndoStatus:         "final",
		DeliveryStatusJSON: string(dsBytes),
	}
	if _, err := st.CreateJMAPSubmission(rec); err != nil {
		ctx.srv.logErr("jmap.submission.save", err)
	}
	ctx.created[cid] = subID
	recordChange(st, "EmailSubmission", subID, "create")
	created[cid] = map[string]any{
		"id":         subID,
		"undoStatus": "final",
		"sendAt":     now.UTC().Format("2006-01-02T15:04:05Z"),
	}
}

func applySubmissionPostEffects(ctx *methodCtx, st *objectstore.Store, args map[string]any, anyCreated bool) {
	if !anyCreated {
		return
	}
	if upd, ok := args["onSuccessUpdateEmail"].(map[string]any); ok {
		for k, patchRaw := range upd {
			resolvedID := strings.TrimPrefix(k, "#")
			if target, mapped := ctx.created[resolvedID]; mapped {
				updateEmails(st, map[string]any{"update": map[string]any{target: patchRaw}}, map[string]any{}, map[string]SetError{})
			}
		}
	}
	for _, id := range stringSlice(args["onSuccessDestroyEmail"]) {
		resolvedID := id
		if strings.HasPrefix(id, "#") {
			resolvedID = ctx.created[strings.TrimPrefix(id, "#")]
		}
		if fid, uid, ok := parseEmailID(resolvedID); ok {
			if err := st.SoftDeleteMessage(fid, uid); err != nil {
				ctx.srv.logErr("jmap.submission.destroy_draft", err)
			}
		}
	}
}
