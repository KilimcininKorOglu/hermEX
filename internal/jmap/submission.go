package jmap

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"hermex/internal/directory"
	"net/mail"
	"slices"
	"sort"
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
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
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
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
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

func querySubmissionIDs(st *objectstore.Store, args map[string]any) ([]string, error) {
	all, err := st.ListJMAPSubmissions()
	if err != nil {
		return nil, err
	}
	flt, _ := args["filter"].(map[string]any)
	var matched []objectstore.JMAPSubmission
	for i := range all {
		if matchSubmissionFilter(all[i], flt) {
			matched = append(matched, all[i])
		}
	}
	sortSubmissions(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = matched[i].ID
	}
	return ids, nil
}

func matchSubmissionFilter(sub objectstore.JMAPSubmission, flt map[string]any) bool {
	if len(flt) == 0 {
		return true
	}
	if !matchSubmissionIDs(sub, flt) {
		return false
	}
	if us := asString(flt["undoStatus"]); us != "" && sub.UndoStatus != us {
		return false
	}
	sendTime := time.Unix(sub.SendAt, 0).UTC()
	return matchTimeBound(sendTime, flt["after"], true) && matchTimeBound(sendTime, flt["before"], false)
}

func matchSubmissionIDs(sub objectstore.JMAPSubmission, flt map[string]any) bool {
	checks := []struct {
		key string
		val string
	}{
		{"identityIds", sub.IdentityID},
		{"emailIds", sub.EmailID},
		{"threadIds", sub.ThreadID},
	}
	for _, c := range checks {
		if ids := stringSlice(flt[c.key]); len(ids) > 0 && !slices.Contains(ids, c.val) {
			return false
		}
	}
	return true
}

func sortSubmissions(list []objectstore.JMAPSubmission, rawSort any) {
	arr, ok := rawSort.([]any)
	if !ok || len(arr) == 0 {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		for k := range arr {
			cmp, ok := arr[k].(map[string]any)
			if !ok {
				continue
			}
			d := compareSubmissionProp(list[i], list[j], asString(cmp["property"]))
			if d == 0 {
				continue
			}
			asc, ok := cmp["isAscending"].(bool)
			if !ok || asc {
				return d < 0
			}
			return d > 0
		}
		return false
	})
}

func compareSubmissionProp(a, b objectstore.JMAPSubmission, prop string) int {
	switch prop {
	case "emailId":
		return strings.Compare(a.EmailID, b.EmailID)
	case "identityId":
		return strings.Compare(a.IdentityID, b.IdentityID)
	case "id":
		return strings.Compare(a.ID, b.ID)
	case "sendAt":
		return cmpInt64(a.SendAt, b.SendAt)
	default:
		return 0
	}
}

func handleSubmissionQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := querySubmissionIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	qState := stateToken(st, "EmailSubmission")
	saveQuerySnapshot(st, "EmailSubmission", args, qState, ids)
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "EmailSubmission/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleSubmissionQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := querySubmissionIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "EmailSubmission", args, ids)
}

func handleSubmissionSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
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
	updatedMap := map[string]any{}
	notUpdated := map[string]SetError{}
	updateSubmissions(st, args, updatedMap, notUpdated)
	notDestroyed := map[string]SetError{}
	destroyed := destroySubmissions(st, args, notDestroyed)
	applySubmissionPostEffects(ctx, st, reqAcct, args, len(createdMap) > 0)
	if len(createdMap) > 0 && reqAcct != "" && !strings.EqualFold(reqAcct, ctx.caller.accountID) {
		ctx.srv.auditJMAPMailboxAction(ctx, reqAcct, directory.MailboxAuditActionSendAs, map[string]any{
			"count": len(createdMap),
		})
	}
	return "EmailSubmission/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "EmailSubmission"),
		"created":      createdMap,
		"notCreated":   notCreated,
		"updated":      updatedMap,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func updateSubmissions(st *objectstore.Store, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, ok := args["update"].(map[string]any)
	if !ok {
		return
	}
	for id, rawPatch := range reqs {
		patch, ok := rawPatch.(map[string]any)
		if !ok {
			notUpdated[id] = SetError{Type: "invalidArguments"}
			continue
		}
		cur, err := st.GetJMAPSubmission(id)
		if err != nil {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		newUndo := cur.UndoStatus
		if u := asString(patch["undoStatus"]); u != "" {
			if cur.UndoStatus == "final" && u == "canceled" {
				notUpdated[id] = SetError{Type: "cannotCancel", Description: "submission already final"}
				continue
			}
			newUndo = u
		}
		if err := st.UpdateJMAPSubmission(id, newUndo, cur.DeliveryStatusJSON); err != nil {
			notUpdated[id] = SetError{Type: "serverFail"}
			continue
		}
		updated[id] = nil
	}
}

func destroySubmissions(st *objectstore.Store, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		if err := st.DeleteJMAPSubmission(ids[i]); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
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

func applySubmissionPostEffects(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, anyCreated bool) {
	if !anyCreated {
		return
	}
	if upd, ok := args["onSuccessUpdateEmail"].(map[string]any); ok {
		for k, patchRaw := range upd {
			resolvedID := strings.TrimPrefix(k, "#")
			if target, mapped := ctx.created[resolvedID]; mapped {
				updateEmails(ctx, st, reqAcct, map[string]any{"update": map[string]any{target: patchRaw}}, map[string]any{}, map[string]SetError{})
			}
		}
	}
	for _, id := range stringSlice(args["onSuccessDestroyEmail"]) {
		resolvedID := id
		if stripped, ok := strings.CutPrefix(id, "#"); ok {
			resolvedID = ctx.created[stripped]
		}
		if fid, uid, ok := parseEmailID(resolvedID); ok {
			if err := st.SoftDeleteMessage(fid, uid); err != nil {
				ctx.srv.logErr("jmap.submission.destroy_draft", err)
			}
		}
	}
}
