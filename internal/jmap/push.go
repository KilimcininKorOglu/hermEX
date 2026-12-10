package jmap

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

func newPushID() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "push-" + formatInt(time.Now().UnixNano())
	}
	return "push-" + hex.EncodeToString(buf[:])
}

func handlePushSubscriptionGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if ctx.srv.dir == nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	all, err := ctx.srv.dir.ListJMAPPushSubscriptions(ctx.caller.email)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	list, nf := filterPushSubs(all, reqIDs)
	return "PushSubscription/get", map[string]any{
		"list":     list,
		"notFound": nonNilStrings(nf),
	}, nil
}

func filterPushSubs(all []directory.JMAPPushSubscription, reqIDs []string) ([]map[string]any, []string) {
	byID := map[string]directory.JMAPPushSubscription{}
	for i := range all {
		byID[all[i].ID] = all[i]
	}
	var out []map[string]any
	var nf []string
	if len(reqIDs) == 0 {
		for i := range all {
			out = append(out, serializePushSub(all[i]))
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
		out = append(out, serializePushSub(sub))
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func serializePushSub(sub directory.JMAPPushSubscription) map[string]any {
	var exp any
	if sub.ExpiresAt > 0 {
		exp = time.Unix(sub.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"id":             sub.ID,
		"deviceClientId": sub.DeviceClientID,
		"url":            sub.URL,
		"types":          sub.Types,
		"expires":        exp,
	}
}

func handlePushSubscriptionSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if ctx.srv.dir == nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	jcfg := ctx.srv.liveJMAPSettings()
	if _, hasCreate := args["create"]; hasCreate && !jcfg.PushEnabled {
		return "", nil, &SetError{Type: "forbidden", Description: "JMAP push subscriptions are disabled"}
	}
	created := map[string]any{}
	notCreated := map[string]SetError{}
	updated := map[string]any{}
	notUpdated := map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createPushSubs(ctx, args, jcfg.MaxPushSubscriptions, created, notCreated)
	updatePushSubs(ctx, args, updated, notUpdated)
	destroyed := destroyPushSubs(ctx, args, notDestroyed)
	if len(updated) > 0 {
		ctx.srv.notifyWatchers()
	}

	return "PushSubscription/set", map[string]any{
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createPushSubs(ctx *methodCtx, args map[string]any, maxSubs int, created map[string]any, notCreated map[string]SetError) {
	reqs, ok := args["create"].(map[string]any)
	if !ok {
		return
	}
	existingCount := 0
	if list, err := ctx.srv.dir.ListJMAPPushSubscriptions(ctx.caller.email); err == nil {
		existingCount = len(list)
	}
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		if maxSubs > 0 && existingCount >= maxSubs {
			notCreated[cid] = SetError{Type: "overQuota", Description: "maxPushSubscriptions exceeded"}
			continue
		}
		rawURL := strings.TrimSpace(asString(obj["url"]))
		devID := strings.TrimSpace(asString(obj["deviceClientId"]))
		if !validPushURL(rawURL, ctx.srv.allowInternalPush) || devID == "" {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: "HTTPS public url and deviceClientId required"}
			continue
		}
		sub := buildPushSubRecord(ctx.caller.email, devID, rawURL, obj)
		if err := ctx.srv.dir.CreateJMAPPushSubscription(sub); err != nil {
			notCreated[cid] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		existingCount++
		ctx.created[cid] = sub.ID
		ctx.srv.dispatchPushVerification(sub)
		created[cid] = serializePushSub(sub)
	}
}

func validPushURL(rawURL string, allowInternal bool) bool {
	if !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		return false
	}
	return ssrfguard.ValidateURL(rawURL, allowInternal) == nil
}

func buildPushSubRecord(user, devID, rawURL string, obj map[string]any) directory.JMAPPushSubscription {
	sub := directory.JMAPPushSubscription{
		ID:               newPushID(),
		Username:         user,
		DeviceClientID:   devID,
		URL:              rawURL,
		VerificationCode: newPushID(),
		Types:            stringSlice(obj["types"]),
		ExpiresAt:        time.Now().Add(7 * 24 * time.Hour).Unix(),
		CreatedAt:        time.Now().Unix(),
	}
	if keys, ok := obj["keys"].(map[string]any); ok {
		sub.KeysP256dh = asString(keys["p256dh"])
		sub.KeysAuth = asString(keys["auth"])
	}
	return sub
}

func (s *Server) dispatchPushVerification(sub directory.JMAPPushSubscription) {
	payload, err := json.Marshal(map[string]any{
		"@type":              "PushVerification",
		"pushSubscriptionId": sub.ID,
		"verificationCode":   sub.VerificationCode,
	})
	if err != nil {
		return
	}
	go func() {
		status, err := s.deliverWebPush(sub, payload)
		if err != nil {
			s.logErr("push.verify.deliver", err)
			return
		}
		if status == http.StatusNotFound || status == http.StatusGone {
			if ok, derr := s.dir.DeleteJMAPPushSubscription(sub.Username, sub.ID); derr != nil || !ok {
				s.logErr("push.verify.cleanup", derr)
			}
		}
	}()
}

func (s *Server) deliverWebPush(sub directory.JMAPPushSubscription, plainPayload []byte) (int, error) {
	body := plainPayload
	contentType := "application/json"
	contentEnc := ""
	if sub.KeysP256dh != "" && sub.KeysAuth != "" {
		enc, err := encryptWebPush(sub.KeysP256dh, sub.KeysAuth, plainPayload)
		if err != nil {
			return 0, err
		}
		body = enc
		contentType = "application/octet-stream"
		contentEnc = "aes128gcm"
	}
	cli := s.testPushClient
	if cli == nil {
		cli = ssrfguard.Client(s.allowInternalPush)
		cli.Timeout = 5 * time.Second
	}
	req, err := http.NewRequest(http.MethodPost, sub.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("TTL", "86400")
	if contentEnc != "" {
		req.Header.Set("Content-Encoding", contentEnc)
	}
	if vapid := s.buildVAPIDAuthHeader(sub.URL); vapid != "" {
		req.Header.Set("Authorization", vapid)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, err
	}
	if cerr := resp.Body.Close(); cerr != nil {
		s.logErr("push.close", cerr)
	}
	return resp.StatusCode, nil
}

func updatePushSubs(ctx *methodCtx, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, ok := args["update"].(map[string]any)
	if !ok {
		return
	}
	for id, rawPatch := range reqs {
		updateOnePushSub(ctx, id, rawPatch, updated, notUpdated)
	}
}

func updateOnePushSub(ctx *methodCtx, id string, rawPatch any, updated map[string]any, notUpdated map[string]SetError) {
	sub, found, err := ctx.srv.dir.GetJMAPPushSubscription(ctx.caller.email, id)
	if err != nil || !found {
		notUpdated[id] = SetError{Type: "notFound"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[id] = SetError{Type: "invalidArguments"}
		return
	}
	if code := asString(patch["verificationCode"]); code != "" {
		verified, verr := ctx.srv.dir.VerifyJMAPPushSubscription(ctx.caller.email, id, code)
		if verr != nil {
			notUpdated[id] = SetError{Type: "serverFail"}
			return
		}
		if !verified {
			notUpdated[id] = SetError{Type: "invalidProperties", Description: "invalid verificationCode"}
			return
		}
	}
	if types := stringSlice(patch["types"]); len(types) > 0 {
		sub.Types = types
	}
	if okUpd, err := ctx.srv.dir.UpdateJMAPPushSubscription(ctx.caller.email, id, sub.ExpiresAt, sub.Types); err != nil || !okUpd {
		notUpdated[id] = SetError{Type: "serverFail"}
		return
	}
	updated[id] = nil
}

func destroyPushSubs(ctx *methodCtx, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		ok, err := ctx.srv.dir.DeleteJMAPPushSubscription(ctx.caller.email, ids[i])
		if err != nil {
			notDestroyed[ids[i]] = SetError{Type: "serverFail"}
			continue
		}
		if !ok {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}
