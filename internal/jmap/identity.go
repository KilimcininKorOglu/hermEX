package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/sendas"
)

type identityRecord struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Email         string         `json:"email"`
	ReplyTo       []emailAddress `json:"replyTo"`
	Bcc           []emailAddress `json:"bcc"`
	TextSignature string         `json:"textSignature"`
	HTMLSignature string         `json:"htmlSignature"`
	MayDelete     bool           `json:"mayDelete"`
}

func identityIDFor(email string) string {
	sum := sha256.Sum256([]byte("id:" + strings.ToLower(strings.TrimSpace(email))))
	return "id-" + hex.EncodeToString(sum[:6])
}

func loadIdentityPrefs(st *objectstore.Store) map[string]identityRecord {
	raw, err := st.GetWebmailSettings()
	if err != nil || raw == "" {
		return map[string]identityRecord{}
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return map[string]identityRecord{}
	}
	sub, ok := all["jmapIdentities"]
	if !ok {
		return map[string]identityRecord{}
	}
	var prefs map[string]identityRecord
	if err := json.Unmarshal(sub, &prefs); err != nil || prefs == nil {
		return map[string]identityRecord{}
	}
	return prefs
}

func saveIdentityPrefs(st *objectstore.Store, prefs map[string]identityRecord) error {
	raw, err := st.GetWebmailSettings()
	all := map[string]json.RawMessage{}
	if err == nil && raw != "" {
		if jerr := json.Unmarshal([]byte(raw), &all); jerr != nil {
			all = map[string]json.RawMessage{}
		}
	}
	sub, err := json.Marshal(prefs)
	if err != nil {
		return err
	}
	all["jmapIdentities"] = sub
	out, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return st.SetWebmailSettings(string(out))
}

func buildIdentities(ctx *methodCtx, st *objectstore.Store) []identityRecord {
	addrs := sendas.Identities(ctx.srv.accounts, ctx.caller.email)
	prefs := loadIdentityPrefs(st)
	out := make([]identityRecord, 0, len(addrs))
	for i := range addrs {
		addr := addrs[i]
		id := identityIDFor(addr)
		rec := identityRecord{
			ID:        id,
			Name:      addr,
			Email:     addr,
			MayDelete: false,
		}
		if p, ok := prefs[id]; ok {
			if p.Name != "" {
				rec.Name = p.Name
			}
			rec.ReplyTo = p.ReplyTo
			rec.Bcc = p.Bcc
			rec.TextSignature = p.TextSignature
			rec.HTMLSignature = p.HTMLSignature
		}
		out = append(out, rec)
	}
	return out
}

func handleIdentityGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all := buildIdentities(ctx, st)
	reqIDs := stringSlice(args["ids"])
	list, nf := filterIdentities(all, reqIDs)
	return "Identity/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Identity"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func filterIdentities(all []identityRecord, reqIDs []string) ([]identityRecord, []string) {
	if len(reqIDs) == 0 {
		return all, nil
	}
	byID := make(map[string]identityRecord, len(all))
	for i := range all {
		byID[all[i].ID] = all[i]
	}
	var list []identityRecord
	var nf []string
	for i := range reqIDs {
		if rec, ok := byID[reqIDs[i]]; ok {
			list = append(list, rec)
			continue
		}
		nf = append(nf, reqIDs[i])
	}
	if list == nil {
		list = []identityRecord{}
	}
	return list, nf
}

func handleIdentityChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Identity")
}

func handleIdentitySet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Identity")
	all := buildIdentities(ctx, st)
	byID := map[string]identityRecord{}
	for i := range all {
		byID[all[i].ID] = all[i]
	}
	prefs := loadIdentityPrefs(st)
	updatedMap := map[string]any{}
	notUpdated := map[string]SetError{}
	if reqs, ok := args["update"].(map[string]any); ok {
		for id, rawPatch := range reqs {
			rec, exists := byID[id]
			if !exists {
				notUpdated[id] = SetError{Type: "notFound"}
				continue
			}
			patch, ok := rawPatch.(map[string]any)
			if !ok {
				notUpdated[id] = SetError{Type: "invalidArguments"}
				continue
			}
			applyIdentityPatch(&rec, patch)
			prefs[id] = rec
			updatedMap[id] = nil
		}
	}
	if len(updatedMap) > 0 {
		if err := saveIdentityPrefs(st, prefs); err == nil {
			recordChange(st, "Identity", "all", "update")
		}
	}
	return "Identity/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "Identity"),
		"created":      map[string]any{},
		"notCreated":   map[string]SetError{},
		"updated":      updatedMap,
		"notUpdated":   notUpdated,
		"destroyed":    []string{},
		"notDestroyed": map[string]SetError{},
	}, nil
}

func applyIdentityPatch(rec *identityRecord, patch map[string]any) {
	if v, ok := patch["name"]; ok {
		rec.Name = asString(v)
	}
	if v, ok := patch["textSignature"]; ok {
		rec.TextSignature = asString(v)
	}
	if v, ok := patch["htmlSignature"]; ok {
		rec.HTMLSignature = asString(v)
	}
}
