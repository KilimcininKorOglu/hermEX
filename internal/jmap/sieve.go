package jmap

import (
	"errors"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

func requireSievePriv(ctx *methodCtx) *SetError {
	if !ctx.caller.privs.Sieve {
		return &SetError{Type: "forbidden", Description: "Sieve service is disabled for this user"}
	}
	return nil
}

func handleSieveScriptGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := requireSievePriv(ctx); serr != nil {
		return "", nil, serr
	}
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := st.ListSieveScripts()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	list, nf := filterSieveScripts(st, all, reqIDs)
	return "SieveScript/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "SieveScript"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func filterSieveScripts(st *objectstore.Store, all []objectstore.SieveScript, reqIDs []string) ([]map[string]any, []string) {
	byID := map[string]objectstore.SieveScript{}
	for i := range all {
		sid := sieveID(all[i].ID)
		byID[sid] = all[i]
		byID[all[i].Name] = all[i]
	}
	var out []map[string]any
	var nf []string
	if len(reqIDs) == 0 {
		for i := range all {
			out = append(out, serializeSieveScript(st, all[i]))
		}
		if out == nil {
			out = []map[string]any{}
		}
		return out, nil
	}
	for i := range reqIDs {
		sc, ok := byID[reqIDs[i]]
		if !ok {
			nf = append(nf, reqIDs[i])
			continue
		}
		out = append(out, serializeSieveScript(st, sc))
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func sieveID(id int64) string { return "sv" + formatInt(id) }

func serializeSieveScript(st *objectstore.Store, sc objectstore.SieveScript) map[string]any {
	bid := newBlobID()
	exp := time.Now().Add(blobTTL).Unix()
	if _, err := st.SaveJMAPBlob(bid, "application/sieve", []byte(sc.Script), exp); err != nil {
		bid = ""
	}
	return map[string]any{
		"id":       sieveID(sc.ID),
		"name":     sc.Name,
		"blobId":   bid,
		"isActive": sc.IsActive,
	}
}

func handleSieveScriptQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := requireSievePriv(ctx); serr != nil {
		return "", nil, serr
	}
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := st.ListSieveScripts()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	ids := make([]string, len(all))
	for i := range all {
		ids[i] = sieveID(all[i].ID)
	}
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "SieveScript/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          stateToken(st, "SieveScript"),
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleSieveScriptValidate(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := requireSievePriv(ctx); serr != nil {
		return "", nil, serr
	}
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	raw, _, err := loadBlobContent(st, asString(args["blobId"]))
	if err != nil {
		return "", nil, &SetError{Type: "blobNotFound"}
	}
	_, perr := sieve.Parse(string(raw))
	if perr != nil {
		return "SieveScript/validate", map[string]any{
			"accountId": resolvedAccountID(ctx.caller, reqAcct),
			"error":     map[string]any{"type": "invalidSieve", "description": perr.Error()},
		}, nil
	}
	return "SieveScript/validate", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"error":     nil,
	}, nil
}

func handleSieveScriptSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := requireSievePriv(ctx); serr != nil {
		return "", nil, serr
	}
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	scfg := ctx.srv.liveSieveSettings()
	oldState := stateToken(st, "SieveScript")
	created := map[string]any{}
	notCreated := map[string]SetError{}
	updated := map[string]any{}
	notUpdated := map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createSieveScripts(ctx, st, scfg, args, created, notCreated)
	updateSieveScripts(ctx, st, scfg, args, updated, notUpdated)
	applySieveActivation(ctx, st, args)
	destroyed := destroySieveScripts(ctx, st, args, notDestroyed)

	return "SieveScript/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "SieveScript"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createSieveScripts(ctx *methodCtx, st *objectstore.Store, scfg directory.SieveSettings, args map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs, ok := args["create"].(map[string]any)
	if !ok {
		return
	}
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		name := asString(obj["name"])
		raw, _, err := loadBlobContent(st, asString(obj["blobId"]))
		if err != nil {
			notCreated[cid] = SetError{Type: "blobNotFound"}
			continue
		}
		if _, perr := sieve.Parse(string(raw)); perr != nil {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: perr.Error()}
			continue
		}
		sc, err := st.PutSieveScript(name, string(raw), scfg.MaxScripts, scfg.MaxScriptBytes)
		if err != nil {
			notCreated[cid] = mapSieveStoreErr(err)
			continue
		}
		sid := sieveID(sc.ID)
		ctx.created[cid] = sid
		recordChange(st, "SieveScript", sid, "create")
		created[cid] = map[string]any{"id": sid, "isActive": sc.IsActive}
	}
}

func updateSieveScripts(ctx *methodCtx, st *objectstore.Store, scfg directory.SieveSettings, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, ok := args["update"].(map[string]any)
	if !ok {
		return
	}
	for id, rawPatch := range reqs {
		updateOneSieveScript(st, scfg, id, rawPatch, updated, notUpdated)
	}
}

func updateOneSieveScript(st *objectstore.Store, scfg directory.SieveSettings, id string, rawPatch any, updated map[string]any, notUpdated map[string]SetError) {
	cur, found := lookupSieveByIDOrName(st, id)
	if !found {
		notUpdated[id] = SetError{Type: "notFound"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[id] = SetError{Type: "invalidArguments"}
		return
	}
	newName, serr := applySieveRename(st, cur.Name, asString(patch["name"]))
	if serr != nil {
		notUpdated[id] = *serr
		return
	}
	if bid := asString(patch["blobId"]); bid != "" {
		if serr := applySieveBodyUpdate(st, scfg, newName, bid); serr != nil {
			notUpdated[id] = *serr
			return
		}
	}
	recordChange(st, "SieveScript", id, "update")
	updated[id] = nil
}

func applySieveRename(st *objectstore.Store, curName, wantName string) (string, *SetError) {
	if wantName == "" || wantName == curName {
		return curName, nil
	}
	if err := st.RenameSieveScript(curName, wantName); err != nil {
		serr := mapSieveStoreErr(err)
		return "", &serr
	}
	return wantName, nil
}

func applySieveBodyUpdate(st *objectstore.Store, scfg directory.SieveSettings, name, bid string) *SetError {
	raw, ctype, err := loadBlobContent(st, bid)
	if err != nil || ctype == "" {
		return &SetError{Type: "blobNotFound"}
	}
	parsed, perr := sieve.Parse(string(raw))
	if perr != nil || parsed == nil {
		return &SetError{Type: "invalidProperties", Description: perr.Error()}
	}
	if sc, err := st.PutSieveScript(name, string(raw), scfg.MaxScripts, scfg.MaxScriptBytes); err != nil || sc.Name == "" {
		serr := mapSieveStoreErr(err)
		return &serr
	}
	return nil
}

func applySieveActivation(ctx *methodCtx, st *objectstore.Store, args map[string]any) {
	if deact, ok := args["onSuccessDeactivateScript"].(bool); ok && deact {
		if err := st.SetActiveSieveScript(""); err != nil {
			ctx.srv.logErr("jmap.sieve.deactivate", err)
		}
	}
	if act := asString(args["onSuccessActivateScript"]); act != "" {
		resolved := act
		if stripped, ok := strings.CutPrefix(act, "#"); ok {
			resolved = ctx.created[stripped]
		}
		if sc, ok := lookupSieveByIDOrName(st, resolved); ok {
			if err := st.SetActiveSieveScript(sc.Name); err != nil {
				ctx.srv.logErr("jmap.sieve.activate", err)
			}
		}
	}
}

func destroySieveScripts(ctx *methodCtx, st *objectstore.Store, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		sc, found := lookupSieveByIDOrName(st, ids[i])
		if !found {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		if err := st.DeleteSieveScript(sc.Name); err != nil {
			notDestroyed[ids[i]] = mapSieveStoreErr(err)
			continue
		}
		recordChange(st, "SieveScript", sieveID(sc.ID), "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func lookupSieveByIDOrName(st *objectstore.Store, idOrName string) (objectstore.SieveScript, bool) {
	all, err := st.ListSieveScripts()
	if err != nil {
		return objectstore.SieveScript{}, false
	}
	for i := range all {
		if sieveID(all[i].ID) == idOrName || all[i].Name == idOrName {
			return all[i], true
		}
	}
	return objectstore.SieveScript{}, false
}

func mapSieveStoreErr(err error) SetError {
	switch {
	case errors.Is(err, objectstore.ErrSieveQuota):
		return SetError{Type: "overQuota", Description: err.Error()}
	case errors.Is(err, objectstore.ErrSieveScriptActive):
		return SetError{Type: "sieveIsActive", Description: err.Error()}
	case errors.Is(err, objectstore.ErrSieveAlreadyExist):
		return SetError{Type: "alreadyExists", Description: err.Error()}
	case errors.Is(err, objectstore.ErrNotFound):
		return SetError{Type: "notFound", Description: err.Error()}
	default:
		return SetError{Type: "invalidProperties", Description: err.Error()}
	}
}
