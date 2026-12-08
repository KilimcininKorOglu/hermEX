package jmap

import "hermex/internal/objectstore"

func buildQuotas(ctx *methodCtx, st *objectstore.Store, acctID string) []map[string]any {
	usedBytes, err := st.MailboxSize()
	if err != nil {
		usedBytes = 0
	}
	if ctx.caller.archiveAccountID != "" && acctID == ctx.caller.archiveAccountID {
		return buildArchiveQuota(usedBytes, ctx.caller.archiveQuotaBytes)
	}
	limits, err := st.GetQuota()
	hardBytes := int64(0)
	if err == nil && limits.ReceiveKB > 0 {
		hardBytes = int64(limits.ReceiveKB) * 1024
	}
	scCount, scBytes, err := st.SieveQuotaUsage()
	if err != nil {
		scCount, scBytes = 0, 0
	}
	scfg := ctx.srv.liveSieveSettings()
	var out []map[string]any
	mailQuota := map[string]any{
		"id":           "q-mail",
		"resourceType": "octets",
		"used":         usedBytes,
		"scope":        "account",
		"name":         "Mailbox Storage",
		"types":        []string{"Email"},
	}
	if hardBytes > 0 {
		mailQuota["hardLimit"] = hardBytes
	}
	out = append(out, mailQuota)
	out = append(out, map[string]any{
		"id":           "q-sieve-octets",
		"resourceType": "octets",
		"used":         scBytes,
		"hardLimit":    int64(scfg.MaxScripts) * scfg.MaxScriptBytes,
		"scope":        "account",
		"name":         "Sieve Storage",
		"types":        []string{"SieveScript"},
	})
	out = append(out, map[string]any{
		"id":           "q-sieve-count",
		"resourceType": "count",
		"used":         scCount,
		"hardLimit":    scfg.MaxScripts,
		"scope":        "account",
		"name":         "Sieve Scripts",
		"types":        []string{"SieveScript"},
	})
	return out
}

func handleQuotaGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	acctID := resolvedAccountID(ctx.caller, reqAcct)
	all := buildQuotas(ctx, st, acctID)
	reqIDs := stringSlice(args["ids"])
	var list []map[string]any
	var nf []string
	if len(reqIDs) == 0 {
		list = all
	} else {
		byID := map[string]map[string]any{}
		for i := range all {
			byID[asString(all[i]["id"])] = all[i]
		}
		for i := range reqIDs {
			if q, ok := byID[reqIDs[i]]; ok {
				list = append(list, q)
			} else {
				nf = append(nf, reqIDs[i])
			}
		}
	}
	if list == nil {
		list = []map[string]any{}
	}
	return "Quota/get", map[string]any{
		"accountId": acctID,
		"state":     stateToken(st, "Quota"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleQuotaChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Quota")
}

func handleQuotaQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	acctID := resolvedAccountID(ctx.caller, reqAcct)
	all := buildQuotas(ctx, st, acctID)
	ids := make([]string, len(all))
	for i := range all {
		ids[i] = asString(all[i]["id"])
	}
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "Quota/query", map[string]any{
		"accountId":           acctID,
		"queryState":          stateToken(st, "Quota"),
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleQuotaQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	return "Quota/queryChanges", map[string]any{
		"accountId":     resolvedAccountID(ctx.caller, reqAcct),
		"oldQueryState": asString(args["sinceQueryState"]),
		"newQueryState": stateToken(st, "Quota"),
		"removed":       []string{},
		"added":         []any{},
		"total":         0,
	}, nil
}
