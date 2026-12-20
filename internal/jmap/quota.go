package jmap

import (
	"slices"
	"sort"
	"strings"

	"hermex/internal/objectstore"
)

func buildQuotas(ctx *methodCtx, st *objectstore.Store, acctID string) []map[string]any {
	usedBytes, err := st.MailboxSize()
	if err != nil {
		usedBytes = 0
	}
	if ctx.caller.archiveAccountID != "" && acctID == ctx.caller.archiveAccountID {
		return buildArchiveQuota(usedBytes, ctx.caller.archiveQuotaBytes)
	}
	mailQuota := buildMailQuotaEntry(st, usedBytes)
	scCount, scBytes, err := st.SieveQuotaUsage()
	if err != nil {
		scCount, scBytes = 0, 0
	}
	scfg := ctx.srv.liveSieveSettings()
	return []map[string]any{
		mailQuota,
		{
			"id":           "q-sieve-octets",
			"resourceType": "octets",
			"used":         scBytes,
			"hardLimit":    int64(scfg.MaxScripts) * scfg.MaxScriptBytes,
			"scope":        "account",
			"name":         "Sieve Storage",
			"types":        []string{"SieveScript"},
		},
		{
			"id":           "q-sieve-count",
			"resourceType": "count",
			"used":         scCount,
			"hardLimit":    scfg.MaxScripts,
			"scope":        "account",
			"name":         "Sieve Scripts",
			"types":        []string{"SieveScript"},
		},
	}
}

func buildMailQuotaEntry(st *objectstore.Store, usedBytes int64) map[string]any {
	mailQuota := map[string]any{
		"id":           "q-mail",
		"resourceType": "octets",
		"used":         usedBytes,
		"scope":        "account",
		"name":         "Mailbox Storage",
		"types":        []string{"Email", "ContactCard", "CalendarEvent"},
	}
	limits, err := st.GetQuota()
	if err != nil {
		return mailQuota
	}
	hardBytes, warnBytes, softBytes := computeJMAPMailLimits(limits)
	if hardBytes > 0 {
		mailQuota["hardLimit"] = hardBytes
	}
	if warnBytes > 0 {
		mailQuota["warnLimit"] = warnBytes
	}
	if softBytes > 0 {
		mailQuota["softLimit"] = softBytes
	}
	return mailQuota
}

func computeJMAPMailLimits(limits objectstore.QuotaLimits) (hardBytes, warnBytes, softBytes int64) {
	if limits.ReceiveKB > 0 {
		hardBytes = int64(limits.ReceiveKB) * 1024
	}
	if limits.StorageKB > 0 && (hardBytes == 0 || int64(limits.StorageKB)*1024 <= hardBytes) {
		warnBytes = int64(limits.StorageKB) * 1024
	}
	if limits.SendKB > 0 && (hardBytes == 0 || int64(limits.SendKB)*1024 < hardBytes) {
		softBytes = int64(limits.SendKB) * 1024
		if warnBytes > 0 && softBytes < warnBytes {
			softBytes = 0
		}
	}
	return hardBytes, warnBytes, softBytes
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

func queryQuotaIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) []string {
	acctID := resolvedAccountID(ctx.caller, reqAcct)
	all := buildQuotas(ctx, st, acctID)
	flt, _ := args["filter"].(map[string]any)
	var matched []map[string]any
	for i := range all {
		if matchQuotaFilter(all[i], flt) {
			matched = append(matched, all[i])
		}
	}
	sortQuotas(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = asString(matched[i]["id"])
	}
	return ids
}

func matchQuotaFilter(q, flt map[string]any) bool {
	if len(flt) == 0 {
		return true
	}
	if !matchQuotaScalarFields(q, flt) {
		return false
	}
	return matchQuotaTypes(q, flt)
}

func matchQuotaScalarFields(q, flt map[string]any) bool {
	if name := asString(flt["name"]); name != "" && !strings.Contains(strings.ToLower(asString(q["name"])), strings.ToLower(name)) {
		return false
	}
	if sc := asString(flt["scope"]); sc != "" && asString(q["scope"]) != sc {
		return false
	}
	if rt := asString(flt["resourceType"]); rt != "" && asString(q["resourceType"]) != rt {
		return false
	}
	return true
}

func matchQuotaTypes(q, flt map[string]any) bool {
	qTypes := stringSlice(q["types"])
	if wantTypes := stringSlice(flt["types"]); len(wantTypes) > 0 {
		if !slices.ContainsFunc(wantTypes, func(t string) bool { return slices.Contains(qTypes, t) }) {
			return false
		}
	}
	if singleType := asString(flt["type"]); singleType != "" && !slices.Contains(qTypes, singleType) {
		return false
	}
	return true
}

func sortQuotas(list []map[string]any, rawSort any) {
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
			d := compareQuotaProp(list[i], list[j], asString(cmp["property"]))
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

func compareQuotaProp(a, b map[string]any, prop string) int {
	switch prop {
	case "name", "scope", "resourceType", "id":
		return strings.Compare(asString(a[prop]), asString(b[prop]))
	case "used", "hardLimit":
		va, _ := a[prop].(int64)
		vb, _ := b[prop].(int64)
		return cmpInt64(va, vb)
	default:
		return 0
	}
}

func handleQuotaQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	acctID := resolvedAccountID(ctx.caller, reqAcct)
	ids := queryQuotaIDs(ctx, st, reqAcct, args)
	qState := stateToken(st, "Quota")
	saveQuerySnapshot(st, "Quota", args, qState, ids)
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "Quota/query", map[string]any{
		"accountId":           acctID,
		"queryState":          qState,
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

	ids := queryQuotaIDs(ctx, st, reqAcct, args)
	return runQueryChanges(ctx, st, reqAcct, "Quota", args, ids)
}
