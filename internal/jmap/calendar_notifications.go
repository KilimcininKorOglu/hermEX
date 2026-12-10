package jmap

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/sendas"
)

func buildParticipantIdentities(ctx *methodCtx, st *objectstore.Store) []map[string]any {
	addrs := sendas.Identities(ctx.srv.accounts, ctx.caller.email)
	prefs := loadWebmailSubMap(st, "jmapParticipantIdentities")
	out := make([]map[string]any, 0, len(addrs))
	for i := range addrs {
		pid := "pi-" + strings.TrimPrefix(identityIDFor(addrs[i]), "id-")
		pref := prefs[pid]
		name := asString(pref["name"])
		if name == "" {
			name = addrs[i]
		}
		out = append(out, map[string]any{
			"id":            pid,
			"name":          name,
			"scheduleAgent": "server",
			"sendTo": map[string]string{
				"imip": "mailto:" + addrs[i],
			},
			"isDefault": i == 0,
		})
	}
	return out
}

func handleParticipantIdentityGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all := buildParticipantIdentities(ctx, st)
	list, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "ParticipantIdentity/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "ParticipantIdentity"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleParticipantIdentityChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "ParticipantIdentity")
}

func handleParticipantIdentitySet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "ParticipantIdentity")
	all := buildParticipantIdentities(ctx, st)
	byID := map[string]bool{}
	for i := range all {
		byID[asString(all[i]["id"])] = true
	}
	prefs := loadWebmailSubMap(st, "jmapParticipantIdentities")
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	reqs, _ := args["update"].(map[string]any)
	for id, rawPatch := range reqs {
		if !byID[id] {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		patch, ok := rawPatch.(map[string]any)
		if !ok {
			notUpdated[id] = SetError{Type: "invalidArguments"}
			continue
		}
		cur := prefs[id]
		if cur == nil {
			cur = map[string]any{}
		}
		if name := asString(patch["name"]); name != "" {
			cur["name"] = name
		}
		prefs[id] = cur
		updated[id] = nil
	}
	if len(updated) > 0 {
		saveWebmailSubMap(st, "jmapParticipantIdentities", prefs)
		recordChange(st, "ParticipantIdentity", "all", "update")
	}
	return "ParticipantIdentity/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "ParticipantIdentity"),
		"created":      map[string]any{},
		"notCreated":   map[string]SetError{},
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    []string{},
		"notDestroyed": map[string]SetError{},
	}, nil
}

func serializeCalNotification(n objectstore.JMAPCalendarNotification) map[string]any {
	var evObj any
	if n.EventJSON != "" && n.EventJSON != "{}" {
		if err := json.Unmarshal([]byte(n.EventJSON), &evObj); err != nil {
			evObj = nil
		}
	}
	var diffObj any
	if n.EventDiffJSON != "" && n.EventDiffJSON != "{}" {
		if err := json.Unmarshal([]byte(n.EventDiffJSON), &diffObj); err != nil {
			diffObj = nil
		}
	}
	out := map[string]any{
		"id":              n.ID,
		"created":         time.Unix(n.CreatedAt, 0).UTC().Format(time.RFC3339),
		"type":            n.NotificationType,
		"calendarEventId": n.CalendarEventID,
		"isDraft":         n.IsDraft,
		"changedBy": map[string]any{
			"name":  n.ChangedByName,
			"email": n.ChangedByEmail,
		},
	}
	if evObj != nil {
		out["event"] = evObj
	}
	if diffObj != nil {
		out["eventPatch"] = diffObj
	}
	return out
}

func handleCalendarNotificationGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	rows, err := st.ListJMAPCalendarNotifications()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	all := make([]map[string]any, len(rows))
	for i := range rows {
		all[i] = serializeCalNotification(rows[i])
	}
	list, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "CalendarEventNotification/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "CalendarEventNotification"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleCalendarNotificationChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "CalendarEventNotification")
}

func queryCalNotificationIDs(st *objectstore.Store, args map[string]any) ([]string, error) {
	rows, err := st.ListJMAPCalendarNotifications()
	if err != nil {
		return nil, err
	}
	flt, _ := args["filter"].(map[string]any)
	var matched []objectstore.JMAPCalendarNotification
	for i := range rows {
		if matchCalNotificationFilter(rows[i], flt) {
			matched = append(matched, rows[i])
		}
	}
	sortCalNotifications(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = matched[i].ID
	}
	return ids, nil
}

func matchCalNotificationFilter(n objectstore.JMAPCalendarNotification, flt map[string]any) bool {
	if len(flt) == 0 {
		return true
	}
	if types := stringSlice(flt["type"]); len(types) > 0 && !slices.Contains(types, n.NotificationType) {
		return false
	}
	if tStr := asString(flt["type"]); tStr != "" && n.NotificationType != tStr {
		return false
	}
	if evID := asString(flt["calendarEventId"]); evID != "" && n.CalendarEventID != evID {
		return false
	}
	ts := time.Unix(n.CreatedAt, 0).UTC()
	return matchTimeBound(ts, flt["after"], true) && matchTimeBound(ts, flt["before"], false)
}

func sortCalNotifications(list []objectstore.JMAPCalendarNotification, rawSort any) {
	arr, ok := rawSort.([]any)
	if !ok || len(arr) == 0 {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		for k := range arr {
			cmp, ok2 := arr[k].(map[string]any)
			if !ok2 {
				continue
			}
			d := 0
			switch asString(cmp["property"]) {
			case "created":
				d = cmpInt64(list[i].CreatedAt, list[j].CreatedAt)
			case "type":
				d = strings.Compare(list[i].NotificationType, list[j].NotificationType)
			}
			if d == 0 {
				continue
			}
			asc, ok3 := cmp["isAscending"].(bool)
			if !ok3 || asc {
				return d < 0
			}
			return d > 0
		}
		return false
	})
}

func handleCalendarNotificationQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryCalNotificationIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	qState := stateToken(st, "CalendarEventNotification")
	saveQuerySnapshot(st, "CalendarEventNotification", args, qState, ids)
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "CalendarEventNotification/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleCalendarNotificationQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryCalNotificationIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "CalendarEventNotification", args, ids)
}

func handleCalendarNotificationSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "CalendarEventNotification")
	notDestroyed := map[string]SetError{}
	var destroyed []string
	for _, id := range stringSlice(args["destroy"]) {
		if err := st.DeleteJMAPCalendarNotification(id); err != nil {
			notDestroyed[id] = SetError{Type: "notFound"}
			continue
		}
		destroyed = append(destroyed, id)
	}
	return "CalendarEventNotification/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "CalendarEventNotification"),
		"created":      map[string]any{},
		"notCreated":   map[string]SetError{},
		"updated":      map[string]any{},
		"notUpdated":   map[string]SetError{},
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}
