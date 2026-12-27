package jmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/sendas"
)

// CalendarID formats a numeric calendar folder ID as a JMAP Calendar ID.
func CalendarID(fid int64) string {
	return "cal" + strconv.FormatInt(fid, 10)
}

func parseCalendarID(id string) (int64, bool) {
	if !strings.HasPrefix(id, "cal") {
		return 0, false
	}
	fid, err := strconv.ParseInt(strings.TrimPrefix(id, "cal"), 10, 64)
	return fid, err == nil
}

func buildAllCalendars(st *objectstore.Store, c caller, reqAcct string) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	prefs := loadWebmailSubMap(st, "jmapCalendarPrefs")
	var out []map[string]any
	for i := range paths {
		p := paths[i]
		if !isCalendarFolder(st, p.ID) {
			continue
		}
		rights := folderRightsForCaller(st, c, reqAcct, p.ID)
		if rights&mapi.FrightsReadAny == 0 {
			continue
		}
		calID := CalendarID(p.ID)
		pref := prefs[calID]
		isDefault := p.ID == int64(mapi.PrivateFIDCalendar)
		isVisible := true
		if vis, ok := pref["isVisible"].(bool); ok {
			isVisible = vis
		}
		out = append(out, map[string]any{
			"id":           calID,
			"name":         p.Name,
			"description":  nullOrStr(asString(pref["description"])),
			"color":        asString(pref["color"]),
			"timeZone":     nullOrStr(asString(pref["timeZone"])),
			"sortOrder":    asInt(pref["sortOrder"], 10),
			"isVisible":    isVisible,
			"isSubscribed": p.Subscribed,
			"isDefault":    isDefault,
			"shareWith":    buildShareWith(st, accountOwnerEmail(c, reqAcct), p.ID, "Calendar", isDefault),
			"myRights": map[string]bool{
				"mayReadFreeBusy": rights&(mapi.FrightsFreeBusySimple|mapi.FrightsReadAny) != 0,
				"mayReadItems":    rights&mapi.FrightsReadAny != 0,
				"mayAddItems":     rights&mapi.FrightsCreate != 0,
				"mayUpdateOwn":    rights&(mapi.FrightsEditOwned|mapi.FrightsEditAny) != 0,
				"mayUpdateAll":    rights&mapi.FrightsEditAny != 0,
				"mayRemoveOwn":    rights&(mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) != 0,
				"mayRemoveAll":    rights&mapi.FrightsDeleteAny != 0,
				"mayAdmin":        rights&mapi.FrightsOwner != 0,
				"mayDelete":       !isDefault && rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
			},
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func handleCalendarGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := buildAllCalendars(st, ctx.caller, reqAcct)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	list, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "Calendar/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Calendar"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleCalendarChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Calendar")
}

func handleCalendarSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Calendar")
	prefs := loadWebmailSubMap(st, "jmapCalendarPrefs")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createCalendars(ctx, st, args, prefs, created, notCreated)
	updateCalendars(ctx, st, reqAcct, args, prefs, updated, notUpdated)
	destroyed := destroyCalendars(ctx, st, reqAcct, args, notDestroyed)
	if len(created) > 0 || len(updated) > 0 {
		saveWebmailSubMap(st, "jmapCalendarPrefs", prefs)
	}
	return "Calendar/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "Calendar"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createCalendars(ctx *methodCtx, st *objectstore.Store, args map[string]any, prefs map[string]map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs, _ := args["create"].(map[string]any)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		name := strings.TrimSpace(asString(obj["name"]))
		if name == "" {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: "name required"}
			continue
		}
		fid, err := st.CreateFolder(nil, name)
		if err != nil {
			notCreated[cid] = SetError{Type: "alreadyExists", Description: err.Error()}
			continue
		}
		if err := st.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: mapi.ContainerClassAppointment}}); err != nil {
			notCreated[cid] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		calID := CalendarID(fid)
		prefs[calID] = map[string]any{}
		applySimpleCollectionPref(prefs, calID, obj)
		ctx.created[cid] = calID
		recordChange(st, "Calendar", calID, "create")
		created[cid] = map[string]any{"id": calID, "isDefault": false}
	}
}

func updateCalendars(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, _ := args["update"].(map[string]any)
	for calID, rawPatch := range reqs {
		updateOneCalendar(ctx, st, reqAcct, calID, rawPatch, prefs, updated, notUpdated)
	}
}

func updateOneCalendar(ctx *methodCtx, st *objectstore.Store, reqAcct, calID string, rawPatch any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	fid, ok := parseCalendarID(calID)
	if !ok || !isCalendarFolder(st, fid) {
		notUpdated[calID] = SetError{Type: "notFound"}
		return
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditAny|mapi.FrightsOwner) {
		notUpdated[calID] = SetError{Type: "forbidden"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[calID] = SetError{Type: "invalidArguments"}
		return
	}
	if serr := applyCalFolderUpdates(st, fid, patch); serr != nil {
		notUpdated[calID] = *serr
		return
	}
	if rawShare, hasShare := patch["shareWith"]; hasShare {
		if serr := applyShareWithPatch(ctx, st, reqAcct, "Calendar", calID, folderNameOr(st, fid, calID), fid, fid == int64(mapi.PrivateFIDCalendar), rawShare); serr != nil {
			notUpdated[calID] = *serr
			return
		}
	}
	applySimpleCollectionPref(prefs, calID, patch)
	recordChange(st, "Calendar", calID, "update")
	updated[calID] = nil
}

func applyCalFolderUpdates(st *objectstore.Store, fid int64, patch map[string]any) *SetError {
	if name := strings.TrimSpace(asString(patch["name"])); name != "" && fid != int64(mapi.PrivateFIDCalendar) {
		if err := st.RenameFolder(fid, nil, name); err != nil {
			return &SetError{Type: "invalidProperties", Description: err.Error()}
		}
	}
	if sub, hasSub := patch["isSubscribed"].(bool); hasSub {
		if serr := st.SetSubscribed(fid, sub); serr != nil {
			return &SetError{Type: "serverFail"}
		}
	}
	return nil
}

func destroyCalendars(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		fid, ok := parseCalendarID(ids[i])
		if !ok || fid == int64(mapi.PrivateFIDCalendar) || !isCalendarFolder(st, fid) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteAny|mapi.FrightsOwner) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		notifyShareesOnDestroy(ctx, st, reqAcct, "Calendar", ids[i], folderNameOr(st, fid, ids[i]), fid, false)
		if err := st.DeleteFolder(fid); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "Calendar", ids[i], "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func exportStoredCalendarICal(st *objectstore.Store, msgID int64) ([]byte, error) {
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return nil, err
	}
	return oxcical.Export(msg, oxcical.Options{Resolver: st.GetNamedPropIDs})
}

func loadVisibleCalendarEvents(
	st *objectstore.Store,
	c caller,
	reqAcct string,
	expand bool,
	afterT, beforeT time.Time,
) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for i := range paths {
		fid := paths[i].ID
		if !isCalendarFolder(st, fid) || !requireFolderRight(st, c, reqAcct, fid, mapi.FrightsReadAny) {
			continue
		}
		objs, oerr := st.ListFolderObjects(fid)
		if oerr != nil {
			return nil, oerr
		}
		for j := range objs {
			raw, rerr := exportStoredCalendarICal(st, objs[j].ID)
			if rerr != nil {
				continue
			}
			out = append(out, expandOrParseEvents(fid, objs[j].ID, raw, expand, afterT, beforeT)...)
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func expandOrParseEvents(fid, msgID int64, raw []byte, expand bool, afterT, beforeT time.Time) []map[string]any {
	if expand && !afterT.IsZero() && beforeT.After(afterT) {
		if expBytes, ok := oxcical.ExpandRecurrence(raw, afterT, beforeT); ok {
			return icalToJSCalendarEvents(fid, msgID, string(expBytes), true)
		}
	}
	return icalToJSCalendarEvents(fid, msgID, string(raw), false)
}

func handleCalendarEventGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	reqIDs := stringSlice(args["ids"])
	var all []map[string]any
	var notFound []string
	if len(reqIDs) == 0 {
		var err error
		all, err = loadVisibleCalendarEvents(st, ctx.caller, reqAcct, false, time.Time{}, time.Time{})
		if err != nil {
			return "", nil, &SetError{Type: "serverFail"}
		}
	} else {
		all, notFound = collectCalendarEventsByID(ctx, st, reqAcct, reqIDs)
	}
	list := projectMapList(all, stringSlice(args["properties"]))
	return "CalendarEvent/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "CalendarEvent"),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func collectCalendarEventsByID(ctx *methodCtx, st *objectstore.Store, reqAcct string, reqIDs []string) ([]map[string]any, []string) {
	var out []map[string]any
	var nf []string
	for i := range reqIDs {
		baseID, _, _ := strings.Cut(reqIDs[i], "#")
		fid, msgID, ok := parseCollectionObjID("ce", baseID)
		if !ok || !isCalendarFolder(st, fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsReadAny) {
			nf = append(nf, reqIDs[i])
			continue
		}
		raw, err := exportStoredCalendarICal(st, msgID)
		if err != nil {
			nf = append(nf, reqIDs[i])
			continue
		}
		evs := icalToJSCalendarEvents(fid, msgID, string(raw), false)
		if len(evs) > 0 {
			out = append(out, evs[0])
		} else {
			nf = append(nf, reqIDs[i])
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func handleCalendarEventChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "CalendarEvent")
}

func queryCalendarEventIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) ([]string, error) {
	expand, _ := asBool(args["expandRecurrences"])
	flt, _ := args["filter"].(map[string]any)
	afterT, _ := parseJSCalStartTime(asString(flt["after"]))
	beforeT, _ := parseJSCalStartTime(asString(flt["before"]))
	all, err := loadVisibleCalendarEvents(st, ctx.caller, reqAcct, expand, afterT, beforeT)
	if err != nil {
		return nil, err
	}
	var matched []map[string]any
	for i := range all {
		if evalMapFilter(all[i], flt, matchCalendarEventLeaf) {
			matched = append(matched, all[i])
		}
	}
	sortCalendarEvents(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = asString(matched[i]["id"])
	}
	return ids, nil
}

func matchCalendarEventLeaf(ev, flt map[string]any) bool {
	if !matchEventIDsAndTextFields(ev, flt) {
		return false
	}
	if !matchEventLocationAndAttendee(ev, flt) || !matchEventWindow(ev, flt["after"], flt["before"]) {
		return false
	}
	if txt := asString(flt["text"]); txt != "" {
		return matchEventFullText(ev, txt)
	}
	return true
}

func matchEventIDsAndTextFields(ev, flt map[string]any) bool {
	if cals := stringSlice(flt["inCalendars"]); len(cals) > 0 {
		calMap, _ := ev["calendarIds"].(map[string]bool)
		if !slicesContainsAnyMapKey(calMap, cals) {
			return false
		}
	}
	if uid := asString(flt["uid"]); uid != "" && asString(ev["uid"]) != uid {
		return false
	}
	if s := asString(flt["title"]); s != "" && !strings.Contains(strings.ToLower(asString(ev["title"])), strings.ToLower(s)) {
		return false
	}
	return true
}

func matchEventLocationAndAttendee(ev, flt map[string]any) bool {
	if s := asString(flt["description"]); s != "" && !strings.Contains(strings.ToLower(asString(ev["description"])), strings.ToLower(s)) {
		return false
	}
	if s := asString(flt["location"]); s != "" && !nestedMapContains(ev["locations"], "name", s) {
		return false
	}
	if s := asString(flt["attendee"]); s != "" && !nestedMapContains(ev["participants"], "email", s) {
		return false
	}
	return true
}

func matchEventFullText(ev map[string]any, txt string) bool {
	low := strings.ToLower(txt)
	return strings.Contains(strings.ToLower(asString(ev["title"])), low) ||
		strings.Contains(strings.ToLower(asString(ev["description"])), low) ||
		nestedMapContains(ev["locations"], "name", txt)
}

func slicesContainsAnyMapKey(m map[string]bool, keys []string) bool {
	for i := range keys {
		if m[keys[i]] {
			return true
		}
	}
	return false
}

func matchEventWindow(ev map[string]any, afterRaw, beforeRaw any) bool {
	evStart, ok := parseJSCalStartTime(asString(ev["start"]))
	if !ok {
		return true
	}
	evEnd := evStart.Add(parseISODuration(asString(ev["duration"])))
	if aStr := asString(afterRaw); aStr != "" {
		if aT, okA := parseJSCalStartTime(aStr); okA && !evEnd.After(aT) {
			return false
		}
	}
	if bStr := asString(beforeRaw); bStr != "" {
		if bT, okB := parseJSCalStartTime(bStr); okB && !evStart.Before(bT) {
			return false
		}
	}
	return true
}

func sortCalendarEvents(list []map[string]any, rawSort any) {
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
			d := compareEventProp(list[i], list[j], asString(cmp["property"]))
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

func compareEventProp(a, b map[string]any, prop string) int {
	switch prop {
	case "start":
		return strings.Compare(asString(a["start"]), asString(b["start"]))
	case "uid":
		return strings.Compare(asString(a["uid"]), asString(b["uid"]))
	case "title":
		return strings.Compare(strings.ToLower(asString(a["title"])), strings.ToLower(asString(b["title"])))
	default:
		return 0
	}
}

func handleCalendarEventQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryCalendarEventIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	qState := stateToken(st, "CalendarEvent")
	saveQuerySnapshot(st, "CalendarEvent", args, qState, ids)
	limit := asInt(args["limit"], len(ids))
	return "CalendarEvent/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleCalendarEventQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryCalendarEventIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "CalendarEvent", args, ids)
}

func handleCalendarEventSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	sendSched, _ := asBool(args["sendSchedulingMessages"])
	oldState := stateToken(st, "CalendarEvent")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createCalendarEvents(ctx, st, reqAcct, args, sendSched, created, notCreated)
	updateCalendarEvents(ctx, st, reqAcct, args, sendSched, updated, notUpdated)
	destroyed := destroyCalendarEvents(ctx, st, reqAcct, args, sendSched, notDestroyed)

	return "CalendarEvent/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "CalendarEvent"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func targetCalendarFID(v any) int64 {
	if m, ok := v.(map[string]any); ok {
		for k, rawOn := range m {
			if on, _ := asBool(rawOn); on {
				if fid, ok2 := parseCalendarID(k); ok2 {
					return fid
				}
			}
		}
	}
	return int64(mapi.PrivateFIDCalendar)
}

func createCalendarEvents(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, sendSched bool, created map[string]any, notCreated map[string]SetError) {
	reqs, _ := args["create"].(map[string]any)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		fid := targetCalendarFID(obj["calendarIds"])
		if !isCalendarFolder(st, fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsCreate) {
			notCreated[cid] = SetError{Type: "forbidden"}
			continue
		}
		uid := asString(obj["uid"])
		if uid == "" {
			uid = newBlobID()
		}
		msgID, err := replaceCalendarProps(st, fid, 0, jscalendarToICal(obj, uid, ""))
		if err != nil {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		id := formatCollectionObjID("ce", fid, msgID)
		ctx.created[cid] = id
		recordChange(st, "CalendarEvent", id, "create")
		if sendSched {
			ctx.dispatchITIPScheduling(st, obj, uid, id, "REQUEST", "created")
		}
		created[cid] = map[string]any{"id": id, "uid": uid}
	}
}

func updateCalendarEvents(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, sendSched bool, updated map[string]any, notUpdated map[string]SetError) {
	reqs, _ := args["update"].(map[string]any)
	for id, rawPatch := range reqs {
		fid, msgID, ok := parseCollectionObjID("ce", id)
		if !ok || !isCalendarFolder(st, fid) {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditOwned|mapi.FrightsEditAny) {
			notUpdated[id] = SetError{Type: "forbidden"}
			continue
		}
		patch, ok := rawPatch.(map[string]any)
		if !ok {
			notUpdated[id] = SetError{Type: "invalidArguments"}
			continue
		}
		raw, err := exportStoredCalendarICal(st, msgID)
		if err != nil {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		evs := icalToJSCalendarEvents(fid, msgID, string(raw), false)
		if len(evs) == 0 {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		cur := evs[0]
		applyJSONPatchMap(cur, patch)
		uid := asString(cur["uid"])
		if _, err := replaceCalendarPropsWithActor(st, fid, msgID, jscalendarToICal(cur, uid, ""), ctx.caller.email); err != nil {
			notUpdated[id] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		recordChange(st, "CalendarEvent", id, "update")
		if sendSched {
			ctx.dispatchITIPScheduling(st, cur, uid, id, "REQUEST", "updated")
		}
		updated[id] = nil
	}
}

func destroyCalendarEvents(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, sendSched bool, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		if destroyOneCalendarEvent(ctx, st, reqAcct, ids[i], sendSched, notDestroyed) {
			destroyed = append(destroyed, ids[i])
		}
	}
	return destroyed
}

func destroyOneCalendarEvent(ctx *methodCtx, st *objectstore.Store, reqAcct, id string, sendSched bool, notDestroyed map[string]SetError) bool {
	fid, msgID, ok := parseCollectionObjID("ce", id)
	if !ok || !isCalendarFolder(st, fid) {
		notDestroyed[id] = SetError{Type: "notFound"}
		return false
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) {
		notDestroyed[id] = SetError{Type: "forbidden"}
		return false
	}
	prevEv := loadPreviousEventIfScheduling(st, fid, msgID, sendSched)
	if err := st.SoftDeleteObject(msgID); err != nil {
		notDestroyed[id] = SetError{Type: "notFound"}
		return false
	}
	recordChange(st, "CalendarEvent", id, "destroy")
	if sendSched && prevEv != nil {
		ctx.dispatchITIPScheduling(st, prevEv, asString(prevEv["uid"]), id, "CANCEL", "destroyed")
	}
	return true
}

func loadPreviousEventIfScheduling(st *objectstore.Store, fid, msgID int64, sendSched bool) map[string]any {
	if !sendSched {
		return nil
	}
	raw, err := exportStoredCalendarICal(st, msgID)
	if err != nil {
		return nil
	}
	evs := icalToJSCalendarEvents(fid, msgID, string(raw), false)
	if len(evs) == 0 {
		return nil
	}
	return evs[0]
}

func (ctx *methodCtx) dispatchITIPScheduling(st *objectstore.Store, ev map[string]any, uid, evID, method, notifType string) {
	orgEmail, attendees := extractEventParticipants(ev)
	if len(attendees) == 0 {
		return
	}
	if orgEmail == "" {
		orgEmail = ctx.caller.email
	}
	rep, snd, grant := sendas.Resolve(ctx.srv.accounts, ctx.caller.email, orgEmail)
	if grant == sendas.GrantNone || rep == "" || snd == "" {
		return
	}
	ctx.deliverITIPMail(orgEmail, attendees, asString(ev["title"]), method, jscalendarToICal(ev, uid, method))
	ctx.saveCalSchedulingNotification(st, ev, orgEmail, uid, evID, method, notifType)
}

func (ctx *methodCtx) deliverITIPMail(orgEmail string, attendees []string, title, method string, ics []byte) {
	rawMsg, err := buildITIPMail(orgEmail, attendees, title, method, ics)
	if err == nil && ctx.srv.accounts != nil {
		if _, serr := mta.SendReport(ctx.srv.accounts, ctx.srv.spool, orgEmail, attendees, rawMsg, time.Now()); serr != nil {
			ctx.srv.logErr("jmap.itip_send", serr)
		}
	}
}

func (ctx *methodCtx) saveCalSchedulingNotification(st *objectstore.Store, ev map[string]any, orgEmail, uid, evID, method, notifType string) {
	evBytes, jerr := json.Marshal(ev)
	if jerr != nil {
		evBytes = []byte("{}")
	}
	diffBytes, derr := json.Marshal(map[string]string{
		"method": method,
		"uid":    uid,
	})
	if derr != nil {
		diffBytes = []byte("{}")
	}
	notif := objectstore.JMAPCalendarNotification{
		ID:               "cn-" + newBlobID(),
		CreatedAt:        time.Now().Unix(),
		ChangedByName:    orgEmail,
		ChangedByEmail:   orgEmail,
		NotificationType: notifType,
		CalendarEventID:  evID,
		EventJSON:        string(evBytes),
		EventDiffJSON:    string(diffBytes),
	}
	if _, nerr := st.CreateJMAPCalendarNotification(notif); nerr != nil {
		ctx.srv.logErr("jmap.cal_notif", nerr)
	}
}

func extractEventParticipants(ev map[string]any) (string, []string) {
	parts, _ := ev["participants"].(map[string]any)
	var org string
	var attendees []string
	for _, k := range sortedMapKeys(parts) {
		m, ok := parts[k].(map[string]any)
		if !ok {
			continue
		}
		em := strings.TrimSpace(asString(m["email"]))
		if em == "" {
			continue
		}
		roles, _ := m["roles"].(map[string]any)
		isOwner, _ := asBool(roles["owner"])
		if isOwner && org == "" {
			org = em
			continue
		}
		attendees = append(attendees, em)
	}
	return org, attendees
}

func buildITIPMail(from string, to []string, subject, method string, ics []byte) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	hText, err := mw.CreatePart(map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}})
	if err != nil {
		return nil, err
	}
	if _, werr := fmt.Fprintf(hText, "Calendar invitation (%s): %s\r\n", method, subject); werr != nil {
		return nil, werr
	}
	hCal, err := mw.CreatePart(map[string][]string{"Content-Type": {"text/calendar; charset=utf-8; method=" + method}})
	if err != nil {
		return nil, err
	}
	if _, werr := hCal.Write(ics); werr != nil {
		return nil, werr
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	if subject == "" {
		subject = "Calendar Event"
	}
	var msg bytes.Buffer
	if _, err := fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n",
		from, strings.Join(to, ", "), subject, time.Now().UTC().Format(time.RFC1123Z), mw.Boundary()); err != nil {
		return nil, err
	}
	if _, err := msg.Write(body.Bytes()); err != nil {
		return nil, err
	}
	return msg.Bytes(), nil
}

func handleCalendarEventCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	fromAcct := asString(args["fromAccountId"])
	toAcct := asString(args["accountId"])
	if _, ok := storePathForAccount(ctx.caller, fromAcct); !ok {
		return "", nil, &SetError{Type: "accountNotFound"}
	}
	if _, ok := storePathForAccount(ctx.caller, toAcct); !ok {
		return "", nil, &SetError{Type: "accountNotFound"}
	}
	if serr := requireWritableAccount(ctx.caller, toAcct); serr != nil {
		return "", nil, serr
	}
	srcSt, serr := ctx.srv.openStoreForAccount(ctx.caller, fromAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, srcSt)
	dstSt, derr := ctx.srv.openStoreForAccount(ctx.caller, toAcct)
	if derr != nil {
		return "", nil, derr
	}
	defer closeStoreLogged(ctx.srv, dstSt)

	oldState := stateToken(dstSt, "CalendarEvent")
	created, notCreated := map[string]any{}, map[string]SetError{}
	reqs, _ := args["create"].(map[string]any)
	for cid, rawObj := range reqs {
		copyOneCalendarEvent(ctx, srcSt, dstSt, cid, rawObj, created, notCreated)
	}
	return "CalendarEvent/copy", map[string]any{
		"fromAccountId": resolvedAccountID(ctx.caller, fromAcct),
		"accountId":     resolvedAccountID(ctx.caller, toAcct),
		"oldState":      oldState,
		"newState":      stateToken(dstSt, "CalendarEvent"),
		"created":       created,
		"notCreated":    notCreated,
	}, nil
}

func copyOneCalendarEvent(ctx *methodCtx, srcSt, dstSt *objectstore.Store, cid string, rawObj any, created map[string]any, notCreated map[string]SetError) {
	obj, ok := rawObj.(map[string]any)
	if !ok {
		notCreated[cid] = SetError{Type: "invalidArguments"}
		return
	}
	fid, msgID, valid := parseCollectionObjID("ce", asString(obj["id"]))
	if !valid || !isCalendarFolder(srcSt, fid) {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	rawICal, err := exportStoredCalendarICal(srcSt, msgID)
	if err != nil {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	dstFID := targetCalendarFID(obj["calendarIds"])
	newMsgID, cerr := replaceCalendarProps(dstSt, dstFID, 0, rawICal)
	if cerr != nil {
		notCreated[cid] = SetError{Type: "serverFail"}
		return
	}
	newID := formatCollectionObjID("ce", dstFID, newMsgID)
	ctx.created[cid] = newID
	recordChange(dstSt, "CalendarEvent", newID, "create")
	uid := ""
	if evs := icalToJSCalendarEvents(dstFID, newMsgID, string(rawICal), false); len(evs) > 0 {
		uid = asString(evs[0]["uid"])
	}
	created[cid] = map[string]any{"id": newID, "uid": uid}
}

func handleCalendarEventParse(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	blobIDs := stringSlice(args["blobIds"])
	props := stringSlice(args["properties"])
	parsed := map[string]any{}
	var notParsable, notFound []string
	for i := range blobIDs {
		raw, _, err := loadBlobContent(st, blobIDs[i])
		if err != nil {
			notFound = append(notFound, blobIDs[i])
			continue
		}
		evs := icalToJSCalendarEvents(0, 0, string(raw), false)
		if len(evs) == 0 {
			notParsable = append(notParsable, blobIDs[i])
			continue
		}
		parsed[blobIDs[i]] = projectMapList(evs, props)
	}
	return "CalendarEvent/parse", map[string]any{
		"accountId":   resolvedAccountID(ctx.caller, reqAcct),
		"parsed":      parsed,
		"notParsable": nonNilStrings(notParsable),
		"notFound":    nonNilStrings(notFound),
	}, nil
}
