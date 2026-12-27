package jmap

import (
	"cmp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
)

// TaskListID formats a numeric task folder ID as a JMAP TaskList ID.
func TaskListID(fid int64) string {
	return "tl" + strconv.FormatInt(fid, 10)
}

func parseTaskListID(id string) (int64, bool) {
	if !strings.HasPrefix(id, "tl") {
		return 0, false
	}
	fid, err := strconv.ParseInt(strings.TrimPrefix(id, "tl"), 10, 64)
	return fid, err == nil
}

func propsToOXCMail(props mapi.PropertyValues) *oxcmail.Message {
	return &oxcmail.Message{Props: props}
}

func buildAllTaskLists(st *objectstore.Store, c caller, reqAcct string) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	prefs := loadWebmailSubMap(st, "jmapTaskListPrefs")
	ownerEmail := accountOwnerEmail(c, reqAcct)
	var out []map[string]any
	for i := range paths {
		p := paths[i]
		if !isTaskFolder(st, p.ID) {
			continue
		}
		rights := folderRightsForCaller(st, c, reqAcct, p.ID)
		if rights&mapi.FrightsReadAny == 0 {
			continue
		}
		tlID := TaskListID(p.ID)
		pref := prefs[tlID]
		isDefault := p.ID == int64(mapi.PrivateFIDTasks)
		if d, ok := pref["isDefault"].(bool); ok && d {
			isDefault = true
		}
		isVisible := true
		if vis, ok := pref["isVisible"].(bool); ok {
			isVisible = vis
		}
		out = append(out, map[string]any{
			"id":                       tlID,
			"name":                     p.Name,
			"description":              nullOrStr(asString(pref["description"])),
			"color":                    nullOrStr(asString(pref["color"])),
			"sortOrder":                asInt(pref["sortOrder"], 0),
			"isSubscribed":             p.Subscribed,
			"isVisible":                isVisible,
			"isDefault":                isDefault,
			"timeZone":                 nullOrStr(asString(pref["timeZone"])),
			"defaultAlertsWithTime":    nil,
			"defaultAlertsWithoutTime": nil,
			"shareWith":                buildShareWith(st, ownerEmail, p.ID, "TaskList", isDefault),
			"myRights":                 taskListRightsFromMAPI(rights, isDefault),
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func handleTaskListGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := buildAllTaskLists(st, ctx.caller, reqAcct)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	list, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "TaskList/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "TaskList"),
		"list":      projectMapList(list, stringSlice(args["properties"])),
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleTaskListChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "TaskList")
}

func handleTaskListSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "TaskList")
	prefs := loadWebmailSubMap(st, "jmapTaskListPrefs")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createTaskLists(ctx, st, args, prefs, created, notCreated)
	updateTaskLists(ctx, st, reqAcct, args, prefs, updated, notUpdated)
	destroyed := destroyTaskLists(ctx, st, reqAcct, args, notDestroyed)
	applyOnSuccessDefaultTaskList(ctx, st, args, prefs, created, updated, notCreated, notUpdated, notDestroyed)
	if len(created) > 0 || len(updated) > 0 {
		saveWebmailSubMap(st, "jmapTaskListPrefs", prefs)
	}
	return "TaskList/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "TaskList"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createTaskLists(ctx *methodCtx, st *objectstore.Store, args map[string]any, prefs map[string]map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs := mapVal(args["create"])
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		name := strings.TrimSpace(asString(obj["name"]))
		if name == "" || len(name) > 255 {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: "name must be 1..255 UTF-8 octets"}
			continue
		}
		fid, err := st.CreateFolder(nil, name)
		if err != nil {
			notCreated[cid] = SetError{Type: "alreadyExists", Description: err.Error()}
			continue
		}
		if err := st.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: mapi.ContainerClassTask}}); err != nil {
			notCreated[cid] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		tlID := TaskListID(fid)
		prefs[tlID] = map[string]any{}
		applyTaskListPref(prefs, tlID, obj)
		ctx.created[cid] = tlID
		recordChange(st, "TaskList", tlID, "create")
		created[cid] = map[string]any{"id": tlID, "isDefault": false}
	}
}

func updateTaskLists(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs := mapVal(args["update"])
	for tlID, rawPatch := range reqs {
		updateOneTaskList(ctx, st, reqAcct, tlID, rawPatch, prefs, updated, notUpdated)
	}
}

func updateOneTaskList(ctx *methodCtx, st *objectstore.Store, reqAcct, tlID string, rawPatch any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	fid, ok := parseTaskListID(tlID)
	if !ok || !isTaskFolder(st, fid) {
		notUpdated[tlID] = SetError{Type: "notFound"}
		return
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditAny|mapi.FrightsOwner) {
		notUpdated[tlID] = SetError{Type: "forbidden"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[tlID] = SetError{Type: "invalidArguments"}
		return
	}
	if serr := applyTaskListFolderUpdates(st, fid, patch); serr != nil {
		notUpdated[tlID] = *serr
		return
	}
	if rawShare, hasShare := patch["shareWith"]; hasShare {
		if serr := applyShareWithPatch(ctx, st, reqAcct, "TaskList", tlID, folderNameOr(st, fid, tlID), fid, fid == int64(mapi.PrivateFIDTasks), rawShare); serr != nil {
			notUpdated[tlID] = *serr
			return
		}
	}
	applyTaskListPref(prefs, tlID, patch)
	recordChange(st, "TaskList", tlID, "update")
	updated[tlID] = nil
}

func applyTaskListFolderUpdates(st *objectstore.Store, fid int64, patch map[string]any) *SetError {
	if name := strings.TrimSpace(asString(patch["name"])); name != "" && fid != int64(mapi.PrivateFIDTasks) {
		if len(name) > 255 {
			return &SetError{Type: "invalidProperties", Description: "name exceeds 255 bytes"}
		}
		if err := st.RenameFolder(fid, nil, name); err != nil {
			return &SetError{Type: "invalidProperties", Description: err.Error()}
		}
	}
	if sub, hasSub := patch["isSubscribed"].(bool); hasSub {
		if err := st.SetSubscribed(fid, sub); err != nil {
			return &SetError{Type: "serverFail"}
		}
	}
	return nil
}

func applyTaskListPref(prefs map[string]map[string]any, id string, patch map[string]any) {
	cur := prefs[id]
	if cur == nil {
		cur = map[string]any{}
	}
	applySimpleCollectionPref(prefs, id, patch)
	if prefs[id] == nil {
		prefs[id] = cur
	}
	if tz, has := patch["timeZone"]; has {
		prefs[id]["timeZone"] = tz
	}
	if vis, has := patch["isVisible"].(bool); has {
		prefs[id]["isVisible"] = vis
	}
}

func destroyTaskLists(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	removeTasks := boolVal(args["onDestroyRemoveTasks"])
	var destroyed []string
	for _, tlID := range ids {
		fid, ok := parseTaskListID(tlID)
		if !ok || fid == int64(mapi.PrivateFIDTasks) || !isTaskFolder(st, fid) {
			notDestroyed[tlID] = SetError{Type: "forbidden"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteAny|mapi.FrightsOwner) {
			notDestroyed[tlID] = SetError{Type: "forbidden"}
			continue
		}
		if !removeTasks {
			objs, err := st.ListFolderObjects(fid)
			if err == nil && len(objs) > 0 {
				notDestroyed[tlID] = SetError{Type: "taskListHasTask"}
				continue
			}
		}
		notifyShareesOnDestroy(ctx, st, reqAcct, "TaskList", tlID, folderNameOr(st, fid, tlID), fid, false)
		if err := st.DeleteFolder(fid); err != nil {
			notDestroyed[tlID] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "TaskList", tlID, "destroy")
		destroyed = append(destroyed, tlID)
	}
	return destroyed
}

func applyOnSuccessDefaultTaskList(ctx *methodCtx, st *objectstore.Store, args map[string]any, prefs map[string]map[string]any, created, updated map[string]any, notCreated, notUpdated, notDestroyed map[string]SetError) {
	if len(notCreated) > 0 || len(notUpdated) > 0 || len(notDestroyed) > 0 {
		return
	}
	raw, targetID, ok := resolveDefaultTaskListTarget(ctx, st, args)
	if !ok {
		return
	}
	setTaskListDefaultPref(prefs, targetID)
	markDefaultTaskListResponse(raw, targetID, created, updated)
}

func resolveDefaultTaskListTarget(ctx *methodCtx, st *objectstore.Store, args map[string]any) (string, string, bool) {
	raw := strings.TrimSpace(asString(args["onSuccessSetIsDefault"]))
	if raw == "" {
		return "", "", false
	}
	targetID := raw
	if strings.HasPrefix(raw, "#") {
		mapped, ok := ctx.created[strings.TrimPrefix(raw, "#")]
		if !ok {
			return "", "", false
		}
		targetID = mapped
	}
	fid, okFID := parseTaskListID(targetID)
	if !okFID || !isTaskFolder(st, fid) {
		return "", "", false
	}
	return raw, targetID, true
}

func setTaskListDefaultPref(prefs map[string]map[string]any, targetID string) {
	for id, p := range prefs {
		if p != nil {
			p["isDefault"] = id == targetID
		}
	}
	if prefs[targetID] == nil {
		prefs[targetID] = map[string]any{}
	}
	prefs[targetID]["isDefault"] = true
}

func markDefaultTaskListResponse(raw, targetID string, created, updated map[string]any) {
	if cid := strings.TrimPrefix(raw, "#"); strings.HasPrefix(raw, "#") {
		if m, ok := created[cid].(map[string]any); ok {
			m["isDefault"] = true
			return
		}
	}
	updated[targetID] = map[string]any{"isDefault": true}
}

func loadVisibleTasks(st *objectstore.Store, c caller, reqAcct string, expand bool, afterT, beforeT time.Time) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	metaMap := loadWebmailSubMap(st, "jmapTaskMeta")
	isShared := c.shared[reqAcct].accountID != ""
	var out []map[string]any
	for i := range paths {
		fid := paths[i].ID
		if !isTaskFolder(st, fid) || !requireFolderRight(st, c, reqAcct, fid, mapi.FrightsReadAny) {
			continue
		}
		objs, oerr := st.ListFolderObjects(fid)
		if oerr != nil {
			return nil, oerr
		}
		for j := range objs {
			items := loadOneTaskItems(st, fid, objs[j].ID, metaMap, isShared, expand, afterT, beforeT)
			out = append(out, items...)
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func loadOneTaskItems(st *objectstore.Store, fid, msgID int64, metaMap map[string]map[string]any, isShared, expand bool, afterT, beforeT time.Time) []map[string]any {
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return nil
	}
	task, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return nil
	}
	id := formatCollectionObjID("tk", fid, msgID)
	base := oxTaskToJMAP(fid, msgID, task, metaMap[id])
	if isShared {
		priv := asString(base["privacy"])
		if priv == "secret" {
			return nil
		}
		if priv == "private" {
			base = redactPrivateTask(base)
		}
	}
	if expand && task.RecurrenceRule != "" && !afterT.IsZero() && beforeT.After(afterT) {
		return expandTaskOccurrences(base, task, afterT, beforeT)
	}
	return []map[string]any{base}
}

func expandTaskOccurrences(base map[string]any, t oxtask.Task, afterT, beforeT time.Time) []map[string]any {
	rawICal := taskToVTodoICal(t, asString(base["uid"]))
	expBytes, ok := oxcical.ExpandVTODO(rawICal, afterT, beforeT)
	if !ok {
		return []map[string]any{base}
	}
	parsed := parseVTodoBlocks(string(expBytes))
	if len(parsed) == 0 {
		return []map[string]any{base}
	}
	baseID := asString(base["id"])
	out := make([]map[string]any, 0, len(parsed))
	for idx, occ := range parsed {
		item := cloneMap(base)
		item["baseTaskId"] = baseID
		item["id"] = baseID + "#" + strconv.Itoa(idx)
		if stStr := asString(occ["start"]); stStr != "" {
			item["start"] = stStr
			item["recurrenceId"] = stStr
		}
		delete(item, "recurrenceRules")
		delete(item, "recurrenceOverrides")
		out = append(out, item)
	}
	return out
}

func handleTaskGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	reqIDs := stringSlice(args["ids"])
	var all []map[string]any
	var nf []string
	if len(reqIDs) == 0 {
		var err error
		all, err = loadVisibleTasks(st, ctx.caller, reqAcct, false, time.Time{}, time.Time{})
		if err != nil {
			return "", nil, &SetError{Type: "serverFail"}
		}
	} else {
		all, nf = collectTasksByID(ctx, st, reqAcct, reqIDs)
	}
	return "Task/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Task"),
		"list":      projectMapList(all, stringSlice(args["properties"])),
		"notFound":  nonNilStrings(nf),
	}, nil
}

func collectTasksByID(ctx *methodCtx, st *objectstore.Store, reqAcct string, reqIDs []string) ([]map[string]any, []string) {
	metaMap := loadWebmailSubMap(st, "jmapTaskMeta")
	isShared := ctx.caller.shared[reqAcct].accountID != ""
	var out []map[string]any
	var nf []string
	for _, rawID := range reqIDs {
		baseID := taskBaseID(rawID)
		fid, msgID, ok := parseCollectionObjID("tk", baseID)
		if !ok || !isTaskFolder(st, fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsReadAny) {
			nf = append(nf, rawID)
			continue
		}
		items := loadOneTaskItems(st, fid, msgID, metaMap, isShared, false, time.Time{}, time.Time{})
		if len(items) == 0 {
			nf = append(nf, rawID)
			continue
		}
		out = append(out, items[0])
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func handleTaskChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Task")
}

func handleTaskQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, errObj := queryTaskIDs(ctx, st, reqAcct, args)
	if errObj != nil {
		return "", nil, errObj
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	qState := stateToken(st, "Task")
	saveQuerySnapshot(st, "Task", args, qState, ids)
	limit := asInt(args["limit"], len(ids))
	return "Task/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func queryTaskIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) ([]string, *SetError) {
	expand := boolVal(args["expandRecurrences"])
	flt := mapVal(args["filter"])
	afterT, beforeT, serr := validateTaskExpandArgs(expand, flt)
	if serr != nil {
		return nil, serr
	}
	all, err := loadVisibleTasks(st, ctx.caller, reqAcct, expand, afterT, beforeT)
	if err != nil {
		return nil, &SetError{Type: "serverFail"}
	}
	var matched []map[string]any
	for i := range all {
		if evalMapFilter(all[i], flt, matchTaskLeaf) {
			matched = append(matched, all[i])
		}
	}
	sortTaskMaps(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = asString(matched[i]["id"])
	}
	return ids, nil
}

func validateTaskExpandArgs(expand bool, flt map[string]any) (time.Time, time.Time, *SetError) {
	if !expand {
		return time.Time{}, time.Time{}, nil
	}
	if _, hasOp := flt["operator"]; hasOp || flt == nil {
		return time.Time{}, time.Time{}, &SetError{Type: "invalidArguments", Description: "expandRecurrences requires a FilterCondition with after and before"}
	}
	afterT, okA := parseJSCalStartTime(asString(flt["after"]))
	beforeT, okB := parseJSCalStartTime(asString(flt["before"]))
	if !okA || !okB || !beforeT.After(afterT) {
		return time.Time{}, time.Time{}, &SetError{Type: "invalidArguments", Description: "expandRecurrences requires valid after and before"}
	}
	if beforeT.Sub(afterT) > 366*24*time.Hour {
		return time.Time{}, time.Time{}, &SetError{Type: "expandDurationTooLarge", Description: "duration exceeds P365D"}
	}
	return afterT, beforeT, nil
}

func matchTaskLeaf(t, flt map[string]any) bool {
	if tlID := asString(flt["inTaskList"]); tlID != "" {
		tlMap, ok := t["taskListIds"].(map[string]bool)
		if !ok || !tlMap[tlID] {
			return false
		}
	}
	if uid := asString(flt["uid"]); uid != "" && asString(t["uid"]) != uid {
		return false
	}
	if progs := stringSlice(flt["progress"]); len(progs) > 0 && !containsLower(progs, asString(t["progress"])) {
		return false
	}
	if !matchTaskTextFields(t, flt) {
		return false
	}
	return matchTaskWindow(t, flt["after"], flt["before"])
}

func containsLower(list []string, target string) bool {
	low := strings.ToLower(target)
	for _, s := range list {
		if strings.ToLower(s) == low {
			return true
		}
	}
	return false
}

func matchTaskTextFields(t, flt map[string]any) bool {
	if s := asString(flt["title"]); s != "" && !strings.Contains(strings.ToLower(asString(t["title"])), strings.ToLower(s)) {
		return false
	}
	if s := asString(flt["description"]); s != "" && !strings.Contains(strings.ToLower(asString(t["description"])), strings.ToLower(s)) {
		return false
	}
	if txt := asString(flt["text"]); txt != "" {
		low := strings.ToLower(txt)
		return strings.Contains(strings.ToLower(asString(t["title"])), low) ||
			strings.Contains(strings.ToLower(asString(t["description"])), low)
	}
	return true
}

func matchTaskWindow(t map[string]any, afterRaw, beforeRaw any) bool {
	startT, hasStart := parseJSCalStartTime(asString(t["start"]))
	dueT, hasDue := parseJSCalStartTime(asString(t["due"]))
	if !matchesTaskBound(afterRaw, dueT, hasDue, startT, hasStart, false) {
		return false
	}
	return matchesTaskBound(beforeRaw, startT, hasStart, dueT, hasDue, true)
}

func matchesTaskBound(raw any, primary time.Time, hasPrimary bool, fallback time.Time, hasFallback, isBefore bool) bool {
	boundStr := asString(raw)
	if boundStr == "" {
		return true
	}
	boundT, ok := parseJSCalStartTime(boundStr)
	if !ok {
		return true
	}
	if !hasPrimary && !hasFallback {
		return false
	}
	ref := primary
	if !hasPrimary {
		ref = fallback
	}
	if isBefore {
		return ref.Before(boundT)
	}
	return !ref.Before(boundT)
}

func sortTaskMaps(list []map[string]any, rawSort any) {
	arr, ok := rawSort.([]any)
	if !ok || len(arr) == 0 {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		for k := range arr {
			cm, ok2 := arr[k].(map[string]any)
			if !ok2 {
				continue
			}
			asc, ok3 := cm["isAscending"].(bool)
			isAsc := !ok3 || asc
			d := compareTaskProp(list[i], list[j], asString(cm["property"]), isAsc)
			if d != 0 {
				return d < 0
			}
		}
		return false
	})
}

func compareTaskProp(a, b map[string]any, prop string, isAsc bool) int {
	switch prop {
	case "due", "start", "priority", "percentComplete":
		return compareOptionalTaskProp(a, b, prop, isAsc)
	case "progress":
		d := cmp.Compare(taskProgressRank(asString(a["progress"])), taskProgressRank(asString(b["progress"])))
		return orientSort(d, isAsc)
	case "sortOrder":
		return orientSort(cmp.Compare(asInt(a["sortOrder"], 0), asInt(b["sortOrder"], 0)), isAsc)
	default:
		return orientSort(strings.Compare(asString(a[prop]), asString(b[prop])), isAsc)
	}
}

func compareOptionalTaskProp(a, b map[string]any, prop string, isAsc bool) int {
	va, okA := presentPropValue(a, prop)
	vb, okB := presentPropValue(b, prop)
	if d, decided := compareOptionalPresence(okA, okB); decided {
		return d
	}
	if prop == "priority" || prop == "percentComplete" {
		return orientSort(cmp.Compare(asInt(va, 0), asInt(vb, 0)), isAsc)
	}
	return orientSort(strings.Compare(asString(va), asString(vb)), isAsc)
}

func presentPropValue(m map[string]any, prop string) (any, bool) {
	v, ok := m[prop]
	return v, ok && v != nil && v != ""
}

func compareOptionalPresence(okA, okB bool) (int, bool) {
	if !okA && !okB {
		return 0, true
	}
	if !okA {
		return 1, true // draft-ietf-jmap-tasks §4.8.2: unset always sorts last
	}
	if !okB {
		return -1, true
	}
	return 0, false
}

func orientSort(d int, isAsc bool) int {
	if isAsc {
		return d
	}
	return -d
}

func taskProgressRank(p string) int {
	switch strings.ToLower(p) {
	case "needs-action":
		return 0
	case "in-process":
		return 1
	case "completed":
		return 2
	case "failed":
		return 3
	case "cancelled":
		return 4
	default:
		return 5
	}
}

func handleTaskQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, errObj := queryTaskIDs(ctx, st, reqAcct, args)
	if errObj != nil {
		return "", nil, errObj
	}
	return runQueryChanges(ctx, st, reqAcct, "Task", args, ids)
}

func handleTaskSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Task")
	metaMap := loadWebmailSubMap(st, "jmapTaskMeta")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}
	isShared := ctx.caller.shared[reqAcct].accountID != ""

	createTasks(ctx, st, reqAcct, isShared, args, metaMap, created, notCreated)
	updateTasks(ctx, st, reqAcct, isShared, args, metaMap, updated, notUpdated)
	destroyed := destroyTasks(ctx, st, reqAcct, isShared, args, metaMap, notDestroyed)
	if len(created) > 0 || len(updated) > 0 || len(destroyed) > 0 {
		saveWebmailSubMap(st, "jmapTaskMeta", metaMap)
	}
	return "Task/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "Task"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func validateTaskObject(obj map[string]any, isShared bool) *SetError {
	if _, hasMethod := obj["method"]; hasMethod && obj["method"] != nil {
		return &SetError{Type: "invalidProperties", Description: "method is forbidden on stored tasks"}
	}
	priv := strings.ToLower(strings.TrimSpace(asString(obj["privacy"])))
	if isShared && priv != "" && priv != "public" {
		return &SetError{Type: "invalidProperties", Description: "shared account tasks must have public privacy"}
	}
	hasTZ := asString(obj["timeZone"]) != ""
	showNoTime := boolVal(obj["showWithoutTime"])
	if (hasTZ || showNoTime) && asString(obj["start"]) == "" && asString(obj["due"]) == "" {
		return &SetError{Type: "invalidProperties", Description: "timeZone or showWithoutTime requires start or due"}
	}
	return nil
}

func targetTaskListFID(v any) (int64, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	if len(m) > 1 {
		return 0, false
	}
	for k, rawOn := range m {
		if boolVal(rawOn) {
			return parseTaskListID(k)
		}
	}
	return 0, false
}

func createTasks(ctx *methodCtx, st *objectstore.Store, reqAcct string, isShared bool, args map[string]any, metaMap map[string]map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs := mapVal(args["create"])
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		if serr := validateTaskObject(obj, isShared); serr != nil {
			notCreated[cid] = *serr
			continue
		}
		fid, okFID := targetTaskListFID(obj["taskListIds"])
		if !okFID || !isTaskFolder(st, fid) {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: "exactly one valid taskListId required"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsCreate) {
			notCreated[cid] = SetError{Type: "forbidden"}
			continue
		}
		uid := asString(obj["uid"])
		if uid == "" {
			uid = newBlobID()
		}
		msgID, err := saveOxTask(st, fid, 0, jmapTaskToOxTask(obj), ctx.caller.email)
		if err != nil {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		id := formatCollectionObjID("tk", fid, msgID)
		metaMap[id] = extractTaskMeta(obj, uid, nowStr, true)
		ctx.created[cid] = id
		recordChange(st, "Task", id, "create")
		created[cid] = map[string]any{
			"id":      id,
			"uid":     uid,
			"created": metaMap[id]["created"],
			"updated": nowStr,
		}
	}
}

func updateTasks(ctx *methodCtx, st *objectstore.Store, reqAcct string, isShared bool, args map[string]any, metaMap map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs := mapVal(args["update"])
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for rawID, rawPatch := range reqs {
		updateOneTask(ctx, st, reqAcct, isShared, rawID, rawPatch, nowStr, metaMap, updated, notUpdated)
	}
}

func updateOneTask(ctx *methodCtx, st *objectstore.Store, reqAcct string, isShared bool, rawID string, rawPatch any, nowStr string, metaMap map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	fid, msgID, task, serr := loadTaskForUpdate(ctx, st, reqAcct, isShared, rawID)
	if serr != nil {
		notUpdated[rawID] = *serr
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[rawID] = SetError{Type: "invalidArguments"}
		return
	}
	cur := oxTaskToJMAP(fid, msgID, task, metaMap[taskBaseID(rawID)])
	applyJSONPatchMap(cur, patch)
	if serr := validatePatchedTask(cur, fid, isShared); serr != nil {
		notUpdated[rawID] = *serr
		return
	}
	if _, err := saveOxTask(st, fid, msgID, jmapTaskToOxTask(cur), ctx.caller.email); err != nil {
		notUpdated[rawID] = SetError{Type: "invalidProperties", Description: err.Error()}
		return
	}
	baseID := taskBaseID(rawID)
	metaMap[baseID] = extractTaskMeta(cur, asString(cur["uid"]), nowStr, false)
	recordChange(st, "Task", baseID, "update")
	updated[rawID] = map[string]any{"updated": nowStr}
}

func taskBaseID(rawID string) string {
	if i := strings.IndexByte(rawID, '#'); i >= 0 {
		return rawID[:i]
	}
	return rawID
}

func loadTaskForUpdate(ctx *methodCtx, st *objectstore.Store, reqAcct string, isShared bool, rawID string) (int64, int64, oxtask.Task, *SetError) {
	fid, msgID, ok := parseCollectionObjID("tk", taskBaseID(rawID))
	if !ok || !isTaskFolder(st, fid) {
		return 0, 0, oxtask.Task{}, &SetError{Type: "notFound"}
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditOwned|mapi.FrightsEditAny) {
		return 0, 0, oxtask.Task{}, &SetError{Type: "forbidden"}
	}
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return 0, 0, oxtask.Task{}, &SetError{Type: "notFound"}
	}
	task, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return 0, 0, oxtask.Task{}, &SetError{Type: "serverFail"}
	}
	if isShared && sensitivityToJSCalPrivacy(task.Sensitivity) != "public" {
		return 0, 0, oxtask.Task{}, &SetError{Type: "forbidden"}
	}
	return fid, msgID, task, nil
}

func validatePatchedTask(cur map[string]any, fid int64, isShared bool) *SetError {
	if serr := validateTaskObject(cur, isShared); serr != nil {
		return serr
	}
	if newFID, okFID := targetTaskListFID(cur["taskListIds"]); !okFID || newFID != fid {
		return &SetError{Type: "invalidProperties", Description: "taskListIds must remain the single owning taskList"}
	}
	return nil
}

func destroyTasks(ctx *methodCtx, st *objectstore.Store, reqAcct string, isShared bool, args map[string]any, metaMap map[string]map[string]any, notDestroyed map[string]SetError) []string {
	var destroyed []string
	for _, rawID := range stringSlice(args["destroy"]) {
		baseID := taskBaseID(rawID)
		fid, msgID, ok := parseCollectionObjID("tk", baseID)
		if !ok || !isTaskFolder(st, fid) {
			notDestroyed[rawID] = SetError{Type: "notFound"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) {
			notDestroyed[rawID] = SetError{Type: "forbidden"}
			continue
		}
		if isShared && taskHiddenOrPrivateForSharee(st, msgID) {
			notDestroyed[rawID] = SetError{Type: "forbidden"}
			continue
		}
		if err := st.SoftDeleteObject(msgID); err != nil {
			notDestroyed[rawID] = SetError{Type: "notFound"}
			continue
		}
		delete(metaMap, baseID)
		recordChange(st, "Task", baseID, "destroy")
		destroyed = append(destroyed, rawID)
	}
	return destroyed
}

func taskHiddenOrPrivateForSharee(st *objectstore.Store, msgID int64) bool {
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return true
	}
	task, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return true
	}
	return sensitivityToJSCalPrivacy(task.Sensitivity) != "public"
}

func handleTaskCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	fromAcct := asString(args["fromAccountId"])
	toAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, toAcct); serr != nil {
		return "", nil, serr
	}
	src, serr := ctx.srv.openStoreForAccount(ctx.caller, fromAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, src)
	dst, serr := ctx.srv.openStoreForAccount(ctx.caller, toAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, dst)

	oldState := stateToken(dst, "Task")
	srcMeta := loadWebmailSubMap(src, "jmapTaskMeta")
	dstMeta := loadWebmailSubMap(dst, "jmapTaskMeta")
	created, notCreated := copyTaskBatch(ctx, src, dst, fromAcct, toAcct, args, srcMeta, dstMeta)
	if len(created) > 0 {
		saveWebmailSubMap(dst, "jmapTaskMeta", dstMeta)
	}
	return "Task/copy", map[string]any{
		"fromAccountId": resolvedAccountID(ctx.caller, fromAcct),
		"accountId":     resolvedAccountID(ctx.caller, toAcct),
		"oldState":      oldState,
		"newState":      stateToken(dst, "Task"),
		"created":       created,
		"notCreated":    notCreated,
	}, nil
}

func copyTaskBatch(ctx *methodCtx, src, dst *objectstore.Store, fromAcct, toAcct string, args map[string]any, srcMeta, dstMeta map[string]map[string]any) (map[string]any, map[string]SetError) {
	created, notCreated := map[string]any{}, map[string]SetError{}
	reqs := mapVal(args["create"])
	srcShared := ctx.caller.shared[fromAcct].accountID != ""
	dstShared := ctx.caller.shared[toAcct].accountID != ""
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		if res, serr := copyOneTask(ctx, src, dst, fromAcct, toAcct, srcShared, dstShared, obj, srcMeta, dstMeta, nowStr); serr != nil {
			notCreated[cid] = *serr
		} else {
			ctx.created[cid] = asString(res["id"])
			created[cid] = res
		}
	}
	return created, notCreated
}

func copyOneTask(ctx *methodCtx, src, dst *objectstore.Store, fromAcct, toAcct string, srcShared, dstShared bool, obj map[string]any, srcMeta, dstMeta map[string]map[string]any, nowStr string) (map[string]any, *SetError) {
	baseID := taskBaseID(asString(obj["id"]))
	srcFID, srcMsgID, task, serr := loadTaskForCopy(ctx, src, fromAcct, srcShared, baseID)
	if serr != nil {
		return nil, serr
	}
	merged := oxTaskToJMAP(srcFID, srcMsgID, task, srcMeta[baseID])
	applyJSONPatchMap(merged, obj)
	if serr := validateTaskObject(merged, dstShared); serr != nil {
		return nil, serr
	}
	dstFID, okDST := targetTaskListFID(merged["taskListIds"])
	if !okDST || !isTaskFolder(dst, dstFID) || !requireFolderRight(dst, ctx.caller, toAcct, dstFID, mapi.FrightsCreate) {
		return nil, &SetError{Type: "invalidProperties", Description: "invalid destination taskListId"}
	}
	dstMsgID, err := saveOxTask(dst, dstFID, 0, jmapTaskToOxTask(merged), ctx.caller.email)
	if err != nil {
		return nil, &SetError{Type: "serverFail", Description: err.Error()}
	}
	dstID := formatCollectionObjID("tk", dstFID, dstMsgID)
	dstMeta[dstID] = extractTaskMeta(merged, asString(merged["uid"]), nowStr, true)
	recordChange(dst, "Task", dstID, "create")
	return map[string]any{"id": dstID}, nil
}

func loadTaskForCopy(ctx *methodCtx, src *objectstore.Store, fromAcct string, srcShared bool, baseID string) (int64, int64, oxtask.Task, *SetError) {
	srcFID, srcMsgID, ok := parseCollectionObjID("tk", baseID)
	if !ok || !isTaskFolder(src, srcFID) || !requireFolderRight(src, ctx.caller, fromAcct, srcFID, mapi.FrightsReadAny) {
		return 0, 0, oxtask.Task{}, &SetError{Type: "notFound"}
	}
	msg, err := src.OpenMessage(srcMsgID)
	if err != nil {
		return 0, 0, oxtask.Task{}, &SetError{Type: "notFound"}
	}
	task, err := oxtask.FromProps(msg.Props, src.GetNamedPropIDs)
	if err != nil {
		return 0, 0, oxtask.Task{}, &SetError{Type: "serverFail"}
	}
	if serr := checkCopyTaskPrivacy(srcShared, task); serr != nil {
		return 0, 0, oxtask.Task{}, serr
	}
	return srcFID, srcMsgID, task, nil
}

func checkCopyTaskPrivacy(srcShared bool, task oxtask.Task) *SetError {
	if !srcShared {
		return nil
	}
	priv := sensitivityToJSCalPrivacy(task.Sensitivity)
	if priv == "secret" {
		return &SetError{Type: "notFound"}
	}
	if priv == "private" {
		return &SetError{Type: "forbidden"}
	}
	return nil
}

func handleTaskParse(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	parsed := map[string]any{}
	var notFound, notParsable []string
	props := stringSlice(args["properties"])
	for _, bid := range stringSlice(args["blobIds"]) {
		raw, _, err := loadBlobContent(st, bid)
		if err != nil {
			notFound = append(notFound, bid)
			continue
		}
		tasks := parseVTodoBlocks(string(raw))
		if len(tasks) == 0 {
			notParsable = append(notParsable, bid)
			continue
		}
		parsed[bid] = projectMapList(tasks, props)
	}
	return "Task/parse", map[string]any{
		"accountId":   resolvedAccountID(ctx.caller, reqAcct),
		"parsed":      parsed,
		"notFound":    nonNilStrings(notFound),
		"notParsable": nonNilStrings(notParsable),
	}, nil
}
