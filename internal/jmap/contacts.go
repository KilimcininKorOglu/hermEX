package jmap

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// AddressBookID formats a numeric contact folder ID as a JMAP AddressBook ID.
func AddressBookID(fid int64) string {
	return "ab" + strconv.FormatInt(fid, 10)
}

func parseAddressBookID(id string) (int64, bool) {
	if !strings.HasPrefix(id, "ab") {
		return 0, false
	}
	fid, err := strconv.ParseInt(strings.TrimPrefix(id, "ab"), 10, 64)
	return fid, err == nil
}

func formatCollectionObjID(prefix string, fid, msgID int64) string {
	return prefix + "_" + strconv.FormatInt(fid, 10) + "_" + strconv.FormatInt(msgID, 10)
}

func parseCollectionObjID(prefix, id string) (int64, int64, bool) {
	if !strings.HasPrefix(id, prefix+"_") {
		return 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(id, prefix+"_"), "_")
	if len(parts) != 2 {
		return 0, 0, false
	}
	fid, err1 := strconv.ParseInt(parts[0], 10, 64)
	mid, err2 := strconv.ParseInt(parts[1], 10, 64)
	return fid, mid, err1 == nil && err2 == nil
}

func buildAllAddressBooks(st *objectstore.Store, c caller, reqAcct string) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	prefs := loadWebmailSubMap(st, "jmapAddressBookPrefs")
	var out []map[string]any
	for i := range paths {
		p := paths[i]
		if !isContactFolder(st, p.ID) {
			continue
		}
		rights := folderRightsForCaller(st, c, reqAcct, p.ID)
		if rights&mapi.FrightsReadAny == 0 {
			continue
		}
		abID := AddressBookID(p.ID)
		pref := prefs[abID]
		isDefault := p.ID == int64(mapi.PrivateFIDContacts)
		out = append(out, map[string]any{
			"id":           abID,
			"name":         p.Name,
			"description":  nullOrStr(asString(pref["description"])),
			"sortOrder":    asInt(pref["sortOrder"], 10),
			"isDefault":    isDefault,
			"isSubscribed": p.Subscribed,
			"shareWith":    buildShareWith(st, accountOwnerEmail(c, reqAcct), p.ID, "AddressBook", isDefault),
			"myRights": map[string]bool{
				"mayRead":   rights&mapi.FrightsReadAny != 0,
				"mayWrite":  rights&(mapi.FrightsCreate|mapi.FrightsEditAny|mapi.FrightsEditOwned) != 0,
				"mayDelete": !isDefault && rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
				"mayAdmin":  rights&mapi.FrightsOwner != 0,
			},
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func nullOrStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func handleAddressBookGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := buildAllAddressBooks(st, ctx.caller, reqAcct)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	list, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "AddressBook/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "AddressBook"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleAddressBookChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "AddressBook")
}

func handleAddressBookSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "AddressBook")
	prefs := loadWebmailSubMap(st, "jmapAddressBookPrefs")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createAddressBooks(ctx, st, args, prefs, created, notCreated)
	updateAddressBooks(ctx, st, reqAcct, args, prefs, updated, notUpdated)
	destroyed := destroyAddressBooks(ctx, st, reqAcct, args, notDestroyed)
	if len(created) > 0 || len(updated) > 0 {
		saveWebmailSubMap(st, "jmapAddressBookPrefs", prefs)
	}
	return "AddressBook/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "AddressBook"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createAddressBooks(ctx *methodCtx, st *objectstore.Store, args map[string]any, prefs map[string]map[string]any, created map[string]any, notCreated map[string]SetError) {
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
		if err := st.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: mapi.ContainerClassContact}}); err != nil {
			notCreated[cid] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		abID := AddressBookID(fid)
		prefs[abID] = map[string]any{
			"description": asString(obj["description"]),
			"sortOrder":   asInt(obj["sortOrder"], 10),
		}
		ctx.created[cid] = abID
		recordChange(st, "AddressBook", abID, "create")
		created[cid] = map[string]any{"id": abID, "isDefault": false}
	}
}

func updateAddressBooks(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, _ := args["update"].(map[string]any)
	for abID, rawPatch := range reqs {
		updateOneAddressBook(ctx, st, reqAcct, abID, rawPatch, prefs, updated, notUpdated)
	}
}

func updateOneAddressBook(ctx *methodCtx, st *objectstore.Store, reqAcct, abID string, rawPatch any, prefs map[string]map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	fid, ok := parseAddressBookID(abID)
	if !ok || !isContactFolder(st, fid) {
		notUpdated[abID] = SetError{Type: "notFound"}
		return
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditAny|mapi.FrightsOwner) {
		notUpdated[abID] = SetError{Type: "forbidden"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[abID] = SetError{Type: "invalidArguments"}
		return
	}
	if serr := applyABFolderUpdates(st, fid, patch); serr != nil {
		notUpdated[abID] = *serr
		return
	}
	if rawShare, hasShare := patch["shareWith"]; hasShare {
		if serr := applyShareWithPatch(ctx, st, reqAcct, "AddressBook", abID, folderNameOr(st, fid, abID), fid, fid == int64(mapi.PrivateFIDContacts), rawShare); serr != nil {
			notUpdated[abID] = *serr
			return
		}
	}
	applySimpleCollectionPref(prefs, abID, patch)
	recordChange(st, "AddressBook", abID, "update")
	updated[abID] = nil
}

func applyABFolderUpdates(st *objectstore.Store, fid int64, patch map[string]any) *SetError {
	if name := strings.TrimSpace(asString(patch["name"])); name != "" && fid != int64(mapi.PrivateFIDContacts) {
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

func destroyAddressBooks(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		fid, ok := parseAddressBookID(ids[i])
		if !ok || fid == int64(mapi.PrivateFIDContacts) || !isContactFolder(st, fid) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteAny|mapi.FrightsOwner) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		notifyShareesOnDestroy(ctx, st, reqAcct, "AddressBook", ids[i], folderNameOr(st, fid, ids[i]), fid, false)
		if err := st.DeleteFolder(fid); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "AddressBook", ids[i], "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func loadVisibleContacts(st *objectstore.Store, c caller, reqAcct string) ([]map[string]any, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for i := range paths {
		fid := paths[i].ID
		if !isContactFolder(st, fid) || !requireFolderRight(st, c, reqAcct, fid, mapi.FrightsReadAny) {
			continue
		}
		objs, oerr := st.ListFolderObjects(fid)
		if oerr != nil {
			return nil, oerr
		}
		for j := range objs {
			card, _, cerr := vcardToJSContact(st, fid, objs[j].ID)
			if cerr == nil {
				out = append(out, card)
			}
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

func handleContactCardGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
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
		all, err = loadVisibleContacts(st, ctx.caller, reqAcct)
		if err != nil {
			return "", nil, &SetError{Type: "serverFail"}
		}
	} else {
		all, notFound = collectContactsByID(ctx, st, reqAcct, reqIDs)
	}
	props := stringSlice(args["properties"])
	list := projectMapList(all, props)
	return "ContactCard/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "ContactCard"),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func collectContactsByID(ctx *methodCtx, st *objectstore.Store, reqAcct string, reqIDs []string) ([]map[string]any, []string) {
	var out []map[string]any
	var nf []string
	for i := range reqIDs {
		fid, msgID, ok := parseCollectionObjID("cc", reqIDs[i])
		if !ok || !isContactFolder(st, fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsReadAny) {
			nf = append(nf, reqIDs[i])
			continue
		}
		card, _, err := vcardToJSContact(st, fid, msgID)
		if err != nil {
			nf = append(nf, reqIDs[i])
			continue
		}
		out = append(out, card)
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func handleContactCardChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "ContactCard")
}

func queryContactIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) ([]string, error) {
	all, err := loadVisibleContacts(st, ctx.caller, reqAcct)
	if err != nil {
		return nil, err
	}
	flt, _ := args["filter"].(map[string]any)
	var matched []map[string]any
	for i := range all {
		if evalMapFilter(all[i], flt, matchContactLeaf) {
			matched = append(matched, all[i])
		}
	}
	sortContactCards(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = asString(matched[i]["id"])
	}
	return ids, nil
}

func matchContactLeaf(card, flt map[string]any) bool {
	if !matchContactExact(card, flt) || !matchContactPoints(card, flt) {
		return false
	}
	if txt := asString(flt["text"]); txt != "" {
		return matchContactText(card, txt)
	}
	return true
}

func matchContactExact(card, flt map[string]any) bool {
	if ab := asString(flt["inAddressBook"]); ab != "" {
		if abMap, ok := card["addressBookIds"].(map[string]bool); !ok || !abMap[ab] {
			return false
		}
	}
	if uid := asString(flt["uid"]); uid != "" && asString(card["uid"]) != uid {
		return false
	}
	if kind := asString(flt["kind"]); kind != "" && asString(card["kind"]) != kind {
		return false
	}
	return true
}

func matchContactPoints(card, flt map[string]any) bool {
	if name := asString(flt["name"]); name != "" && !strings.Contains(strings.ToLower(contactFullName(card)), strings.ToLower(name)) {
		return false
	}
	if em := asString(flt["email"]); em != "" && !nestedMapContains(card["emails"], "address", em) {
		return false
	}
	if ph := asString(flt["phone"]); ph != "" && !nestedMapContains(card["phones"], "number", ph) {
		return false
	}
	if org := asString(flt["organization"]); org != "" && !nestedMapContains(card["organizations"], "name", org) {
		return false
	}
	return true
}

func contactFullName(card map[string]any) string {
	if m, ok := card["name"].(map[string]any); ok {
		return asString(m["full"])
	}
	return ""
}

func matchContactText(card map[string]any, txt string) bool {
	low := strings.ToLower(txt)
	return strings.Contains(strings.ToLower(contactFullName(card)), low) ||
		strings.Contains(strings.ToLower(asString(card["uid"])), low) ||
		nestedMapContains(card["emails"], "address", txt) ||
		nestedMapContains(card["phones"], "number", txt) ||
		nestedMapContains(card["organizations"], "name", txt) ||
		nestedMapContains(card["notes"], "note", txt)
}

func nestedMapContains(raw any, field, needle string) bool {
	m, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	low := strings.ToLower(needle)
	for _, entryRaw := range m {
		if entry, ok2 := entryRaw.(map[string]any); ok2 {
			if strings.Contains(strings.ToLower(asString(entry[field])), low) {
				return true
			}
		}
	}
	return false
}

func sortContactCards(list []map[string]any, rawSort any) {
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
			d := compareContactProp(list[i], list[j], asString(cmp["property"]))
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

func compareContactProp(a, b map[string]any, prop string) int {
	switch prop {
	case "name":
		return strings.Compare(strings.ToLower(contactFullName(a)), strings.ToLower(contactFullName(b)))
	case "uid":
		return strings.Compare(asString(a["uid"]), asString(b["uid"]))
	default:
		return 0
	}
}

func handleContactCardQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryContactIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	qState := stateToken(st, "ContactCard")
	saveQuerySnapshot(st, "ContactCard", args, qState, ids)
	limit := asInt(args["limit"], len(ids))
	return "ContactCard/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleContactCardQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryContactIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "ContactCard", args, ids)
}

func handleContactCardSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "ContactCard")
	created, notCreated := map[string]any{}, map[string]SetError{}
	updated, notUpdated := map[string]any{}, map[string]SetError{}
	notDestroyed := map[string]SetError{}

	createContacts(ctx, st, reqAcct, args, created, notCreated)
	updateContacts(ctx, st, reqAcct, args, updated, notUpdated)
	destroyed := destroyContacts(ctx, st, reqAcct, args, notDestroyed)

	return "ContactCard/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "ContactCard"),
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func targetAddressBookFID(v any) int64 {
	if m, ok := v.(map[string]any); ok {
		for k, rawOn := range m {
			if on, _ := asBool(rawOn); on {
				if fid, ok2 := parseAddressBookID(k); ok2 {
					return fid
				}
			}
		}
	}
	return int64(mapi.PrivateFIDContacts)
}

func createContacts(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs, _ := args["create"].(map[string]any)
	for cid, rawObj := range reqs {
		obj, ok := rawObj.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		fid := targetAddressBookFID(obj["addressBookIds"])
		if !isContactFolder(st, fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsCreate) {
			notCreated[cid] = SetError{Type: "forbidden"}
			continue
		}
		uid := asString(obj["uid"])
		if uid == "" {
			uid = newBlobID()
		}
		msgID, err := replaceContactProps(st, fid, 0, jscontactToVCard(obj, uid))
		if err != nil {
			notCreated[cid] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		id := formatCollectionObjID("cc", fid, msgID)
		ctx.created[cid] = id
		recordChange(st, "ContactCard", id, "create")
		created[cid] = map[string]any{"id": id, "uid": uid}
	}
}

func updateContacts(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, _ := args["update"].(map[string]any)
	for id, rawPatch := range reqs {
		fid, msgID, ok := parseCollectionObjID("cc", id)
		if !ok || !isContactFolder(st, fid) {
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
		cur, curUID, err := vcardToJSContact(st, fid, msgID)
		if err != nil {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		applyJSONPatchMap(cur, patch)
		if _, err := replaceContactPropsWithActor(st, fid, msgID, jscontactToVCard(cur, curUID), ctx.caller.email); err != nil {
			notUpdated[id] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		recordChange(st, "ContactCard", id, "update")
		updated[id] = nil
	}
}

func destroyContacts(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	var destroyed []string
	for i := range ids {
		fid, msgID, ok := parseCollectionObjID("cc", ids[i])
		if !ok || !isContactFolder(st, fid) {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		if err := st.SoftDeleteObject(msgID); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "ContactCard", ids[i], "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func handleContactCardCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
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

	oldState := stateToken(dstSt, "ContactCard")
	created, notCreated := map[string]any{}, map[string]SetError{}
	reqs, _ := args["create"].(map[string]any)
	for cid, rawObj := range reqs {
		copyOneContactCard(ctx, srcSt, dstSt, cid, rawObj, created, notCreated)
	}
	return "ContactCard/copy", map[string]any{
		"fromAccountId": resolvedAccountID(ctx.caller, fromAcct),
		"accountId":     resolvedAccountID(ctx.caller, toAcct),
		"oldState":      oldState,
		"newState":      stateToken(dstSt, "ContactCard"),
		"created":       created,
		"notCreated":    notCreated,
	}, nil
}

func copyOneContactCard(ctx *methodCtx, srcSt, dstSt *objectstore.Store, cid string, rawObj any, created map[string]any, notCreated map[string]SetError) {
	obj, ok := rawObj.(map[string]any)
	if !ok {
		notCreated[cid] = SetError{Type: "invalidArguments"}
		return
	}
	fid, msgID, valid := parseCollectionObjID("cc", asString(obj["id"]))
	if !valid || !isContactFolder(srcSt, fid) {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	card, uid, err := vcardToJSContact(srcSt, fid, msgID)
	if err != nil {
		notCreated[cid] = SetError{Type: "notFound"}
		return
	}
	dstFID := targetAddressBookFID(obj["addressBookIds"])
	newMsgID, cerr := replaceContactProps(dstSt, dstFID, 0, jscontactToVCard(card, uid))
	if cerr != nil {
		notCreated[cid] = SetError{Type: "serverFail"}
		return
	}
	newID := formatCollectionObjID("cc", dstFID, newMsgID)
	ctx.created[cid] = newID
	recordChange(dstSt, "ContactCard", newID, "create")
	created[cid] = map[string]any{"id": newID, "uid": uid}
}

func loadWebmailSubMap(st *objectstore.Store, section string) map[string]map[string]any {
	raw, err := st.GetWebmailSettings()
	if err != nil || raw == "" {
		return map[string]map[string]any{}
	}
	var root map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		return map[string]map[string]any{}
	}
	if sub := root[section]; sub != nil {
		return sub
	}
	return map[string]map[string]any{}
}

func saveWebmailSubMap(st *objectstore.Store, section string, val map[string]map[string]any) {
	raw, err := st.GetWebmailSettings()
	root := map[string]any{}
	if err == nil && raw != "" {
		if jerr := json.Unmarshal([]byte(raw), &root); jerr != nil {
			root = map[string]any{}
		}
	}
	root[section] = val
	if enc, err := json.Marshal(root); err == nil {
		if serr := st.SetWebmailSettings(string(enc)); serr != nil {
			return
		}
	}
}

func applySimpleCollectionPref(prefs map[string]map[string]any, id string, patch map[string]any) {
	cur := prefs[id]
	if cur == nil {
		cur = map[string]any{}
	}
	for _, key := range []string{"description", "color", "timeZone"} {
		if v, ok := patch[key]; ok {
			cur[key] = v
		}
	}
	for _, key := range []string{"sortOrder"} {
		if v, ok := patch[key]; ok {
			cur[key] = v
		}
	}
	for _, key := range []string{"isVisible"} {
		if v, ok := patch[key]; ok {
			cur[key] = v
		}
	}
	prefs[id] = cur
}

func filterMapRecords(all []map[string]any, reqIDs []string) ([]map[string]any, []string) {
	if len(reqIDs) == 0 {
		return all, nil
	}
	byID := make(map[string]map[string]any, len(all))
	for i := range all {
		byID[asString(all[i]["id"])] = all[i]
	}
	var out []map[string]any
	var nf []string
	for i := range reqIDs {
		if rec, ok := byID[reqIDs[i]]; ok {
			out = append(out, rec)
			continue
		}
		nf = append(nf, reqIDs[i])
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nf
}

func projectMapList(all []map[string]any, props []string) []map[string]any {
	if len(props) == 0 {
		return all
	}
	out := make([]map[string]any, 0, len(all))
	for i := range all {
		proj := map[string]any{"id": all[i]["id"]}
		for _, p := range props {
			if val, ok := all[i][p]; ok {
				proj[p] = val
			}
		}
		out = append(out, proj)
	}
	return out
}

func evalMapFilter(item, flt map[string]any, leaf func(map[string]any, map[string]any) bool) bool {
	if len(flt) == 0 {
		return true
	}
	if op := strings.ToUpper(asString(flt["operator"])); op != "" {
		arr, _ := flt["conditions"].([]any)
		switch op {
		case "AND":
			return slices.IndexFunc(arr, func(c any) bool {
				m, ok := c.(map[string]any)
				return ok && !evalMapFilter(item, m, leaf)
			}) < 0
		case "OR":
			return slices.IndexFunc(arr, func(c any) bool {
				m, ok := c.(map[string]any)
				return ok && evalMapFilter(item, m, leaf)
			}) >= 0
		case "NOT":
			return slices.IndexFunc(arr, func(c any) bool {
				m, ok := c.(map[string]any)
				return ok && evalMapFilter(item, m, leaf)
			}) < 0
		}
	}
	return leaf(item, flt)
}

func applyJSONPatchMap(target, patch map[string]any) {
	for k, v := range patch {
		if !strings.Contains(k, "/") {
			if v == nil {
				delete(target, k)
			} else {
				target[k] = v
			}
			continue
		}
		top, sub, _ := strings.Cut(k, "/")
		child, ok := target[top].(map[string]any)
		if !ok {
			child = map[string]any{}
			target[top] = child
		}
		if v == nil {
			delete(child, sub)
		} else {
			child[sub] = v
		}
	}
}
