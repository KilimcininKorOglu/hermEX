package jmap

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type jmapMailbox struct {
	ID            string                     `json:"id"`
	Name          string                     `json:"name"`
	ParentID      *string                    `json:"parentId"`
	Role          *string                    `json:"role"`
	SortOrder     int                        `json:"sortOrder"`
	TotalEmails   int                        `json:"totalEmails"`
	UnreadEmails  int                        `json:"unreadEmails"`
	TotalThreads  int                        `json:"totalThreads"`
	UnreadThreads int                        `json:"unreadThreads"`
	MyRights      map[string]bool            `json:"myRights"`
	IsSubscribed  bool                       `json:"isSubscribed"`
	ShareWith     map[string]map[string]bool `json:"shareWith"`
}

func parseMailboxID(id string) (int64, bool) {
	if !strings.HasPrefix(id, "mb") {
		return 0, false
	}
	fid, err := strconv.ParseInt(strings.TrimPrefix(id, "mb"), 10, 64)
	return fid, err == nil
}

func mailboxRole(fid int64) (*string, int) {
	roleName := ""
	order := 100
	switch fid {
	case int64(mapi.PrivateFIDInbox):
		roleName, order = "inbox", 1
	case int64(mapi.PrivateFIDDraft):
		roleName, order = "drafts", 2
	case int64(mapi.PrivateFIDSentItems):
		roleName, order = "sent", 3
	case int64(mapi.PrivateFIDJunk):
		roleName, order = "junk", 4
	case int64(mapi.PrivateFIDDeletedItems):
		roleName, order = "trash", 5
	case int64(mapi.PrivateFIDSnoozed):
		roleName, order = "snoozed", 6
	case int64(mapi.PrivateFIDArchive):
		roleName, order = "archive", 7
	}
	if roleName == "" {
		return nil, order
	}
	return &roleName, order
}

func fullMailboxRights() map[string]bool {
	return map[string]bool{
		"mayReadItems":   true,
		"mayAddItems":    true,
		"mayRemoveItems": true,
		"maySetSeen":     true,
		"maySetKeywords": true,
		"mayCreateChild": true,
		"mayRename":      true,
		"mayDelete":      true,
		"maySubmit":      true,
	}
}

func rightsFromMAPI(rights uint32) map[string]bool {
	read := rights&mapi.FrightsReadAny != 0
	return map[string]bool{
		"mayReadItems":   read,
		"mayAddItems":    rights&mapi.FrightsCreate != 0,
		"mayRemoveItems": rights&(mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) != 0,
		"maySetSeen":     rights&(mapi.FrightsEditOwned|mapi.FrightsEditAny) != 0,
		"maySetKeywords": rights&(mapi.FrightsEditOwned|mapi.FrightsEditAny) != 0,
		"mayCreateChild": rights&mapi.FrightsCreateSubfolder != 0,
		"mayRename":      rights&(mapi.FrightsEditAny|mapi.FrightsOwner) != 0,
		"mayDelete":      rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
		"maySubmit":      rights&mapi.FrightsCreate != 0,
	}
}

func buildAllMailboxes(st *objectstore.Store, c caller, reqAcct string) ([]jmapMailbox, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	out := make([]jmapMailbox, 0, len(paths))
	for i := range paths {
		p := paths[i]
		isMail, merr := st.IsMailFolder(p.ID)
		if merr == nil && !isMail {
			continue
		}
		rights := folderRightsForCaller(st, c, reqAcct, p.ID)
		if rights&mapi.FrightsReadAny == 0 {
			continue
		}
		mb, berr := buildOneJMAPMailbox(st, p, rights, accountOwnerEmail(c, reqAcct))
		if berr != nil {
			return nil, berr
		}
		out = append(out, mb)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SortOrder != out[j].SortOrder {
			return out[i].SortOrder < out[j].SortOrder
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func buildOneJMAPMailbox(st *objectstore.Store, p objectstore.FolderPathInfo, rights uint32, ownerEmail string) (jmapMailbox, error) {
	msgs, merr := st.ListMessages(p.ID)
	if merr != nil {
		return jmapMailbox{}, merr
	}
	unread := 0
	for j := range msgs {
		if msgs[j].Flags&objectstore.FlagSeen == 0 {
			unread++
		}
	}
	var parentPtr *string
	if p.ParentID != nil {
		pid := MailboxID(*p.ParentID)
		parentPtr = &pid
	}
	role, order := mailboxRole(p.ID)
	return jmapMailbox{
		ID:            MailboxID(p.ID),
		Name:          p.Name,
		ParentID:      parentPtr,
		Role:          role,
		SortOrder:     order,
		TotalEmails:   len(msgs),
		UnreadEmails:  unread,
		TotalThreads:  len(msgs),
		UnreadThreads: unread,
		MyRights:      rightsFromMAPI(rights),
		IsSubscribed:  p.Subscribed,
		ShareWith:     buildShareWith(st, ownerEmail, p.ID, "Mailbox", isBuiltinMailbox(p.ID)),
	}, nil
}

func handleMailboxGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := buildAllMailboxes(st, ctx.caller, reqAcct)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	list, notFound := filterMailboxes(all, reqIDs)
	return "Mailbox/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Mailbox"),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func filterMailboxes(all []jmapMailbox, reqIDs []string) ([]jmapMailbox, []string) {
	if len(reqIDs) == 0 {
		return all, nil
	}
	byID := make(map[string]jmapMailbox, len(all))
	for i := range all {
		byID[all[i].ID] = all[i]
	}
	var list []jmapMailbox
	var notFound []string
	for i := range reqIDs {
		if mb, ok := byID[reqIDs[i]]; ok {
			list = append(list, mb)
			continue
		}
		notFound = append(notFound, reqIDs[i])
	}
	if list == nil {
		list = []jmapMailbox{}
	}
	return list, notFound
}

func handleMailboxChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Mailbox")
}

func queryMailboxIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) ([]string, error) {
	all, err := buildAllMailboxes(st, ctx.caller, reqAcct)
	if err != nil {
		return nil, err
	}
	flt, _ := args["filter"].(map[string]any)
	var matched []jmapMailbox
	for i := range all {
		if matchMailboxFilter(all[i], flt) {
			matched = append(matched, all[i])
		}
	}
	sortJMAPMailboxes(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = matched[i].ID
	}
	return ids, nil
}

func sortJMAPMailboxes(list []jmapMailbox, rawSort any) {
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
			d := compareMailboxProp(list[i], list[j], asString(cmp["property"]))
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

func compareMailboxProp(a, b jmapMailbox, prop string) int {
	switch prop {
	case "name":
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	case "sortOrder":
		return cmpInt(a.SortOrder, b.SortOrder)
	case "totalEmails":
		return cmpInt(a.TotalEmails, b.TotalEmails)
	case "unreadEmails":
		return cmpInt(a.UnreadEmails, b.UnreadEmails)
	default:
		return 0
	}
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func handleMailboxQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryMailboxIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	qState := stateToken(st, "Mailbox")
	saveQuerySnapshot(st, "Mailbox", args, qState, ids)
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	paged := slicePage(ids, pos, limit)
	return "Mailbox/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 paged,
		"total":               len(ids),
	}, nil
}

func matchMailboxFilter(mb jmapMailbox, flt map[string]any) bool {
	if len(flt) == 0 {
		return true
	}
	if !matchMailboxFlags(mb, flt) {
		return false
	}
	if name, ok := flt["name"].(string); ok && !strings.Contains(strings.ToLower(mb.Name), strings.ToLower(name)) {
		return false
	}
	return matchParentFilter(mb.ParentID, flt)
}

func matchMailboxFlags(mb jmapMailbox, flt map[string]any) bool {
	if role, ok := flt["role"].(string); ok && (mb.Role == nil || *mb.Role != role) {
		return false
	}
	if hasAnyRole, ok := flt["hasAnyRole"].(bool); ok && hasAnyRole != (mb.Role != nil) {
		return false
	}
	if sub, ok := flt["isSubscribed"].(bool); ok && mb.IsSubscribed != sub {
		return false
	}
	return true
}

func matchParentFilter(mbParent *string, flt map[string]any) bool {
	pid, has := flt["parentId"]
	if !has {
		return true
	}
	if pid == nil {
		return mbParent == nil
	}
	ps, isStr := pid.(string)
	return !isStr || (mbParent != nil && *mbParent == ps)
}

func handleMailboxQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryMailboxIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "Mailbox", args, ids)
}

func handleMailboxSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "Mailbox")
	createdMap := map[string]any{}
	notCreated := map[string]SetError{}
	updatedMap := map[string]any{}
	notUpdated := map[string]SetError{}
	var destroyed []string
	notDestroyed := map[string]SetError{}

	createMailboxes(ctx, st, reqAcct, args, createdMap, notCreated)
	updateMailboxes(ctx, st, reqAcct, args, updatedMap, notUpdated)
	destroyed = destroyMailboxes(ctx, st, reqAcct, args, notDestroyed)

	return "Mailbox/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "Mailbox"),
		"created":      createdMap,
		"notCreated":   notCreated,
		"updated":      updatedMap,
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func createMailboxes(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, created map[string]any, notCreated map[string]SetError) {
	reqs, ok := args["create"].(map[string]any)
	if !ok {
		return
	}
	for clientID, rawObj := range reqs {
		createOneMailbox(ctx, st, reqAcct, clientID, rawObj, created, notCreated)
	}
}

func createOneMailbox(ctx *methodCtx, st *objectstore.Store, reqAcct, clientID string, rawObj any, created map[string]any, notCreated map[string]SetError) {
	obj, ok := rawObj.(map[string]any)
	if !ok {
		notCreated[clientID] = SetError{Type: "invalidArguments"}
		return
	}
	name := strings.TrimSpace(asString(obj["name"]))
	if name == "" {
		notCreated[clientID] = SetError{Type: "invalidProperties", Description: "mailbox name required"}
		return
	}
	parentFID, perr := resolveParentPtr(obj["parentId"])
	if perr != nil {
		notCreated[clientID] = *perr
		return
	}
	if parentFID != nil && !requireFolderRight(st, ctx.caller, reqAcct, *parentFID, mapi.FrightsCreateSubfolder) {
		notCreated[clientID] = SetError{Type: "forbidden"}
		return
	}
	fid, err := st.CreateFolder(parentFID, name)
	if err != nil {
		notCreated[clientID] = SetError{Type: "alreadyExists", Description: err.Error()}
		return
	}
	if sub, hasSub := obj["isSubscribed"].(bool); hasSub {
		if serr := st.SetSubscribed(fid, sub); serr != nil {
			ctx.srv.logErr("mailbox.set_subscribed", serr)
		}
	}
	id := MailboxID(fid)
	ctx.created[clientID] = id
	recordChange(st, "Mailbox", id, "create")
	created[clientID] = map[string]any{"id": id, "myRights": fullMailboxRights()}
}

func resolveParentPtr(v any) (*int64, *SetError) {
	if v == nil {
		return nil, nil
	}
	ps, ok := v.(string)
	if !ok || ps == "" {
		return nil, nil
	}
	fid, valid := parseMailboxID(ps)
	if !valid {
		return nil, &SetError{Type: "invalidProperties", Description: "invalid parentId"}
	}
	return &fid, nil
}

func updateMailboxes(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, updated map[string]any, notUpdated map[string]SetError) {
	reqs, ok := args["update"].(map[string]any)
	if !ok {
		return
	}
	for mbID, rawPatch := range reqs {
		updateOneMailbox(ctx, st, reqAcct, mbID, rawPatch, updated, notUpdated)
	}
}

func updateOneMailbox(ctx *methodCtx, st *objectstore.Store, reqAcct, mbID string, rawPatch any, updated map[string]any, notUpdated map[string]SetError) {
	fid, ok := parseMailboxID(mbID)
	if !ok {
		notUpdated[mbID] = SetError{Type: "notFound"}
		return
	}
	patch, ok := rawPatch.(map[string]any)
	if !ok {
		notUpdated[mbID] = SetError{Type: "invalidArguments"}
		return
	}
	info, found, err := st.FolderInfoByID(fid)
	if err != nil || !found {
		notUpdated[mbID] = SetError{Type: "notFound"}
		return
	}
	if serr := applyMailboxStructuralPatch(ctx, st, reqAcct, fid, info, patch); serr != nil {
		notUpdated[mbID] = *serr
		return
	}
	if serr := applyMailboxSubscribed(ctx, st, reqAcct, fid, patch); serr != nil {
		notUpdated[mbID] = *serr
		return
	}
	if rawShare, hasShare := patch["shareWith"]; hasShare {
		if serr := applyShareWithPatch(ctx, st, reqAcct, "Mailbox", mbID, info.DisplayName, fid, isBuiltinMailbox(fid), rawShare); serr != nil {
			notUpdated[mbID] = *serr
			return
		}
	}
	recordChange(st, "Mailbox", mbID, "update")
	updated[mbID] = nil
}

func applyMailboxSubscribed(ctx *methodCtx, st *objectstore.Store, reqAcct string, fid int64, patch map[string]any) *SetError {
	sub, hasSub := patch["isSubscribed"].(bool)
	if !hasSub {
		return nil
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsReadAny) {
		return &SetError{Type: "forbidden"}
	}
	if err := st.SetSubscribed(fid, sub); err != nil {
		return &SetError{Type: "serverFail", Description: err.Error()}
	}
	return nil
}

func applyMailboxStructuralPatch(ctx *methodCtx, st *objectstore.Store, reqAcct string, fid int64, info objectstore.FolderInfo, patch map[string]any) *SetError {
	n := strings.TrimSpace(asString(patch["name"]))
	_, hasParent := patch["parentId"]
	if n == "" && !hasParent {
		return nil
	}
	if isBuiltinMailbox(fid) {
		return &SetError{Type: "forbidden"}
	}
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsEditAny|mapi.FrightsOwner) {
		return &SetError{Type: "forbidden"}
	}
	newName := info.DisplayName
	if n != "" {
		newName = n
	}
	parentFID, serr := nextParentFID(info.ParentID, patch)
	if serr != nil {
		return serr
	}
	if err := st.RenameFolder(fid, parentFID, newName); err != nil {
		return &SetError{Type: "invalidProperties", Description: err.Error()}
	}
	return nil
}

func nextParentFID(cur *int64, patch map[string]any) (*int64, *SetError) {
	rawParent, hasParent := patch["parentId"]
	if !hasParent {
		return cur, nil
	}
	return resolveParentPtr(rawParent)
}

func destroyMailboxes(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any, notDestroyed map[string]SetError) []string {
	ids := stringSlice(args["destroy"])
	removeEmails, _ := asBool(args["onDestroyRemoveEmails"])
	var destroyed []string
	for i := range ids {
		fid, ok := parseMailboxID(ids[i])
		if !ok || isBuiltinMailbox(fid) || !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsDeleteAny|mapi.FrightsOwner) {
			notDestroyed[ids[i]] = SetError{Type: "forbidden"}
			continue
		}
		if !removeEmails {
			msgs, err := st.ListMessages(fid)
			if err == nil && len(msgs) > 0 {
				notDestroyed[ids[i]] = SetError{Type: "mailboxHasEmail"}
				continue
			}
		}
		notifyShareesOnDestroy(ctx, st, reqAcct, "Mailbox", ids[i], folderNameOr(st, fid, ids[i]), fid, false)
		if err := st.DeleteFolder(fid); err != nil {
			notDestroyed[ids[i]] = SetError{Type: "notFound"}
			continue
		}
		recordChange(st, "Mailbox", ids[i], "destroy")
		destroyed = append(destroyed, ids[i])
	}
	return destroyed
}

func isBuiltinMailbox(fid int64) bool {
	return slices.Contains([]int64{
		int64(mapi.PrivateFIDInbox),
		int64(mapi.PrivateFIDDraft),
		int64(mapi.PrivateFIDSentItems),
		int64(mapi.PrivateFIDDeletedItems),
		int64(mapi.PrivateFIDJunk),
		int64(mapi.PrivateFIDSnoozed),
		int64(mapi.PrivateFIDArchive),
	}, fid)
}

func slicePage(ids []string, pos, limit int) []string {
	if pos >= len(ids) {
		return []string{}
	}
	if limit <= 0 || pos+limit > len(ids) {
		return ids[pos:]
	}
	return ids[pos : pos+limit]
}
