package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// PrincipalIDFor returns the opaque, deterministic RFC 9670 Principal id for an email.
func PrincipalIDFor(email string) string {
	sum := sha256.Sum256([]byte("hermex-jmap-principal:" + strings.ToLower(strings.TrimSpace(email))))
	return "p" + hex.EncodeToString(sum[:8])
}

type principalRecord struct {
	id       string
	email    string
	name     string
	pType    string
	desc     string
	timeZone string
	caps     map[string]any
	accounts map[string]Account
}

func (p principalRecord) toMap() map[string]any {
	var desc any
	if p.desc != "" {
		desc = p.desc
	}
	var email any
	if p.email != "" {
		email = p.email
	}
	var tz any
	if p.timeZone != "" {
		tz = p.timeZone
	}
	var accts any
	if len(p.accounts) > 0 {
		accts = p.accounts
	}
	return map[string]any{
		"id":           p.id,
		"type":         p.pType,
		"name":         p.name,
		"description":  desc,
		"email":        email,
		"timeZone":     tz,
		"capabilities": p.caps,
		"accounts":     accts,
	}
}

func principalTypeForDisplay(dt int) string {
	switch dt {
	case 1:
		return "group"
	case directory.DisplayTypeRoom:
		return "location"
	case 8:
		return "resource"
	case 6:
		return "other"
	default:
		return "individual"
	}
}

func buildVisiblePrincipals(ctx *methodCtx) []principalRecord {
	c := ctx.caller
	baseCaps := buildPrimaryAccountCaps(c, ctx.srv.liveJMAPSettings(), ctx.srv.liveSieveSettings())
	sharedByEmail := indexSharedByEmail(c.shared)
	seen := map[string]bool{}
	var out []principalRecord

	add := func(rec principalRecord) {
		key := strings.ToLower(strings.TrimSpace(rec.email))
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, rec)
	}

	add(buildSelfPrincipal(c, baseCaps))
	addGALPrincipals(ctx, c, baseCaps, sharedByEmail, add)
	addRoomPrincipals(ctx, c, baseCaps, sharedByEmail, add)
	sort.Slice(out, func(i, j int) bool { return out[i].email < out[j].email })
	return out
}

func indexSharedByEmail(shared map[string]sharedAccount) map[string]sharedAccount {
	out := make(map[string]sharedAccount, len(shared))
	for _, sh := range shared {
		out[strings.ToLower(strings.TrimSpace(sh.email))] = sh
	}
	return out
}

func buildSelfPrincipal(c caller, baseCaps map[string]any) principalRecord {
	id := PrincipalIDFor(c.email)
	acctCaps := map[string]any{}
	for k, v := range baseCaps {
		acctCaps[k] = v
	}
	return principalRecord{
		id:    id,
		email: c.email,
		name:  c.email,
		pType: "individual",
		caps:  principalCapsForSelf(c.accountID),
		accounts: map[string]Account{
			c.accountID: {
				Name:                c.email,
				IsPersonal:          true,
				IsReadOnly:          false,
				AccountCapabilities: acctCaps,
			},
		},
	}
}

func principalCapsForSelf(acctID string) map[string]any {
	return map[string]any{
		CapMail:      map[string]any{"accountId": acctID, "mayShareWith": false},
		CapContacts:  map[string]any{"accountId": acctID, "mayShareWith": false},
		CapCalendars: map[string]any{"accountId": acctID, "mayShareWith": false},
		CapTasks:     map[string]any{"accountId": acctID, "mayShareWith": false},
	}
}

func buildOtherPrincipal(c caller, entry directory.GALEntry, baseCaps map[string]any, sharedByEmail map[string]sharedAccount) principalRecord {
	addr := strings.ToLower(strings.TrimSpace(entry.Address))
	name := strings.TrimSpace(entry.DisplayName)
	if name == "" {
		name = addr
	}
	pType := principalTypeForDisplay(entry.DisplayType)
	mayShare := pType == "individual"
	rec := principalRecord{
		id:    PrincipalIDFor(addr),
		email: addr,
		name:  name,
		pType: pType,
		desc:  strings.TrimSpace(entry.OfficeLocation),
		caps:  principalCapsForOther(nil, mayShare),
	}
	if sh, ok := sharedByEmail[addr]; ok {
		shCaps := sharedAccountCapabilities(sh, baseCaps)
		shCaps[CapPrincipalsOwner] = map[string]any{
			"accountIdForPrincipal": c.accountID,
			"principalId":           rec.id,
		}
		rec.accounts = map[string]Account{
			sh.accountID: {
				Name:                sh.name,
				IsPersonal:          sh.isPersonal,
				IsReadOnly:          sh.isReadOnly,
				AccountCapabilities: shCaps,
			},
		}
		rec.caps = principalCapsForOther(&sh, mayShare)
	}
	return rec
}

func principalCapsForOther(sh *sharedAccount, mayShare bool) map[string]any {
	var mailID, contactID, calID, taskID any
	if sh != nil {
		if sh.hasMail {
			mailID = sh.accountID
		}
		if sh.hasContacts {
			contactID = sh.accountID
		}
		if sh.hasCalendars {
			calID = sh.accountID
		}
		if sh.hasTasks {
			taskID = sh.accountID
		}
	}
	return map[string]any{
		CapMail:      map[string]any{"accountId": mailID, "mayShareWith": mayShare},
		CapContacts:  map[string]any{"accountId": contactID, "mayShareWith": mayShare},
		CapCalendars: map[string]any{"accountId": calID, "mayShareWith": mayShare},
		CapTasks:     map[string]any{"accountId": taskID, "mayShareWith": mayShare},
	}
}

func addGALPrincipals(ctx *methodCtx, c caller, baseCaps map[string]any, sharedByEmail map[string]sharedAccount, add func(principalRecord)) {
	gal, ok := ctx.srv.accounts.(directory.GAL)
	if !ok {
		return
	}
	entries, err := gal.SearchGAL(c.email, "", 5000, directory.HideFromGAL)
	if err != nil {
		return
	}
	for i := range entries {
		add(buildOtherPrincipal(c, entries[i], baseCaps, sharedByEmail))
	}
}

func addRoomPrincipals(ctx *methodCtx, c caller, baseCaps map[string]any, sharedByEmail map[string]sharedAccount, add func(principalRecord)) {
	rl, ok := ctx.srv.accounts.(directory.RoomLister)
	if !ok {
		return
	}
	rooms, err := rl.ListRooms(c.email)
	if err != nil {
		return
	}
	for i := range rooms {
		add(buildOtherPrincipal(c, rooms[i], baseCaps, sharedByEmail))
	}
}

func resolvePrimaryOnlyAccount(c caller, reqAcct string) *SetError {
	if reqAcct != "" && reqAcct != c.accountID {
		if _, ok := storePathForAccount(c, reqAcct); ok {
			return &SetError{Type: "accountNotSupportedByMethod", Description: "principals are served only from the primary account"}
		}
		return &SetError{Type: "accountNotFound", Description: "unknown or unauthorized accountId"}
	}
	return nil
}

func handlePrincipalGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := resolvePrimaryOnlyAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	all := buildVisiblePrincipals(ctx)
	maps := make([]map[string]any, len(all))
	for i := range all {
		maps[i] = all[i].toMap()
	}
	filtered, nf := filterMapRecords(maps, stringSlice(args["ids"]))
	return "Principal/get", map[string]any{
		"accountId": ctx.caller.accountID,
		"state":     principalState(ctx.srv, ctx.caller),
		"list":      projectMapList(filtered, stringSlice(args["properties"])),
		"notFound":  nonNilStrings(nf),
	}, nil
}

func principalState(s *Server, c caller) string {
	st, err := objectstore.OpenExisting(c.mailbox)
	if err != nil {
		return "0:0"
	}
	defer closeStoreLogged(s, st)
	return stateToken(st, "Principal")
}

func handlePrincipalChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	return "", nil, &SetError{Type: "cannotCalculateChanges", Description: "directory-backed principals do not support incremental changes"}
}

func handlePrincipalSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	notCreated := rejectAllPrincipalMap(args["create"], "principals are managed by the directory")
	notUpdated := rejectAllPrincipalMap(args["update"], "principals are managed by the directory")
	notDestroyed := map[string]SetError{}
	for _, id := range stringSlice(args["destroy"]) {
		notDestroyed[id] = SetError{Type: "forbidden", Description: "principals are managed by the directory"}
	}
	st := principalState(ctx.srv, ctx.caller)
	return "Principal/set", map[string]any{
		"accountId":    ctx.caller.accountID,
		"oldState":     st,
		"newState":     st,
		"created":      map[string]any{},
		"notCreated":   notCreated,
		"updated":      map[string]any{},
		"notUpdated":   notUpdated,
		"destroyed":    []string{},
		"notDestroyed": notDestroyed,
	}, nil
}

func rejectAllPrincipalMap(raw any, desc string) map[string]SetError {
	out := map[string]SetError{}
	m, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	for k := range m {
		out[k] = SetError{Type: "forbidden", Description: desc}
	}
	return out
}

func handlePrincipalQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	all := buildVisiblePrincipals(ctx)
	flt := mapVal(args["filter"])
	var matched []map[string]any
	for i := range all {
		m := all[i].toMap()
		if evalMapFilter(m, flt, matchPrincipalLeaf) {
			matched = append(matched, m)
		}
	}
	sortPrincipalMaps(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = asString(matched[i]["id"])
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	limit := asInt(args["limit"], len(ids))
	return "Principal/query", map[string]any{
		"accountId":           ctx.caller.accountID,
		"queryState":          principalState(ctx.srv, ctx.caller),
		"canCalculateChanges": false,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func matchPrincipalLeaf(p, flt map[string]any) bool {
	if !matchPrincipalAccountIDs(p, stringSlice(flt["accountIds"])) {
		return false
	}
	if !matchPrincipalExact(p, flt, "type") || !matchPrincipalExact(p, flt, "timeZone") {
		return false
	}
	if !matchPrincipalSubstr(p, flt, "email") || !matchPrincipalSubstr(p, flt, "name") {
		return false
	}
	if txt := asString(flt["text"]); txt != "" {
		low := strings.ToLower(txt)
		return strings.Contains(strings.ToLower(asString(p["name"])), low) ||
			strings.Contains(strings.ToLower(asString(p["email"])), low) ||
			strings.Contains(strings.ToLower(asString(p["description"])), low)
	}
	return true
}

func matchPrincipalAccountIDs(p map[string]any, want []string) bool {
	if len(want) == 0 {
		return true
	}
	accts, ok := p["accounts"].(map[string]Account)
	if !ok {
		return false
	}
	for _, id := range want {
		if _, found := accts[id]; found {
			return true
		}
	}
	return false
}

func matchPrincipalExact(p, flt map[string]any, field string) bool {
	want := asString(flt[field])
	return want == "" || asString(p[field]) == want
}

func matchPrincipalSubstr(p, flt map[string]any, field string) bool {
	want := asString(flt[field])
	return want == "" || strings.Contains(strings.ToLower(asString(p[field])), strings.ToLower(want))
}

func sortPrincipalMaps(list []map[string]any, rawSort any) {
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
			prop := asString(cmp["property"])
			d := strings.Compare(strings.ToLower(asString(list[i][prop])), strings.ToLower(asString(list[j][prop])))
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

func handlePrincipalQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	return "", nil, &SetError{Type: "cannotCalculateChanges", Description: "directory-backed principals do not support incremental query changes"}
}

func serializeShareNotification(n objectstore.JMAPShareNotification) map[string]any {
	var oldR, newR any
	if n.OldRightsJSON != "" && n.OldRightsJSON != "null" {
		if err := json.Unmarshal([]byte(n.OldRightsJSON), &oldR); err != nil {
			oldR = nil
		}
	}
	if n.NewRightsJSON != "" && n.NewRightsJSON != "null" {
		if err := json.Unmarshal([]byte(n.NewRightsJSON), &newR); err != nil {
			newR = nil
		}
	}
	return map[string]any{
		"id":      n.ID,
		"created": time.Unix(n.CreatedAt, 0).UTC().Format(time.RFC3339),
		"changedBy": map[string]any{
			"name":        n.ChangedByName,
			"email":       nullOrStr(n.ChangedByEmail),
			"principalId": nullOrStr(n.ChangedByPID),
		},
		"objectType":      n.ObjectType,
		"objectAccountId": n.ObjectAccountID,
		"objectId":        n.ObjectID,
		"oldRights":       oldR,
		"newRights":       newR,
		"name":            n.Name,
	}
}

func handleShareNotificationGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := resolvePrimaryOnlyAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, "")
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	rows, err := st.ListJMAPShareNotifications()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	all := make([]map[string]any, len(rows))
	for i := range rows {
		all[i] = serializeShareNotification(rows[i])
	}
	filtered, nf := filterMapRecords(all, stringSlice(args["ids"]))
	return "ShareNotification/get", map[string]any{
		"accountId": ctx.caller.accountID,
		"state":     stateToken(st, "ShareNotification"),
		"list":      projectMapList(filtered, stringSlice(args["properties"])),
		"notFound":  nonNilStrings(nf),
	}, nil
}

func handleShareNotificationChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	return handleChangesBase(ctx, args, "ShareNotification")
}

func handleShareNotificationSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, "")
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "ShareNotification")
	notCreated := rejectAllPrincipalMap(args["create"], "share notifications are server-created")
	notUpdated := rejectAllPrincipalMap(args["update"], "share notifications are immutable")
	notDestroyed := map[string]SetError{}
	var destroyed []string
	for _, id := range stringSlice(args["destroy"]) {
		if err := st.DeleteJMAPShareNotification(id); err != nil {
			notDestroyed[id] = SetError{Type: "notFound"}
			continue
		}
		destroyed = append(destroyed, id)
	}
	return "ShareNotification/set", map[string]any{
		"accountId":    ctx.caller.accountID,
		"oldState":     oldState,
		"newState":     stateToken(st, "ShareNotification"),
		"created":      map[string]any{},
		"notCreated":   notCreated,
		"updated":      map[string]any{},
		"notUpdated":   notUpdated,
		"destroyed":    nonNilStrings(destroyed),
		"notDestroyed": notDestroyed,
	}, nil
}

func queryShareNotificationIDs(st *objectstore.Store, args map[string]any) ([]string, error) {
	rows, err := st.ListJMAPShareNotifications()
	if err != nil {
		return nil, err
	}
	flt := mapVal(args["filter"])
	var matched []objectstore.JMAPShareNotification
	for i := range rows {
		if matchShareNotifFilter(rows[i], flt) {
			matched = append(matched, rows[i])
		}
	}
	sortShareNotifications(matched, args["sort"])
	ids := make([]string, len(matched))
	for i := range matched {
		ids[i] = matched[i].ID
	}
	return ids, nil
}

func matchShareNotifFilter(n objectstore.JMAPShareNotification, flt map[string]any) bool {
	if len(flt) == 0 {
		return true
	}
	if ot := asString(flt["objectType"]); ot != "" && n.ObjectType != ot {
		return false
	}
	if oa := asString(flt["objectAccountId"]); oa != "" && n.ObjectAccountID != oa {
		return false
	}
	ts := time.Unix(n.CreatedAt, 0).UTC()
	return matchTimeBound(ts, flt["after"], true) && matchTimeBound(ts, flt["before"], false)
}

func sortShareNotifications(list []objectstore.JMAPShareNotification, rawSort any) {
	arr, ok := rawSort.([]any)
	if !ok || len(arr) == 0 {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		for k := range arr {
			cmp, ok2 := arr[k].(map[string]any)
			if !ok2 || asString(cmp["property"]) != "created" {
				continue
			}
			d := cmpInt64(list[i].CreatedAt, list[j].CreatedAt)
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

func handleShareNotificationQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, "")
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryShareNotificationIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	qState := stateToken(st, "ShareNotification")
	saveQuerySnapshot(st, "ShareNotification", args, qState, ids)
	limit := asInt(args["limit"], len(ids))
	return "ShareNotification/query", map[string]any{
		"accountId":           ctx.caller.accountID,
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleShareNotificationQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	if serr := resolvePrimaryOnlyAccount(ctx.caller, asString(args["accountId"])); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, "")
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryShareNotificationIDs(st, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, "", "ShareNotification", args, ids)
}
