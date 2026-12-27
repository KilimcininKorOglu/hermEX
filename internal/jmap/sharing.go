package jmap

import (
	"encoding/json"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func accountOwnerEmail(c caller, reqAcct string) string {
	if sh, ok := c.shared[reqAcct]; ok {
		return strings.ToLower(strings.TrimSpace(sh.email))
	}
	return c.email
}

func rightsMapForKind(kind string, rights uint32, isDefault bool) map[string]bool {
	switch kind {
	case "Mailbox":
		return rightsFromMAPI(rights)
	case "AddressBook":
		return map[string]bool{
			"mayRead":   rights&mapi.FrightsReadAny != 0,
			"mayWrite":  rights&(mapi.FrightsCreate|mapi.FrightsEditAny|mapi.FrightsEditOwned) != 0,
			"mayDelete": !isDefault && rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
			"mayAdmin":  rights&mapi.FrightsOwner != 0,
		}
	case "Calendar":
		return map[string]bool{
			"mayReadFreeBusy": rights&(mapi.FrightsFreeBusySimple|mapi.FrightsReadAny) != 0,
			"mayReadItems":    rights&mapi.FrightsReadAny != 0,
			"mayAddItems":     rights&mapi.FrightsCreate != 0,
			"mayUpdateOwn":    rights&(mapi.FrightsEditOwned|mapi.FrightsEditAny) != 0,
			"mayUpdateAll":    rights&mapi.FrightsEditAny != 0,
			"mayRemoveOwn":    rights&(mapi.FrightsDeleteOwned|mapi.FrightsDeleteAny) != 0,
			"mayRemoveAll":    rights&mapi.FrightsDeleteAny != 0,
			"mayAdmin":        rights&mapi.FrightsOwner != 0,
			"mayDelete":       !isDefault && rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
		}
	default: // TaskList
		return taskListRightsFromMAPI(rights, isDefault)
	}
}

func taskListRightsFromMAPI(rights uint32, isDefault bool) map[string]bool {
	mayWrite := rights&(mapi.FrightsCreate|mapi.FrightsEditAny|mapi.FrightsEditOwned|mapi.FrightsDeleteAny|mapi.FrightsDeleteOwned) != 0
	return map[string]bool{
		"mayReadItems":     rights&mapi.FrightsReadAny != 0,
		"mayWrite":         mayWrite,
		"mayUpdatePrivate": mayWrite || rights&mapi.FrightsEditOwned != 0,
		"mayShare":         rights&mapi.FrightsOwner != 0,
		"mayDelete":        !isDefault && rights&(mapi.FrightsDeleteAny|mapi.FrightsOwner) != 0,
	}
}

func mapiRightsFromJMAP(kind string, rm map[string]bool) uint32 {
	var r uint32
	switch kind {
	case "Mailbox":
		r = mapiRightsMailbox(rm)
	case "AddressBook":
		r = mapiRightsAddressBook(rm)
	case "Calendar":
		r = mapiRightsCalendar(rm)
	default: // TaskList
		r = mapiRightsTaskList(rm)
	}
	return r & mapi.RightsMaxROP
}

func mapiRightsMailbox(rm map[string]bool) uint32 {
	var r uint32
	if rm["mayReadItems"] {
		r |= mapi.FrightsReadAny
	}
	if rm["mayAddItems"] || rm["maySubmit"] {
		r |= mapi.FrightsCreate
	}
	if rm["mayRemoveItems"] {
		r |= mapi.FrightsDeleteOwned | mapi.FrightsDeleteAny
	}
	if rm["maySetSeen"] || rm["maySetKeywords"] {
		r |= mapi.FrightsEditOwned | mapi.FrightsEditAny
	}
	if rm["mayCreateChild"] {
		r |= mapi.FrightsCreateSubfolder
	}
	if rm["mayRename"] {
		r |= mapi.FrightsEditAny
	}
	if rm["mayDelete"] {
		r |= mapi.FrightsDeleteAny | mapi.FrightsOwner
	}
	return r
}

func mapiRightsAddressBook(rm map[string]bool) uint32 {
	var r uint32
	if rm["mayRead"] {
		r |= mapi.FrightsReadAny
	}
	if rm["mayWrite"] {
		r |= mapi.FrightsCreate | mapi.FrightsEditOwned | mapi.FrightsEditAny | mapi.FrightsDeleteOwned
	}
	if rm["mayDelete"] {
		r |= mapi.FrightsDeleteAny
	}
	if rm["mayAdmin"] {
		r |= mapi.FrightsOwner
	}
	return r
}

func mapiRightsCalendar(rm map[string]bool) uint32 {
	var r uint32
	if rm["mayReadFreeBusy"] {
		r |= mapi.FrightsFreeBusySimple
	}
	if rm["mayReadItems"] {
		r |= mapi.FrightsReadAny
	}
	if rm["mayAddItems"] {
		r |= mapi.FrightsCreate
	}
	if rm["mayUpdateOwn"] {
		r |= mapi.FrightsEditOwned
	}
	if rm["mayUpdateAll"] {
		r |= mapi.FrightsEditOwned | mapi.FrightsEditAny
	}
	if rm["mayRemoveOwn"] {
		r |= mapi.FrightsDeleteOwned
	}
	if rm["mayRemoveAll"] {
		r |= mapi.FrightsDeleteOwned | mapi.FrightsDeleteAny
	}
	if rm["mayDelete"] {
		r |= mapi.FrightsDeleteAny
	}
	if rm["mayAdmin"] {
		r |= mapi.FrightsOwner
	}
	return r
}

func mapiRightsTaskList(rm map[string]bool) uint32 {
	var r uint32
	if rm["mayReadItems"] {
		r |= mapi.FrightsReadAny
	}
	if rm["mayWrite"] {
		r |= mapi.FrightsCreate | mapi.FrightsEditOwned | mapi.FrightsEditAny | mapi.FrightsDeleteOwned | mapi.FrightsDeleteAny
	} else if rm["mayUpdatePrivate"] {
		r |= mapi.FrightsEditOwned
	}
	if rm["mayDelete"] {
		r |= mapi.FrightsDeleteAny
	}
	if rm["mayShare"] {
		r |= mapi.FrightsOwner
	}
	return r
}

// buildShareWith returns the RFC 9670 shareWith map for one folder, or nil when
// unshared (explicit grants only; default, anonymous, and owner are excluded).
func buildShareWith(st *objectstore.Store, ownerEmail string, fid int64, kind string, isDefault bool) map[string]map[string]bool {
	entries, err := st.ListPermissions(fid)
	if err != nil {
		return nil
	}
	ownerLow := strings.ToLower(strings.TrimSpace(ownerEmail))
	out := map[string]map[string]bool{}
	for i := range entries {
		name := strings.ToLower(strings.TrimSpace(entries[i].Name))
		if name == "" || name == "default" || name == "anonymous" || name == ownerLow {
			continue
		}
		out[PrincipalIDFor(name)] = rightsMapForKind(kind, entries[i].Rights, isDefault)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func applyShareWithPatch(ctx *methodCtx, st *objectstore.Store, reqAcct, kind, objID, objName string, fid int64, isDefault bool, raw any) *SetError {
	if !requireFolderRight(st, ctx.caller, reqAcct, fid, mapi.FrightsOwner) {
		return &SetError{Type: "forbidden", Description: "only folder owner may modify shareWith"}
	}
	ownerEmail := accountOwnerEmail(ctx.caller, reqAcct)
	desired, serr := parseShareWithInput(ctx, ownerEmail, kind, raw)
	if serr != nil {
		return serr
	}
	existing, err := st.ListPermissions(fid)
	if err != nil {
		return &SetError{Type: "serverFail"}
	}
	changes, notifs := diffSharePermissions(existing, desired, ownerEmail, kind, isDefault)
	if len(changes) > 0 {
		if err := st.ModifyPermissions(fid, false, changes); err != nil {
			return &SetError{Type: "serverFail", Description: err.Error()}
		}
	}
	emitShareNotifications(ctx, st, resolvedAccountID(ctx.caller, reqAcct), kind, objID, objName, notifs)
	return nil
}

func parseShareWithInput(ctx *methodCtx, ownerEmail, kind string, raw any) (map[string]uint32, *SetError) {
	desired := map[string]uint32{}
	if raw == nil {
		return desired, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, &SetError{Type: "invalidProperties", Description: "shareWith must be an object or null"}
	}
	byPID := visiblePrincipalsByID(ctx)
	ownerLow := strings.ToLower(strings.TrimSpace(ownerEmail))
	for pid, rawRights := range m {
		email, found := byPID[pid]
		if !found || email == ownerLow {
			return nil, &SetError{Type: "invalidProperties", Description: "invalid or forbidden principalId in shareWith"}
		}
		if rawRights == nil {
			continue
		}
		rm, serr := decodeBoolRightsMap(rawRights)
		if serr != nil {
			return nil, serr
		}
		desired[email] = mapiRightsFromJMAP(kind, rm)
	}
	return desired, nil
}

func visiblePrincipalsByID(ctx *methodCtx) map[string]string {
	list := buildVisiblePrincipals(ctx)
	out := make(map[string]string, len(list))
	for i := range list {
		out[list[i].id] = strings.ToLower(strings.TrimSpace(list[i].email))
	}
	return out
}

func decodeBoolRightsMap(raw any) (map[string]bool, *SetError) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, &SetError{Type: "invalidProperties", Description: "rights entry must be an object"}
	}
	out := make(map[string]bool, len(m))
	for k, v := range m {
		b, ok2 := v.(bool)
		if !ok2 {
			return nil, &SetError{Type: "invalidProperties", Description: "rights value must be boolean"}
		}
		out[k] = b
	}
	return out, nil
}

type shareNotifDelta struct {
	email     string
	oldRights map[string]bool
	newRights map[string]bool
}

func diffSharePermissions(existing []objectstore.PermissionEntry, desired map[string]uint32, ownerEmail, kind string, isDefault bool) ([]objectstore.PermissionChange, []shareNotifDelta) {
	oldByEmail := indexExistingSharePerms(existing, ownerEmail)
	var changes []objectstore.PermissionChange
	var deltas []shareNotifDelta
	for email, newMask := range desired {
		chg, delta, changed := shareUpsertDelta(oldByEmail, email, newMask, kind, isDefault)
		if changed {
			changes = append(changes, chg)
			deltas = append(deltas, delta)
		}
	}
	for email, oldRow := range oldByEmail {
		if _, keep := desired[email]; keep {
			continue
		}
		changes = append(changes, objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: oldRow.MemberID})
		deltas = append(deltas, shareNotifDelta{
			email:     email,
			oldRights: rightsMapForKind(kind, oldRow.Rights, isDefault),
			newRights: nil,
		})
	}
	return changes, deltas
}

func indexExistingSharePerms(existing []objectstore.PermissionEntry, ownerEmail string) map[string]objectstore.PermissionEntry {
	ownerLow := strings.ToLower(strings.TrimSpace(ownerEmail))
	out := map[string]objectstore.PermissionEntry{}
	for i := range existing {
		low := strings.ToLower(strings.TrimSpace(existing[i].Name))
		if low == "" || low == "default" || low == "anonymous" || low == ownerLow {
			continue
		}
		out[low] = existing[i]
	}
	return out
}

func shareUpsertDelta(oldByEmail map[string]objectstore.PermissionEntry, email string, newMask uint32, kind string, isDefault bool) (objectstore.PermissionChange, shareNotifDelta, bool) {
	oldRow, exists := oldByEmail[email]
	if !exists {
		return objectstore.PermissionChange{Op: objectstore.PermAdd, Username: email, Rights: newMask},
			shareNotifDelta{email: email, oldRights: nil, newRights: rightsMapForKind(kind, newMask, isDefault)}, true
	}
	if oldRow.Rights == newMask {
		return objectstore.PermissionChange{}, shareNotifDelta{}, false
	}
	return objectstore.PermissionChange{Op: objectstore.PermModify, MemberID: oldRow.MemberID, Rights: newMask},
		shareNotifDelta{email: email, oldRights: rightsMapForKind(kind, oldRow.Rights, isDefault), newRights: rightsMapForKind(kind, newMask, isDefault)}, true
}

func emitShareNotifications(ctx *methodCtx, curStore *objectstore.Store, objAcctID, kind, objID, objName string, deltas []shareNotifDelta) {
	if len(deltas) == 0 || ctx.srv.accounts == nil {
		return
	}
	for i := range deltas {
		d := deltas[i]
		oldJSON := marshalNullableRights(d.oldRights)
		newJSON := marshalNullableRights(d.newRights)
		notif := objectstore.JMAPShareNotification{
			ID:              "sn-" + newBlobID(),
			CreatedAt:       time.Now().Unix(),
			ChangedByName:   ctx.caller.email,
			ChangedByEmail:  ctx.caller.email,
			ChangedByPID:    PrincipalIDFor(ctx.caller.email),
			ObjectType:      kind,
			ObjectAccountID: objAcctID,
			ObjectID:        objID,
			OldRightsJSON:   oldJSON,
			NewRightsJSON:   newJSON,
			Name:            objName,
		}
		saveShareNotifToUser(ctx, curStore, d.email, notif)
	}
}

func notifyShareesOnDestroy(ctx *methodCtx, curStore *objectstore.Store, reqAcct, kind, objID, objName string, fid int64, isDefault bool) {
	entries, err := curStore.ListPermissions(fid)
	if err != nil || len(entries) == 0 {
		return
	}
	ownerLow := strings.ToLower(strings.TrimSpace(accountOwnerEmail(ctx.caller, reqAcct)))
	var deltas []shareNotifDelta
	for i := range entries {
		email := strings.ToLower(strings.TrimSpace(entries[i].Name))
		if email == "" || email == "default" || email == "anonymous" || email == ownerLow {
			continue
		}
		deltas = append(deltas, shareNotifDelta{
			email:     email,
			oldRights: rightsMapForKind(kind, entries[i].Rights, isDefault),
			newRights: nil,
		})
	}
	emitShareNotifications(ctx, curStore, resolvedAccountID(ctx.caller, reqAcct), kind, objID, objName, deltas)
}

func saveShareNotifToUser(ctx *methodCtx, curStore *objectstore.Store, targetEmail string, notif objectstore.JMAPShareNotification) {
	path, ok := ctx.srv.accounts.Resolve(targetEmail)
	if !ok || path == "" {
		return
	}
	if curStore != nil && path == curStore.Dir() {
		if _, err := curStore.CreateJMAPShareNotification(notif); err != nil {
			ctx.srv.logErr("jmap.share_notif", err)
		}
		return
	}
	dst, err := objectstore.OpenExisting(path)
	if err != nil {
		return
	}
	defer closeStoreLogged(ctx.srv, dst)
	if _, err := dst.CreateJMAPShareNotification(notif); err != nil {
		ctx.srv.logErr("jmap.share_notif", err)
	}
}

func marshalNullableRights(m map[string]bool) string {
	if m == nil {
		return "null"
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "null"
	}
	return string(raw)
}

func boolVal(v any) bool {
	b, ok := asBool(v)
	return ok && b
}

func mapVal(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m
}
