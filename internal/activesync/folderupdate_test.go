package activesync

import (
	"strconv"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// folderUpdateReq builds a FolderUpdate request renaming/re-parenting a folder.
func folderUpdateReq(syncKey, serverID, parentID, name string) *wbxml.Node {
	return wbxml.Elem(wbxml.FHFolderUpdate,
		wbxml.Str(wbxml.FHSyncKey, syncKey),
		wbxml.Str(wbxml.FHServerID, serverID),
		wbxml.Str(wbxml.FHParentID, parentID),
		wbxml.Str(wbxml.FHDisplayName, name),
	)
}

// TestFolderUpdateRename proves renaming a folder reports success with an advanced
// key and the store reflects the new name.
func TestFolderUpdateRename(t *testing.T) {
	ts, dir := seededServer(t)
	key := primeHierarchy(t, ts)

	_, created := postCommand(t, ts, "FolderCreate", folderCreateReq(key, "0", "Old"))
	id := created.ChildText(wbxml.FHServerID)
	key2 := created.ChildText(wbxml.FHSyncKey)

	_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(key2, id, "0", "New"))
	if s := root.ChildText(wbxml.FHStatus); s != "1" {
		t.Fatalf("FolderUpdate Status = %q, want 1 (success)", s)
	}
	if k := root.ChildText(wbxml.FHSyncKey); k == "" || k == key2 {
		t.Errorf("FolderUpdate sync key = %q, want a value advanced from %q", k, key2)
	}

	wantRootFolder(t, dir, "New", true)
	wantRootFolder(t, dir, "Old", false)
}

// TestFolderUpdateReparent proves re-parenting a folder under another folder moves
// it in the store hierarchy.
func TestFolderUpdateReparent(t *testing.T) {
	ts, dir := seededServer(t)
	key := primeHierarchy(t, ts)

	_, p := postCommand(t, ts, "FolderCreate", folderCreateReq(key, "0", "Parent"))
	parentID := p.ChildText(wbxml.FHServerID)
	key2 := p.ChildText(wbxml.FHSyncKey)
	_, c := postCommand(t, ts, "FolderCreate", folderCreateReq(key2, "0", "Child"))
	childID := c.ChildText(wbxml.FHServerID)
	key3 := c.ChildText(wbxml.FHSyncKey)

	_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(key3, childID, parentID, "Child"))
	if s := root.ChildText(wbxml.FHStatus); s != "1" {
		t.Fatalf("re-parent Status = %q, want 1", s)
	}

	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.ParseInt(parentID, 10, 64)
	mustNoErr(t, "parse the parent id", err)
	// the child now resolves under the new parent, not at the root
	_, exists, err := st.FolderByName(&pid, "Child")
	mustNoErr(t, "look up the child under its new parent", err)
	if !exists {
		t.Error("re-parented folder not found under its new parent")
	}
	mustNoErr(t, "close the store", st.Close())
	wantRootFolder(t, dir, "Child", false)
}

// TestFolderUpdateDistinguished proves no built-in folder can be renamed
// ([MS-ASCMD] 2.2.3.177.6, Status 3 "the specified folder is a special system
// folder"), not only the Inbox, and that the refused rename creates no folder
// under the new name.
func TestFolderUpdateDistinguished(t *testing.T) {
	ts, dir := seededServer(t)
	builtins := []int64{
		mapi.PrivateFIDInbox, mapi.PrivateFIDDraft, mapi.PrivateFIDDeletedItems,
		mapi.PrivateFIDSentItems, mapi.PrivateFIDOutbox, mapi.PrivateFIDCalendar,
		mapi.PrivateFIDContacts, mapi.PrivateFIDTasks, mapi.PrivateFIDJunk, mapi.PrivateFIDSnoozed,
	}
	for _, fid := range builtins {
		id := strconv.FormatInt(fid, 10)
		_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(primeHierarchy(t, ts), id, "0", "Renamed"+id))
		if s := root.ChildText(wbxml.FHStatus); s != "3" {
			t.Errorf("FolderUpdate of built-in %s: Status = %q, want 3 (special folder)", id, s)
		}
		wantRootFolder(t, dir, "Renamed"+id, false)
	}
}

// TestFolderUpdateDuplicate proves renaming a folder to a name already held by a
// sibling reports Status 2.
func TestFolderUpdateDuplicate(t *testing.T) {
	ts, dir := seededServer(t)
	key := primeHierarchy(t, ts)

	_, a := postCommand(t, ts, "FolderCreate", folderCreateReq(key, "0", "Alpha"))
	key2 := a.ChildText(wbxml.FHSyncKey)
	_, b := postCommand(t, ts, "FolderCreate", folderCreateReq(key2, "0", "Beta"))
	betaID := b.ChildText(wbxml.FHServerID)
	key3 := b.ChildText(wbxml.FHSyncKey)

	_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(key3, betaID, "0", "Alpha"))
	if s := root.ChildText(wbxml.FHStatus); s != "2" {
		t.Errorf("collision Status = %q, want 2 (name exists)", s)
	}
	// Both folders keep their names: the refused rename changed nothing.
	wantRootFolder(t, dir, "Alpha", true)
	wantRootFolder(t, dir, "Beta", true)
}

// TestFolderUpdateBadSyncKey proves a mismatched sync key reports Status 9
// ([MS-ASCMD] 2.2.3.177.6) and renames nothing.
func TestFolderUpdateBadSyncKey(t *testing.T) {
	ts, dir := seededServer(t)
	key := primeHierarchy(t, ts)
	_, created := postCommand(t, ts, "FolderCreate", folderCreateReq(key, "0", "X"))
	id := created.ChildText(wbxml.FHServerID)

	_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq("999", id, "0", "Y"))
	if s := root.ChildText(wbxml.FHStatus); s != "9" {
		t.Errorf("bad-sync-key Status = %q, want 9", s)
	}
	wantRootFolder(t, dir, "X", true)
	wantRootFolder(t, dir, "Y", false)
}

// TestFolderUpdateRefusesHostileTargets proves a FolderUpdate naming a target
// the hierarchy cannot take changes nothing ([MS-ASCMD] 2.2.3.177.6): a parent
// that does not exist is Status 5, a folder moved under its own subfolder would
// detach the subtree from the mailbox and is refused, and a ServerId the server
// never issued names no folder (Status 4).
func TestFolderUpdateRefusesHostileTargets(t *testing.T) {
	ts, dir := seededServer(t)
	key := primeHierarchy(t, ts)
	_, p := postCommand(t, ts, "FolderCreate", folderCreateReq(key, "0", "Outer"))
	outer := p.ChildText(wbxml.FHServerID)
	_, c := postCommand(t, ts, "FolderCreate", folderCreateReq(p.ChildText(wbxml.FHSyncKey), outer, "Inner"))
	inner := c.ChildText(wbxml.FHServerID)
	key = c.ChildText(wbxml.FHSyncKey)

	for _, tc := range []struct{ id, parent, want, name string }{
		{outer, "999999", "5", "Moved"},
		{"abc", "0", "4", "Moved"},
		{"-" + outer, "0", "4", "Moved"},
		{"99999999999999999999", "0", "4", "Moved"},
		{outer, "0", "10", ""}, // an empty DisplayName is a malformed request
	} {
		_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(key, tc.id, tc.parent, tc.name))
		wantEq(t, "Status for "+tc.id+" under "+tc.parent, root.ChildText(wbxml.FHStatus), tc.want)
	}
	_, root := postCommand(t, ts, "FolderUpdate", folderUpdateReq(key, outer, inner, "Outer"))
	if s := root.ChildText(wbxml.FHStatus); s == "1" {
		t.Error("a folder moved under its own subfolder was accepted")
	}
	wantRootFolder(t, dir, "Outer", true)
	wantRootFolder(t, dir, "Moved", false)
}

// wantRootFolder fails unless a top-level folder of the name exists exactly when
// present is true.
func wantRootFolder(t *testing.T, dir, name string, present bool) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	// A failed lookup reports no folder, which would pass every absence check.
	_, exists, err := st.FolderByName(nil, name)
	mustNoErr(t, "look up folder "+name, err)
	if exists != present {
		t.Errorf("top-level folder %q present = %v, want %v", name, exists, present)
	}
}
