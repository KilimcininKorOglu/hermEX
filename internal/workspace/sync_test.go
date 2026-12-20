package workspace

import (
	"reflect"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeSyncer struct {
	owners       []string
	sendAs       []string
	sendOnBehalf []string
	delegates    []string
	sentCopy     objectstore.SentCopyConfig
	perms        map[int64][]objectstore.PermissionEntry
	nextID       int64
}

func newFakeSyncer() *fakeSyncer {
	perms := make(map[int64][]objectstore.PermissionEntry, len(BundleFolders))
	for _, fid := range BundleFolders {
		perms[fid] = []objectstore.PermissionEntry{
			{MemberID: 0, Name: "default", Rights: mapi.FrightsFreeBusySimple},
			{MemberID: -1, Name: "anonymous", Rights: 0},
		}
	}
	return &fakeSyncer{perms: perms, nextID: 10}
}

func (f *fakeSyncer) SetStoreOwners(_ string, list []string) error {
	f.owners = append([]string{}, list...)
	return nil
}

func (f *fakeSyncer) SetSendAs(_ string, list []string) error {
	f.sendAs = append([]string{}, list...)
	return nil
}

func (f *fakeSyncer) SetSendOnBehalf(_ string, list []string) error {
	f.sendOnBehalf = append([]string{}, list...)
	return nil
}

func (f *fakeSyncer) SetDelegates(_ string, list []string) error {
	f.delegates = append([]string{}, list...)
	return nil
}

func (f *fakeSyncer) SetSentCopyConfig(_ string, cfg objectstore.SentCopyConfig) error {
	f.sentCopy = cfg
	return nil
}

func (f *fakeSyncer) ListFolderPermissions(_ string, folderID int64) ([]objectstore.PermissionEntry, error) {
	return append([]objectstore.PermissionEntry{}, f.perms[folderID]...), nil
}

func (f *fakeSyncer) SetFolderPermission(_ string, folderID int64, username string, rights uint32) error {
	list := f.perms[folderID]
	for i := range list {
		if list[i].Name == username {
			list[i].Rights = rights
			f.perms[folderID] = list
			return nil
		}
	}
	f.nextID++
	f.perms[folderID] = append(list, objectstore.PermissionEntry{MemberID: f.nextID, Name: username, Rights: rights})
	return nil
}

func (f *fakeSyncer) RemoveFolderPermission(_ string, folderID, memberID int64) error {
	list := f.perms[folderID]
	out := make([]objectstore.PermissionEntry, 0, len(list))
	for i := range list {
		if list[i].MemberID != memberID {
			out = append(out, list[i])
		}
	}
	f.perms[folderID] = out
	return nil
}

func rightsByUser(entries []objectstore.PermissionEntry) map[string]uint32 {
	out := make(map[string]uint32, len(entries))
	for i := range entries {
		out[entries[i].Name] = entries[i].Rights
	}
	return out
}

func TestSyncGrantsActiveMemberSendAsOffAndRemoval(t *testing.T) {
	st := newFakeSyncer()
	ws := directory.TeamWorkspace{
		Status:       directory.WorkspaceStatusActive,
		MemberSendAs: false,
		AutoSentCopy: true,
		Members: []directory.TeamWorkspaceMember{
			{Email: "alice@ws.test", Role: directory.WorkspaceRoleOwner},
			{Email: "bob@ws.test", Role: directory.WorkspaceRoleMember},
			{Email: "charlie@ws.test", Role: directory.WorkspaceRoleViewer},
		},
	}
	if err := SyncGrants(st, "/mail/ws", ws); err != nil {
		t.Fatalf("SyncGrants active: %v", err)
	}
	assertActiveGrants(t, st)
	ws.Members = ws.Members[:2]
	if err := SyncGrants(st, "/mail/ws", ws); err != nil {
		t.Fatalf("SyncGrants after removal: %v", err)
	}
	for _, fid := range BundleFolders {
		got := rightsByUser(st.perms[fid])
		if _, exists := got["charlie@ws.test"]; exists {
			t.Fatalf("fid %d still contains removed member charlie", fid)
		}
		if got["default"] != mapi.FrightsFreeBusySimple {
			t.Fatalf("fid %d altered default row: %d", fid, got["default"])
		}
		if _, exists := got["anonymous"]; !exists {
			t.Fatalf("fid %d removed anonymous row", fid)
		}
	}
}

func assertActiveGrants(t *testing.T, st *fakeSyncer) {
	t.Helper()
	if !reflect.DeepEqual(st.owners, []string{"alice@ws.test"}) {
		t.Fatalf("owners = %v", st.owners)
	}
	if !reflect.DeepEqual(st.sendAs, []string{"alice@ws.test"}) {
		t.Fatalf("sendAs with memberSendAs=false = %v", st.sendAs)
	}
	if !reflect.DeepEqual(st.delegates, []string{"alice@ws.test", "bob@ws.test"}) {
		t.Fatalf("delegates = %v", st.delegates)
	}
	if !st.sentCopy.ForSendAs || !st.sentCopy.ForSendOnBehalf {
		t.Fatalf("sentCopy = %+v", st.sentCopy)
	}
	got := rightsByUser(st.perms[mapi.PrivateFIDTasks])
	if got["alice@ws.test"] != mapi.RightsAll {
		t.Fatalf("owner rights = %x", got["alice@ws.test"])
	}
	if got["bob@ws.test"] != mapi.RightsEditor|mapi.FrightsCreateSubfolder {
		t.Fatalf("member rights = %x", got["bob@ws.test"])
	}
	if got["charlie@ws.test"] != mapi.RightsReviewer {
		t.Fatalf("viewer rights = %x", got["charlie@ws.test"])
	}
}

func TestSyncGrantsArchivedAndStrip(t *testing.T) {
	st := newFakeSyncer()
	ws := directory.TeamWorkspace{
		Status:       directory.WorkspaceStatusArchived,
		MemberSendAs: true,
		AutoSentCopy: true,
		Members: []directory.TeamWorkspaceMember{
			{Email: "alice@ws.test", Role: directory.WorkspaceRoleOwner},
			{Email: "bob@ws.test", Role: directory.WorkspaceRoleMember},
		},
	}
	if err := SyncGrants(st, "/mail/ws", ws); err != nil {
		t.Fatalf("SyncGrants archived: %v", err)
	}
	assertArchivedReadOnly(t, st)
	assertStripAndPassword(t, st)
}

func assertArchivedReadOnly(t *testing.T, st *fakeSyncer) {
	t.Helper()
	if len(st.owners) != 0 || len(st.sendAs) != 0 || len(st.sendOnBehalf) != 0 || len(st.delegates) != 0 {
		t.Fatalf("expected empty store grants when archived: %+v", st)
	}
	if st.sentCopy.ForSendAs || st.sentCopy.ForSendOnBehalf {
		t.Fatalf("expected sent copy disabled when archived: %+v", st.sentCopy)
	}
	for _, fid := range BundleFolders {
		got := rightsByUser(st.perms[fid])
		if got["alice@ws.test"] != mapi.RightsReviewer || got["bob@ws.test"] != mapi.RightsReviewer {
			t.Fatalf("fid %d archived rights = %+v", fid, got)
		}
	}
}

func assertStripAndPassword(t *testing.T, st *fakeSyncer) {
	t.Helper()
	if err := StripGrants(st, "/mail/ws"); err != nil {
		t.Fatalf("StripGrants: %v", err)
	}
	for _, fid := range BundleFolders {
		got := rightsByUser(st.perms[fid])
		if len(got) != 2 || got["default"] != mapi.FrightsFreeBusySimple {
			t.Fatalf("fid %d after StripGrants = %+v", fid, got)
		}
	}
	pw, err := GenerateInternalPassword()
	if err != nil || len(pw) < 24 || len(pw) > 128 {
		t.Fatalf("GenerateInternalPassword = (%q, %v)", pw, err)
	}
}
