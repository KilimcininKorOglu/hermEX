package objectstore

import (
	"sync"
	"testing"

	"hermex/internal/mapi"
)

// TestStorePublishesFolderSubscribeMetadataAndACLChanges verifies RFC 5465
// notification event publishing after committed RenameFolder, SetSubscribed,
// SetIMAPMetadata (set and delete), and ModifyPermissions calls.
func TestStorePublishesFolderSubscribeMetadataAndACLChanges(t *testing.T) {
	s := openSeededStore(t)
	var mu sync.Mutex
	var events []ChangeEvent
	SetChangePublisher(func(ev ChangeEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	t.Cleanup(func() { SetChangePublisher(nil) })

	fid, err := s.CreateFolder(nil, "Projects")
	mustNoErr(t, "CreateFolder", err)

	mu.Lock()
	events = nil
	mu.Unlock()

	mustNoErr(t, "RenameFolder", s.RenameFolder(fid, nil, "ArchiveProjects"))
	mustNoErr(t, "SetSubscribed", s.SetSubscribed(fid, false))
	val := "note-value"
	mustNoErr(t, "SetIMAPMetadata set", s.SetIMAPMetadata(fid, "/private/comment", &val))
	mustNoErr(t, "SetIMAPMetadata delete", s.SetIMAPMetadata(fid, "/private/comment", nil))
	mustNoErr(t, "ModifyPermissions", s.ModifyPermissions(fid, false, []PermissionChange{
		{Op: PermAdd, Username: "bob@test.local", Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	}))

	mu.Lock()
	got := append([]ChangeEvent(nil), events...)
	mu.Unlock()

	assertPublishedOp(t, got, "folder")
	assertPublishedOp(t, got, "subscribe")
	assertPublishedMetaOp(t, got, "/private/comment", 2)
	assertPublishedOp(t, got, "acl")
}

func assertPublishedOp(t *testing.T, events []ChangeEvent, op string) {
	t.Helper()
	for i := range events {
		if events[i].Op == op {
			return
		}
	}
	t.Errorf("expected published ChangeEvent with Op=%q, got %+v", op, events)
}

func assertPublishedMetaOp(t *testing.T, events []ChangeEvent, entry string, want int) {
	t.Helper()
	count := 0
	for i := range events {
		if events[i].Op == "metadata" && events[i].Mid == entry {
			count++
		}
	}
	if count != want {
		t.Errorf("published metadata events for %q = %d, want %d (all=%+v)", entry, count, want, events)
	}
}
