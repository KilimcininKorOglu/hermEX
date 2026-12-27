package objectstore

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestJMAPShareNotificationsLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alice")
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	created, err := st.CreateJMAPShareNotification(JMAPShareNotification{
		ID:              "sn-1",
		ChangedByName:   "bob@test.example",
		ChangedByEmail:  "bob@test.example",
		ChangedByPID:    "p1234",
		ObjectType:      "TaskList",
		ObjectAccountID: "u1234",
		ObjectID:        "tl18",
		OldRightsJSON:   "",
		NewRightsJSON:   `{"mayReadItems":true}`,
		Name:            "Team Tasks",
	})
	mustNoErr(t, "CreateJMAPShareNotification", err)
	if created.OldRightsJSON != "null" || created.ChangeSeq <= 0 {
		t.Fatalf("unexpected created notification: %+v", created)
	}

	if _, badErr := st.CreateJMAPShareNotification(JMAPShareNotification{ID: "sn-bad"}); badErr == nil {
		t.Fatal("expected error for missing required fields")
	}

	list, err := st.ListJMAPShareNotifications()
	mustNoErr(t, "ListJMAPShareNotifications", err)
	if len(list) != 1 || list[0].ID != "sn-1" {
		t.Fatalf("unexpected list: %+v", list)
	}
	assertShareNotifGetAndDelete(t, st, "sn-1")
}

func assertShareNotifGetAndDelete(t *testing.T, st *Store, id string) {
	t.Helper()
	got, err := st.GetJMAPShareNotification(id)
	mustNoErr(t, "GetJMAPShareNotification", err)
	if got.ObjectType != "TaskList" || got.Name != "Team Tasks" {
		t.Fatalf("unexpected get: %+v", got)
	}
	mustNoErr(t, "DeleteJMAPShareNotification", st.DeleteJMAPShareNotification(id))
	if _, err := st.GetJMAPShareNotification(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	if err := st.DeleteJMAPShareNotification(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
}
