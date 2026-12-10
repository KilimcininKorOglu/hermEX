package objectstore

import (
	"errors"
	"slices"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestJMAPQuerySnapshotLifecycleAndKeywords(t *testing.T) {
	st := openSeededStore(t)

	snap := JMAPQuerySnapshot{
		EntityType: "Email",
		QueryHash:  "q-hash-1",
		QueryState: "10:20",
		IDs:        []string{"m1", "m2", "m3"},
		Total:      3,
		CreatedAt:  1700000001,
	}
	mustNoErr(t, "SaveJMAPQuerySnapshot", st.SaveJMAPQuerySnapshot(snap))
	got, found, err := st.GetJMAPQuerySnapshot("Email", "q-hash-1", "10:20")
	mustNoErr(t, "GetJMAPQuerySnapshot", err)
	wantEq(t, "snapshot found", found, true)
	wantEq(t, "snapshot total", got.Total, 3)
	if !slices.Equal(got.IDs, snap.IDs) {
		t.Fatalf("snapshot IDs = %v, want %v", got.IDs, snap.IDs)
	}

	_, missingFound, err := st.GetJMAPQuerySnapshot("Email", "q-hash-1", "99:99")
	mustNoErr(t, "GetJMAPQuerySnapshot missing", err)
	wantEq(t, "missing snapshot found", missingFound, false)

	msg, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: kw\r\n\r\nhi\r\n"), time.Now().UTC(), FlagSeen)
	mustNoErr(t, "AppendMessage", err)
	mustNoErr(t, "AddJMAPKeyword $mdnsent", st.AddJMAPKeyword(msg.ID, "$MDNSent"))
	hasMDN, err := st.HasJMAPKeyword(msg.ID, "$mdnsent")
	mustNoErr(t, "HasJMAPKeyword", err)
	wantEq(t, "has $mdnsent", hasMDN, true)

	mustNoErr(t, "SetJMAPKeywords", st.SetJMAPKeywords(msg.ID, []string{"$important", "$mdnsent"}))
	kws, err := st.GetJMAPKeywords(msg.ID)
	mustNoErr(t, "GetJMAPKeywords", err)
	if !slices.Equal(kws, []string{"$important", "$mdnsent"}) {
		t.Fatalf("GetJMAPKeywords = %v", kws)
	}

	mustNoErr(t, "DeleteMessage cleans keywords", st.DeleteMessage(int64(mapi.PrivateFIDInbox), msg.UID))
	afterKws, err := st.GetJMAPKeywords(msg.ID)
	mustNoErr(t, "GetJMAPKeywords after delete", err)
	wantEq(t, "keywords after delete", len(afterKws), 0)
}

func TestJMAPCalendarNotificationsLifecycle(t *testing.T) {
	st := openSeededStore(t)

	n, err := st.CreateJMAPCalendarNotification(JMAPCalendarNotification{
		ID:               "cn-1",
		ChangedByName:    "Alice",
		ChangedByEmail:   "alice@hermex.test",
		NotificationType: "created",
		CalendarEventID:  "ev-1",
		EventJSON:        `{"uid":"ev-1","title":"Standup"}`,
	})
	mustNoErr(t, "CreateJMAPCalendarNotification", err)
	if n.ChangeSeq <= 0 {
		t.Fatalf("ChangeSeq = %d, want > 0", n.ChangeSeq)
	}

	list, err := st.ListJMAPCalendarNotifications()
	mustNoErr(t, "ListJMAPCalendarNotifications", err)
	wantEq(t, "notification list len", len(list), 1)
	wantEq(t, "notification id", list[0].ID, "cn-1")

	got, err := st.GetJMAPCalendarNotification("cn-1")
	mustNoErr(t, "GetJMAPCalendarNotification", err)
	wantEq(t, "notification eventId", got.CalendarEventID, "ev-1")

	mustNoErr(t, "DeleteJMAPCalendarNotification", st.DeleteJMAPCalendarNotification("cn-1"))
	if _, err := st.GetJMAPCalendarNotification("cn-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
