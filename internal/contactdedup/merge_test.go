package contactdedup

import (
	"errors"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func TestMergeLosslessAndUndoRestoresBoth(t *testing.T) {
	st := openTestStore(t)
	tags, err := resolveContactTags(st, true)
	if err != nil {
		t.Fatalf("resolve tags: %v", err)
	}
	id1 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Ada Lovelace",
		[]string{"ada@one.test", "ada@two.test"},
		mapi.PropertyValues{
			{Tag: mapi.PrMobileTelephoneNumber, Value: "+905321111111"},
			{Tag: mapi.PrBody, Value: "Primary note"},
			{Tag: tags.keywords, Value: []string{"VIP"}},
		})
	id2 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Ada Byron",
		[]string{"ada@three.test", "ada@four.test"},
		mapi.PropertyValues{
			{Tag: mapi.PrMobileTelephoneNumber, Value: "+905329999999"},
			{Tag: mapi.PrCompanyName, Value: "Babbage Labs"},
			{Tag: mapi.PrBody, Value: "Secondary note"},
			{Tag: tags.keywords, Value: []string{"vip", "Engineering"}},
		})
	if err := writeContactPhoto(st, id2, []byte("FAKEJPEG")); err != nil {
		t.Fatalf("attach secondary photo: %v", err)
	}

	res, snap, err := Merge(st, MergeRequest{
		PrimaryID:    id1,
		SecondaryIDs: []int64{id2},
		Overrides:    map[string]string{"name": "Ada Byron Lovelace"},
	})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	assertMergedOutcome(t, st, id1, id2, res)

	if err := Undo(st, snap); err != nil {
		t.Fatalf("Undo: %v", err)
	}
	assertUndoneOutcome(t, st, id1, id2)
}

func assertMergedOutcome(t *testing.T, st *objectstore.Store, id1, id2 int64, res MergeResult) {
	t.Helper()
	assertMergedFields(t, res)
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if err != nil || len(objs) != 1 || objs[0].ID != id1 {
		t.Fatalf("expected only primary %d live (not %d), got %+v err=%v", id1, id2, objs, err)
	}
}

func assertMergedFields(t *testing.T, res MergeResult) {
	t.Helper()
	if res.Merged.Name != "Ada Byron Lovelace" || res.Merged.Company != "Babbage Labs" {
		t.Fatalf("merged fields mismatch: %+v", res.Merged)
	}
	if res.Merged.Email3 != "ada@three.test" || !strings.Contains(res.Merged.Notes, "ada@four.test") {
		t.Fatalf("overflow email lost: email3=%q notes=%q", res.Merged.Email3, res.Merged.Notes)
	}
	if !strings.Contains(res.Merged.Notes, "Secondary note") || !strings.Contains(res.Merged.Notes, "+905329999999") {
		t.Fatalf("secondary note/phone lost: %q", res.Merged.Notes)
	}
	if len(res.Merged.Categories) != 2 || !res.Merged.HasPhoto {
		t.Fatalf("categories=%v hasPhoto=%v; want 2 cats and photo", res.Merged.Categories, res.Merged.HasPhoto)
	}
}

func assertUndoneOutcome(t *testing.T, st *objectstore.Store, id1, id2 int64) {
	t.Helper()
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if err != nil || len(objs) != 2 {
		t.Fatalf("expected 2 live contacts after Undo, got %+v err=%v", objs, err)
	}
	pMsg, err := st.OpenMessage(id1)
	if err != nil {
		t.Fatalf("open primary: %v", err)
	}
	if got := msgStr(pMsg, mapi.PrDisplayName); got != "Ada Lovelace" {
		t.Fatalf("primary name after Undo = %q, want Ada Lovelace", got)
	}
	if got := msgStr(pMsg, mapi.PrCompanyName); got != "" {
		t.Fatalf("primary company should be removed after Undo, got %q", got)
	}
	if _, _, has := objectstore.ContactPhotoAttachment(pMsg); has {
		t.Fatalf("primary photo should be removed after Undo")
	}
	if _, err := st.OpenMessage(id2); err != nil {
		t.Fatalf("secondary not recovered: %v", err)
	}
}

func TestMergeRejectsMailAndDistListObjects(t *testing.T) {
	st := openTestStore(t)
	cid := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Ada", []string{"ada@test.local"}, nil)
	mailID, err := st.CreateMessage(int64(mapi.PrivateFIDInbox), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Note"},
		{Tag: mapi.PrSubject, Value: "Hello"},
	}})
	if err != nil {
		t.Fatalf("create mail: %v", err)
	}
	if _, _, err := Merge(st, MergeRequest{PrimaryID: cid, SecondaryIDs: []int64{mailID}}); !errors.Is(err, errNotContactObj) {
		t.Fatalf("expected errNotContactObj for mail item, got %v", err)
	}
	dlID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
		{Tag: mapi.PrSubject, Value: "DL"},
	}})
	if err != nil {
		t.Fatalf("create distlist: %v", err)
	}
	if _, _, err := Merge(st, MergeRequest{PrimaryID: cid, SecondaryIDs: []int64{dlID}}); !errors.Is(err, errNotContactObj) {
		t.Fatalf("expected errNotContactObj for distlist, got %v", err)
	}
}
