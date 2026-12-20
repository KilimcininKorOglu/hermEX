package contactdedup

import (
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func openTestStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	})
	return st
}

func makeContact(t *testing.T, st *objectstore.Store, fid int64, fn string, emails []string, extras mapi.PropertyValues) int64 {
	t.Helper()
	tags, err := resolveContactTags(st, true)
	if err != nil {
		t.Fatalf("resolve tags: %v", err)
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: fn},
	}
	slots := []mapi.PropTag{tags.email1, tags.email2, tags.email3}
	for i, em := range emails {
		if i < len(slots) && slots[i] != 0 {
			props.Set(slots[i], em)
		}
	}
	for _, pv := range extras {
		props.Set(pv.Tag, pv.Value)
	}
	id, err := st.CreateMessage(fid, &oxcmail.Message{Props: props})
	if err != nil {
		t.Fatalf("create contact %q: %v", fn, err)
	}
	return id
}

func TestScanDetectsExactEmailPhoneNameAndSkipsDistList(t *testing.T) {
	st := openTestStore(t)
	id1 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Ada Lovelace", []string{"ada@example.test"}, mapi.PropertyValues{
		{Tag: mapi.PrCompanyName, Value: "Analytical Co"},
	})
	id2 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Lovelace, Ada", []string{"ADA@example.test"}, nil)
	makeContact(t, st, int64(mapi.PrivateFIDContacts), "Grace Hopper", nil, mapi.PropertyValues{
		{Tag: mapi.PrMobileTelephoneNumber, Value: "+90 532 111 22 33"},
	})
	makeContact(t, st, int64(mapi.PrivateFIDContacts), "G. Hopper", nil, mapi.PropertyValues{
		{Tag: mapi.PrMobileTelephoneNumber, Value: "05321112233"},
	})
	makeContact(t, st, int64(mapi.PrivateFIDContacts), "Unique Person", []string{"unique@example.test"}, nil)
	if _, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
		{Tag: mapi.PrSubject, Value: "Team Group"},
		{Tag: mapi.PrDisplayName, Value: "Ada Lovelace"},
	}}); err != nil {
		t.Fatalf("create distlist: %v", err)
	}

	res, err := Scan(st, ScanOptions{CrossFolder: false, Threshold: 0.85})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.TotalContacts != 5 {
		t.Fatalf("TotalContacts = %d, want 5 (DistList excluded)", res.TotalContacts)
	}
	if len(res.Clusters) != 2 {
		t.Fatalf("clusters = %d, want 2: %+v", len(res.Clusters), res.Clusters)
	}
	if res.Clusters[0].Confidence != 1.0 || res.Clusters[0].SuggestedPrimaryID != id1 {
		t.Fatalf("first cluster = %+v, want conf 1.0 primary %d (secondary %d)", res.Clusters[0], id1, id2)
	}
	if res.Clusters[1].Reasons[0].Reason != ReasonNormalizedPhone {
		t.Fatalf("second cluster reason = %q, want %q", res.Clusters[1].Reasons[0].Reason, ReasonNormalizedPhone)
	}
}

func TestScanCrossFolderRespectsToggle(t *testing.T) {
	st := openTestStore(t)
	parent := int64(mapi.PrivateFIDContacts)
	subFID, err := st.CreateFolder(&parent, "Work Contacts")
	if err != nil {
		t.Fatalf("create subfolder: %v", err)
	}
	if err := st.SetFolderProperties(subFID, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: mapi.ContainerClassContact}}); err != nil {
		t.Fatalf("set container class: %v", err)
	}
	makeContact(t, st, int64(mapi.PrivateFIDContacts), "Alan Turing", []string{"alan@example.test"}, nil)
	makeContact(t, st, int64(subFID), "Alan Turing", []string{"alan@example.test"}, nil)

	same, err := Scan(st, ScanOptions{CrossFolder: false, Threshold: 0.85})
	if err != nil {
		t.Fatalf("Scan same-folder: %v", err)
	}
	if len(same.Clusters) != 0 {
		t.Fatalf("same-folder clusters = %d, want 0", len(same.Clusters))
	}
	cross, err := Scan(st, ScanOptions{CrossFolder: true, Threshold: 0.85})
	if err != nil {
		t.Fatalf("Scan cross-folder: %v", err)
	}
	if len(cross.Clusters) != 1 || len(cross.Folders) != 2 {
		t.Fatalf("cross-folder = %d clusters, %d folders; want 1, 2", len(cross.Clusters), len(cross.Folders))
	}
}
