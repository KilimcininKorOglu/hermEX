package contactdedup

import (
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxvcard"
)

func TestMergeAndUndoMaintainCrossProtocolParity(t *testing.T) {
	st := openTestStore(t)
	id1 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Charlie Yilmaz",
		[]string{"charlie@hermex.test"},
		mapi.PropertyValues{{Tag: mapi.PrBusinessTelephoneNumber, Value: "+90 212 100 00 00"}})
	id2 := makeContact(t, st, int64(mapi.PrivateFIDContacts), "Charlie Y.",
		[]string{"charlie@hermex.test", "c.yilmaz@hermex.test"},
		mapi.PropertyValues{{Tag: mapi.PrTitle, Value: "Security Auditor"}})

	beforeIMAP, err := st.ListMessages(int64(mapi.PrivateFIDContacts))
	if err != nil {
		t.Fatalf("ListMessages contacts: %v", err)
	}
	_, beforeSeq, err := st.ListEWSEventsSince(0, 100)
	if err != nil {
		t.Fatalf("ListEWSEventsSince before: %v", err)
	}
	_, snap, err := Merge(st, MergeRequest{PrimaryID: id1, SecondaryIDs: []int64{id2}})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	assertCardDAVMerged(t, st, id1)
	if err := Undo(st, snap); err != nil {
		t.Fatalf("Undo: %v", err)
	}
	assertNoIMAPAndEWSEvents(t, st, id2, len(beforeIMAP), beforeSeq)
}

func assertCardDAVMerged(t *testing.T, st *objectstore.Store, id int64) {
	t.Helper()
	msg, err := st.OpenMessage(id)
	if err != nil {
		t.Fatalf("OpenMessage: %v", err)
	}
	vcf, err := oxvcard.Export(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("oxvcard.Export: %v", err)
	}
	text := string(vcf)
	if !strings.Contains(text, "TITLE:Security Auditor") || !strings.Contains(text, "EMAIL:c.yilmaz@hermex.test") {
		t.Fatalf("CardDAV export missing merged fields:\n%s", text)
	}
}

func assertNoIMAPAndEWSEvents(t *testing.T, st *objectstore.Store, secID int64, beforeCount int, beforeSeq int64) {
	t.Helper()
	afterIMAP, err := st.ListMessages(int64(mapi.PrivateFIDContacts))
	if err != nil || beforeCount != 0 || len(afterIMAP) != 0 {
		t.Fatalf("contacts leaked into IMAP index: before=%d after=%d err=%v", beforeCount, len(afterIMAP), err)
	}
	assertEWSDeleteCreateEvents(t, st, secID, beforeSeq)
}

func assertEWSDeleteCreateEvents(t *testing.T, st *objectstore.Store, secID int64, beforeSeq int64) {
	t.Helper()
	events, latestSeq, err := st.ListEWSEventsSince(beforeSeq, 50)
	if err != nil || latestSeq <= beforeSeq {
		t.Fatalf("ListEWSEventsSince seq=%d before=%d err=%v", latestSeq, beforeSeq, err)
	}
	sawDeleted := hasEWSEvent(events, secID, objectstore.EWSEventDeleted)
	sawCreated := hasEWSEvent(events, secID, objectstore.EWSEventCreated)
	if !sawDeleted || !sawCreated {
		t.Fatalf("expected EWS delete+create events for secondary %d, got %+v", secID, events)
	}
}

func hasEWSEvent(events []objectstore.EWSEvent, itemID int64, evType string) bool {
	for _, ev := range events {
		if ev.ItemID == itemID && ev.EventType == evType {
			return true
		}
	}
	return false
}
