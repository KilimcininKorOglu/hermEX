package activesync

import (
	"strconv"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
	"hermex/internal/wbxml"
)

func TestEASOmitsDistListFromContactsSyncAndFetch(t *testing.T) {
	// Source: MS-ASCNTC defines no DistributionList/ContactGroup schema; EAS must omit
	// IPM.DistList items from Contacts Sync, GetItemEstimate, and ItemOperations Fetch
	// while leaving the group intact in objectstore for Webmail/CardDAV/EWS/MAPI.
	_, dir := seededServer(t)
	seedContact(t, dir)
	dlID := seedDistList(t, dir)

	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	cid := contactsID()
	cs := &collectionState{Items: map[string]int64{}}
	est, _, err := estimateObjectCount(st, cid, int64(mapi.PrivateFIDContacts), "Contacts", filterTypeAll, cs)
	if err != nil {
		t.Fatal(err)
	}
	if got := est.Child(wbxml.GIECollection).ChildText(wbxml.GIEEstimate); got != "1" {
		t.Fatalf("GetItemEstimate = %q, want 1 (contact only)", got)
	}

	cmds, _, err := objectChangesFiltered(st, int64(mapi.PrivateFIDContacts), cs, 10, contactAppData, "Contacts", filterTypeAll, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 {
		t.Fatalf("Sync commands = %d, want 1 (IPM.DistList must be skipped)", len(cmds))
	}

	cls := objectClasses[int64(mapi.PrivateFIDContacts)]
	fetch := fetchObjectItem(st, cls, cid, strconv.FormatInt(dlID, 10), "", nil)
	if status := fetch.ChildText(wbxml.IOStatus); status != ioStatusNotFound {
		t.Fatalf("Fetch IPM.DistList status = %q, want %q", status, ioStatusNotFound)
	}

	if _, err := st.OpenMessage(dlID); err != nil {
		t.Fatalf("IPM.DistList must remain intact in store: %v", err)
	}
}

func seedDistList(t *testing.T, dir string) int64 {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	msg := &oxcmail.Message{}
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	if err := oxvcard.WriteDistListProps(msg, opt, "Hidden From EAS", []oxvcard.DistListMember{{Name: "Alice", Email: "alice@hermesdns.com"}}, nil); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), msg)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
