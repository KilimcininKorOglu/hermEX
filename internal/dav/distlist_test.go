package dav

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxvcard"
)

func TestCardDAVDistListRoundTripAndWrappedPreserve(t *testing.T) {
	// Source: RFC 6350 KIND:group + RFC 6352 CardDAV + MS-OXOCNTC 2.2.2.
	// Verifies PUT/GET round-trip for KIND:group vCards and preservation of
	// opaque WrappedEntryId bytes when updating an Outlook-linked group via CardDAV.
	accs := seedMailbox(t)
	dir := accs[testUser].MailboxPath
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	urlPath := "/dav/addressbooks/" + testUser + "/contacts/team.vcf"
	card := "BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\nFN:Platform Team\r\n" +
		"MEMBER;CN=\"Alice Kaya\":mailto:alice@hermesdns.com\r\n" +
		"MEMBER;CN=\"Bob Demir\":mailto:bob@hermesdns.com\r\n" +
		"NOTE:Sync test note\r\nCATEGORIES:Team,Core\r\nUID:team-uid-1\r\nEND:VCARD\r\n"

	putResp := doFullStatus(t, ts, http.MethodPut, urlPath, card, map[string]string{"Content-Type": "text/vcard; charset=utf-8"})
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT KIND:group = %d", putResp.StatusCode)
	}

	getResp, gotCard := doFull(t, ts, http.MethodGet, urlPath, "", nil)
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET KIND:group = %d", getResp.StatusCode)
	}
	for _, want := range []string{"KIND:group", "FN:Platform Team", `MEMBER;CN="Alice Kaya":mailto:alice@hermesdns.com`, "NOTE:Sync test note", "UID:team-uid-1"} {
		if !strings.Contains(gotCard, want) {
			t.Fatalf("GET vCard missing %q:\n%s", want, gotCard)
		}
	}

	assertCardDAVWrappedEntryIDPreserved(t, ts, dir, urlPath)
}

func assertCardDAVWrappedEntryIDPreserved(t *testing.T, ts *httptest.Server, dir, urlPath string) {
	t.Helper()
	wrapped := []byte{0, 0, 0, 0, 0xC0, 0x91, 0xAD, 0xD3, 0x01, 0x02, 0x03}
	objID := seedDAVWrappedMember(t, dir, wrapped)

	upd := "BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\nFN:Platform Team v2\r\n" +
		"MEMBER:mailto:alice@hermesdns.com\r\n" +
		"NOTE:Updated note\r\nUID:team-uid-1\r\nEND:VCARD\r\n"
	if resp := doFullStatus(t, ts, http.MethodPut, urlPath, upd, map[string]string{"Content-Type": "text/vcard; charset=utf-8"}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("update PUT KIND:group = %d", resp.StatusCode)
	}

	st2, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestDAV(t, st2)
	after, err := st2.OpenMessage(objID)
	if err != nil {
		t.Fatal(err)
	}
	gotMembers := oxvcard.ReadDistListMembers(after, vcardOptions(st2))
	if len(gotMembers) != 1 || !bytes.Equal(gotMembers[0].EntryID, wrapped) || gotMembers[0].Name != "Alice Kaya" {
		t.Fatalf("WrappedEntryId/name lost on CardDAV PUT: %+v", gotMembers)
	}
}

func seedDAVWrappedMember(t *testing.T, dir string, wrapped []byte) int64 {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestDAV(t, st)
	opt := vcardOptions(st)
	objs, lErr := st.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if lErr != nil || len(objs) != 1 {
		t.Fatalf("contacts count = %d err=%v", len(objs), lErr)
	}
	msg, oErr := st.OpenMessage(objs[0].ID)
	if oErr != nil {
		t.Fatal(oErr)
	}
	members := oxvcard.ReadDistListMembers(msg, opt)
	members[0].EntryID = wrapped
	if wErr := oxvcard.WriteDistListProps(msg, opt, "Platform Team", members, nil); wErr != nil {
		t.Fatal(wErr)
	}
	if sErr := st.SetMessageProperties(objs[0].ID, msg.Props); sErr != nil {
		t.Fatal(sErr)
	}
	return objs[0].ID
}

func closeTestDAV(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}
