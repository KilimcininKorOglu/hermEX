package ews

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type testFindItemResp struct {
	Root struct {
		IndexedPagingOffset     *int `xml:"IndexedPagingOffset,attr"`
		TotalItemsInView        int  `xml:"TotalItemsInView,attr"`
		IncludesLastItemInRange bool `xml:"IncludesLastItemInRange,attr"`
		Items                   struct {
			Contacts          []struct{} `xml:"Contact"`
			DistributionLists []struct{} `xml:"DistributionList"`
		} `xml:"Items"`
	} `xml:"Body>FindItemResponse>ResponseMessages>FindItemResponseMessage>RootFolder"`
}

func TestFindItemPagesMixedContactsAndDistLists(t *testing.T) {
	// Source: MS-OXWSSRCH 2.2.4.6 (IndexedPageItemView) and MS-OXWSDLIST 2.2.4.
	// A Contacts folder holding both Contacts and DistributionLists must page
	// sequentially across both slices without panicking or duplicating items.
	dir := provisionedDir(t)
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	seedMixedContactsFolder(t, ts)
	assertMixedFindItemUnauth(t, ts)
	assertMixedFindItemPages(t, ts)
	assertMixedFindItemHostileViews(t, ts)
}

func seedMixedContactsFolder(t *testing.T, ts *httptest.Server) {
	t.Helper()
	for _, name := range []string{"Alice One", "Bob Two"} {
		out := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
			`<SavedItemFolderId><t:DistinguishedFolderId Id="contacts"/></SavedItemFolderId>`+
			`<Items><t:Contact><t:ItemClass>IPM.Contact</t:ItemClass><t:DisplayName>`+name+`</t:DisplayName></t:Contact></Items></CreateItem>`)
		wantContains(t, "create contact "+name, out, `ResponseClass="Success"`)
	}
	for _, name := range []string{"Core Group", "Ops Group"} {
		out := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
			`<SavedItemFolderId><t:DistinguishedFolderId Id="contacts"/></SavedItemFolderId>`+
			`<Items><t:DistributionList><t:DisplayName>`+name+`</t:DisplayName>`+
			`<t:Members><t:Member><t:Mailbox><t:EmailAddress>m@hermex.test</t:EmailAddress></t:Mailbox></t:Member></t:Members>`+
			`</t:DistributionList></Items></CreateItem>`)
		wantContains(t, "create distlist "+name, out, `ResponseClass="Success"`)
	}
}

func assertMixedFindItemUnauth(t *testing.T, ts *httptest.Server) {
	t.Helper()
	resp, out := soapPost(t, ts, mixedFindItemReq(""), false)
	wantEq(t, "unauth mixed FindItem status", resp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth mixed FindItem leaks contact", out, "Alice One")
	wantNotContains(t, "unauth mixed FindItem leaks group", out, "Core Group")
}

func assertMixedFindItemPages(t *testing.T, ts *httptest.Server) {
	t.Helper()
	all := decodeMixedFindItem(t, ts, "")
	wantEq(t, "all total", all.Root.TotalItemsInView, 4)
	wantEq(t, "all last", all.Root.IncludesLastItemInRange, true)
	wantEq(t, "all contacts", len(all.Root.Items.Contacts), 2)
	wantEq(t, "all distlists", len(all.Root.Items.DistributionLists), 2)

	mid := decodeMixedFindItem(t, ts, `<IndexedPageItemView MaxEntriesReturned="2" Offset="1" BasePoint="Beginning"/>`)
	wantEq(t, "mid total", mid.Root.TotalItemsInView, 4)
	wantEq(t, "mid last", mid.Root.IncludesLastItemInRange, false)
	wantPagingOffset(t, "mid offset", mid.Root.IndexedPagingOffset, 3)
	wantEq(t, "mid contacts", len(mid.Root.Items.Contacts), 1)
	wantEq(t, "mid distlists", len(mid.Root.Items.DistributionLists), 1)

	last := decodeMixedFindItem(t, ts, `<IndexedPageItemView MaxEntriesReturned="2" Offset="2" BasePoint="Beginning"/>`)
	wantEq(t, "last total", last.Root.TotalItemsInView, 4)
	wantEq(t, "last flag", last.Root.IncludesLastItemInRange, true)
	wantPagingOffset(t, "last offset", last.Root.IndexedPagingOffset, 4)
	wantEq(t, "last contacts", len(last.Root.Items.Contacts), 0)
	wantEq(t, "last distlists", len(last.Root.Items.DistributionLists), 2)

	fromEnd := decodeMixedFindItem(t, ts, `<IndexedPageItemView MaxEntriesReturned="2" Offset="0" BasePoint="End"/>`)
	wantEq(t, "end total", fromEnd.Root.TotalItemsInView, 4)
	wantEq(t, "end flag", fromEnd.Root.IncludesLastItemInRange, false)
	wantEq(t, "end contacts", len(fromEnd.Root.Items.Contacts), 0)
	wantEq(t, "end distlists", len(fromEnd.Root.Items.DistributionLists), 2)
}

func assertMixedFindItemHostileViews(t *testing.T, ts *httptest.Server) {
	t.Helper()
	cases := []struct {
		view string
		want int
	}{
		{`<IndexedPageItemView MaxEntriesReturned="2" Offset="-4" BasePoint="Beginning"/>`, 2},
		{`<IndexedPageItemView MaxEntriesReturned="2" Offset="99" BasePoint="Beginning"/>`, 0},
		{`<IndexedPageItemView MaxEntriesReturned="0" Offset="0" BasePoint="Beginning"/>`, 4},
		{`<IndexedPageItemView MaxEntriesReturned="-1" Offset="0" BasePoint="End"/>`, 4},
		{`<IndexedPageItemView MaxEntriesReturned="2" Offset="99" BasePoint="End"/>`, 0},
	}
	for _, tc := range cases {
		res := decodeMixedFindItem(t, ts, tc.view)
		got := len(res.Root.Items.Contacts) + len(res.Root.Items.DistributionLists)
		if got != tc.want {
			t.Errorf("view %s returned %d items, want %d", tc.view, got, tc.want)
		}
	}
}

func mixedFindItemReq(view string) string {
	return wrapRequest(`<FindItem Traversal="Shallow" xmlns="` + nsMessages + `">` +
		`<ItemShape><BaseShape>Default</BaseShape></ItemShape>` +
		view +
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts" xmlns:t="` + nsTypes + `"/></ParentFolderIds>` +
		`</FindItem>`)
}

func decodeMixedFindItem(t *testing.T, ts *httptest.Server, view string) testFindItemResp {
	t.Helper()
	resp, out := soapPost(t, ts, mixedFindItemReq(view), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("FindItem %q status = %d: %s", view, resp.StatusCode, out)
	}
	var parsed testFindItemResp
	if err := xml.NewDecoder(strings.NewReader(out)).Decode(&parsed); err != nil {
		t.Fatalf("decode FindItem %q: %v\n%s", view, err, out)
	}
	return parsed
}

func wantPagingOffset(t *testing.T, label string, got *int, want int) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: IndexedPagingOffset missing, want %d", label, want)
	}
	wantEq(t, label, *got, want)
}
