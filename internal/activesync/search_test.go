package activesync

import (
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// searchReq builds a Search request against the named store for the given query.
func searchReq(name, query string) *wbxml.Node {
	return wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, name),
			wbxml.Str(wbxml.SRQuery, query)))
}

// searchStore returns the Store node of a Search reply.
func searchStore(t *testing.T, root *wbxml.Node) *wbxml.Node {
	t.Helper()
	resp := root.Child(wbxml.SRResponse)
	if resp == nil {
		t.Fatal("Search reply carried no Response")
	}
	store := resp.Child(wbxml.SRStore)
	if store == nil {
		t.Fatal("Search Response carried no Store")
	}
	return store
}

// TestSearchGAL proves a GAL Search resolves a matching user into a Result with
// its display name and address, and reports the result Range and Total.
func TestSearchGAL(t *testing.T) {
	ts, _ := seededServer(t)

	_, root := postCommand(t, ts, "Search", searchReq("GAL", "alice"))
	wantEq(t, "the overall status", root.ChildText(wbxml.SRStatus), "1")
	store := searchStore(t, root)
	wantEq(t, "the store status", store.ChildText(wbxml.SRStatus), "1")
	wantEq(t, "the total", store.ChildText(wbxml.SRTotal), "1")
	wantEq(t, "the range", store.ChildText(wbxml.SRRange), "0-0")

	result := store.Child(wbxml.SRResult)
	if result == nil {
		t.Fatal("GAL search carried no Result")
	}
	props := result.Child(wbxml.SRProperties)
	if props == nil {
		t.Fatal("Result carried no Properties")
	}
	wantEq(t, "the result address", props.ChildText(wbxml.GALEmailAddress), testUser)
	if props.ChildText(wbxml.GALDisplayName) == "" {
		t.Error("Result carried no display name")
	}
	// Some clients refuse to render a GAL entry without these elements present.
	for _, tag := range []wbxml.Tag{wbxml.GALFirstName, wbxml.GALLastName} {
		if props.Child(tag) == nil {
			t.Errorf("Result is missing the element %v, which some clients require", tag)
		}
	}
}

// TestSearchGALMultiple proves a query matching two GAL users returns both
// Results with a correct Range ("0-1") and Total ("2"), the off-by-one a single
// match would hide.
func TestSearchGALMultiple(t *testing.T) {
	ts := galServer(t)

	resp, root := postCommand(t, ts, "Search", searchReq("GAL", "al"))
	wantEq(t, "http status", resp.StatusCode, 200)
	store := searchStore(t, root)
	if total := store.ChildText(wbxml.SRTotal); total != "2" {
		t.Errorf("Total = %q, want 2", total)
	}
	if rng := store.ChildText(wbxml.SRRange); rng != "0-1" {
		t.Errorf("Range = %q, want 0-1", rng)
	}
	n := 0
	for _, c := range store.Children {
		if c.Tag == wbxml.SRResult {
			n++
		}
	}
	if n != 2 {
		t.Errorf("Result count = %d, want 2", n)
	}
}

// withRange adds an Options>Range to a Search request's Store.
func withRange(req *wbxml.Node, rng string) *wbxml.Node {
	store := req.Child(wbxml.SRStore)
	store.Children = append(store.Children, wbxml.Elem(wbxml.SROptions, wbxml.Str(wbxml.SRRange, rng)))
	return req
}

// TestSearchRangeFollowsTheGrammar proves the [MS-ASCMD] 2.2.3.143.3 Range
// (Search) rules for the device's value, on both stores: "m-n" with zero-based
// indexes, at most 100 rows (more is Store Status 12, maximum range exceeded),
// and a value that is not m-n with m <= n is an invalid parameter (Status 2,
// [MS-ASCMD] 2.2.3.177.13), never silently read as the default page.
func TestSearchRangeFollowsTheGrammar(t *testing.T) {
	ts, _ := seededServer(t)
	cases := []struct{ rng, want string }{
		{"0-99", "1"},
		{"100-199", "1"},
		{"0-100", "12"},
		{"0-99999999", "12"},
		{"5-2", "2"},
		{"abc", "2"},
		{"-1-5", "2"},
		{"0-x", "2"},
		// Indexes a device could not mean: an int overflow on hi+1, and an index
		// past any address book, are invalid, never a panic or a million-row scan.
		{"9223372036854775800-9223372036854775807", "2"},
		{"1000000-1000099", "2"},
	}
	for _, c := range cases {
		for _, req := range []*wbxml.Node{mailboxSearchReq("anything"), searchReq("GAL", "alice")} {
			name := req.Child(wbxml.SRStore).ChildText(wbxml.SRName)
			_, root := postCommand(t, ts, "Search", withRange(req, c.rng))
			wantEq(t, name+" store Status for Range "+c.rng, searchStore(t, root).ChildText(wbxml.SRStatus), c.want)
		}
	}
}

// TestSearchGALReturnsTheRangeAsked proves a GAL Range names the rows returned:
// "1-1" over two matches returns only the second, reported as Range 1-1 with the
// Total of both.
func TestSearchGALReturnsTheRangeAsked(t *testing.T) {
	ts := galServer(t)
	_, root := postCommand(t, ts, "Search", withRange(searchReq("GAL", "al"), "1-1"))
	store := searchStore(t, root)
	wantEq(t, "the Range", store.ChildText(wbxml.SRRange), "1-1")
	wantEq(t, "the Total", store.ChildText(wbxml.SRTotal), "2")
	n := 0
	for _, c := range store.Children {
		if c.Tag == wbxml.SRResult {
			n++
		}
	}
	wantEq(t, "the Results returned", n, 1)
	// The row is the second one, not the first under another label: 0-0 and 1-1
	// name different entries.
	_, first := postCommand(t, ts, "Search", withRange(searchReq("GAL", "al"), "0-0"))
	if a, b := galResultAddress(t, first), galResultAddress(t, root); a == b {
		t.Errorf("Range 1-1 returned %q, the same entry as Range 0-0", b)
	}
}

// galResultAddress returns the address of a GAL Search reply's first Result.
func galResultAddress(t *testing.T, root *wbxml.Node) string {
	t.Helper()
	result := searchStore(t, root).Child(wbxml.SRResult)
	if result == nil || result.Child(wbxml.SRProperties) == nil {
		t.Fatal("GAL search carried no Result")
	}
	return result.Child(wbxml.SRProperties).ChildText(wbxml.GALEmailAddress)
}

// TestSearchGALTotalCountsPastTheRange proves Total is every match, not the rows
// read for the page: a Range of 0-0 over two matches returns one Result with a
// Total of 2, so the device knows to ask for more ([MS-ASCMD] 2.2.3.181 Total).
func TestSearchGALTotalCountsPastTheRange(t *testing.T) {
	ts := galServer(t)
	_, root := postCommand(t, ts, "Search", withRange(searchReq("GAL", "al"), "0-0"))
	store := searchStore(t, root)
	wantEq(t, "the Range", store.ChildText(wbxml.SRRange), "0-0")
	wantEq(t, "the Total", store.ChildText(wbxml.SRTotal), "2")
}

// TestSearchGALNoMatch proves a GAL Search that matches nothing reports a
// successful store with no Result and no Total.
func TestSearchGALNoMatch(t *testing.T) {
	ts, _ := seededServer(t)

	_, root := postCommand(t, ts, "Search", searchReq("GAL", "no-such-user"))
	store := searchStore(t, root)
	if s := store.ChildText(wbxml.SRStatus); s != "1" {
		t.Errorf("store Status = %q, want 1 (an empty search still succeeds)", s)
	}
	if store.Child(wbxml.SRResult) != nil {
		t.Error("an empty GAL search must carry no Result")
	}
	if store.ChildText(wbxml.SRTotal) != "" {
		t.Error("an empty GAL search must carry no Total")
	}
}

// TestSearchUnsupportedStore proves a DocumentLibrary search (hermEX has no
// document store) reports a request-invalid store status rather than a false empty
// success.
func TestSearchUnsupportedStore(t *testing.T) {
	ts, _ := seededServer(t)

	_, root := postCommand(t, ts, "Search", searchReq("DocumentLibrary", "anything"))
	if s := root.ChildText(wbxml.SRStatus); s != "1" {
		t.Fatalf("overall Status = %q, want 1", s)
	}
	store := searchStore(t, root)
	if s := store.ChildText(wbxml.SRStatus); s != "2" {
		t.Errorf("unsupported-store Status = %q, want 2 (request invalid)", s)
	}
}

// mailboxSearchReq builds a Store=Mailbox Search with the freetext nested in
// Query>And, the shape a device sends.
func mailboxSearchReq(freetext string) *wbxml.Node {
	return wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, "Mailbox"),
			wbxml.Elem(wbxml.SRQuery,
				wbxml.Elem(wbxml.SRAnd,
					wbxml.Str(wbxml.SRFreeText, freetext)))))
}

// seedSearchMessage appends one message with the given subject and body to the
// mailbox's Inbox, for a Mailbox-search match.
func seedSearchMessage(t *testing.T, dir, subject, body string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	raw := "From: sender@hermex.test\r\nTo: alice@hermex.test\r\nSubject: " + subject +
		"\r\nDate: Mon, 15 Jun 2026 09:00:00 +0000\r\nMessage-ID: <s1@hermex.test>\r\n\r\n" + body + "\r\n"
	when := time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), when, 0); err != nil {
		t.Fatal(err)
	}
}

// TestSearchMailbox proves a Store=Mailbox search matches a message on its subject
// and returns a Result carrying the email's Class, a LongId, the CollectionId, and
// the listing Properties the device renders.
func TestSearchMailbox(t *testing.T) {
	ts, dir := seededServer(t)
	seedSearchMessage(t, dir, "Quarterly revenue report", "the body text")

	_, root := postCommand(t, ts, "Search", mailboxSearchReq("quarterly"))
	if s := root.ChildText(wbxml.SRStatus); s != "1" {
		t.Fatalf("overall Status = %q, want 1", s)
	}
	store := searchStore(t, root)
	if s := store.ChildText(wbxml.SRStatus); s != "1" {
		t.Errorf("store Status = %q, want 1", s)
	}
	if total := store.ChildText(wbxml.SRTotal); total != "1" {
		t.Errorf("Total = %q, want 1", total)
	}
	result := store.Child(wbxml.SRResult)
	if result == nil {
		t.Fatal("mailbox search carried no Result")
	}
	if c := result.ChildText(wbxml.ASClass); c != "Email" {
		t.Errorf("Result Class = %q, want Email", c)
	}
	if result.ChildText(wbxml.SRLongId) == "" {
		t.Error("Result carried no LongId")
	}
	if cid := result.ChildText(wbxml.ASCollectionID); cid != inboxID() {
		t.Errorf("Result CollectionId = %q, want %q", cid, inboxID())
	}
	props := result.Child(wbxml.SRProperties)
	if props == nil {
		t.Fatal("Result carried no Properties")
	}
	if subj := props.ChildText(wbxml.EMSubject); subj != "Quarterly revenue report" {
		t.Errorf("Result Subject = %q, want the seeded subject", subj)
	}
}

// TestSearchMailboxBody proves a Store=Mailbox search matches on the message body
// when the subject and sender do not, the second pass the webmail search also runs.
func TestSearchMailboxBody(t *testing.T) {
	ts, dir := seededServer(t)
	seedSearchMessage(t, dir, "Lunch plans", "let us discuss the pelican migration")

	_, root := postCommand(t, ts, "Search", mailboxSearchReq("pelican"))
	store := searchStore(t, root)
	if total := store.ChildText(wbxml.SRTotal); total != "1" {
		t.Errorf("Total = %q, want 1 (matched on body)", total)
	}
}

// TestSearchMailboxNoMatch proves a Store=Mailbox search that matches nothing
// reports a successful store with no Result and no Total.
func TestSearchMailboxNoMatch(t *testing.T) {
	ts, dir := seededServer(t)
	seedSearchMessage(t, dir, "Quarterly revenue report", "the body text")

	_, root := postCommand(t, ts, "Search", mailboxSearchReq("no-such-term-xyz"))
	store := searchStore(t, root)
	if s := store.ChildText(wbxml.SRStatus); s != "1" {
		t.Errorf("store Status = %q, want 1 (an empty search still succeeds)", s)
	}
	if store.Child(wbxml.SRResult) != nil {
		t.Error("an empty mailbox search must carry no Result")
	}
	if store.ChildText(wbxml.SRTotal) != "" {
		t.Error("an empty mailbox search must carry no Total")
	}
}

type officeTestGAL struct {
	directory.StaticAccounts
	offices map[string]string
}

func (g officeTestGAL) SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error) {
	base, err := g.StaticAccounts.SearchGAL(caller, query, limit, hide)
	if err != nil {
		return nil, err
	}
	for i := range base {
		base[i].OfficeLocation = g.offices[base[i].Address]
	}
	return base, nil
}

func TestSearchGALCarriesOfficeWhenPresent(t *testing.T) {
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: testPass, MailboxPath: t.TempDir()},
		"alex@hermex.test":  {Password: testPass, MailboxPath: t.TempDir()},
	}
	gal := officeTestGAL{StaticAccounts: accs, offices: map[string]string{"alice@hermex.test": "Istanbul HQ"}}
	ts := httptest.NewServer(NewServer(gal, gal, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	resp, root := postCommand(t, ts, "Search", searchReq("GAL", "al"))
	wantEq(t, "http status", resp.StatusCode, 200)
	store := searchStore(t, root)
	got := map[string]string{}
	for i := range store.Children {
		c := store.Children[i]
		if c.Tag != wbxml.SRResult {
			continue
		}
		p := c.Child(wbxml.SRProperties)
		got[p.ChildText(wbxml.GALEmailAddress)] = p.ChildText(wbxml.GALOffice)
	}
	wantEq(t, "alice office", got["alice@hermex.test"], "Istanbul HQ")
	wantEq(t, "alex empty office", got["alex@hermex.test"], "")
}
