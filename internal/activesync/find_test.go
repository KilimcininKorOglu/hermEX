package activesync

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// findReq builds a Find request with a MailboxSearchCriterion over the given
// freetext, optionally carrying an Options>Range.
func findReq(freetext, rng string) *wbxml.Node {
	crit := []*wbxml.Node{
		wbxml.Elem(wbxml.FNDQuery, wbxml.Str(wbxml.FNDFreeText, freetext)),
	}
	if rng != "" {
		crit = append(crit, wbxml.Elem(wbxml.FNDOptions, wbxml.Str(wbxml.FNDRange, rng)))
	}
	return wbxml.Elem(wbxml.FNDFind,
		wbxml.Elem(wbxml.FNDExecuteSearch,
			wbxml.Elem(wbxml.FNDMailboxSearchCriterion, crit...)))
}

// findResponse returns the Response node of a Find reply.
func findResponse(t *testing.T, root *wbxml.Node) *wbxml.Node {
	t.Helper()
	resp := root.Child(wbxml.FNDResponse)
	if resp == nil {
		t.Fatal("Find reply carried no Response")
	}
	return resp
}

// TestFindMailbox proves a Find MailboxSearchCriterion matches a message and
// returns a Result carrying the email's Class, ServerId, CollectionId, and the
// Properties preview, under a Response naming the Mailbox store.
func TestFindMailbox(t *testing.T) {
	ts, dir := seededServer(t)
	seedInbox(t, dir, 2) // "Message 1/2": must not match, so Total proves the filter
	seedSearchMessage(t, dir, "Quarterly revenue report", "the body text")

	_, root := postCommand(t, ts, "Find", findReq("quarterly", ""))
	if s := root.ChildText(wbxml.FNDStatus); s != "1" {
		t.Fatalf("overall Status = %q, want 1", s)
	}
	resp := findResponse(t, root)
	if store := resp.ChildText(wbxml.IOStore); store != "Mailbox" {
		t.Errorf("Response Store = %q, want Mailbox", store)
	}
	if total := resp.ChildText(wbxml.FNDTotal); total != "1" {
		t.Errorf("Total = %q, want 1", total)
	}
	result := resp.Child(wbxml.FNDResult)
	if result == nil {
		t.Fatal("Find carried no Result")
	}
	if c := result.ChildText(wbxml.ASClass); c != "Email" {
		t.Errorf("Result Class = %q, want Email", c)
	}
	if result.ChildText(wbxml.ASServerID) == "" {
		t.Error("Result carried no ServerId")
	}
	if cid := result.ChildText(wbxml.ASCollectionID); cid != inboxID() {
		t.Errorf("Result CollectionId = %q, want %q", cid, inboxID())
	}
	props := result.Child(wbxml.FNDProperties)
	if props == nil {
		t.Fatal("Result carried no Properties")
	}
	if subj := props.ChildText(wbxml.EMSubject); subj != "Quarterly revenue report" {
		t.Errorf("Result Subject = %q, want the seeded subject", subj)
	}
}

// TestFindPaging proves the Options>Range slices the result set: three matches with
// Range "0-0" returns one Result but Total counts all three, and the returned Range
// reflects the page.
func TestFindPaging(t *testing.T) {
	ts, dir := seededServer(t)
	seedInbox(t, dir, 3) // subjects "Message 1/2/3"

	_, root := postCommand(t, ts, "Find", findReq("message", "0-0"))
	resp := findResponse(t, root)
	if total := resp.ChildText(wbxml.FNDTotal); total != "3" {
		t.Errorf("Total = %q, want 3 (all matches counted)", total)
	}
	if rng := resp.ChildText(wbxml.FNDRange); rng != "0-0" {
		t.Errorf("Range = %q, want 0-0 (one item returned)", rng)
	}
	n := 0
	for _, c := range resp.Children {
		if c.Tag == wbxml.FNDResult {
			n++
		}
	}
	if n != 1 {
		t.Errorf("Result count = %d, want 1 (Range 0-0)", n)
	}
}

// TestFindRefusesAnInvalidRange proves the MS-ASCMD Range (Find) grammar: m-n
// with 0 <= m <= n <= 999. A Range outside it fails validation, Status 2, rather
// than being served: 0-1000 would otherwise render every match in the mailbox
// in one reply, and a malformed one was silently replaced by the default.
func TestFindRefusesAnInvalidRange(t *testing.T) {
	ts, dir := seededServer(t)
	seedSearchMessage(t, dir, "Quarterly revenue report", "the body text")
	for _, rng := range []string{"0-1000", "0-99999999999999999999", "5-2", "-1-3", "abc", "0-", "0-x"} {
		_, root := postCommand(t, ts, "Find", findReq("quarterly", rng))
		if s := root.ChildText(wbxml.FNDStatus); s != "2" {
			t.Errorf("Range %q: Status = %q, want 2", rng, s)
		}
	}
	_, root := postCommand(t, ts, "Find", findReq("quarterly", "0-999"))
	if s := root.ChildText(wbxml.FNDStatus); s != "1" {
		t.Errorf("Range 0-999: Status = %q, want 1", s)
	}
}

func findGalReq(query, rng string, picOpts ...*wbxml.Node) *wbxml.Node {
	crit := []*wbxml.Node{
		wbxml.Str(wbxml.FNDQuery, query),
	}
	var opts []*wbxml.Node
	if rng != "" {
		opts = append(opts, wbxml.Str(wbxml.FNDRange, rng))
	}
	opts = append(opts, picOpts...)
	if len(opts) > 0 {
		crit = append(crit, wbxml.Elem(wbxml.FNDOptions, opts...))
	}
	return wbxml.Elem(wbxml.FNDFind,
		wbxml.Elem(wbxml.FNDExecuteSearch,
			wbxml.Elem(wbxml.FNDGalSearchCriterion, crit...)))
}

func findGalEmails(resp *wbxml.Node) []string {
	var out []string
	for _, c := range resp.Children {
		if c.Tag != wbxml.FNDResult {
			continue
		}
		if props := c.Child(wbxml.FNDProperties); props != nil {
			out = append(out, props.ChildText(wbxml.GALEmailAddress))
		}
	}
	return out
}

// TestFindGalSearch proves GALSearchCriterion queries the directory GAL and
// returns GAL results under Response>Store("GAL") with Total and Range.
func TestFindGalSearch(t *testing.T) {
	ts := galServer(t)

	httpResp, root := postCommand(t, ts, "Find", findGalReq("al", ""))
	wantEq(t, "http status", httpResp.StatusCode, 200)
	wantEq(t, "overall Status", root.ChildText(wbxml.FNDStatus), "1")
	resp := findResponse(t, root)
	wantEq(t, "Response Store", resp.ChildText(wbxml.IOStore), "GAL")
	wantEq(t, "Response Status", resp.ChildText(wbxml.FNDStatus), "1")
	wantEq(t, "Total", resp.ChildText(wbxml.FNDTotal), "2")
	wantEq(t, "Range", resp.ChildText(wbxml.FNDRange), "0-1")

	emails := findGalEmails(resp)
	wantEq(t, "matched email count", len(emails), 2)
}

// TestFindGalPaging verifies Range slicing and invalid Range rejection on GAL Find.
func TestFindGalPaging(t *testing.T) {
	ts := galServer(t)

	_, root := postCommand(t, ts, "Find", findGalReq("al", "0-0"))
	wantEq(t, "overall Status", root.ChildText(wbxml.FNDStatus), "1")
	resp := findResponse(t, root)
	wantEq(t, "Total", resp.ChildText(wbxml.FNDTotal), "2")
	wantEq(t, "Range", resp.ChildText(wbxml.FNDRange), "0-0")
	wantEq(t, "paged Result count", len(findGalEmails(resp)), 1)

	for _, bad := range []string{"0-1000", "5-2", "abc"} {
		_, badRoot := postCommand(t, ts, "Find", findGalReq("al", bad))
		if s := badRoot.ChildText(wbxml.FNDStatus); s != "2" {
			t.Errorf("GAL Find Range %q Status = %q, want 2", bad, s)
		}
	}
}

// TestFindGalNoMatch proves a GAL Find with no hits succeeds with Store="GAL",
// zero Results, and no Total/Range elements.
func TestFindGalNoMatch(t *testing.T) {
	ts := galServer(t)

	_, root := postCommand(t, ts, "Find", findGalReq("nonexistent-xyz", ""))
	wantEq(t, "overall Status", root.ChildText(wbxml.FNDStatus), "1")
	resp := findResponse(t, root)
	wantEq(t, "Response Store", resp.ChildText(wbxml.IOStore), "GAL")
	wantEq(t, "Response Status", resp.ChildText(wbxml.FNDStatus), "1")
	wantEq(t, "Result count", len(findGalEmails(resp)), 0)
	wantEq(t, "Total", resp.ChildText(wbxml.FNDTotal), "")
	wantEq(t, "Range", resp.ChildText(wbxml.FNDRange), "")
}

// TestFindGalValidation checks schema/option validation (Status 2) for missing
// Query, oversized Query (>256 chars), combined criteria, and invalid Picture caps.
func TestFindGalValidation(t *testing.T) {
	ts := galServer(t)

	cases := map[string]*wbxml.Node{
		"missing Query": wbxml.Elem(wbxml.FNDFind,
			wbxml.Elem(wbxml.FNDExecuteSearch, wbxml.Str(wbxml.FNDGalSearchCriterion, "alice"))),
		"oversized Query": findGalReq(strings.Repeat("a", 257), ""),
		"both criteria": wbxml.Elem(wbxml.FNDFind,
			wbxml.Elem(wbxml.FNDExecuteSearch,
				wbxml.Elem(wbxml.FNDMailboxSearchCriterion, wbxml.Elem(wbxml.FNDQuery, wbxml.Str(wbxml.FNDFreeText, "a"))),
				wbxml.Elem(wbxml.FNDGalSearchCriterion, wbxml.Str(wbxml.FNDQuery, "al")))),
		"MaxSize over 102400": findGalReq("al", "", wbxml.Elem(wbxml.FNDPicture, wbxml.Str(wbxml.FNDMaxSize, "102401"))),
		"negative MaxSize":    findGalReq("al", "", wbxml.Elem(wbxml.FNDPicture, wbxml.Str(wbxml.FNDMaxSize, "-1"))),
		"bad MaxPictures":     findGalReq("al", "", wbxml.Elem(wbxml.FNDPicture, wbxml.Str(wbxml.FNDMaxPictures, "nan"))),
	}
	for name, req := range cases {
		_, root := postCommand(t, ts, "Find", req)
		if got := root.ChildText(wbxml.FNDStatus); got != "2" {
			t.Errorf("%s: Status = %q, want 2", name, got)
		}
	}
}

// TestFindGalHiddenAndDirectoryFailure proves GAL Find passes HideFromGAL,
// omits hidden accounts (even by exact address), keeps HideFromResolve accounts
// visible, and reports Status 2 if the directory fails.
func TestFindGalHiddenAndDirectoryFailure(t *testing.T) {
	ts, asked := hidingServer(t, directory.HideFromGAL)
	httpResp, root := postCommand(t, ts, "Find", findGalReq("al", ""))
	wantEq(t, "http status", httpResp.StatusCode, 200)
	wantEq(t, "overall Status", root.ChildText(wbxml.FNDStatus), "1")
	wantEq(t, "hide bits asked", fmt.Sprint(*asked), fmt.Sprint([]uint32{directory.HideFromGAL}))
	resp := findResponse(t, root)
	wantEq(t, "visible addresses", strings.Join(findGalEmails(resp), ","), testUser)
	wantEq(t, "visible Total", resp.ChildText(wbxml.FNDTotal), "1")

	_, exactRoot := postCommand(t, ts, "Find", findGalReq("albert@hermex.test", ""))
	wantEq(t, "exact lookup for hidden account count", len(findGalEmails(findResponse(t, exactRoot))), 0)

	tsResolveOnly, _ := hidingServer(t, directory.HideFromResolve)
	_, resRoot := postCommand(t, tsResolveOnly, "Find", findGalReq("al", ""))
	wantEq(t, "HideFromResolve still visible count", len(findGalEmails(findResponse(t, resRoot))), 2)

	accs := failingGAL{directory.StaticAccounts{
		testUser: {Password: testPass, MailboxPath: filepath.Join(t.TempDir(), "alice")},
	}}
	failTS := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(failTS.Close)
	_, failRoot := postCommand(t, failTS, "Find", findGalReq("al", ""))
	wantEq(t, "directory failure Status", failRoot.ChildText(wbxml.FNDStatus), "2")
}

func seedGalPhotoUser(t *testing.T, dir string, photo []byte) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open photo store", err)
	defer mustClose(t, st)
	if len(photo) > 0 {
		mustNoErr(t, "set user photo", st.SetUserPhoto(photo))
	}
}

// TestFindGalPictureOptions verifies MS-ASCMD 2.2.3.135.1 Picture support in
// GAL Find: status 1 with GALData opaque bytes, 173 (no photo), 174 (too large),
// and 175 (MaxPictures limit reached).
func TestFindGalPictureOptions(t *testing.T) {
	rootDir := t.TempDir()
	aliceDir := filepath.Join(rootDir, "alice")
	albertDir := filepath.Join(rootDir, "albert")
	alexDir := filepath.Join(rootDir, "alex")

	smallPhoto := []byte("\x89PNG\r\n\x1a\nsmall")
	bigPhoto := bytes.Repeat([]byte("P"), 64)
	seedGalPhotoUser(t, aliceDir, smallPhoto)
	seedGalPhotoUser(t, albertDir, bigPhoto)
	seedGalPhotoUser(t, alexDir, nil)

	accs := directory.StaticAccounts{
		"alice@hermex.test":  {Password: testPass, MailboxPath: aliceDir},
		"albert@hermex.test": {Password: testPass, MailboxPath: albertDir},
		"alex@hermex.test":   {Password: testPass, MailboxPath: alexDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	picNode := wbxml.Elem(wbxml.FNDPicture,
		wbxml.Str(wbxml.FNDMaxSize, "32"),
		wbxml.Str(wbxml.FNDMaxPictures, "1"))
	_, root := postCommand(t, ts, "Find", findGalReq("al", "", picNode))
	wantEq(t, "overall Status", root.ChildText(wbxml.FNDStatus), "1")

	gotStatus := map[string]string{}
	gotBytes := map[string][]byte{}
	for _, r := range findResponse(t, root).Children {
		if r.Tag != wbxml.FNDResult {
			continue
		}
		props := r.Child(wbxml.FNDProperties)
		email := props.ChildText(wbxml.GALEmailAddress)
		pic := props.Child(wbxml.GALPicture)
		if pic == nil {
			t.Fatalf("%s missing GALPicture", email)
		}
		gotStatus[email] = pic.ChildText(wbxml.GALStatus)
		if data := pic.Child(wbxml.GALData); data != nil {
			gotBytes[email] = data.Opaque
		}
	}
	wantEq(t, "alice photo status", gotStatus["alice@hermex.test"], strconv.Itoa(rrPictureOK))
	if !bytes.Equal(gotBytes["alice@hermex.test"], smallPhoto) {
		t.Errorf("alice photo bytes = %x, want %x", gotBytes["alice@hermex.test"], smallPhoto)
	}
	wantEq(t, "albert oversized status", gotStatus["albert@hermex.test"], strconv.Itoa(rrPictureTooLarge))
	wantEq(t, "alex missing photo status", gotStatus["alex@hermex.test"], strconv.Itoa(rrPictureNone))

	// Limit of 1 picture when two entries have small photos reports 175 on the second.
	seedGalPhotoUser(t, alexDir, smallPhoto)
	_, limRoot := postCommand(t, ts, "Find", findGalReq("al", "", wbxml.Elem(wbxml.FNDPicture, wbxml.Str(wbxml.FNDMaxPictures, "1"))))
	statuses175 := 0
	for _, r := range findResponse(t, limRoot).Children {
		if r.Tag == wbxml.FNDResult && r.Child(wbxml.FNDProperties).Child(wbxml.GALPicture).ChildText(wbxml.GALStatus) == strconv.Itoa(rrPictureLimit) {
			statuses175++
		}
	}
	wantEq(t, "PictureLimitReached (175) count", statuses175, 2)
}

func TestFindGALCarriesOfficeWhenPresent(t *testing.T) {
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: testPass, MailboxPath: t.TempDir()},
		"alex@hermex.test":  {Password: testPass, MailboxPath: t.TempDir()},
	}
	gal := officeTestGAL{StaticAccounts: accs, offices: map[string]string{"alice@hermex.test": "Ankara Annex"}}
	ts := httptest.NewServer(NewServer(gal, gal, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	httpResp, root := postCommand(t, ts, "Find", findGalReq("al", ""))
	wantEq(t, "http status", httpResp.StatusCode, 200)
	resp := findResponse(t, root)
	got := map[string]string{}
	for i := range resp.Children {
		r := resp.Children[i]
		if r.Tag != wbxml.FNDResult {
			continue
		}
		p := r.Child(wbxml.FNDProperties)
		got[p.ChildText(wbxml.GALEmailAddress)] = p.ChildText(wbxml.GALOffice)
	}
	wantEq(t, "alice office", got["alice@hermex.test"], "Ankara Annex")
	wantEq(t, "alex empty office", got["alex@hermex.test"], "")
}
