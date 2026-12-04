package nspi

import (
	"testing"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

// anrFilter builds the PR_ANR restriction Outlook sends to GetMatches as an
// alternative to ResolveNamesW.
func anrFilter(token string) mapi.Restriction {
	return mapi.Restriction{
		Type: mapi.ResProperty,
		Value: mapi.PropertyRestriction{
			Relop:   mapi.RelopEQ,
			PropTag: mapi.PrAnr,
			PropVal: mapi.TaggedPropVal{Tag: mapi.PrAnr, Value: token},
		},
	}
}

// buildGetMatches frames a GetMatches request: reserved1 + a STAT + an (empty)
// input-MId list + a reserved word + an optional filter + no property name + the
// row-count cap + an optional column set + an empty auxiliary buffer.
func buildGetMatches(st stat, filter *mapi.Restriction, rowCount uint32, cols []mapi.PropTag) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0) // reserved1
	p.Uint8(1)  // hasStat
	pushStat(p, st)
	p.Uint8(0)  // hasInMids = 0
	p.Uint32(0) // reserved
	if filter == nil {
		p.Uint8(0)
	} else {
		p.Uint8(1)
		mustPush(p.Restriction(*filter))
	}
	p.Uint8(0) // hasPropName = 0
	p.Uint32(rowCount)
	if cols == nil {
		p.Uint8(0)
	} else {
		p.Uint8(1)
		mustPush(p.PropTagsLong(cols))
	}
	p.Uint32(0) // cb_auxin
	return p.Bytes()
}

// decodeGetMatches reads a GetMatches response: result, the always-present STAT,
// the matched MIds, and the projected rows.
func decodeGetMatches(t *testing.T, resp []byte) (result uint32, mids []uint32, st stat, rows []mapi.PropertyValues) {
	t.Helper()
	p := ext.NewPull(resp, abkFlags)
	if status := mustU32(t, p, "status"); status != 0 {
		t.Fatalf("status = %#x, want 0", status)
	}
	result = mustU32(t, p, "result")
	if m := mustU8(t, p, "STAT marker"); m != 0xFF {
		t.Fatalf("STAT marker = %#x, want 0xFF (always present)", m)
	}
	var err error
	if st, err = pullStat(p); err != nil {
		t.Fatal(err)
	}
	if mustU8(t, p, "mids marker") == 0 {
		wantEq(t, "the row set marker (failure carries a second 0)", mustU8(t, p, "row set marker"), uint8(0))
		return result, nil, st, nil
	}
	mtags, err := p.PropTagsLong()
	if err != nil {
		t.Fatal(err)
	}
	mids = make([]uint32, len(mtags))
	for i, m := range mtags {
		mids[i] = uint32(m)
	}
	wantEq(t, "the row set marker", mustU8(t, p, "row set marker"), uint8(0xFF))
	cols, err := p.PropTagsLong()
	if err != nil {
		t.Fatal(err)
	}
	n := mustU32(t, p, "row count")
	for range n {
		rows = append(rows, decodeRow(t, p, cols))
	}
	return result, mids, st, rows
}

// TestGetMatchesAnr proves a PR_ANR restriction matches by SMTP/display
// substring, returns the matched MId, projects its row, and reports the
// bookmark (container_id := cur_rec) in the updated STAT.
func TestGetMatchesAnr(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test")
	f := anrFilter("alice")
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: sortTypeDisplayName, curRec: midBeginningOfTable, codePage: 1252}, &f, 50, nil), testCaller))
	if result != ecSuccess {
		t.Fatalf("result = %#x, want ecSuccess", result)
	}
	if len(mids) != 1 || mids[0] != midBase {
		t.Fatalf("mids = %#x, want [%#x] (alice)", mids, midBase)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if v, ok := rows[0].Get(mapi.PrSmtpAddress); !ok || v != "alice@hermex.test" {
		t.Errorf("row SMTP = %v (ok=%v), want alice", v, ok)
	}
	if st.containerID != st.curRec {
		t.Errorf("container_id = %#x, want cur_rec %#x (bookmark, point 16)", st.containerID, st.curRec)
	}
}

// TestGetMatchesRowCountCap proves the row-count cap bounds the match set: a
// token matching every entry returns only the first `requested` MIds.
func TestGetMatchesRowCountCap(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	f := anrFilter("@hermex.test") // matches all three
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: sortTypeDisplayName, codePage: 1252}, &f, 2, nil), testCaller))
	if result != ecSuccess {
		t.Fatalf("result = %#x, want ecSuccess", result)
	}
	if len(mids) != 2 || len(rows) != 2 {
		t.Errorf("mids = %d, rows = %d, want 2 (capped at rowCount)", len(mids), len(rows))
	}
	if st.containerID != st.curRec {
		t.Errorf("container_id = %#x, want cur_rec %#x", st.containerID, st.curRec)
	}
}

// TestGetMatchesExistAll proves a RES_EXIST{PR_ENTRYID} restriction yields the
// whole GAL, the documented equivalent of iterating with QueryRows.
func TestGetMatchesExistAll(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	f := mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PrEntryID}}
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: sortTypeDisplayName, codePage: 1252}, &f, 50, nil), testCaller))
	if result != ecSuccess {
		t.Fatalf("result = %#x, want ecSuccess", result)
	}
	if len(mids) != 3 || len(rows) != 3 {
		t.Errorf("mids = %d, rows = %d, want 3 (all entries exist)", len(mids), len(rows))
	}
	if st.containerID != st.curRec {
		t.Errorf("container_id = %#x, want cur_rec %#x", st.containerID, st.curRec)
	}
}

// TestGetMatchesAnrEqualsResolve encodes the invariant the protocol relies on:
// for a uniquely-resolving token, GetMatches and ResolveNamesW agree on the
// matched entry, because both run the same matchesToken predicate.
func TestGetMatchesAnrEqualsResolve(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	const token = "carol"
	f := anrFilter(token)
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: sortTypeDisplayName, codePage: 1252}, &f, 50, nil), testCaller))
	if result != ecSuccess {
		t.Fatalf("result = %#x, want ecSuccess", result)
	}
	if len(rows) != 1 || st.containerID != st.curRec {
		t.Errorf("rows = %d, container_id = %#x, cur_rec = %#x", len(rows), st.containerID, st.curRec)
	}

	wantMID, status := s.snapshot(testCaller).resolve(token)
	if status != midResolved {
		t.Fatalf("resolve(%q) status = %#x, want midResolved", token, status)
	}
	if len(mids) != 1 || mids[0] != wantMID {
		t.Errorf("GetMatches mids = %#x, want [%#x] (must agree with resolve)", mids, wantMID)
	}
}

// TestGetMatchesSortTypeRejected proves a non-display-name sort is unsupported.
func TestGetMatchesSortTypeRejected(t *testing.T) {
	s := testGAL("alice@hermex.test")
	f := anrFilter("alice")
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: 0x99, codePage: 1252}, &f, 50, nil), testCaller))
	if result != ecNotSupported {
		t.Errorf("result = %#x, want ecNotSupported", result)
	}
	if mids != nil || rows != nil || st.sortType != 0x99 {
		t.Errorf("unexpected payload on error: mids=%v rows=%v sortType=%#x", mids, rows, st.sortType)
	}
}

// TestGetMatchesUnicodeRejected proves a CP_WINUNICODE GetMatches is refused.
func TestGetMatchesUnicodeRejected(t *testing.T) {
	s := testGAL("alice@hermex.test")
	f := anrFilter("alice")
	result, mids, st, rows := decodeGetMatches(t, s.GetMatches(buildGetMatches(
		stat{sortType: sortTypeDisplayName, codePage: cpWinUnicode}, &f, 50, nil), testCaller))
	if result != ecNotSupported {
		t.Errorf("result = %#x, want ecNotSupported", result)
	}
	if mids != nil || rows != nil || st.codePage != cpWinUnicode {
		t.Errorf("unexpected payload on error: mids=%v rows=%v codePage=%#x", mids, rows, st.codePage)
	}
}

// TestMatchNodeLogic unit-tests the boolean restriction combinators against a
// single user: AND requires all, OR requires any, NOT inverts.
func TestMatchNodeLogic(t *testing.T) {
	u := galUser{mid: midBase, display: "Alice Smith", smtp: "alice@hermex.test"}
	hit := anrFilter("alice")
	miss := anrFilter("zzz")

	cases := []struct {
		name string
		res  mapi.Restriction
		want bool
	}{
		{"and-both", mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{hit, hit}}, true},
		{"and-one-miss", mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{hit, miss}}, false},
		{"or-one-hit", mapi.Restriction{Type: mapi.ResOr, Value: []mapi.Restriction{miss, hit}}, true},
		{"or-all-miss", mapi.Restriction{Type: mapi.ResOr, Value: []mapi.Restriction{miss, miss}}, false},
		{"not-miss", mapi.Restriction{Type: mapi.ResNot, Value: miss}, true},
		{"not-hit", mapi.Restriction{Type: mapi.ResNot, Value: hit}, false},
	}
	for _, c := range cases {
		if got := matchNode(u, &c.res); got != c.want {
			t.Errorf("%s: matchNode = %v, want %v", c.name, got, c.want)
		}
	}
}

func buildGetMatchesWithInMids(st stat, inmids []uint32, filter *mapi.Restriction, rowCount uint32, cols []mapi.PropTag) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0) // reserved1
	p.Uint8(1)  // hasStat
	pushStat(p, st)
	if len(inmids) == 0 {
		p.Uint8(0)
	} else {
		p.Uint8(1)
		mustPush(midArray(p, inmids))
	}
	p.Uint32(0) // reserved
	if filter == nil {
		p.Uint8(0)
	} else {
		p.Uint8(1)
		mustPush(p.Restriction(*filter))
	}
	p.Uint8(0) // hasPropName = 0
	p.Uint32(rowCount)
	if cols == nil {
		p.Uint8(0)
	} else {
		p.Uint8(1)
		mustPush(p.PropTagsLong(cols))
	}
	p.Uint32(0) // cb_auxin
	return p.Bytes()
}

type extendedGAL struct {
	maskedGAL
	members   map[string][]string
	delegates map[string][]string
	props     map[string]map[uint32]string
}

func (e extendedGAL) BrowseMListMembers(listAddr string) ([]string, bool, error) {
	mem, ok := e.members[listAddr]
	return mem, ok, nil
}

func (e extendedGAL) Delegates(userAddr string) ([]string, error) {
	return e.delegates[userAddr], nil
}

func (e extendedGAL) UpdatePublicDelegates(string, func([]string) []string) error { return nil }
func (e extendedGAL) UpdateMembers(string, func([]string) []string) (bool, error) {
	return true, nil
}

func (e extendedGAL) GetUserProperties(username string) (map[uint32]string, error) {
	return e.props[username], nil
}

func newExtendedTestServer() (*Server, gal) {
	src := extendedGAL{
		maskedGAL: maskedGAL{
			{DisplayName: "Alice", PhoneticDisplayName: "Zebra", Address: "alice@hermex.test", DisplayType: rtUser},
			{DisplayName: "Bob", PhoneticDisplayName: "Alpha", Address: "bob@hermex.test", DisplayType: rtUser, Capacity: 0},
			{DisplayName: "Boardroom", PhoneticDisplayName: "Boardroom", Address: "room@hermex.test", DisplayType: rtRoom, Capacity: 12},
			{DisplayName: "EngList", Address: "eng@hermex.test", DisplayType: rtDistList, ListType: 0, Owner: "alice@hermex.test"},
			{DisplayName: "AllList", Address: "all@hermex.test", DisplayType: rtDistList, ListType: 2, Owner: "alice@hermex.test"},
		},
		members: map[string][]string{
			"eng@hermex.test": {"alice@hermex.test"},
		},
		delegates: map[string][]string{
			"alice@hermex.test": {"bob@hermex.test"},
		},
		props: map[string]map[uint32]string{
			"alice@hermex.test": {uint32(mapi.PrTitle): "Lead", uint32(mapi.PrDepartmentName): "R&D"},
		},
	}
	s := NewServer(src, testGUID)
	return s, s.snapshot(testCaller)
}

func runGetMatchesFilter(t *testing.T, s *Server, filter *mapi.Restriction) []uint32 {
	t.Helper()
	r := s.getMatchesCore(getMatchesRequest{
		stat:     stat{sortType: sortTypeDisplayName, codePage: 1252},
		filter:   filter,
		rowCount: 50,
	}, testCaller)
	if r.result != ecSuccess {
		t.Fatalf("getMatchesCore result = %#x, want ecSuccess", r.result)
	}
	return r.mids
}

func mustAddrMID(t *testing.T, g gal, addr string) uint32 {
	t.Helper()
	mid, ok := g.byAddress(addr)
	if !ok {
		t.Fatalf("%q not found in test GAL", addr)
	}
	return mid
}

// TestGetMatchesExtendedRestrictions verifies ResContent, ResPropCompare, ResBitmask,
// ResSize, ResSub, RelopMemberOfDL, and profile property filters.
func TestGetMatchesExtendedRestrictions(t *testing.T) {
	s, g := newExtendedTestServer()
	aliceMID := mustAddrMID(t, g, "alice@hermex.test")
	bobMID := mustAddrMID(t, g, "bob@hermex.test")
	engMID := mustAddrMID(t, g, "eng@hermex.test")
	allMID := mustAddrMID(t, g, "all@hermex.test")
	engEID := permanentEntryID(dtDistlist, userDN("eng@hermex.test"))

	cases := []struct {
		name string
		res  mapi.Restriction
		want []uint32
	}{
		{"content-prefix-word", mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{FuzzyLevel: 0x00010010, PropTag: mapi.PrDisplayName, PropVal: mapi.TaggedPropVal{Tag: mapi.PrDisplayName, Value: "ali"}}}, []uint32{aliceMID}},
		{"bitmask-nez-distlist", mapi.Restriction{Type: mapi.ResBitmask, Value: mapi.BitmaskRestriction{Relop: mapi.BmrNez, PropTag: mapi.PrDisplayType, Mask: 0x01}}, []uint32{allMID, engMID}},
		{"size-eq-15-smtp", mapi.Restriction{Type: mapi.ResSize, Value: mapi.SizeRestriction{Relop: mapi.RelopEQ, PropTag: mapi.PrSmtpAddress, Size: 15}}, []uint32{allMID, bobMID, engMID}},
		{"member-of-dl", mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{Relop: mapi.RelopMemberOfDL, PropTag: mapi.PrEntryID, PropVal: mapi.TaggedPropVal{Tag: mapi.PrEntryID, Value: engEID}}}, []uint32{aliceMID}},
		{"sub-member-alice", mapi.Restriction{Type: mapi.ResSub, Value: mapi.SubRestriction{SubObject: uint32(mapi.PrEmsAbMember), Res: anrFilter("alice")}}, []uint32{engMID}},
		{"sub-delegate-bob", mapi.Restriction{Type: mapi.ResSub, Value: mapi.SubRestriction{SubObject: uint32(mapi.PrEmsAbPublicDelegates), Res: anrFilter("bob")}}, []uint32{aliceMID}},
		{"profile-title", mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{Relop: mapi.RelopEQ, PropTag: mapi.PrTitle, PropVal: mapi.TaggedPropVal{Tag: mapi.PrTitle, Value: "Lead"}}}, []uint32{aliceMID}},
	}
	for _, tc := range cases {
		mids := runGetMatchesFilter(t, s, &tc.res)
		if !uint32SlicesEqual(mids, tc.want) {
			t.Errorf("%s: mids = %#x, want %#x", tc.name, mids, tc.want)
		}
	}
}

func uint32SlicesEqual(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestGetMatchesComparePropsAndInMids verifies ResPropCompare across all entries
// and pInMids explicit table narrowing.
func TestGetMatchesComparePropsAndInMids(t *testing.T) {
	s, g := newExtendedTestServer()
	bobMID := mustAddrMID(t, g, "bob@hermex.test")
	roomMID := mustAddrMID(t, g, "room@hermex.test")

	cmpRes := mapi.Restriction{Type: mapi.ResPropCompare, Value: mapi.ComparePropsRestriction{
		Relop: mapi.RelopEQ, PropTag1: mapi.PrDisplayName, PropTag2: mapi.PrTransmitableDisplayName,
	}}
	if mids := runGetMatchesFilter(t, s, &cmpRes); len(mids) != 5 {
		t.Errorf("compareprops display==trans: got %d matches, want 5", len(mids))
	}

	exAll := mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PrEntryID}}
	raw := s.GetMatches(buildGetMatchesWithInMids(stat{sortType: sortTypeDisplayName, codePage: 1252}, []uint32{bobMID, roomMID}, &exAll, 50, nil), "alice@hermex.test")
	resCode, gotInMids, stOut, rowsOut := decodeGetMatches(t, raw)
	if resCode != ecSuccess || !uint32SlicesEqual(gotInMids, []uint32{roomMID, bobMID}) || len(rowsOut) != 2 || stOut.containerID != stOut.curRec {
		t.Errorf("pInMids narrowed = (res %#x, mids %#x, rows %d), want [%#x %#x]", resCode, gotInMids, len(rowsOut), roomMID, bobMID)
	}
}

// TestGetMatchesRestrictionEdgeAndHostile covers fuzzy binary/diacritics,
// boolean relop guards, ResComment/ResNull, and invalid bitmask operators.
func TestGetMatchesRestrictionEdgeAndHostile(t *testing.T) {
	eid := permanentEntryID(dtMailuser, userDN("alice@hermex.test"))
	u := galUser{mid: midBase, display: "Élodie Café", smtp: "alice@hermex.test"}

	contentLoose := mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: nspiFLSubstring | nspiFLLoose, PropTag: mapi.PrDisplayName, PropVal: mapi.TaggedPropVal{Tag: mapi.PrDisplayName, Value: "elodie cafe"},
	}}
	if !matchNode(u, &contentLoose) {
		t.Error("FL_LOOSE failed to match diacritic string")
	}

	binPrefix := mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: nspiFLPrefix, PropTag: mapi.PrEntryID, PropVal: mapi.TaggedPropVal{Tag: mapi.PrEntryID, Value: eid[:16]},
	}}
	if !matchNode(u, &binPrefix) {
		t.Error("PtBinary FL_PREFIX failed to match EntryID prefix")
	}

	badRelopBM := mapi.Restriction{Type: mapi.ResBitmask, Value: mapi.BitmaskRestriction{Relop: mapi.BitmaskRelop(9), PropTag: mapi.PrDisplayType, Mask: 0x01}}
	if matchNode(u, &badRelopBM) {
		t.Error("invalid bitmask relop matched")
	}

	resNull := mapi.Restriction{Type: mapi.ResNull}
	if !matchNode(u, &resNull) {
		t.Error("ResNull must evaluate true")
	}
	resComment := mapi.Restriction{Type: mapi.ResComment, Value: mapi.CommentRestriction{Res: &contentLoose}}
	if !matchNode(u, &resComment) {
		t.Error("ResComment child did not match")
	}
}

// TestGetMatchesPhoneticSort verifies SortTypePhoneticDisplayName ordering.
func TestGetMatchesPhoneticSort(t *testing.T) {
	s, g := newExtendedTestServer()
	aliceMID := mustAddrMID(t, g, "alice@hermex.test")
	bobMID := mustAddrMID(t, g, "bob@hermex.test")
	exAll := mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PrEntryID}}
	raw := s.GetMatches(buildGetMatches(stat{sortType: sortTypePhoneticDisplayName, codePage: 1252}, &exAll, 50, nil), "alice@hermex.test")
	resPh, phMIDs, stOut, rowsOut := decodeGetMatches(t, raw)
	bobIdx, aliceIdx := indexOfMID(phMIDs, bobMID), indexOfMID(phMIDs, aliceMID)
	if resPh != ecSuccess || bobIdx < 0 || aliceIdx < 0 || bobIdx >= aliceIdx || len(rowsOut) != 5 || stOut.codePage != 1252 {
		t.Errorf("phonetic sort = (res %#x, bob=%d alice=%d mids=%#x)", resPh, bobIdx, aliceIdx, phMIDs)
	}
}

func indexOfMID(mids []uint32, target uint32) int {
	for i, m := range mids {
		if m == target {
			return i
		}
	}
	return -1
}

// TestGetMatchesROAndWAccessModes enforces MS-OXNSPI 3.1.4.1.10 rules for
// SortTypeDisplayName_RO and SortTypeDisplayName_W.
func TestGetMatchesROAndWAccessModes(t *testing.T) {
	s, g := newExtendedTestServer()
	aliceMID := mustAddrMID(t, g, "alice@hermex.test")
	bobMID := mustAddrMID(t, g, "bob@hermex.test")
	engMID := mustAddrMID(t, g, "eng@hermex.test")
	allMID := mustAddrMID(t, g, "all@hermex.test")

	exAll := mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PrEntryID}}
	for _, sortT := range []uint32{sortTypeDisplayNameRO, sortTypeDisplayNameW} {
		if got := s.getMatchesCore(getMatchesRequest{stat: stat{sortType: sortT, codePage: 1252}, filter: &exAll, rowCount: 10}, "alice@hermex.test"); got.result != ecNotSupported {
			t.Errorf("sort %#x with filter = %#x, want ecNotSupported", sortT, got.result)
		}
	}

	roOwn := s.getMatchesCore(getMatchesRequest{stat: stat{sortType: sortTypeDisplayNameRO, containerID: uint32(mapi.PrEmsAbPublicDelegates), curRec: bobMID, codePage: 1252}, rowCount: 10}, "alice@hermex.test")
	if roOwn.result != ecSuccess {
		t.Errorf("_RO on delegates = %#x, want ecSuccess", roOwn.result)
	}

	casesW := []struct {
		name   string
		cid    uint32
		cur    uint32
		caller string
		want   uint32
	}{
		{"own-delegates", uint32(mapi.PrEmsAbPublicDelegates), aliceMID, "alice@hermex.test", ecSuccess},
		{"foreign-delegates", uint32(mapi.PrEmsAbPublicDelegates), bobMID, "alice@hermex.test", ecNotSupported},
		{"owned-manual-list", uint32(mapi.PrEmsAbMember), engMID, "alice@hermex.test", ecSuccess},
		{"non-owner-manual-list", uint32(mapi.PrEmsAbMember), engMID, "bob@hermex.test", ecNotSupported},
		{"computed-list", uint32(mapi.PrEmsAbMember), allMID, "alice@hermex.test", ecNotSupported},
	}
	for _, tc := range casesW {
		got := s.getMatchesCore(getMatchesRequest{
			stat:     stat{sortType: sortTypeDisplayNameW, containerID: tc.cid, curRec: tc.cur, codePage: 1252},
			rowCount: 10,
		}, tc.caller)
		if got.result != tc.want {
			t.Errorf("%s _W = %#x, want %#x", tc.name, got.result, tc.want)
		}
	}
}
