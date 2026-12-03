package nspi

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// modLinkTestGAL implements delegateWriter, mlistMemberWriter, and
// directory.Identifier in memory so both PrEmsAbPublicDelegates and
// PrEmsAbMember writes can be exercised with alias/altname logins and guards.
type modLinkTestGAL struct {
	maskedGAL
	delegates    map[string][]string
	sendOnBehalf map[string][]string
	members      map[string][]string
	computed     map[string]bool
	ldapMastered map[string]bool
	identities   map[string][]string
}

func (g *modLinkTestGAL) Delegates(userAddr string) ([]string, error) {
	return g.delegates[strings.ToLower(userAddr)], nil
}

func (g *modLinkTestGAL) UpdatePublicDelegates(userAddr string, update func([]string) []string) error {
	key := strings.ToLower(userAddr)
	g.delegates[key] = update(slices.Clone(g.delegates[key]))
	g.sendOnBehalf[key] = update(slices.Clone(g.sendOnBehalf[key]))
	return nil
}

func (g *modLinkTestGAL) UpdateMembers(listname string, update func([]string) []string) (bool, error) {
	key := strings.ToLower(listname)
	if g.ldapMastered[key] {
		return false, directory.ErrLDAPMastered
	}
	if g.computed[key] {
		return false, directory.ErrMListComputed
	}
	cur, ok := g.members[key]
	if !ok {
		return false, nil
	}
	g.members[key] = update(slices.Clone(cur))
	return true, nil
}

func (g *modLinkTestGAL) Identities(login string) ([]string, error) {
	if ids, ok := g.identities[strings.ToLower(strings.TrimSpace(login))]; ok {
		return slices.Clone(ids), nil
	}
	return nil, nil
}

// ephemeralEID builds an EphemeralEntryID carrying a MId at offset 28.
func ephemeralEID(mid uint32) []byte {
	b := make([]byte, 32)
	b[0] = entryidTypeEphemeral
	binary.LittleEndian.PutUint32(b[28:], mid)
	return b
}

func delegateWriterServer() (*Server, *modLinkTestGAL) {
	w := &modLinkTestGAL{
		maskedGAL: maskedGAL{
			{DisplayName: "boss@hermex.test", Address: "boss@hermex.test", DisplayType: rtUser},
			{DisplayName: "alice@hermex.test", Address: "alice@hermex.test", DisplayType: rtUser},
			{DisplayName: "carol@hermex.test", Address: "carol@hermex.test", DisplayType: rtUser},
			{DisplayName: "crew@hermex.test", Address: "crew@hermex.test", DisplayType: rtDistList, Owner: "boss@hermex.test"},
			{DisplayName: "eng@hermex.test", Address: "eng@hermex.test", DisplayType: rtDistList, Owner: "alice@hermex.test"},
			{DisplayName: "all@hermex.test", Address: "all@hermex.test", DisplayType: rtDistList, Owner: "boss@hermex.test"},
		},
		delegates:    map[string][]string{},
		sendOnBehalf: map[string][]string{"boss@hermex.test": {"kept-sob@hermex.test"}},
		members: map[string][]string{
			"crew@hermex.test": {"carol@hermex.test"},
			"eng@hermex.test":  {},
		},
		computed:     map[string]bool{"all@hermex.test": true},
		ldapMastered: map[string]bool{"eng@hermex.test": true},
		identities: map[string][]string{
			"boss@hermex.test":       {"boss@hermex.test", "boss-alias@hermex.test"},
			"boss-alias@hermex.test": {"boss@hermex.test", "boss-alias@hermex.test"},
		},
	}
	return NewServer(w, testGUID), w
}

// TestModLinkAttAddsBothEntryIDFormsThenRemoves proves a caller adds delegates by
// both a permanent (DN-bearing) and an ephemeral (MId-bearing) entry id, the list
// dedupes on re-add, and MOD_FLAG_DELETE removes a delegate. This is the
// self-service write half of delegation; without it Outlook's "Add delegate"
// cannot persist.
func TestModLinkAttAddsBothEntryIDFormsThenRemoves(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	boss, ok := g.userByAddress("boss@hermex.test")
	if !ok {
		t.Fatal("boss not in GAL")
	}
	carol, ok := g.userByAddress("carol@hermex.test")
	if !ok {
		t.Fatal("carol not in GAL")
	}

	// Add alice (permanent EID) and carol (ephemeral EID).
	add := modLinkAttRequest{
		proptag:  uint32(mapi.PrEmsAbPublicDelegates),
		mid:      boss.mid,
		entryIDs: [][]byte{permanentEntryID(dtMailuser, userDN("alice@hermex.test")), ephemeralEID(carol.mid)},
	}
	if code := s.modLinkAttCore(add, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("add result = %#x, want ecSuccess", code)
	}
	got := slices.Clone(w.delegates["boss@hermex.test"])
	slices.Sort(got)
	if want := []string{"alice@hermex.test", "carol@hermex.test"}; !slices.Equal(got, want) {
		t.Fatalf("after add, delegates = %v, want %v", got, want)
	}

	// Re-adding alice does not duplicate her (set semantics).
	if code := s.modLinkAttCore(add, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("re-add result = %#x", code)
	}
	if n := len(w.delegates["boss@hermex.test"]); n != 2 {
		t.Errorf("after re-add, %d delegates, want 2 (no duplicate)", n)
	}

	// Remove alice (MOD_FLAG_DELETE) by her permanent EID.
	del := modLinkAttRequest{
		flags:    modFlagDelete,
		proptag:  uint32(mapi.PrEmsAbPublicDelegates),
		mid:      boss.mid,
		entryIDs: [][]byte{permanentEntryID(dtMailuser, userDN("alice@hermex.test"))},
	}
	if code := s.modLinkAttCore(del, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("delete result = %#x", code)
	}
	if got := w.delegates["boss@hermex.test"]; !slices.Equal(got, []string{"carol@hermex.test"}) {
		t.Errorf("after delete, delegates = %v, want [carol]", got)
	}
	if sob := w.sendOnBehalf["boss@hermex.test"]; !slices.Equal(sob, []string{"kept-sob@hermex.test", "carol@hermex.test"}) {
		t.Errorf("after add+delete, sendOnBehalf = %v, want [kept-sob carol]", sob)
	}
}

// TestModLinkAttDeniesEditingAnotherUsersList is the security assertion: a caller
// may edit only their own delegate list. Editing boss's list while authenticated
// as someone else must be ecAccessDenied and must not mutate the list.
func TestModLinkAttDeniesEditingAnotherUsersList(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	boss, ok := g.userByAddress("boss@hermex.test")
	if !ok {
		t.Fatal("boss not in GAL")
	}
	req := modLinkAttRequest{
		proptag:  uint32(mapi.PrEmsAbPublicDelegates),
		mid:      boss.mid,
		entryIDs: [][]byte{permanentEntryID(dtMailuser, userDN("alice@hermex.test"))},
	}
	if code := s.modLinkAttCore(req, "alice@hermex.test"); code != ecAccessDenied {
		t.Fatalf("editing another user's list = %#x, want ecAccessDenied", code)
	}
	if len(w.delegates["boss@hermex.test"]) != 0 {
		t.Error("a denied ModLinkAtt still mutated the delegate list")
	}
}

// TestModLinkAttKeepsDelegatesInsideTheOrganization names, by a permanent entry
// id the caller can build by hand, an address the caller's address book does not
// hold: an account of another organization, or none at all. A delegate is granted
// send-on-behalf and the store-open right, and the mailbox and free/busy surfaces
// already keep those inside the organization, so ModLinkAtt must not add such an
// address; removing one already on the list stays possible.
func TestModLinkAttKeepsDelegatesInsideTheOrganization(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	boss, ok := g.userByAddress("boss@hermex.test")
	if !ok {
		t.Fatal("boss not in GAL")
	}
	foreign := permanentEntryID(dtMailuser, userDN("mallory@other-org.test"))
	add := modLinkAttRequest{proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: boss.mid, entryIDs: [][]byte{foreign}}
	if code := s.modLinkAttCore(add, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("add result = %#x, want ecSuccess with the entry skipped", code)
	}
	if got := w.delegates["boss@hermex.test"]; len(got) != 0 {
		t.Fatalf("an address outside the caller's organization became a delegate: %v", got)
	}

	w.delegates["boss@hermex.test"] = []string{"mallory@other-org.test"}
	del := modLinkAttRequest{flags: modFlagDelete, proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: boss.mid, entryIDs: [][]byte{foreign}}
	if code := s.modLinkAttCore(del, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("delete result = %#x", code)
	}
	if got := w.delegates["boss@hermex.test"]; len(got) != 0 {
		t.Errorf("an out-of-scope delegate could not be removed: %v", got)
	}
}

// TestModLinkAttRejectsBadRequests covers the guard rungs: a non-delegates proptag
// is unsupported, a zero mid is an invalid object, and a malformed/short entry id
// is skipped without a panic (the op still succeeds, adding nothing). The 25-byte
// id sits in the dangerous 20..28 range that a missing bound check would slice past.
func TestModLinkAttRejectsBadRequests(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	boss, ok := g.userByAddress("boss@hermex.test")
	if !ok {
		t.Fatal("boss not in GAL")
	}

	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrDisplayName), mid: boss.mid}, "boss@hermex.test"); code != ecNotFound {
		t.Errorf("wrong proptag = %#x, want ecNotFound", code)
	}
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: 0}, "boss@hermex.test"); code != ecInvalidParam {
		t.Errorf("mid==0 = %#x, want ecInvalidParam", code)
	}
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: 0x9999}, "boss@hermex.test"); code != ecInvalidParam {
		t.Errorf("unknown mid = %#x, want ecInvalidParam", code)
	}
	garbage := modLinkAttRequest{
		proptag:  uint32(mapi.PrEmsAbPublicDelegates),
		mid:      boss.mid,
		entryIDs: [][]byte{{0x00, 0x01, 0x02}, make([]byte, 25)},
	}
	if code := s.modLinkAttCore(garbage, "boss@hermex.test"); code != ecSuccess {
		t.Errorf("garbage entry ids = %#x, want ecSuccess (skipped)", code)
	}
	if n := len(w.delegates["boss@hermex.test"]); n != 0 {
		t.Errorf("garbage entry ids added %d delegates, want 0", n)
	}
}

// TestModLinkAttAliasOwnershipAndSelfGuard proves alias logins can edit their
// primary mailbox's delegates and self-delegation is blocked on add while staying
// removable if pre-existing.
func TestModLinkAttAliasOwnershipAndSelfGuard(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	boss, ok := g.userByAddress("boss@hermex.test")
	if !ok {
		t.Fatal("boss not in GAL")
	}
	selfEID := permanentEntryID(dtMailuser, userDN("boss@hermex.test"))
	aliceEID := permanentEntryID(dtMailuser, userDN("alice@hermex.test"))
	req := modLinkAttRequest{
		proptag:  uint32(mapi.PrEmsAbPublicDelegates),
		mid:      boss.mid,
		entryIDs: [][]byte{selfEID, aliceEID},
	}
	if code := s.modLinkAttCore(req, "boss-alias@hermex.test"); code != ecSuccess {
		t.Fatalf("alias edit = %#x, want ecSuccess", code)
	}
	if !slices.Equal(w.delegates["boss@hermex.test"], []string{"alice@hermex.test"}) {
		t.Errorf("delegates = %v, want [alice] (self skipped)", w.delegates["boss@hermex.test"])
	}

	w.delegates["boss@hermex.test"] = []string{"boss@hermex.test", "alice@hermex.test"}
	del := modLinkAttRequest{flags: modFlagDelete, proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: boss.mid, entryIDs: [][]byte{selfEID}}
	if code := s.modLinkAttCore(del, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("remove pre-existing self = %#x, want ecSuccess", code)
	}
	if !slices.Equal(w.delegates["boss@hermex.test"], []string{"alice@hermex.test"}) {
		t.Errorf("after self removal, delegates = %v, want [alice]", w.delegates["boss@hermex.test"])
	}
}

// TestModLinkAttDistListMembersAndDisplayTypeGuards covers PidTagAddressBookMember
// (owner add/remove, non-owner denied, self-cycle skipped, LDAP/computed denied)
// and display-type mismatches returning ecAccessDenied per MS-OXNSPI 3.1.4.1.15.
func mustGALUserByAddr(t *testing.T, g gal, addr string) galUser {
	t.Helper()
	u, ok := g.userByAddress(addr)
	if !ok {
		t.Fatalf("%s not in GAL", addr)
	}
	return u
}

func TestModLinkAttDistListMembers(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	crew := mustGALUserByAddr(t, g, "crew@hermex.test")

	// Owner adds alice; list self-entry is skipped; non-owner denied.
	addReq := modLinkAttRequest{
		proptag:  uint32(mapi.PrEmsAbMember),
		mid:      crew.mid,
		entryIDs: [][]byte{permanentEntryID(dtDistlist, userDN("crew@hermex.test")), permanentEntryID(dtMailuser, userDN("alice@hermex.test"))},
	}
	if code := s.modLinkAttCore(addReq, "alice@hermex.test"); code != ecAccessDenied {
		t.Errorf("non-owner member add = %#x, want ecAccessDenied", code)
	}
	if !slices.Equal(w.members["crew@hermex.test"], []string{"carol@hermex.test"}) {
		t.Errorf("crew members after non-owner denial = %v, want [carol@hermex.test]", w.members["crew@hermex.test"])
	}
	if code := s.modLinkAttCore(addReq, "boss@hermex.test"); code != ecSuccess {
		t.Fatalf("owner member add = %#x, want ecSuccess", code)
	}
	if !slices.Equal(w.members["crew@hermex.test"], []string{"carol@hermex.test", "alice@hermex.test"}) {
		t.Errorf("crew members = %v, want [carol alice]", w.members["crew@hermex.test"])
	}
}

func TestModLinkAttDisplayTypeAndComputedGuards(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot(testCaller)
	crew := mustGALUserByAddr(t, g, "crew@hermex.test")
	eng := mustGALUserByAddr(t, g, "eng@hermex.test")
	all := mustGALUserByAddr(t, g, "all@hermex.test")
	boss := mustGALUserByAddr(t, g, "boss@hermex.test")

	// Display-type mismatches -> ecAccessDenied; LDAP/computed lists -> ecAccessDenied.
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbMember), mid: boss.mid}, "boss@hermex.test"); code != ecAccessDenied {
		t.Errorf("PrEmsAbMember on mailuser = %#x, want ecAccessDenied", code)
	}
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbPublicDelegates), mid: crew.mid}, "boss@hermex.test"); code != ecAccessDenied {
		t.Errorf("PrEmsAbPublicDelegates on distlist = %#x, want ecAccessDenied", code)
	}
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbMember), mid: eng.mid}, "alice@hermex.test"); code != ecAccessDenied {
		t.Errorf("PrEmsAbMember on LDAP list = %#x, want ecAccessDenied", code)
	}
	if code := s.modLinkAttCore(modLinkAttRequest{proptag: uint32(mapi.PrEmsAbMember), mid: all.mid}, "boss@hermex.test"); code != ecAccessDenied {
		t.Errorf("PrEmsAbMember on computed list = %#x, want ecAccessDenied", code)
	}
	if len(w.members["eng@hermex.test"]) != 0 || len(w.delegates["boss@hermex.test"]) != 0 {
		t.Errorf("refused ops mutated state: eng=%v boss=%v", w.members["eng@hermex.test"], w.delegates["boss@hermex.test"])
	}
}
