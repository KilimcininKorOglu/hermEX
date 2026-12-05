package nspi

import (
	"sort"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// midBase is the first entry MId. MIds 0x0–0xF are reserved ([MS-OXNSPI]:
// MID_BEGINNING_OF_TABLE=0x0, MID_CURRENT=0x1, MID_END_OF_TABLE=0x2), so entry
// MIds start at 0x10. galEnumLimit is the effective "enumerate all" cap.
const (
	midBase             uint32 = 0x10
	midBeginningOfTable uint32 = 0x0
	midEndOfTable       uint32 = 0x2
	galEnumLimit               = 100000
)

// galDNPrefix is the X500 DN stem for a GAL mailuser; the SMTP address is the
// final cn= component, so dnToSMTP reverses it without a live lookup.
const galDNPrefix = "/o=hermex/ou=hermex/cn=Recipients/cn="

// userDN builds a mailuser's reversible X500 DN.
func userDN(smtp string) string { return galDNPrefix + smtp }

// dnToSMTP recovers the SMTP address from a mailuser DN (the final cn=
// component), matching userDN. ok is false when dn is not a GAL mailuser DN.
func dnToSMTP(dn string) (string, bool) {
	i := strings.LastIndex(dn, "/cn=")
	if i < 0 {
		return "", false
	}
	smtp := dn[i+len("/cn="):]
	if smtp == "" {
		return "", false
	}
	return smtp, true
}

// NSPI name-resolution result codes ([MS-OXNSPI] 2.2.1.1), returned per input
// name by ResolveNamesW. They numerically alias the table bookmarks but form a
// distinct semantic space.
const (
	midUnresolved uint32 = 0x0
	midAmbiguous  uint32 = 0x1
	midResolved   uint32 = 0x2
)

// Address-book hide bits (the PR_ATTR_HIDDEN mask): each NSPI surface hides on
// its own bit, so an admin can hide a user from GAL browse yet keep them
// resolvable by name. GAL browse honors abHideFromGAL; name resolution honors
// abHideResolve; distribution-list member expansion honors abHideFromAL. Direct
// fetches by a MId the client already holds are never hidden, asking for a
// specific entry opens it.
const (
	abHideFromGAL  uint32 = 0x01
	abHideFromAL   uint32 = 0x02
	abHideDelegate uint32 = 0x04
	abHideResolve  uint32 = 0x08
)

// mlistExpander is the optional directory capability the NSPI layer uses to
// browse a distribution list's members for the address book regardless of posting
// restrictions. *directory.SQLDirectory satisfies it.
type mlistExpander interface {
	BrowseMListMembers(listAddr string) ([]string, bool, error)
}

// The real directory must satisfy mlistExpander, so a signature drift becomes a
// build error rather than list membership silently expanding to nothing at runtime.
var _ mlistExpander = (*directory.SQLDirectory)(nil)

// delegateReader is the optional directory capability the NSPI layer uses to read
// a mailbox's public-delegate list for the address book's public-delegates
// container. *directory.SQLDirectory satisfies it by opening the mailbox store; the
// static directory does not, so a mailbox simply exposes no delegates. Reading is
// world-readable by design, so it takes no caller identity.
type delegateReader interface {
	Delegates(userAddr string) ([]string, error)
}

// The real directory must satisfy delegateReader, so a signature drift becomes a
// build error rather than delegate lists silently reading as empty at runtime.
var _ delegateReader = (*directory.SQLDirectory)(nil)

// delegateWriter is delegateReader plus the capability to edit a mailbox's
// public-delegate and send-on-behalf lists atomically in one store transaction,
// used by ModLinkAtt when editing PidTagAddressBookPublicDelegates.
type delegateWriter interface {
	delegateReader
	UpdatePublicDelegates(userAddr string, update func([]string) []string) error
}

var _ delegateWriter = (*directory.SQLDirectory)(nil)

// mlistMemberWriter is the optional directory capability ModLinkAtt uses to
// add or remove explicit members of a normal distribution list owned by the
// caller (PidTagAddressBookMember). *directory.SQLDirectory satisfies it inside
// a MariaDB transaction.
type mlistMemberWriter interface {
	UpdateMembers(listname string, update func([]string) []string) (existed bool, err error)
}

var _ mlistMemberWriter = (*directory.SQLDirectory)(nil)

// galUser is one GAL entry with its assigned MId. hidden is the PR_ATTR_HIDDEN
// mask the directory supplied; the surface applying it decides which bit matters.
// dt is the entry's address-book object flavor for the EntryID (dtMailuser or
// dtDistlist); dispType is the raw recipient display type (rtUser/rtRoom/…) the
// named address lists classify on.
type galUser struct {
	mid             uint32
	display         string
	phoneticDisplay string
	smtp            string
	hidden          uint32
	dt              uint32
	dispType        int
	listType        int    // 0 = manual explicit mlist; non-zero = domain/computed list
	capacity        int    // resource-mailbox seating capacity (rooms/equipment), 0 if unset
	owner           string // a distribution list's owner address (managedBy), empty if none
	storePath       string // object-store dir, to serve the portrait; empty if no mailbox
	homeserver      int    // assigned node id from directory GAL entry
}

// abDisplayType maps a directory object's display_type to the NSPI entry display
// type used for its EntryID and PR_DISPLAY_TYPE: a distribution list, else a
// mailbox user.
func abDisplayType(displayType int) uint32 {
	if displayType == mapi.DisplayTypeDistList {
		return dtDistlist
	}
	return dtMailuser
}

// gal is the Global Address List in display-name order with MId assignment. It
// is recomputed per request (the STAT cursor is client-carried, so the server
// keeps no snapshot), and MId = midBase + index is stable as long as the GAL set
// is unchanged within a session.
type gal struct {
	users []galUser
}

// galLess is the total order the GAL is presented in for the display-name sort
// every NSPI client uses: case-insensitively by display name, with the unique
// SMTP address as the deterministic tiebreaker. The tiebreaker keeps the order
// stable across the per-request snapshot, so a client's cached MIds keep
// pointing at the same entry. SeekEntries searches with the same comparison.
func galLess(aDisplay, aSMTP, bDisplay, bSMTP string) bool {
	if ad, bd := strings.ToLower(aDisplay), strings.ToLower(bDisplay); ad != bd {
		return ad < bd
	}
	return strings.ToLower(aSMTP) < strings.ToLower(bSMTP)
}

// snapshot builds the GAL as caller sees it: the directory objects visible to
// that account, ordered for the display-name sort every NSPI client uses
// (galLess: display name, then address), each assigned a stable MId by position.
// An empty GAL (no GAL backing, a lookup error, or a caller the directory does
// not place) is a valid empty address book.
//
// The snapshot is per-caller because the address book it presents is, so the
// MIds are too. That costs nothing in stability: a client only ever compares
// MIds within its own session, and the same caller gets the same ordering.
func (s *Server) snapshot(caller string) gal {
	if s.gal == nil {
		return gal{}
	}
	entries, err := s.gal.SearchGAL(caller, "", galEnumLimit, 0)
	if err != nil {
		return gal{}
	}
	sort.Slice(entries, func(i, j int) bool {
		return galLess(entries[i].DisplayName, entries[i].Address, entries[j].DisplayName, entries[j].Address)
	})
	users := make([]galUser, len(entries))
	for i, e := range entries {
		users[i] = galUser{
			mid:             midBase + uint32(i),
			display:         e.DisplayName,
			phoneticDisplay: e.PhoneticDisplayName,
			smtp:            e.Address,
			hidden:          e.HiddenFrom,
			dt:              abDisplayType(e.DisplayType),
			dispType:        e.DisplayType,
			listType:        e.ListType,
			capacity:        e.Capacity,
			owner:           e.Owner,
			storePath:       e.StorePath,
			homeserver:      e.Homeserver,
		}
	}
	return gal{users: users}
}

// byMID returns the user at an entry MId.
func (g gal) byMID(mid uint32) (galUser, bool) {
	if !g.hasMID(mid) {
		return galUser{}, false
	}
	return g.users[int(mid)-int(midBase)], true
}

// hasMID reports whether mid addresses an entry of this snapshot.
func (g gal) hasMID(mid uint32) bool {
	i := int(mid) - int(midBase)
	return i >= 0 && i < len(g.users)
}

// position maps a STAT.cur_rec MId to a 0-based row index: the table-start and
// table-end bookmarks clamp to the ends, an entry MId maps to its position.
func (g gal) position(curRec uint32) int {
	switch curRec {
	case midBeginningOfTable:
		return 0
	case midEndOfTable:
		return len(g.users)
	}
	i := int(curRec) - int(midBase)
	if i < 0 {
		return 0
	}
	if i > len(g.users) {
		return len(g.users)
	}
	return i
}

// galView is the hide-filtered cursor view of the GAL for table walks (QueryRows,
// SeekEntries, UpdateStat). vis holds the ascending full-snapshot indices of the
// users visible on the GAL-browse surface, so the cursor walks the subsequence
// while each row keeps its full-snapshot MId (direct GetProps by that MId still
// works). With nothing hidden, vis is every index and the view behaves exactly
// like the full GAL, so the existing cursor semantics and their tests are
// unchanged.
type galView struct {
	g        gal
	vis      []int
	phonetic bool
}

// phoneticKey returns the entry's phonetic display name when set, falling back
// to its standard display name for deterministic SortTypePhoneticDisplayName order.
func phoneticKey(u galUser) string {
	if u.phoneticDisplay != "" {
		return u.phoneticDisplay
	}
	return u.display
}

// galPhoneticLess defines the total order for SortTypePhoneticDisplayName:
// phonetic key case-insensitively, breaking ties via galLess.
func galPhoneticLess(a, b galUser) bool {
	ap, bp := strings.ToLower(phoneticKey(a)), strings.ToLower(phoneticKey(b))
	if ap != bp {
		return ap < bp
	}
	return galLess(a.display, a.smtp, b.display, b.smtp)
}

// viewForSort builds the cursor view a STAT container id browses under sortType
// (SortTypeDisplayName or SortTypePhoneticDisplayName).
func (g gal) viewForSort(containerID, sortType uint32) galView {
	v := g.viewFor(containerID)
	if sortType == sortTypePhoneticDisplayName && len(v.vis) > 1 {
		v.phonetic = true
		sort.Slice(v.vis, func(i, j int) bool {
			return galPhoneticLess(g.users[v.vis[i]], g.users[v.vis[j]])
		})
	} else if sortType == sortTypePhoneticDisplayName {
		v.phonetic = true
	}
	return v
}

// browseView builds the GAL-browse view: the users not hidden from the GAL
// (mask bit abHideFromGAL), preserving the display-name order of the snapshot.
func (g gal) browseView() galView {
	vis := make([]int, 0, len(g.users))
	for i, u := range g.users {
		if u.hidden&abHideFromGAL == 0 {
			vis = append(vis, i)
		}
	}
	return galView{g: g, vis: vis}
}

// viewFor builds the cursor view a STAT container id browses: the GAL-browse view
// for container 0, or a named address list's type-filtered view for the ids in
// addressLists. Any other container id (an entry MId, the member selector, an
// unknown value) yields an empty view, so a stray container browses nothing
// rather than the wrong table.
func (g gal) viewFor(containerID uint32) galView {
	if containerID == uint32(galContainerID) {
		return g.browseView()
	}
	// #nosec G115 -- the signed and unsigned views of the same 32 bits
	if al, ok := addressListByID(int32(containerID)); ok {
		return g.listView(al)
	}
	return galView{g: g}
}

// listView builds a named address list's cursor view: the GAL entries whose
// recipient display type matches the list and that are not hidden from address
// lists (abHideFromAL). Unlike browseView it does NOT apply the GAL-hide bit, so
// a user hidden only from the GAL still appears in its type list, the two hide
// bits are independent.
func (g gal) listView(al addressList) galView {
	vis := make([]int, 0, len(g.users))
	for i, u := range g.users {
		if u.dispType == al.dispType && u.hidden&abHideFromAL == 0 {
			vis = append(vis, i)
		}
	}
	return galView{g: g, vis: vis}
}

// total is the number of rows in the browse view.
func (v galView) total() int { return len(v.vis) }

// userAt returns the user at a visible-space row index (0 <= pos < total).
func (v galView) userAt(pos int) galUser { return v.g.users[v.vis[pos]] }

// position maps a STAT.cur_rec to a 0-based visible-space row index: the
// table-start/-end bookmarks clamp to the ends; an entry MId maps to the first
// visible row at or after its full-snapshot position, so a cursor parked on a
// now-hidden entry advances to the next visible one.
func (v galView) position(curRec uint32) int {
	switch curRec {
	case midBeginningOfTable:
		return 0
	case midEndOfTable:
		return len(v.vis)
	}
	full := int(curRec) - int(midBase)
	if full < 0 {
		return 0
	}
	if !v.phonetic {
		return sort.Search(len(v.vis), func(i int) bool { return v.vis[i] >= full })
	}
	if full >= len(v.g.users) {
		return len(v.vis)
	}
	target := v.g.users[full]
	return sort.Search(len(v.vis), func(i int) bool {
		return !galPhoneticLess(v.g.users[v.vis[i]], target)
	})
}

// midAt returns the MId of the visible row at index i, or MID_END_OF_TABLE when i
// is at or past the end of the view.
func (v galView) midAt(i int) uint32 {
	if i < 0 || i >= len(v.vis) {
		return midEndOfTable
	}
	return v.g.users[v.vis[i]].mid
}

// matchesToken reports whether a search token matches this user
// case-insensitively, as a substring of its SMTP address or display name. It is
// the single predicate shared by ResolveNamesW's resolve and GetMatches' PR_ANR
// restriction, so both return the same set for the same token.
func (u galUser) matchesToken(token string) bool {
	tok := strings.ToLower(token)
	return strings.Contains(strings.ToLower(u.smtp), tok) ||
		strings.Contains(strings.ToLower(u.display), tok) ||
		(u.phoneticDisplay != "" && strings.Contains(strings.ToLower(u.phoneticDisplay), tok))
}

// resolve matches a token (a name or address) against each user via
// matchesToken, mirroring the reference's resolve-node behavior: exactly one
// match resolves to that MId (midResolved), more than one is midAmbiguous, none
// is midUnresolved.
func (g gal) resolve(token string) (mid, status uint32) {
	found := -1
	for i, u := range g.users {
		if u.hidden&abHideResolve != 0 {
			continue // hidden from name resolution
		}
		if u.matchesToken(token) {
			if found >= 0 {
				return 0, midAmbiguous
			}
			found = i
		}
	}
	if found < 0 {
		return 0, midUnresolved
	}
	return g.users[found].mid, midResolved
}

// byAddress resolves an exact (case-insensitive) SMTP address to its MId, the
// reverse DNToMId applies after recovering the address from a PR_ENTRYID's DN.
func (g gal) byAddress(smtp string) (uint32, bool) {
	if u, ok := g.userByAddress(smtp); ok {
		return u.mid, true
	}
	return 0, false
}

// userByAddress finds the GAL entry with an exact (case-insensitive) SMTP address.
func (g gal) userByAddress(smtp string) (galUser, bool) {
	for _, u := range g.users {
		if strings.EqualFold(u.smtp, smtp) {
			return u, true
		}
	}
	return galUser{}, false
}

// memberMIDs expands the distribution list at curRec into the MIds of its members
// that appear in the GAL, dropping any member hidden from address lists
// (abHideFromAL), the member-expansion half of the address-list hide bit. The
// list is expanded with from == its own address, the address-book bypass, so
// browsing members is not gated by the list's posting privilege. exp is the
// directory's list expander; without one a list has no members. limit caps the
// returned set (0 means no cap).
func (g gal) sortMIDs(mids []uint32, sortType uint32, limit int) []uint32 {
	sort.Slice(mids, func(i, j int) bool {
		if sortType == sortTypePhoneticDisplayName {
			ui, okI := g.byMID(mids[i])
			uj, okJ := g.byMID(mids[j])
			if okI && okJ {
				return galPhoneticLess(ui, uj)
			}
		}
		return mids[i] < mids[j]
	})
	if limit > 0 && len(mids) > limit {
		return mids[:limit]
	}
	return mids
}

func (g gal) memberMIDs(curRec uint32, exp mlistExpander, ctx *evalCtx, filter *mapi.Restriction, sortType uint32, limit int) []uint32 {
	u, ok := g.resolveEntry(curRec)
	if !ok || u.dt != dtDistlist {
		return nil
	}
	members, ok, err := exp.BrowseMListMembers(u.smtp)
	if err != nil || !ok {
		return nil
	}
	var mids []uint32
	for _, m := range members {
		mu, ok := g.userByAddress(m)
		if !ok || mu.hidden&abHideFromAL != 0 {
			continue
		}
		if filter != nil && !ctx.eval(mu, filter) {
			continue
		}
		mids = append(mids, mu.mid)
	}
	return g.sortMIDs(mids, sortType, limit)
}

func (g gal) delegateMIDs(curRec uint32, reader delegateReader, ctx *evalCtx, filter *mapi.Restriction, sortType uint32, limit int) []uint32 {
	u, ok := g.resolveEntry(curRec)
	if !ok {
		return nil
	}
	delegates, err := reader.Delegates(u.smtp)
	if err != nil {
		return nil
	}
	var mids []uint32
	for _, d := range delegates {
		du, ok := g.userByAddress(d)
		if !ok || du.hidden&abHideDelegate != 0 {
			continue
		}
		if filter != nil && !ctx.eval(du, filter) {
			continue
		}
		mids = append(mids, du.mid)
	}
	return g.sortMIDs(mids, sortType, limit)
}

// resolveEntry returns the GAL user a STAT.cur_rec addresses for a single-entry
// fetch (GetProps). An entry MId (>= midBase) is a direct lookup; a table
// bookmark or positional value resolves by position. Because our entry MIds
// start exactly at midBase, the boundary is >= midBase (not the reference's
// hashed-minid > 0x10), so the first GAL entry routes to a direct lookup. ok is
// false when the cursor addresses no row (END_OF_TABLE, or an out-of-range MId).
func (g gal) resolveEntry(curRec uint32) (galUser, bool) {
	if curRec >= midBase {
		return g.byMID(curRec)
	}
	i := g.position(curRec)
	if i < 0 || i >= len(g.users) {
		return galUser{}, false
	}
	return g.users[i], true
}

// printableName is the display name a client can render in any code page
// ([MS-OXOABK] 2.2.3.7): the display name when it is printable 7-bit text, the
// local part of the address otherwise, which is 7-bit by construction.
func printableName(display, smtp string) string {
	if display != "" && isPrintableASCII(display) {
		return display
	}
	// The local part ends at the last '@': a quoted local part may hold one.
	if at := strings.LastIndexByte(smtp, '@'); at >= 0 {
		return smtp[:at]
	}
	return smtp
}

// isPrintableASCII reports whether s holds only printable 7-bit characters.
func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// galUserProps projects a GAL user into the address-book property bag a row
// carries: the permanent EntryID (with the reversible DN), the display name, the
// SMTP address under the standard address tags, and the object/display types.
func galUserProps(u galUser) mapi.PropertyValues {
	objType, dispType := int32(mapi.ObjectTypeMailUser), int32(mapi.DisplayTypeMailUser)
	if u.dt == dtDistlist {
		objType, dispType = int32(mapi.ObjectTypeDistList), int32(mapi.DisplayTypeDistList)
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrEntryID, Value: permanentEntryID(u.dt, userDN(u.smtp))},
		{Tag: mapi.PrDisplayName, Value: u.display},
		{Tag: mapi.PrAddressBookDisplayNamePrintable, Value: printableName(u.display, u.smtp)},
		// [MS-OXOABK] 2.2.3.8: present on every object but the organization, equal to
		// the display name.
		{Tag: mapi.PrTransmitableDisplayName, Value: u.display},
		{Tag: mapi.PrAddrType, Value: "SMTP"},
		{Tag: mapi.PrEmailAddress, Value: u.smtp},
		{Tag: mapi.PrSmtpAddress, Value: u.smtp},
		{Tag: mapi.PrObjectType, Value: objType},
		{Tag: mapi.PrDisplayType, Value: dispType},
	}
	if u.phoneticDisplay != "" {
		props = append(props, mapi.TaggedPropVal{Tag: mapi.PrAddressBookPhoneticDisplayName, Value: u.phoneticDisplay})
	}
	// A resource mailbox (room/equipment) advertises its seating capacity so Outlook
	// shows it when booking; PR_EMS_AB_ROOM_CAPACITY is a PtLong.
	if u.capacity > 0 {
		// #nosec G115 -- PR_EMS_AB_ROOM_CAPACITY is a PtLong, which is the wire ceiling for an operator-set capacity anyway
		props = append(props, mapi.TaggedPropVal{Tag: mapi.PrEmsAbRoomCapacity, Value: int32(u.capacity)})
	}
	// A distribution list advertises its owner's EntryID as PR_EMS_AB_OWNER (the
	// managedBy attribute), what Outlook shows as the group owner.
	if u.dt == dtDistlist && u.owner != "" {
		props = append(props, mapi.TaggedPropVal{Tag: mapi.PrEmsAbOwner, Value: permanentEntryID(dtMailuser, userDN(u.owner))})
	}
	return props
}
