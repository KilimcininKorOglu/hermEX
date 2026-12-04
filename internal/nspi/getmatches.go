package nspi

import (
	"bytes"
	"cmp"
	"strings"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

// Address-book sort types ([MS-OXNSPI] 2.2.1.10).
const (
	sortTypeDisplayName         uint32 = 0x0
	sortTypePhoneticDisplayName uint32 = 0x3
	sortTypeDisplayNameRO       uint32 = 0x3E8
	sortTypeDisplayNameW        uint32 = 0x3E9
)

func isTableSort(t uint32) bool {
	return t == sortTypeDisplayName || t == sortTypePhoneticDisplayName
}

func isGetMatchesSort(t uint32) bool {
	return isTableSort(t) || t == sortTypeDisplayNameRO || t == sortTypeDisplayNameW
}

// getMatchesRequest is the decoded GetMatches body ([MS-OXNSPI] 2.2.4 /
// [MS-OXCMAPIHTTP] 2.2.5.6). reserved1 and a present property name both force
// ecNotSupported; inmids optionally narrows filter matches to a client-supplied
// MinimalId slice.
type getMatchesRequest struct {
	reserved1   uint32
	stat        stat
	inmids      []uint32
	filter      *mapi.Restriction
	hasPropName bool
	rowCount    uint32
	columns     []mapi.PropTag
	hasCols     bool
}

func pullGetMatches(body []byte) (getMatchesRequest, error) {
	p := ext.NewPull(body, abkFlags)
	var r getMatchesRequest
	var err error
	if r.reserved1, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.stat, err = pullOptionalStat(p); err != nil {
		return r, err
	}
	if r.inmids, err = pullOptionalMIDs(p); err != nil {
		return r, err
	}
	if err = p.Skip(4); err != nil { // reserved
		return r, err
	}
	if r.filter, err = pullOptionalRestriction(p); err != nil {
		return r, err
	}
	hasPropName, err := p.Uint8()
	if err != nil {
		return r, err
	}
	if hasPropName != 0 {
		// A present property name is unsupported; the remaining fields are
		// unused once we reject, so do not parse the name body.
		r.hasPropName = true
		return r, nil
	}
	if r.rowCount, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.columns, r.hasCols, err = pullOptionalPropTags(p); err != nil {
		return r, err
	}
	return r, skipAuxIn(p)
}

func pullOptionalMIDs(p *ext.Pull) ([]uint32, error) {
	tags, err := pullOptionalColumns(p)
	if err != nil || tags == nil {
		return nil, err
	}
	out := make([]uint32, len(tags))
	for i, t := range tags {
		out[i] = uint32(t)
	}
	return out, nil
}

// pullOptionalStat reads a present-flagged STAT block; an absent one leaves the
// zero value, which is what every request decoder does with it.
func pullOptionalStat(p *ext.Pull) (stat, error) {
	present, err := p.Uint8()
	if err != nil {
		return stat{}, err
	}
	if present == 0 {
		return stat{}, nil
	}
	return pullStat(p)
}

// pullOptionalColumns reads a present-flagged proptag array for a caller that
// needs only the tags: an absent array answers nil.
func pullOptionalColumns(p *ext.Pull) ([]mapi.PropTag, error) {
	present, err := p.Uint8()
	if err != nil || present == 0 {
		return nil, err
	}
	return p.PropTagsLong()
}

// pullOptionalPropTags reads a present-flagged proptag array, reporting whether
// the client sent one.
func pullOptionalPropTags(p *ext.Pull) ([]mapi.PropTag, bool, error) {
	present, err := p.Uint8()
	if err != nil {
		return nil, false, err
	}
	if present == 0 {
		return nil, false, nil
	}
	tags, err := p.PropTagsLong()
	if err != nil {
		return nil, false, err
	}
	return tags, true, nil
}

// pullOptionalRestriction reads a present-flagged restriction, answering nil when
// the client sent none.
func pullOptionalRestriction(p *ext.Pull) (*mapi.Restriction, error) {
	present, err := p.Uint8()
	if err != nil {
		return nil, err
	}
	if present == 0 {
		return nil, nil
	}
	f, err := p.Restriction()
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// GetMatches handles the NSPI GetMatches request ([MS-OXNSPI] 2.2.4): it
// returns the MIds of GAL entries satisfying a restriction, capped at the
// requested row count, plus a column-projected row per match. Outlook uses it
// with a PR_ANR restriction as an alternative to ResolveNamesW, so ANR matching
// shares that predicate.
func (s *Server) GetMatches(body []byte, caller string) []byte {
	req, err := pullGetMatches(body)
	if err != nil {
		return s.encodeGetMatches(ecError, stat{}, nil, nil, nil)
	}
	r := s.getMatchesCore(req, caller)
	return s.encodeGetMatches(r.result, r.stat, r.mids, r.cols, r.rows)
}

// getMatchesResult is the transport-neutral outcome of GetMatches: a result
// code, the updated cursor, the matched MId list, and the column-projected row
// set.
type getMatchesResult struct {
	result uint32
	stat   stat
	mids   []uint32
	cols   []mapi.PropTag
	rows   []mapi.PropertyValues
}

// getMatchesCore runs the GetMatches semantics on a decoded request,
// transport-neutral: the MAPI/HTTP handler and the RPC/HTTP stub share it.
func (s *Server) getMatchesCore(req getMatchesRequest, caller string) getMatchesResult {
	st := req.stat
	if !validGetMatchesRequest(req) {
		return getMatchesResult{result: ecNotSupported, stat: st}
	}
	cols := effectiveMatchCols(req)
	if len(cols) > 100 {
		return getMatchesResult{result: ecTableTooBig, stat: st}
	}

	g := s.snapshot(caller)
	if st.sortType == sortTypeDisplayNameW && !s.canWriteExplicitTable(g, st.containerID, st.curRec, caller) {
		return getMatchesResult{result: ecNotSupported, stat: st}
	}
	mids := s.containerMIDs(g, req, st)
	rows := s.buildMatchRows(g, mids, cols)
	// [MS-OXNSPI] 3.1.4.1.10 point 16: the container bookmark becomes cur_rec.
	st.containerID = st.curRec
	return getMatchesResult{result: ecSuccess, stat: st, mids: mids, cols: cols, rows: rows}
}

func validGetMatchesRequest(req getMatchesRequest) bool {
	if req.stat.codePage == cpWinUnicode || !isGetMatchesSort(req.stat.sortType) {
		return false
	}
	if req.filter != nil && !isTableSort(req.stat.sortType) {
		return false
	}
	return req.reserved1 == 0 && !req.hasPropName
}

func effectiveMatchCols(req getMatchesRequest) []mapi.PropTag {
	if !req.hasCols || len(req.columns) == 0 {
		return defaultColumns
	}
	return req.columns
}

func (s *Server) canWriteExplicitTable(g gal, containerID, curRec uint32, caller string) bool {
	u, ok := g.resolveEntry(curRec)
	if !ok {
		return false
	}
	if containerID == uint32(mapi.PrEmsAbPublicDelegates) {
		return s.canWriteDelegates(u, caller)
	}
	if containerID == uint32(mapi.PrEmsAbMember) {
		return s.canWriteMembers(u, caller)
	}
	return false
}

func (s *Server) canWriteDelegates(u galUser, caller string) bool {
	dw, hasWriter := s.gal.(delegateWriter)
	return hasWriter && dw != nil && u.dt == dtMailuser && callerMatchesAccount(s.gal, caller, u.smtp)
}

func (s *Server) canWriteMembers(u galUser, caller string) bool {
	mw, hasWriter := s.gal.(mlistMemberWriter)
	return hasWriter && mw != nil && u.dt == dtDistlist && u.listType == 0 && u.owner != "" && callerMatchesAccount(s.gal, caller, u.owner)
}

func (s *Server) buildMatchRows(g gal, mids []uint32, cols []mapi.PropTag) []mapi.PropertyValues {
	rows := make([]mapi.PropertyValues, len(mids))
	for i, mid := range mids {
		if u, ok := g.byMID(mid); ok {
			bag := galUserProps(u)
			bag = append(bag, s.profileProps(u, cols)...)
			rows[i] = bag
		}
	}
	return rows
}

// containerMIDs matches within the container the STAT selects. Each container is
// a different source: a distribution list's membership, a mailbox's public
// delegates, the GAL, or a named address list.
func (s *Server) containerMIDs(g gal, req getMatchesRequest, st stat) []uint32 {
	ctx := newEvalCtx(g, s.gal)
	switch st.containerID {
	case uint32(mapi.PrEmsAbMember):
		// Expand the distribution list at cur_rec into its members ([MS-OXNSPI]
		// 3.1.4.1.10): the client selects the PR_EMS_AB_MEMBER container to read a
		// list's membership. Members hidden from address lists are dropped.
		if exp, ok := s.gal.(mlistExpander); ok {
			return g.memberMIDs(st.curRec, exp, ctx, req.filter, st.sortType, int(req.rowCount))
		}
	case uint32(mapi.PrEmsAbPublicDelegates):
		// Read the public-delegate list of the mailbox at cur_rec ([MS-OXNSPI]
		// 3.1.4.1.10): delegates hidden from the delegate list, and any the filter
		// excludes, are dropped. Public delegates are world-readable, so this takes
		// no caller identity.
		if reader, ok := s.gal.(delegateReader); ok {
			return g.delegateMIDs(st.curRec, reader, ctx, req.filter, st.sortType, int(req.rowCount))
		}
	case uint32(galContainerID):
		// The GAL honors both the GAL-browse and the name-resolution hide bits.
		return g.matchAll(ctx, req.filter, req.inmids, req.rowCount, st, abHideFromGAL|abHideResolve, nil)
	default:
		// A named address list: restrict to its recipient type and honor the
		// address-list and name-resolution hide bits. An unknown container matches
		// nothing.
		// #nosec G115 -- the signed and unsigned views of the same 32 bits
		if al, ok := addressListByID(int32(st.containerID)); ok {
			return g.matchAll(ctx, req.filter, req.inmids, req.rowCount, st, abHideFromAL|abHideResolve, &al)
		}
	}
	return nil
}

func makeMIDSet(mids []uint32) map[uint32]bool {
	if len(mids) == 0 {
		return nil
	}
	out := make(map[uint32]bool, len(mids))
	for _, m := range mids {
		out[m] = true
	}
	return out
}

// matchAll returns the MIds of a container's entries satisfying the filter,
// walking from the STAT position in the requested sort order and capped at rowCount.
func (g gal) matchAll(ctx *evalCtx, filter *mapi.Restriction, inmids []uint32, rowCount uint32, st stat, hideMask uint32, list *addressList) []uint32 {
	if filter == nil {
		if u, ok := g.resolveEntry(st.curRec); ok {
			return []uint32{u.mid}
		}
		return nil
	}
	view := g.viewForSort(st.containerID, st.sortType)
	allowed := makeMIDSet(inmids)
	var mids []uint32
	for pos := view.position(st.curRec); pos < view.total(); pos++ {
		// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
		if uint32(len(mids)) >= rowCount {
			break
		}
		u := view.userAt(pos)
		if !matchEligible(u, hideMask, list, allowed) {
			continue
		}
		if ctx.eval(u, filter) {
			mids = append(mids, u.mid)
		}
	}
	return mids
}

func matchEligible(u galUser, hideMask uint32, list *addressList, allowed map[uint32]bool) bool {
	if u.hidden&hideMask != 0 {
		return false
	}
	if list != nil && u.dispType != list.dispType {
		return false
	}
	return allowed == nil || allowed[u.mid]
}

// matchNode evaluates an NSPI search restriction against a GAL user without
// external directory backing (kept for unit tests that pass a single galUser).
func matchNode(u galUser, res *mapi.Restriction) bool {
	return newEvalCtx(gal{}, nil).eval(u, res)
}

// threeWayEval applies a relational operator to a three-way comparison result
// (cmp < 0, == 0, or > 0).
func threeWayEval(relop mapi.Relop, cmp int) bool {
	switch relop {
	case mapi.RelopLT:
		return cmp < 0
	case mapi.RelopLE:
		return cmp <= 0
	case mapi.RelopGT:
		return cmp > 0
	case mapi.RelopGE:
		return cmp >= 0
	case mapi.RelopEQ:
		return cmp == 0
	case mapi.RelopNE:
		return cmp != 0
	}
	return false
}

// compareProp three-way compares a stored value against a wanted value, typed by
// the proptag. ok is false for types the address-book filter does not compare
// (the reference handles short, long, boolean, and string).
func compareProp(tag mapi.PropTag, got, want any) (order int, ok bool) {
	switch tag.Type() {
	case mapi.PtShort, mapi.PtLong:
		return compareInts(got, want)
	case mapi.PtBoolean:
		return compareBools(got, want)
	case mapi.PtString8, mapi.PtUnicode:
		return compareStringsCI(got, want)
	case mapi.PtBinary:
		return compareBinaries(got, want)
	}
	return 0, false
}

func compareInts(got, want any) (int, bool) {
	a, ok1 := toInt64(got)
	b, ok2 := toInt64(want)
	if !ok1 || !ok2 {
		return 0, false
	}
	return cmp.Compare(a, b), true
}

func compareBools(got, want any) (int, bool) {
	a, ok1 := got.(bool)
	b, ok2 := want.(bool)
	if !ok1 || !ok2 {
		return 0, false
	}
	return cmp.Compare(boolRank(a), boolRank(b)), true
}

func compareStringsCI(got, want any) (int, bool) {
	a, ok1 := got.(string)
	b, ok2 := want.(string)
	if !ok1 || !ok2 {
		return 0, false
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b)), true
}

func compareBinaries(got, want any) (int, bool) {
	a, ok1 := got.([]byte)
	b, ok2 := want.([]byte)
	if !ok1 || !ok2 {
		return 0, false
	}
	return bytes.Compare(a, b), true
}

// boolRank orders booleans so false sorts before true.
func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// toInt64 widens the integer property types compareProp handles.
func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

// encodeGetMatches frames a GetMatches response: status + result + the updated
// STAT (always present) + on success the matched MID_ARRAY and the projected
// row set, or a pair of 0 markers on failure, then an empty AuxiliaryBuffer.
func (s *Server) encodeGetMatches(result uint32, st stat, mids []uint32, cols []mapi.PropTag, rows []mapi.PropertyValues) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0)      // status
	p.Uint32(result) // result
	p.Uint8(0xFF)    // STAT present (always)
	pushStat(p, st)
	if result != ecSuccess {
		p.Uint8(0) // MIds absent
		p.Uint8(0) // row set absent
	} else {
		p.Uint8(0xFF)
		if err := midArray(p, mids); err != nil {
			return s.encodeGetMatches(ecError, st, nil, nil, nil)
		}
		p.Uint8(0xFF)
		if err := pushColRow(p, cols, rows); err != nil {
			return s.encodeGetMatches(ecError, st, nil, nil, nil)
		}
	}
	p.Uint32(0) // AuxiliaryBufferSize
	return p.Bytes()
}
