package nspi

import (
	"bytes"
	"cmp"
	"strings"
	"unicode"

	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// Fuzzy-level bits for ContentRestriction ([MS-OXCDATA] 2.12.4.1).
const (
	nspiFLFullString      uint32 = 0x0000
	nspiFLSubstring       uint32 = 0x0001
	nspiFLPrefix          uint32 = 0x0002
	nspiFLPrefixOnAnyWord uint32 = 0x0010
	nspiFLPhraseMatch     uint32 = 0x0020

	nspiFLIgnoreCase     uint32 = 0x00010000
	nspiFLIgnoreNonSpace uint32 = 0x00020000
	nspiFLLoose          uint32 = 0x00040000
)

type evalCtx struct {
	g     gal
	src   directory.GAL
	props map[string]mapi.PropertyValues
}

func newEvalCtx(g gal, src directory.GAL) *evalCtx {
	return &evalCtx{
		g:     g,
		src:   src,
		props: make(map[string]mapi.PropertyValues),
	}
}

func (c *evalCtx) propsFor(u galUser) mapi.PropertyValues {
	key := strings.ToLower(u.smtp)
	if cached, ok := c.props[key]; ok {
		return cached
	}
	bag := galUserProps(u)
	if pr, ok := c.src.(userPropertyReader); ok {
		if extra, err := pr.GetUserProperties(u.smtp); err == nil {
			bag = mergeProfileProps(bag, extra)
		}
	}
	c.props[key] = bag
	return bag
}

func mergeProfileProps(bag mapi.PropertyValues, extra map[uint32]string) mapi.PropertyValues {
	for _, tag := range galProfileProptags {
		if v := extra[uint32(tag)]; v != "" && !bag.Has(tag) {
			bag = append(bag, mapi.TaggedPropVal{Tag: tag, Value: v})
		}
	}
	return bag
}

func (c *evalCtx) eval(u galUser, res *mapi.Restriction) bool {
	return c.evalDepth(u, res, 0)
}

func (c *evalCtx) evalDepth(u galUser, res *mapi.Restriction, depth int) bool {
	if res == nil || depth > maxRestrictionDepth {
		return false
	}
	switch res.Type {
	case mapi.ResAnd, mapi.ResOr, mapi.ResNot, mapi.ResComment, mapi.ResNull:
		return c.evalLogical(u, res, depth)
	default:
		return c.evalLeaf(u, res, depth)
	}
}

func (c *evalCtx) evalLogical(u galUser, res *mapi.Restriction, depth int) bool {
	switch res.Type {
	case mapi.ResAnd:
		return c.evalAll(u, res, depth)
	case mapi.ResOr:
		return c.evalAny(u, res, depth)
	case mapi.ResNot:
		inner, ok := res.Value.(mapi.Restriction)
		return ok && !c.evalDepth(u, &inner, depth+1)
	case mapi.ResComment:
		cr, ok := res.Value.(mapi.CommentRestriction)
		return ok && (cr.Res == nil || c.evalDepth(u, cr.Res, depth+1))
	case mapi.ResNull:
		return true
	}
	return false
}

func (c *evalCtx) evalLeaf(u galUser, res *mapi.Restriction, depth int) bool {
	switch res.Type {
	case mapi.ResContent, mapi.ResProperty, mapi.ResPropCompare, mapi.ResExist:
		return c.evalValueLeaf(u, res)
	case mapi.ResBitmask, mapi.ResSize, mapi.ResSub:
		return c.evalMetaLeaf(u, res, depth)
	}
	return false
}

func (c *evalCtx) evalValueLeaf(u galUser, res *mapi.Restriction) bool {
	switch res.Type {
	case mapi.ResContent:
		cr, ok := res.Value.(mapi.ContentRestriction)
		return ok && c.evalContent(u, cr)
	case mapi.ResProperty:
		pr, ok := res.Value.(mapi.PropertyRestriction)
		return ok && c.evalProperty(u, pr)
	case mapi.ResPropCompare:
		pc, ok := res.Value.(mapi.ComparePropsRestriction)
		return ok && c.evalCompareProps(u, pc)
	case mapi.ResExist:
		ex, ok := res.Value.(mapi.ExistRestriction)
		return ok && c.evalExist(u, ex.PropTag)
	}
	return false
}

func (c *evalCtx) evalMetaLeaf(u galUser, res *mapi.Restriction, depth int) bool {
	switch res.Type {
	case mapi.ResBitmask:
		bm, ok := res.Value.(mapi.BitmaskRestriction)
		return ok && c.evalBitmask(u, bm)
	case mapi.ResSize:
		sz, ok := res.Value.(mapi.SizeRestriction)
		return ok && c.evalSize(u, sz)
	case mapi.ResSub:
		sr, ok := res.Value.(mapi.SubRestriction)
		return ok && c.evalSub(u, sr, depth)
	}
	return false
}

func (c *evalCtx) evalAll(u galUser, res *mapi.Restriction, depth int) bool {
	kids, ok := res.Value.([]mapi.Restriction)
	if !ok {
		return false
	}
	for i := range kids {
		if !c.evalDepth(u, &kids[i], depth+1) {
			return false
		}
	}
	return true
}

func (c *evalCtx) evalAny(u galUser, res *mapi.Restriction, depth int) bool {
	kids, ok := res.Value.([]mapi.Restriction)
	if !ok {
		return false
	}
	for i := range kids {
		if c.evalDepth(u, &kids[i], depth+1) {
			return true
		}
	}
	return false
}

func (c *evalCtx) evalExist(u galUser, tag mapi.PropTag) bool {
	props := c.propsFor(u)
	if props.Has(tag) {
		return true
	}
	sibling, isString := mapi.CharsetSiblingTag(tag)
	return isString && props.Has(sibling)
}

func (c *evalCtx) evalContent(u galUser, cr mapi.ContentRestriction) bool {
	if cr.PropTag == mapi.PrAnr || cr.PropTag == mapi.PrAnrA {
		needle, ok := cr.PropVal.Value.(string)
		if !ok {
			return false
		}
		return u.matchesContentANR(stripTypePrefix(needle), cr.FuzzyLevel)
	}
	v, ok := c.propsFor(u).GetAnyCharset(cr.PropTag)
	if !ok {
		return false
	}
	return matchContentValue(v, cr.PropVal.Value, cr.FuzzyLevel)
}

func (u galUser) matchesContentANR(needle string, fuzzy uint32) bool {
	if needle == "" {
		return false
	}
	return matchContentString(u.smtp, needle, fuzzy) ||
		matchContentString(u.display, needle, fuzzy) ||
		(u.phoneticDisplay != "" && matchContentString(u.phoneticDisplay, needle, fuzzy))
}

func matchContentValue(hay, want any, fuzzy uint32) bool {
	switch hv := hay.(type) {
	case string:
		w, ok := want.(string)
		return ok && matchContentString(hv, w, fuzzy)
	case []string:
		w, ok := want.(string)
		return ok && matchContentStringSlice(hv, w, fuzzy)
	case []byte:
		w, ok := want.([]byte)
		return ok && matchContentBinary(hv, w, fuzzy)
	case [][]byte:
		w, ok := want.([]byte)
		return ok && matchContentBinarySlice(hv, w, fuzzy)
	}
	return false
}

func matchContentStringSlice(items []string, needle string, fuzzy uint32) bool {
	for _, s := range items {
		if matchContentString(s, needle, fuzzy) {
			return true
		}
	}
	return false
}

func matchContentBinarySlice(items [][]byte, needle []byte, fuzzy uint32) bool {
	for _, b := range items {
		if matchContentBinary(b, needle, fuzzy) {
			return true
		}
	}
	return false
}

func matchContentString(hay, needle string, fuzzy uint32) bool {
	if fuzzy&(nspiFLIgnoreCase|nspiFLLoose) != 0 {
		hay = strings.ToLower(hay)
		needle = strings.ToLower(needle)
	}
	if fuzzy&(nspiFLIgnoreNonSpace|nspiFLLoose) != 0 {
		hay = stripNonSpaceMarks(hay)
		needle = stripNonSpaceMarks(needle)
	}
	switch fuzzy & 0x0000FFFF {
	case nspiFLFullString:
		return hay == needle
	case nspiFLPrefix:
		return strings.HasPrefix(hay, needle)
	case nspiFLPrefixOnAnyWord:
		return anyWordPrefix(hay, needle)
	case nspiFLSubstring, nspiFLPhraseMatch:
		return strings.Contains(hay, needle)
	default:
		return false
	}
}

func anyWordPrefix(hay, needle string) bool {
	for _, w := range strings.FieldsFunc(hay, isNonWordRune) {
		if strings.HasPrefix(w, needle) {
			return true
		}
	}
	return false
}

func isNonWordRune(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

func stripNonSpaceMarks(s string) string {
	out, nSrc, err := transform.String(transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC), s)
	if err != nil || nSrc < 0 {
		return s
	}
	return out
}

func matchContentBinary(hay, needle []byte, fuzzy uint32) bool {
	switch fuzzy & 0x0000FFFF {
	case nspiFLFullString:
		return bytes.Equal(hay, needle)
	case nspiFLPrefix:
		return bytes.HasPrefix(hay, needle)
	case nspiFLSubstring, nspiFLPhraseMatch:
		return bytes.Contains(hay, needle)
	default:
		return false
	}
}

func (c *evalCtx) evalProperty(u galUser, pr mapi.PropertyRestriction) bool {
	if isANRTag(pr.PropTag) {
		return evalANRProperty(u, pr.PropVal.Value)
	}
	got, ok := c.propsFor(u).GetAnyCharset(pr.PropTag)
	if !ok {
		return false
	}
	if pr.Relop == mapi.RelopMemberOfDL {
		return c.isMemberOfDLValue(got, pr.PropVal.Value)
	}
	if !boolRelopAllowed(pr.PropTag.Type(), pr.Relop) {
		return false
	}
	if pr.PropTag.Type().IsMultivalue() {
		return evalMultiProp(pr.PropTag, pr.Relop, got, pr.PropVal.Value)
	}
	ord, ok := compareProp(pr.PropTag, got, pr.PropVal.Value)
	return ok && threeWayEval(pr.Relop, ord)
}

func isANRTag(tag mapi.PropTag) bool {
	return tag == mapi.PrAnr || tag == mapi.PrAnrA
}

func evalANRProperty(u galUser, want any) bool {
	token, ok := want.(string)
	if !ok {
		return false
	}
	token = stripTypePrefix(token)
	return token != "" && u.matchesToken(token)
}

func boolRelopAllowed(pt mapi.PropType, relop mapi.Relop) bool {
	if pt != mapi.PtBoolean {
		return true
	}
	return relop == mapi.RelopEQ || relop == mapi.RelopNE
}

func evalMultiProp(tag mapi.PropTag, relop mapi.Relop, got, want any) bool {
	elemTag := mapi.PropTag(uint32(tag) & ^uint32(mapi.MvFlag))
	switch items := got.(type) {
	case []string:
		return evalMultiLoop(len(items), relop, func(i int) (int, bool) {
			return compareProp(elemTag, items[i], want)
		})
	case [][]byte:
		return evalMultiLoop(len(items), relop, func(i int) (int, bool) {
			return compareProp(elemTag, items[i], want)
		})
	}
	return false
}

func evalMultiLoop(n int, relop mapi.Relop, cmpAt func(int) (int, bool)) bool {
	for i := range n {
		ord, ok := cmpAt(i)
		if !ok {
			return false
		}
		matched := threeWayEval(effectiveElemRelop(relop), ord)
		if relop == mapi.RelopNE && matched {
			return false
		}
		if relop != mapi.RelopNE && matched {
			return true
		}
	}
	return relop == mapi.RelopNE && n > 0
}

func effectiveElemRelop(relop mapi.Relop) mapi.Relop {
	if relop == mapi.RelopNE {
		return mapi.RelopEQ
	}
	return relop
}

func (c *evalCtx) isMemberOfDLValue(entryVal, dlVal any) bool {
	dlBytes, ok := dlVal.([]byte)
	if !ok {
		return false
	}
	dlAddr, ok := c.g.entryIDToAddress(dlBytes)
	if !ok {
		return false
	}
	exp, ok := c.src.(mlistExpander)
	if !ok {
		return false
	}
	members, found, err := exp.BrowseMListMembers(dlAddr)
	if err != nil || !found {
		return false
	}
	return c.anyEntryInMembers(entryVal, members)
}

func (c *evalCtx) anyEntryInMembers(entryVal any, members []string) bool {
	switch v := entryVal.(type) {
	case []byte:
		addr, ok := c.g.entryIDToAddress(v)
		return ok && containsAddr(members, addr)
	case [][]byte:
		for _, item := range v {
			if addr, ok := c.g.entryIDToAddress(item); ok && containsAddr(members, addr) {
				return true
			}
		}
	}
	return false
}

func (c *evalCtx) evalCompareProps(u galUser, pc mapi.ComparePropsRestriction) bool {
	if !validCompareProps(pc) {
		return false
	}
	bag := c.propsFor(u)
	v1, ok1 := bag.GetAnyCharset(pc.PropTag1)
	v2, ok2 := bag.GetAnyCharset(pc.PropTag2)
	if !ok1 || !ok2 {
		return false
	}
	if pc.Relop == mapi.RelopMemberOfDL {
		return c.isMemberOfDLValue(v1, v2)
	}
	ord, ok := compareProp(pc.PropTag1, v1, v2)
	return ok && threeWayEval(pc.Relop, ord)
}

func validCompareProps(pc mapi.ComparePropsRestriction) bool {
	if pc.PropTag1.Type().IsMultivalue() || pc.PropTag2.Type().IsMultivalue() {
		return false
	}
	if !compatibleCompareTypes(pc.PropTag1.Type(), pc.PropTag2.Type()) {
		return false
	}
	return pc.Relop == mapi.RelopMemberOfDL || boolRelopAllowed(pc.PropTag1.Type(), pc.Relop)
}

func compatibleCompareTypes(t1, t2 mapi.PropType) bool {
	if isStringType(t1) && isStringType(t2) {
		return true
	}
	return t1 == t2
}

func isStringType(t mapi.PropType) bool {
	return t == mapi.PtString8 || t == mapi.PtUnicode
}

func (c *evalCtx) evalBitmask(u galUser, bm mapi.BitmaskRestriction) bool {
	if bm.PropTag.Type() != mapi.PtLong {
		return false
	}
	raw, ok := c.propsFor(u).Get(bm.PropTag)
	if !ok {
		return false
	}
	val, ok := toInt64(raw)
	if !ok {
		return false
	}
	// #nosec G115 -- PR bitmask operations mask the lower 32 bits of PtLong values per MS-OXCDATA 2.12.7.1
	masked := uint32(val) & bm.Mask
	switch bm.Relop {
	case mapi.BmrEqz:
		return masked == 0
	case mapi.BmrNez:
		return masked != 0
	default:
		return false
	}
}

func (c *evalCtx) evalSize(u galUser, sz mapi.SizeRestriction) bool {
	raw, ok := c.propsFor(u).GetAnyCharset(sz.PropTag)
	if !ok {
		return false
	}
	if items, ok := raw.([]string); ok {
		return evalSizeStrings(items, sz)
	}
	if items, ok := raw.([][]byte); ok {
		return evalSizeBins(items, sz)
	}
	n, ok := propByteSize(raw)
	return ok && threeWayEval(sz.Relop, cmp.Compare(n, sz.Size))
}

func evalSizeStrings(items []string, sz mapi.SizeRestriction) bool {
	for _, s := range items {
		// #nosec G115 -- string byte length bounded by property limit
		if threeWayEval(sz.Relop, cmp.Compare(uint32(len(s)), sz.Size)) {
			return true
		}
	}
	return false
}

func evalSizeBins(items [][]byte, sz mapi.SizeRestriction) bool {
	for _, b := range items {
		// #nosec G115 -- binary byte length bounded by property limit
		if threeWayEval(sz.Relop, cmp.Compare(uint32(len(b)), sz.Size)) {
			return true
		}
	}
	return false
}

func propByteSize(v any) (uint32, bool) {
	switch x := v.(type) {
	case string:
		// #nosec G115 -- string byte length bounded by property limit
		return uint32(len(x)), true
	case []byte:
		// #nosec G115 -- binary byte length bounded by property limit
		return uint32(len(x)), true
	case bool:
		return 1, true
	case int16:
		return 2, true
	case int32, uint32:
		return 4, true
	case int64, uint64:
		return 8, true
	}
	return 0, false
}

func (c *evalCtx) evalSub(u galUser, sr mapi.SubRestriction, depth int) bool {
	if depth+1 > maxRestrictionDepth {
		return false
	}
	switch sr.SubObject {
	case uint32(mapi.PrEmsAbMember):
		return c.evalSubMembers(u, &sr.Res, depth)
	case uint32(mapi.PrEmsAbPublicDelegates):
		return c.evalSubDelegates(u, &sr.Res, depth)
	default:
		return false
	}
}

func (c *evalCtx) evalSubMembers(u galUser, sub *mapi.Restriction, depth int) bool {
	if u.dt != dtDistlist {
		return false
	}
	exp, ok := c.src.(mlistExpander)
	if !ok {
		return false
	}
	members, found, err := exp.BrowseMListMembers(u.smtp)
	if err != nil || !found {
		return false
	}
	return c.anyAddrMatches(members, abHideFromAL, sub, depth)
}

func (c *evalCtx) evalSubDelegates(u galUser, sub *mapi.Restriction, depth int) bool {
	reader, ok := c.src.(delegateReader)
	if !ok {
		return false
	}
	delegates, err := reader.Delegates(u.smtp)
	if err != nil {
		return false
	}
	return c.anyAddrMatches(delegates, abHideDelegate, sub, depth)
}

func (c *evalCtx) anyAddrMatches(addrs []string, hideBit uint32, sub *mapi.Restriction, depth int) bool {
	for _, a := range addrs {
		target, ok := c.g.userByAddress(a)
		if !ok || target.hidden&hideBit != 0 {
			continue
		}
		if c.evalDepth(target, sub, depth+1) {
			return true
		}
	}
	return false
}
