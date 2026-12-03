package ews

import (
	"math"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type flaggedActionSpec struct {
	wire string
	prop string
}

var flaggedActionTable = []flaggedActionSpec{
	{"Call", "Call"},
	{"DoNotForward", "Do not Forward"},
	{"FollowUp", "Follow up"},
	{"FYI", "For Your Information"},
	{"Forward", "Forward"},
	{"NoResponseNecessary", "No Response Necessary"},
	{"Read", "Read"},
	{"Reply", "Reply"},
	{"ReplyToAll", "Reply to All"},
	{"Review", "Review"},
}

type boolClassSpec struct {
	field  string
	prefix string
	get    func(*rulePredicates) bool
	set    func(*rulePredicates)
}

var boolClassTable = []boolClassSpec{
	{"IsApprovalRequest", "IPM.Note.Microsoft.Approval.Request", func(p *rulePredicates) bool { return p.IsApprovalRequest }, func(p *rulePredicates) { p.IsApprovalRequest = true }},
	{"IsMeetingRequest", "IPM.Schedule.Meeting.Request", func(p *rulePredicates) bool { return p.IsMeetingRequest }, func(p *rulePredicates) { p.IsMeetingRequest = true }},
	{"IsMeetingResponse", "IPM.Schedule.Meeting.Resp.", func(p *rulePredicates) bool { return p.IsMeetingResponse }, func(p *rulePredicates) { p.IsMeetingResponse = true }},
	{"IsNDR", "Report.IPM.Note.NDR", func(p *rulePredicates) bool { return p.IsNDR }, func(p *rulePredicates) { p.IsNDR = true }},
	{"IsReadReceipt", "REPORT.IPM.Note.IPNRN", func(p *rulePredicates) bool { return p.IsReadReceipt }, func(p *rulePredicates) { p.IsReadReceipt = true }},
	{"IsSigned", "IPM.Note.SMIME.MultipartSigned", func(p *rulePredicates) bool { return p.IsSigned }, func(p *rulePredicates) { p.IsSigned = true }},
	{"IsVoicemail", "IPM.Note.Microsoft.Voicemail.UM", func(p *rulePredicates) bool { return p.IsVoicemail }, func(p *rulePredicates) { p.IsVoicemail = true }},
}

type boolPropSpec struct {
	field   string
	tag     mapi.PropTag
	wantVal bool
	get     func(*rulePredicates) bool
	set     func(*rulePredicates)
}

var boolPropTable = []boolPropSpec{
	{"HasAttachments", mapi.PrHasAttachments, true, func(p *rulePredicates) bool { return p.HasAttachments }, func(p *rulePredicates) { p.HasAttachments = true }},
	{"IsAutomaticForward", mapi.PrAutoForwarded, true, func(p *rulePredicates) bool { return p.IsAutomaticForward }, func(p *rulePredicates) { p.IsAutomaticForward = true }},
	{"IsAutomaticReply", mapi.PrAutoReply, true, func(p *rulePredicates) bool { return p.IsAutomaticReply }, func(p *rulePredicates) { p.IsAutomaticReply = true }},
	{"IsEncrypted", mapi.PrMessageEncrypted, true, func(p *rulePredicates) bool { return p.IsEncrypted }, func(p *rulePredicates) { p.IsEncrypted = true }},
	{"NotSentToMe", mapi.PrMessageToMe, false, func(p *rulePredicates) bool { return p.NotSentToMe }, func(p *rulePredicates) { p.NotSentToMe = true }},
	{"SentCcMe", mapi.PrMessageCcMe, true, func(p *rulePredicates) bool { return p.SentCcMe }, func(p *rulePredicates) { p.SentCcMe = true }},
	{"SentOnlyToMe", mapi.PrMessageOnlyToMe, true, func(p *rulePredicates) bool { return p.SentOnlyToMe }, func(p *rulePredicates) { p.SentOnlyToMe = true }},
	{"SentToMe", mapi.PrMessageToMe, true, func(p *rulePredicates) bool { return p.SentToMe }, func(p *rulePredicates) { p.SentToMe = true }},
	{"SentToOrCcMe", mapi.PrMessageRecipMe, true, func(p *rulePredicates) bool { return p.SentToOrCcMe }, func(p *rulePredicates) { p.SentToOrCcMe = true }},
}

type contentSliceSpec struct {
	field string
	build func(string) mapi.Restriction
	get   func(*rulePredicates) []string
}

var stringSliceTable = []contentSliceSpec{
	{"ContainsBodyStrings", objectstore.RuleBodyContains, func(p *rulePredicates) []string { return p.ContainsBodyStrings }},
	{"ContainsHeaderStrings", objectstore.RuleHeaderContains, func(p *rulePredicates) []string { return p.ContainsHeaderStrings }},
	{"ContainsSenderStrings", objectstore.RuleFromContains, func(p *rulePredicates) []string { return p.ContainsSenderStrings }},
	{"ContainsSubjectStrings", objectstore.RuleSubjectContains, func(p *rulePredicates) []string { return p.ContainsSubjectStrings }},
	{"ContainsRecipientStrings", func(s string) mapi.Restriction {
		return objectstore.RuleAny(objectstore.RuleToContains(s), objectstore.RuleCcContains(s))
	}, func(p *rulePredicates) []string { return p.ContainsRecipientStrings }},
	{"ContainsSubjectOrBodyStrings", func(s string) mapi.Restriction {
		return objectstore.RuleAny(objectstore.RuleSubjectContains(s), objectstore.RuleBodyContains(s))
	}, func(p *rulePredicates) []string { return p.ContainsSubjectOrBodyStrings }},
}

type unsupportedPredCheck struct {
	field string
	isSet func(*rulePredicates) bool
}

var unsupportedPredTable = []unsupportedPredCheck{
	{"FromConnectedAccounts", func(p *rulePredicates) bool { return len(p.FromConnectedAccounts) > 0 }},
	{"IsPermissionControlled", func(p *rulePredicates) bool { return p.IsPermissionControlled }},
	{"MessageClassifications", func(p *rulePredicates) bool { return len(p.MessageClassifications) > 0 }},
}

// --- Predicate write path (wire -> store RESTRICTION) ---

func exceptionRestrictionFromPredicates(tags *ruleNamedTags, p rulePredicates, index int) (*mapi.Restriction, ruleOperationError, bool) {
	leaves, opErr, ok := collectPredicateLeaves(tags, p, "Exception:", index)
	if !ok {
		return nil, opErr, false
	}
	if len(leaves) == 0 {
		return nil, ruleOperationError{}, true
	}
	if len(leaves) == 1 {
		return &leaves[0], ruleOperationError{}, true
	}
	res := mapi.Restriction{Type: mapi.ResOr, Value: leaves}
	return &res, ruleOperationError{}, true
}

func restrictionFromPredicates(tags *ruleNamedTags, p rulePredicates, prefix string, index int) (mapi.Restriction, ruleOperationError, bool) {
	leaves, opErr, ok := collectPredicateLeaves(tags, p, prefix, index)
	if !ok {
		return mapi.Restriction{}, opErr, false
	}
	switch len(leaves) {
	case 0:
		return matchAllRestriction(), ruleOperationError{}, true
	case 1:
		return leaves[0], ruleOperationError{}, true
	default:
		return mapi.Restriction{Type: mapi.ResAnd, Value: leaves}, ruleOperationError{}, true
	}
}

func collectPredicateLeaves(tags *ruleNamedTags, p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	if opErr, ok := checkUnsupportedPredicates(p, prefix, index); !ok {
		return nil, opErr, false
	}
	var leaves []mapi.Restriction
	if l, opErr, ok := buildStringLeaves(tags, p, prefix, index); !ok {
		return nil, opErr, false
	} else {
		leaves = append(leaves, l...)
	}
	if l, opErr, ok := buildAddrAndEnumLeaves(tags, p, prefix, index); !ok {
		return nil, opErr, false
	} else {
		leaves = append(leaves, l...)
	}
	leaves = append(leaves, buildBoolLeaves(p)...)
	if l, opErr, ok := buildRangeLeaves(p, prefix, index); !ok {
		return nil, opErr, false
	} else {
		leaves = append(leaves, l...)
	}
	return leaves, ruleOperationError{}, true
}

func checkUnsupportedPredicates(p rulePredicates, prefix string, index int) (ruleOperationError, bool) {
	if len(p.Unknown) > 0 {
		return ruleOpError(index, prefix+p.Unknown[0].XMLName.Local, "UnsupportedRule", "rule condition is not supported"), false
	}
	for _, u := range unsupportedPredTable {
		if u.isSet(&p) {
			return ruleOpError(index, prefix+u.field, "UnsupportedRule", u.field+" is not supported"), false
		}
	}
	return ruleOperationError{}, true
}

func buildStringLeaves(tags *ruleNamedTags, p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	var out []mapi.Restriction
	if len(p.Categories) > 0 {
		l, opErr, ok := categoriesLeaves(tags, p.Categories, prefix, index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, l)
	}
	for _, spec := range stringSliceTable {
		if l, opErr, ok := appendSliceSpecLeaf(spec, &p, prefix, index); !ok {
			return nil, opErr, false
		} else if l != nil {
			out = append(out, *l)
		}
	}
	if len(p.ItemClasses) > 0 {
		if opErr, ok := requireNonEmptyStrings(p.ItemClasses, prefix+"ItemClasses", index); !ok {
			return nil, opErr, false
		}
		out = append(out, containsLeaf(objectstore.RuleMessageClassEquals, p.ItemClasses))
	}
	return out, ruleOperationError{}, true
}

func appendSliceSpecLeaf(spec contentSliceSpec, p *rulePredicates, prefix string, index int) (*mapi.Restriction, ruleOperationError, bool) {
	vals := spec.get(p)
	if len(vals) == 0 {
		return nil, ruleOperationError{}, true
	}
	if opErr, ok := requireNonEmptyStrings(vals, prefix+spec.field, index); !ok {
		return nil, opErr, false
	}
	r := containsLeaf(spec.build, vals)
	return &r, ruleOperationError{}, true
}

func categoriesLeaves(tags *ruleNamedTags, cats []string, prefix string, index int) (mapi.Restriction, ruleOperationError, bool) {
	if opErr, ok := requireNonEmptyStrings(cats, prefix+"Categories", index); !ok {
		return mapi.Restriction{}, opErr, false
	}
	kwTag, err := tags.ensureKeywordsTag()
	if err != nil {
		return mapi.Restriction{}, ruleOpError(index, prefix+"Categories", "UnexpectedError", "could not resolve category tag"), false
	}
	return containsLeaf(func(v string) mapi.Restriction {
		return objectstore.RuleCategoryIs(kwTag, v)
	}, cats), ruleOperationError{}, true
}

func buildAddrAndEnumLeaves(tags *ruleNamedTags, p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	addrOut, opErr, ok := buildAddressLeaves(p, prefix, index)
	if !ok {
		return nil, opErr, false
	}
	enumOut, opErr, ok := buildFlagAndEnumLeaves(tags, p, prefix, index)
	if !ok {
		return nil, opErr, false
	}
	return append(addrOut, enumOut...), ruleOperationError{}, true
}

func buildAddressLeaves(p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	var out []mapi.Restriction
	if len(p.FromAddresses) > 0 {
		addrs, opErr, ok := validateRuleEmails(p.FromAddresses, prefix+"FromAddresses", index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, containsLeaf(objectstore.RuleSenderAddress, addrs))
	}
	if len(p.SentToAddresses) > 0 {
		addrs, opErr, ok := validateRuleEmails(p.SentToAddresses, prefix+"SentToAddresses", index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, containsLeaf(objectstore.RuleRecipientAddress, addrs))
	}
	return out, ruleOperationError{}, true
}

func buildFlagAndEnumLeaves(tags *ruleNamedTags, p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	var out []mapi.Restriction
	if p.FlaggedForAction != "" {
		r, opErr, ok := flaggedForActionRestriction(tags, p.FlaggedForAction, prefix, index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, r)
	}
	if p.Importance != "" {
		level, ok := importanceLevel(p.Importance)
		if !ok {
			return nil, ruleOpError(index, prefix+"Importance", "InvalidValue", "invalid importance value"), false
		}
		out = append(out, objectstore.RuleImportanceIs(level))
	}
	if p.Sensitivity != "" {
		level, ok := sensitivityLevel(p.Sensitivity)
		if !ok {
			return nil, ruleOpError(index, prefix+"Sensitivity", "InvalidValue", "invalid sensitivity value"), false
		}
		out = append(out, objectstore.RuleSensitivityIs(level))
	}
	return out, ruleOperationError{}, true
}

func flaggedForActionRestriction(tags *ruleNamedTags, val, prefix string, index int) (mapi.Restriction, ruleOperationError, bool) {
	if val == "Any" {
		return objectstore.RuleFlagged(), ruleOperationError{}, true
	}
	propVal, ok := flaggedActionWireToProp(val)
	if !ok {
		return mapi.Restriction{}, ruleOpError(index, prefix+"FlaggedForAction", "InvalidValue", "invalid FlaggedForAction value"), false
	}
	flagTag, err := tags.ensureFlagTag()
	if err != nil {
		return mapi.Restriction{}, ruleOpError(index, prefix+"FlaggedForAction", "UnexpectedError", "could not resolve flag tag"), false
	}
	return objectstore.RuleAll(objectstore.RuleFlagged(), objectstore.RuleFlagRequestIs(flagTag, propVal)), ruleOperationError{}, true
}

func buildBoolLeaves(p rulePredicates) []mapi.Restriction {
	var out []mapi.Restriction
	for _, spec := range boolPropTable {
		if spec.get(&p) {
			out = append(out, boolPropRestriction(spec.tag, spec.wantVal))
		}
	}
	for _, spec := range boolClassTable {
		if spec.get(&p) {
			out = append(out, objectstore.RuleMessageClassPrefix(spec.prefix))
		}
	}
	return out
}

func boolPropRestriction(tag mapi.PropTag, val bool) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopEQ,
		PropTag: tag,
		PropVal: mapi.TaggedPropVal{Tag: tag, Value: val},
	}}
}

func buildRangeLeaves(p rulePredicates, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	var out []mapi.Restriction
	if p.WithinDateRange != nil {
		r, opErr, ok := dateRangeLeaves(*p.WithinDateRange, prefix, index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, r...)
	}
	if p.WithinSizeRange != nil {
		r, opErr, ok := sizeRangeLeaves(*p.WithinSizeRange, prefix, index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, r...)
	}
	return out, ruleOperationError{}, true
}

func dateRangeLeaves(dr ruleDateRange, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	uri := prefix + "WithinDateRange"
	start, hasStart, opErr, ok := parseOptionalRuleTime(dr.StartDateTime, "StartDateTime", uri, index)
	if !ok {
		return nil, opErr, false
	}
	end, hasEnd, opErr, ok := parseOptionalRuleTime(dr.EndDateTime, "EndDateTime", uri, index)
	if !ok {
		return nil, opErr, false
	}
	if !hasStart && !hasEnd {
		return nil, ruleOpError(index, uri, "MissingRangeValue", "WithinDateRange requires StartDateTime or EndDateTime"), false
	}
	if hasStart && hasEnd && start.After(end) {
		return nil, ruleOpError(index, uri, "InvalidDateRange", "StartDateTime must not exceed EndDateTime"), false
	}
	var out []mapi.Restriction
	if hasStart {
		out = append(out, objectstore.RuleDateFrom(start))
	}
	if hasEnd {
		out = append(out, objectstore.RuleDateTo(end))
	}
	return out, ruleOperationError{}, true
}

func parseOptionalRuleTime(raw, field, uri string, index int) (time.Time, bool, ruleOperationError, bool) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, false, ruleOperationError{}, true
	}
	t, err := parseRuleDateTime(raw)
	if err != nil {
		return time.Time{}, false, ruleOpError(index, uri, "InvalidValue", "invalid "+field), false
	}
	return t, true, ruleOperationError{}, true
}

func sizeRangeLeaves(sr ruleSizeRange, prefix string, index int) ([]mapi.Restriction, ruleOperationError, bool) {
	uri := prefix + "WithinSizeRange"
	if sr.MinimumSize == nil && sr.MaximumSize == nil {
		// MS-OXWSRULES §2.2.4.3: setting both MinimumSize and MaximumSize to null disables this predicate.
		return nil, ruleOperationError{}, true
	}
	if sr.MinimumSize != nil && sr.MaximumSize != nil && *sr.MinimumSize > *sr.MaximumSize {
		return nil, ruleOpError(index, uri, "InvalidSizeRange", "MinimumSize must not exceed MaximumSize"), false
	}
	var out []mapi.Restriction
	for _, spec := range []struct {
		ptr   *int
		field string
		build func(int) mapi.Restriction
	}{
		{sr.MinimumSize, "MinimumSize", objectstore.RuleSizeAtLeast},
		{sr.MaximumSize, "MaximumSize", objectstore.RuleSizeAtMost},
	} {
		r, opErr, ok := sizeBoundLeaf(spec.ptr, spec.build, spec.field, uri, index)
		if !ok {
			return nil, opErr, false
		}
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, ruleOperationError{}, true
}

func sizeBoundLeaf(kbPtr *int, build func(int) mapi.Restriction, field, uri string, index int) (*mapi.Restriction, ruleOperationError, bool) {
	if kbPtr == nil {
		return nil, ruleOperationError{}, true
	}
	if *kbPtr < 0 {
		return nil, ruleOpError(index, uri, "SizeLessThanZero", field+" must not be negative"), false
	}
	const maxKB = math.MaxInt32 / 1024
	if *kbPtr > maxKB {
		return nil, ruleOpError(index, uri, "InvalidValue", field+" overflows byte limit"), false
	}
	r := build((*kbPtr) * 1024)
	return &r, ruleOperationError{}, true
}

// --- Predicate read path (store RESTRICTION -> wire Conditions & Exceptions) ---

func (p rulePredicates) empty() bool {
	return !p.hasStringPreds() && !p.hasMiscPreds() && !p.hasBoolFlags()
}

func (p rulePredicates) hasStringPreds() bool {
	if len(p.Categories) > 0 || len(p.ItemClasses) > 0 {
		return true
	}
	for _, spec := range stringSliceTable {
		if len(spec.get(&p)) > 0 {
			return true
		}
	}
	return false
}

func (p rulePredicates) hasMiscPreds() bool {
	return p.FlaggedForAction != "" || len(p.FromAddresses) > 0 || len(p.SentToAddresses) > 0 ||
		p.Importance != "" || p.Sensitivity != "" || p.WithinDateRange != nil || p.WithinSizeRange != nil
}

func (p rulePredicates) hasBoolFlags() bool {
	for _, spec := range boolPropTable {
		if spec.get(&p) {
			return true
		}
	}
	for _, spec := range boolClassTable {
		if spec.get(&p) {
			return true
		}
	}
	return false
}

func predicatesAndExceptionsFromRestriction(tags *ruleNamedTags, r mapi.Restriction) (conds, exc rulePredicates, ok bool) {
	if r.Type == mapi.ResNull {
		return conds, exc, true
	}
	if !mergeTopLevelNode(tags, &conds, &exc, r) {
		return rulePredicates{}, rulePredicates{}, false
	}
	return conds, exc, true
}

func mergeTopLevelNode(tags *ruleNamedTags, conds, exc *rulePredicates, r mapi.Restriction) bool {
	switch r.Type {
	case mapi.ResNot:
		inner, ok := r.Value.(mapi.Restriction)
		return ok && mergeExceptionNode(tags, exc, inner)
	case mapi.ResAnd:
		if r.Value == nil {
			return true
		}
		kids, ok := r.Value.([]mapi.Restriction)
		if !ok {
			return false
		}
		for _, k := range kids {
			if !mergeTopLevelNode(tags, conds, exc, k) {
				return false
			}
		}
		return true
	default:
		return mergePredicate(tags, conds, r)
	}
}

func mergeExceptionNode(tags *ruleNamedTags, exc *rulePredicates, r mapi.Restriction) bool {
	if r.Type == mapi.ResOr {
		kids, ok := r.Value.([]mapi.Restriction)
		if !ok || len(kids) == 0 {
			return false
		}
		if mergePairNode(exc, kids) {
			return true
		}
		for _, k := range kids {
			if !mergeExceptionNode(tags, exc, k) {
				return false
			}
		}
		return true
	}
	return mergePredicate(tags, exc, r)
}

func mergePredicate(tags *ruleNamedTags, p *rulePredicates, r mapi.Restriction) bool {
	switch r.Type {
	case mapi.ResAnd:
		return mergeAnd(tags, p, r.Value)
	case mapi.ResOr:
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && mergeOr(tags, p, kids)
	case mapi.ResContent:
		c, ok := r.Value.(mapi.ContentRestriction)
		return ok && applyContentRestriction(tags, p, c)
	case mapi.ResProperty:
		pr, ok := r.Value.(mapi.PropertyRestriction)
		return ok && applyPropertyRestriction(p, pr)
	}
	return false
}

func mergeAnd(tags *ruleNamedTags, p *rulePredicates, raw any) bool {
	if raw == nil {
		return true
	}
	kids, ok := raw.([]mapi.Restriction)
	if !ok {
		return false
	}
	for _, k := range kids {
		if !mergePredicate(tags, p, k) {
			return false
		}
	}
	return true
}

func mergeOr(tags *ruleNamedTags, p *rulePredicates, kids []mapi.Restriction) bool {
	if len(kids) == 0 {
		return false
	}
	if mergePairNode(p, kids) {
		return true
	}
	for _, k := range kids {
		if ok := mergeSameKindChild(tags, p, k); !ok {
			return false
		}
	}
	return true
}

func mergeSameKindChild(tags *ruleNamedTags, p *rulePredicates, r mapi.Restriction) bool {
	if r.Type == mapi.ResContent {
		c, ok := r.Value.(mapi.ContentRestriction)
		return ok && applyContentRestriction(tags, p, c)
	}
	if r.Type == mapi.ResOr {
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && mergePairNode(p, kids)
	}
	return false
}

func mergePairNode(p *rulePredicates, kids []mapi.Restriction) bool {
	t0, t1, val, ok := pairContentPair(kids)
	if !ok {
		return false
	}
	if t0 == mapi.PrDisplayTo && t1 == mapi.PrDisplayCc {
		p.ContainsRecipientStrings = append(p.ContainsRecipientStrings, val)
		return true
	}
	if t0 == mapi.PrSubject && t1 == mapi.PrBody {
		p.ContainsSubjectOrBodyStrings = append(p.ContainsSubjectOrBodyStrings, val)
		return true
	}
	return false
}

func pairContentPair(kids []mapi.Restriction) (mapi.PropTag, mapi.PropTag, string, bool) {
	if len(kids) != 2 {
		return 0, 0, "", false
	}
	t0, v0, ok0 := substringRestriction(kids[0])
	t1, v1, ok1 := substringRestriction(kids[1])
	if !ok0 || !ok1 || v0 != v1 {
		return 0, 0, "", false
	}
	return t0, t1, v0, true
}

func substringRestriction(r mapi.Restriction) (mapi.PropTag, string, bool) {
	if r.Type != mapi.ResContent {
		return 0, "", false
	}
	c, ok := r.Value.(mapi.ContentRestriction)
	if !ok || c.FuzzyLevel&0xFFFF != 1 {
		return 0, "", false
	}
	val, ok := c.PropVal.Value.(string)
	return c.PropTag, val, ok
}

func applyContentRestriction(tags *ruleNamedTags, p *rulePredicates, c mapi.ContentRestriction) bool {
	val, ok := c.PropVal.Value.(string)
	if !ok {
		return false
	}
	if tags.hasKw && c.PropTag == tags.kwTag {
		p.Categories = append(p.Categories, val)
		return true
	}
	if tags.hasFlag && c.PropTag == tags.flagTag {
		wire, ok := flaggedActionPropToWire(val)
		if ok {
			p.FlaggedForAction = wire
		}
		return ok
	}
	if applySpecialContentTag(p, c, val) {
		return true
	}
	return applySubstringTag(p, c.PropTag, val)
}

func applySpecialContentTag(p *rulePredicates, c mapi.ContentRestriction, val string) bool {
	lowWord := c.FuzzyLevel & 0x0000FFFF
	switch c.PropTag {
	case mapi.PrSenderSmtpAddress:
		if lowWord == 0 {
			p.FromAddresses = append(p.FromAddresses, ruleEmailAddress{EmailAddress: val, RoutingType: "SMTP"})
			return true
		}
	case mapi.PrRecipientSmtpAddrs:
		p.SentToAddresses = append(p.SentToAddresses, ruleEmailAddress{EmailAddress: val, RoutingType: "SMTP"})
		return true
	case mapi.PrMessageClass:
		if lowWord == 0 {
			p.ItemClasses = append(p.ItemClasses, val)
			return true
		}
		for _, spec := range boolClassTable {
			if strings.EqualFold(spec.prefix, val) {
				spec.set(p)
				return true
			}
		}
	}
	return false
}

func applySubstringTag(p *rulePredicates, tag mapi.PropTag, val string) bool {
	switch tag {
	case mapi.PrSubject:
		p.ContainsSubjectStrings = append(p.ContainsSubjectStrings, val)
		return true
	case mapi.PrSenderSmtpAddress:
		p.ContainsSenderStrings = append(p.ContainsSenderStrings, val)
		return true
	case mapi.PrBody:
		p.ContainsBodyStrings = append(p.ContainsBodyStrings, val)
		return true
	case mapi.PrTransportMessageHeaders:
		p.ContainsHeaderStrings = append(p.ContainsHeaderStrings, val)
		return true
	}
	return false
}

func applyPropertyRestriction(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	if applyPropEnumOrFlag(p, pr) || applyPropBool(p, pr) || applyPropRange(p, pr) {
		return true
	}
	return false
}

func applyPropEnumOrFlag(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	if pr.Relop != mapi.RelopEQ {
		return false
	}
	n, isInt := pr.PropVal.Value.(int32)
	switch pr.PropTag {
	case mapi.PrImportance:
		if !isInt {
			return false
		}
		p.Importance = importanceWire(int(n))
		return p.Importance != ""
	case mapi.PrSensitivity:
		if !isInt {
			return false
		}
		p.Sensitivity = sensitivityWire(int(n))
		return p.Sensitivity != ""
	case mapi.PrFlagStatus:
		if isInt && n == objectstore.FlagStatusFlagged {
			if p.FlaggedForAction == "" {
				p.FlaggedForAction = "Any"
			}
			return true
		}
	}
	return false
}

func applyPropBool(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	if pr.Relop != mapi.RelopEQ {
		return false
	}
	b, ok := pr.PropVal.Value.(bool)
	if !ok {
		return false
	}
	for _, spec := range boolPropTable {
		if spec.tag == pr.PropTag && spec.wantVal == b {
			spec.set(p)
			return true
		}
	}
	return false
}

func applyPropRange(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	if pr.PropTag == mapi.PrMessageDeliveryTime {
		return applyDateRangeProp(p, pr)
	}
	if pr.PropTag == mapi.PrMessageSize {
		return applySizeRangeProp(p, pr)
	}
	return false
}

func applyDateRangeProp(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	nt, ok := pr.PropVal.Value.(uint64)
	if !ok {
		return false
	}
	ts := mapi.NTTimeToUnix(nt).UTC().Format(time.RFC3339)
	if p.WithinDateRange == nil {
		p.WithinDateRange = &ruleDateRange{}
	}
	switch pr.Relop {
	case mapi.RelopGE:
		p.WithinDateRange.StartDateTime = ts
		return true
	case mapi.RelopLE:
		p.WithinDateRange.EndDateTime = ts
		return true
	}
	return false
}

func applySizeRangeProp(p *rulePredicates, pr mapi.PropertyRestriction) bool {
	sz, ok := pr.PropVal.Value.(int32)
	if !ok {
		return false
	}
	kb := int(sz) / 1024
	if p.WithinSizeRange == nil {
		p.WithinSizeRange = &ruleSizeRange{}
	}
	switch pr.Relop {
	case mapi.RelopGE:
		p.WithinSizeRange.MinimumSize = &kb
		return true
	case mapi.RelopLE:
		p.WithinSizeRange.MaximumSize = &kb
		return true
	}
	return false
}

// --- Shared helpers & validators ---

func containsLeaf(build func(string) mapi.Restriction, vals []string) mapi.Restriction {
	if len(vals) == 1 {
		return build(vals[0])
	}
	kids := make([]mapi.Restriction, len(vals))
	for i, v := range vals {
		kids[i] = build(v)
	}
	return mapi.Restriction{Type: mapi.ResOr, Value: kids}
}

func requireNonEmptyStrings(vals []string, fieldURI string, index int) (ruleOperationError, bool) {
	for _, v := range vals {
		if strings.TrimSpace(v) == "" {
			return ruleOpError(index, fieldURI, "EmptyValueFound", "empty string element is not allowed"), false
		}
	}
	return ruleOperationError{}, true
}

type validatedEmail struct {
	addr string
	name string
}

func validateEmailEntry(ea ruleEmailAddress, fieldURI string, index int) (validatedEmail, ruleOperationError, bool) {
	if ea.RoutingType != "" && !strings.EqualFold(strings.TrimSpace(ea.RoutingType), "SMTP") {
		return validatedEmail{}, ruleOpError(index, fieldURI, "UnsupportedAddress", "only SMTP routing type is supported"), false
	}
	addr := strings.TrimSpace(ea.EmailAddress)
	if addr == "" {
		return validatedEmail{}, ruleOpError(index, fieldURI, "EmptyValueFound", "email address is empty"), false
	}
	if strings.ContainsAny(addr, "\r\n<>") || !strings.Contains(addr, "@") {
		return validatedEmail{}, ruleOpError(index, fieldURI, "InvalidAddress", "invalid email address"), false
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr {
		return validatedEmail{}, ruleOpError(index, fieldURI, "InvalidAddress", "invalid email address"), false
	}
	return validatedEmail{addr: addr, name: strings.TrimSpace(ea.Name)}, ruleOperationError{}, true
}

func validateRuleEmails(list []ruleEmailAddress, fieldURI string, index int) ([]string, ruleOperationError, bool) {
	out := make([]string, 0, len(list))
	for _, ea := range list {
		entry, opErr, ok := validateEmailEntry(ea, fieldURI, index)
		if !ok {
			return nil, opErr, false
		}
		out = append(out, entry.addr)
	}
	return out, ruleOperationError{}, true
}

func parseRuleDateTime(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errInvalidRuleTime
}

type ruleTimeError string

func (e ruleTimeError) Error() string { return string(e) }

const errInvalidRuleTime ruleTimeError = "invalid xs:dateTime"

func flaggedActionWireToProp(wire string) (string, bool) {
	for _, spec := range flaggedActionTable {
		if spec.wire == wire {
			return spec.prop, true
		}
	}
	return "", false
}

func flaggedActionPropToWire(prop string) (string, bool) {
	for _, spec := range flaggedActionTable {
		if strings.EqualFold(spec.prop, prop) {
			return spec.wire, true
		}
	}
	return "", false
}

func importanceLevel(v string) (int, bool) {
	switch v {
	case "Low":
		return mapi.ImportanceLow, true
	case "Normal":
		return mapi.ImportanceNormal, true
	case "High":
		return mapi.ImportanceHigh, true
	}
	return 0, false
}

func importanceWire(level int) string {
	switch level {
	case mapi.ImportanceLow:
		return "Low"
	case mapi.ImportanceNormal:
		return "Normal"
	case mapi.ImportanceHigh:
		return "High"
	}
	return ""
}

func sensitivityLevel(v string) (int, bool) {
	switch v {
	case "Normal":
		return mapi.SensitivityNone, true
	case "Personal":
		return mapi.SensitivityPersonal, true
	case "Private":
		return mapi.SensitivityPrivate, true
	case "Confidential":
		return mapi.SensitivityConfidential, true
	}
	return 0, false
}

func sensitivityWire(level int) string {
	switch level {
	case mapi.SensitivityNone:
		return "Normal"
	case mapi.SensitivityPersonal:
		return "Personal"
	case mapi.SensitivityPrivate:
		return "Private"
	case mapi.SensitivityConfidential:
		return "Confidential"
	}
	return ""
}
