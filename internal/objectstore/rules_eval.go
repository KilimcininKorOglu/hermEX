package objectstore

import (
	"bytes"
	"cmp"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// Fuzzy-level bits for a ContentRestriction (MS-OXCDATA §2.12.3.1). The low word
// selects the match kind; the high word carries case/diacritic flags.
const (
	flFullString      = 0x0000 // match the whole value
	flSubstring       = 0x0001 // match a substring
	flPrefix          = 0x0002 // match a leading prefix
	flPrefixOnAnyWord = 0x0010 // match the prefix of any word
	flPhraseMatch     = 0x0020 // match a phrase within the value
	flIgnoreCase      = 0x00010000
	flIgnoreNonSpace  = 0x00020000 // ignore diacritics
	flLoose           = 0x00040000
)

// ruleFuzzyContains is the fuzzy level the curated "contains" conditions use:
// a case-insensitive substring match.
const ruleFuzzyContains = flSubstring | flIgnoreCase

const maxRestrictionRegexLen = 1024

// CountState tracks per-node match counts for CountRestriction across a scan.
type CountState struct {
	used map[uint64]uint32
}

// NewCountState allocates a fresh match counter for scanning a sequence of rows.
func NewCountState() *CountState {
	return &CountState{used: make(map[uint64]uint32)}
}

// reached reports whether path has already hit limit matches.
func (cs *CountState) reached(path uint64, limit uint32) bool {
	if cs == nil {
		return limit == 0
	}
	return cs.used[path] >= limit
}

// record increments path after a matching row.
func (cs *CountState) record(path uint64) {
	if cs != nil {
		cs.used[path]++
	}
}

// RestrictionEvalContext supplies optional callbacks needed by ResSub,
// ResCount, and RelopMemberOfDL when evaluating a restriction against an object.
type RestrictionEvalContext struct {
	SubObjects func(subTag mapi.PropTag) ([]mapi.PropertyValues, error)
	MemberOfDL func(memberVal, dlVal any) bool
	Counts     *CountState
}

// MessageEvalContext builds a RestrictionEvalContext that lazily loads a stored
// message's recipients and attachments when a SubObjectRestriction requests them.
func (s *Store) MessageEvalContext(mid int64, counts *CountState, memberOfDL func(memberVal, dlVal any) bool) *RestrictionEvalContext {
	var cached *oxcmail.Message
	var loaded bool
	return &RestrictionEvalContext{
		Counts:     counts,
		MemberOfDL: memberOfDL,
		SubObjects: func(subTag mapi.PropTag) ([]mapi.PropertyValues, error) {
			if !loaded {
				m, err := s.OpenMessage(mid)
				if err != nil {
					return nil, err
				}
				cached = m
				loaded = true
			}
			if subTag == mapi.PrMessageRecipients {
				return cached.Recipients, nil
			}
			out := make([]mapi.PropertyValues, len(cached.Attachments))
			for i, a := range cached.Attachments {
				out[i] = a.Props
			}
			return out, nil
		},
	}
}

// EvalRestriction evaluates r against props without external subobject/DL context.
func EvalRestriction(r mapi.Restriction, props mapi.PropertyValues) bool {
	return EvalRestrictionWith(r, props, nil)
}

// EvalRestrictionWith evaluates r against props using optional callbacks for
// subobject tables, distribution-list membership, and count limits.
func EvalRestrictionWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext) bool {
	return evalWith(r, props, ctx, 1)
}

// evalRestriction reports whether a restriction matches a message's property
// bag.
func evalRestriction(r mapi.Restriction, props mapi.PropertyValues) bool {
	return EvalRestrictionWith(r, props, nil)
}

func evalWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	switch r.Type {
	case mapi.ResAnd, mapi.ResOr, mapi.ResNot, mapi.ResComment, mapi.ResAnnotation, mapi.ResCount:
		return evalLogicalWith(r, props, ctx, path)
	case mapi.ResNull:
		return true
	}
	return evalPropertyTestWith(r, props, ctx, path)
}

func evalPropertyTestWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	switch r.Type {
	case mapi.ResContent:
		return evalTyped(r.Value, props, evalContent)
	case mapi.ResProperty:
		pr, ok := r.Value.(mapi.PropertyRestriction)
		return ok && evalPropertyWith(pr, props, ctx)
	case mapi.ResPropCompare:
		cp, ok := r.Value.(mapi.ComparePropsRestriction)
		return ok && evalComparePropsWith(cp, props, ctx)
	default:
		return evalScalarOrSubWith(r, props, ctx, path)
	}
}

func evalScalarOrSubWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	switch r.Type {
	case mapi.ResBitmask:
		return evalTyped(r.Value, props, evalBitmask)
	case mapi.ResSize:
		return evalTyped(r.Value, props, evalSize)
	case mapi.ResExist:
		return evalTyped(r.Value, props, evalExist)
	case mapi.ResSub:
		sr, ok := r.Value.(mapi.SubRestriction)
		return ok && evalSubWith(sr, ctx, path)
	}
	return false
}

// evalTyped applies one restriction evaluator to a restriction value, failing
// when the value does not hold the shape its type promises.
func evalTyped[T any](v any, props mapi.PropertyValues, eval func(T, mapi.PropertyValues) bool) bool {
	t, ok := v.(T)
	return ok && eval(t, props)
}

// evalExist matches when the message carries the property at all, whatever its
// value.
func evalExist(e mapi.ExistRestriction, props mapi.PropertyValues) bool {
	_, ok := props.GetAnyCharset(e.PropTag)
	return ok
}

func evalLogicalWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	switch r.Type {
	case mapi.ResAnd:
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && evalAllWith(kids, props, ctx, path)
	case mapi.ResOr:
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && evalAnyWith(kids, props, ctx, path)
	case mapi.ResNot:
		inner, ok := r.Value.(mapi.Restriction)
		return ok && !evalWith(inner, props, ctx, childPath(path, 0))
	default:
		return evalWrappedLogicalWith(r, props, ctx, path)
	}
}

func evalWrappedLogicalWith(r mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	if r.Type == mapi.ResCount {
		cr, ok := r.Value.(mapi.CountRestriction)
		return ok && evalCountWith(cr, props, ctx, path)
	}
	if r.Type == mapi.ResComment || r.Type == mapi.ResAnnotation {
		c, ok := r.Value.(mapi.CommentRestriction)
		return ok && (c.Res == nil || evalWith(*c.Res, props, ctx, childPath(path, 0)))
	}
	return false
}

func childPath(parent uint64, idx int) uint64 {
	// #nosec G115 -- idx is a small non-negative child index
	return parent*131 + uint64(idx+1)
}

func evalAllWith(kids []mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	for i, k := range kids {
		if !evalWith(k, props, ctx, childPath(path, i)) {
			return false
		}
	}
	return true
}

func evalAnyWith(kids []mapi.Restriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	for i, k := range kids {
		if evalWith(k, props, ctx, childPath(path, i)) {
			return true
		}
	}
	return false
}

func evalCountWith(cr mapi.CountRestriction, props mapi.PropertyValues, ctx *RestrictionEvalContext, path uint64) bool {
	var cs *CountState
	if ctx != nil {
		cs = ctx.Counts
	}
	if cs.reached(path, cr.Count) {
		return false
	}
	if !evalWith(cr.SubRes, props, ctx, childPath(path, 0)) {
		return false
	}
	cs.record(path)
	return true
}

func evalSubWith(sr mapi.SubRestriction, ctx *RestrictionEvalContext, path uint64) bool {
	if ctx == nil || ctx.SubObjects == nil {
		return false
	}
	subTag := mapi.PropTag(sr.SubObject)
	if subTag != mapi.PrMessageRecipients && subTag != mapi.PrMessageAttachments {
		return false
	}
	rows, err := ctx.SubObjects(subTag)
	if err != nil {
		return false
	}
	subPath := childPath(path, 0)
	for i := range rows {
		if evalWith(sr.Res, rows[i], ctx, subPath) {
			return true
		}
	}
	return false
}

// evalContent matches a string or binary property against the search value.
func evalContent(c mapi.ContentRestriction, props mapi.PropertyValues) bool {
	v, ok := props.GetAnyCharset(c.PropTag)
	if !ok {
		return false
	}
	if wantBytes, ok := c.PropVal.Value.([]byte); ok {
		return evalBinaryContent(v, wantBytes, c.FuzzyLevel)
	}
	needle, ok := c.PropVal.Value.(string)
	if !ok {
		return false
	}
	return evalStringContent(v, needle, c.FuzzyLevel)
}

func evalStringContent(v any, needle string, fuzzyLevel uint32) bool {
	switch hay := v.(type) {
	case string:
		return contentMatches(hay, needle, fuzzyLevel)
	case []string:
		for i := range hay {
			if contentMatches(hay[i], needle, fuzzyLevel) {
				return true
			}
		}
	}
	return false
}

func evalBinaryContent(v any, want []byte, fuzzyLevel uint32) bool {
	switch hay := v.(type) {
	case []byte:
		return binaryContentMatches(hay, want, fuzzyLevel)
	case [][]byte:
		for i := range hay {
			if binaryContentMatches(hay[i], want, fuzzyLevel) {
				return true
			}
		}
	}
	return false
}

func binaryContentMatches(hay, want []byte, fuzzyLevel uint32) bool {
	switch fuzzyLevel & 0x0000FFFF {
	case flFullString:
		return bytes.Equal(hay, want)
	case flPrefix:
		return bytes.HasPrefix(hay, want)
	default:
		return bytes.Contains(hay, want)
	}
}

// contentMatches applies one fuzzy level to one string value. A loose match
// ignores case and diacritics.
func contentMatches(hay, needle string, fuzzyLevel uint32) bool {
	if fuzzyLevel&(flIgnoreCase|flLoose) != 0 {
		hay = strings.ToLower(hay)
		needle = strings.ToLower(needle)
	}
	if fuzzyLevel&(flIgnoreNonSpace|flLoose) != 0 {
		hay = withoutMarks(hay)
		needle = withoutMarks(needle)
	}
	switch fuzzyLevel & 0x0000FFFF {
	case flFullString:
		return hay == needle
	case flPrefix:
		return strings.HasPrefix(hay, needle)
	case flPrefixOnAnyWord:
		return slices.ContainsFunc(strings.FieldsFunc(hay, notWordRune), func(w string) bool {
			return strings.HasPrefix(w, needle)
		})
	case flSubstring, flPhraseMatch:
		return strings.Contains(hay, needle)
	default: // an unrecognized low word reads as a substring match
		return strings.Contains(hay, needle)
	}
}

// notWordRune reports whether r separates words.
func notWordRune(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// withoutMarks removes the non-spacing marks from s, so "é" reads as "e". The
// chain replaces invalid UTF-8 rather than failing, so it returns no error on a
// string.
func withoutMarks(s string) string {
	out, _, err := transform.String(transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC), s)
	if err != nil {
		return s
	}
	return out
}

func evalPropertyWith(pr mapi.PropertyRestriction, props mapi.PropertyValues, ctx *RestrictionEvalContext) bool {
	have, ok := props.GetAnyCharset(pr.PropTag)
	if !ok {
		return false
	}
	if pr.PropTag.Type().IsMultivalue() {
		return evalMultivaluePropertyWith(pr, have, ctx)
	}
	return compareValuesWithRelop(have, pr.PropVal.Value, pr.Relop, ctx)
}

func evalComparePropsWith(cp mapi.ComparePropsRestriction, props mapi.PropertyValues, ctx *RestrictionEvalContext) bool {
	v1, ok1 := props.GetAnyCharset(cp.PropTag1)
	v2, ok2 := props.GetAnyCharset(cp.PropTag2)
	if !ok1 || !ok2 {
		return false
	}
	return compareValuesWithRelop(v1, v2, cp.Relop, ctx)
}

func evalMultivaluePropertyWith(pr mapi.PropertyRestriction, have any, ctx *RestrictionEvalContext) bool {
	if pr.Relop != mapi.RelopEQ && pr.Relop != mapi.RelopNE && pr.Relop != mapi.RelopMemberOfDL {
		return false
	}
	list := reflect.ValueOf(have)
	if list.Kind() != reflect.Slice {
		return false
	}
	if pr.Relop == mapi.RelopMemberOfDL {
		return evalMultivalueMemberOfDL(list, pr.PropVal.Value, ctx)
	}
	found := false
	for i := range list.Len() {
		if compareValuesWithRelop(list.Index(i).Interface(), pr.PropVal.Value, mapi.RelopEQ, ctx) {
			found = true
			break
		}
	}
	return found == (pr.Relop == mapi.RelopEQ)
}

func evalMultivalueMemberOfDL(list reflect.Value, dlVal any, ctx *RestrictionEvalContext) bool {
	for i := range list.Len() {
		if compareValuesWithRelop(list.Index(i).Interface(), dlVal, mapi.RelopMemberOfDL, ctx) {
			return true
		}
	}
	return false
}

func compareValuesWithRelop(have, want any, relop mapi.Relop, ctx *RestrictionEvalContext) bool {
	if relop == mapi.RelopRE {
		return evalRegexRelop(have, want)
	}
	if relop == mapi.RelopMemberOfDL {
		return ctx != nil && ctx.MemberOfDL != nil && ctx.MemberOfDL(have, want)
	}
	sign, ok := compareValues(have, want)
	return ok && applyRelop(sign, relop)
}

func evalRegexRelop(have, want any) bool {
	hay, ok1 := have.(string)
	pat, ok2 := want.(string)
	if !ok1 || !ok2 || len(pat) > maxRestrictionRegexLen {
		return false
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return false
	}
	return re.MatchString(hay)
}

// compareValues returns the sign of have compared with want, and false when the
// two are not values of one comparable kind.
func compareValues(have, want any) (int, bool) {
	if hn, ok := toInt64(have); ok {
		wn, ok := toInt64(want)
		return cmpInt64(hn, wn), ok
	}
	switch h := have.(type) {
	case string:
		w, ok := want.(string)
		return strings.Compare(h, w), ok
	case []byte:
		w, ok := want.([]byte)
		return bytes.Compare(h, w), ok
	case bool:
		w, ok := want.(bool)
		return cmpInt64(boolInt(h), boolInt(w)), ok
	case float64:
		w, ok := want.(float64)
		return cmp.Compare(h, w), ok
	case float32:
		w, ok := want.(float32)
		return cmp.Compare(h, w), ok
	}
	return 0, false
}

// boolInt is 1 for true and 0 for false.
func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// evalBitmask tests masked bits of an integer property.
func evalBitmask(b mapi.BitmaskRestriction, props mapi.PropertyValues) bool {
	v, ok := props.Get(b.PropTag)
	if !ok {
		return false
	}
	n, ok := toInt64(v)
	if !ok {
		return false
	}
	// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
	masked := uint32(n) & b.Mask
	if b.Relop == mapi.BmrEqz {
		return masked == 0
	}
	return masked != 0
}

// evalSize compares the byte size of a property's value against a threshold.
func evalSize(sz mapi.SizeRestriction, props mapi.PropertyValues) bool {
	v, ok := props.GetAnyCharset(sz.PropTag)
	if !ok {
		return false
	}
	baseType := sz.PropTag.Type() &^ mapi.MviFlag
	if sz.PropTag.Type().IsMultivalue() {
		return evalMultivalueSize(v, baseType, sz.Size, sz.Relop)
	}
	n := scalarByteSize(v, baseType)
	return applyRelop(cmpInt64(int64(n), int64(sz.Size)), sz.Relop)
}

func evalMultivalueSize(v any, baseType mapi.PropType, limit uint32, relop mapi.Relop) bool {
	list := reflect.ValueOf(v)
	if list.Kind() != reflect.Slice {
		return false
	}
	for i := range list.Len() {
		n := scalarByteSize(list.Index(i).Interface(), baseType)
		if applyRelop(cmpInt64(int64(n), int64(limit)), relop) {
			return true
		}
	}
	return false
}

// toInt64 coerces an integer-typed property value to int64, reporting ok=false
// for non-integer values. It covers the MAPI integer types a rule condition
// compares (PtLong int32, PtI8/PtCurrency int64, PtSysTime uint64).
func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case int16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func scalarByteSize(v any, baseType mapi.PropType) int {
	switch x := v.(type) {
	case string:
		if baseType == mapi.PtUnicode {
			return len(utf16.Encode([]rune(x))) * 2
		}
		return len(x)
	case []byte:
		return len(x)
	case int16, uint16, bool:
		return 2
	case int32, uint32, float32:
		return 4
	case int64, uint64, float64:
		return 8
	default:
		return 0
	}
}

// cmpInt64 returns -1, 0, or 1 as a is less than, equal to, or greater than b.
func cmpInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// applyRelop maps a comparison sign (-1/0/1) through a relational operator.
func applyRelop(cmp int, op mapi.Relop) bool {
	switch op {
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
	default:
		return false
	}
}

// RuleRunResult summarizes an on-demand rule run over a folder.
type RuleRunResult struct {
	Evaluated int // messages examined
	Affected  int // messages a matching rule acted on (moved, deleted, or marked read)
}

// RunRulesOptions selects what a manual rule run does. RuleFolderID names the
// folder the rules are read from, which for webmail's filters is always the Inbox
// because that is where they are stored. TargetFolderID names the folder whose
// messages are swept, and it is also the source folder a matched action moves,
// copies or deletes from. A zero RuleID runs every enabled rule in sequence; a
// non-zero one runs only that rule, and still only when it is enabled.
type RunRulesOptions struct {
	RuleFolderID   int64
	TargetFolderID int64
	RuleID         int64
	OwnerAddrs     []string
}

// RunRules evaluates a folder's enabled rules against every message in it, the
// one-folder form of RunRulesIn.
func (s *Store) RunRules(folderID int64, nowUnix int64) (RuleRunResult, error) {
	return s.RunRulesIn(RunRulesOptions{RuleFolderID: folderID, TargetFolderID: folderID}, nowUnix)
}

// RunRulesIn evaluates rules against the messages already in a folder, in
// PR_RULE_SEQUENCE order, applying the actions of each matching rule. It is the
// on-demand entry point (a user's "apply rules now"); incoming mail is processed
// per-message as it is delivered. A move or delete is terminal for that message:
// once it leaves the folder, no further rule is evaluated against it.
//
// The rules and the messages may live in different folders, so a user can sweep an
// archive folder with the rules they wrote for the Inbox. Nothing is stored per run
// and no rule is rewritten; the stored rules are read as they are.
func (s *Store) RunRulesIn(opt RunRulesOptions, nowUnix int64) (RuleRunResult, error) {
	var res RuleRunResult
	rules, err := s.ListRules(opt.RuleFolderID)
	if err != nil {
		return res, err
	}
	if opt.RuleID != 0 {
		rules = onlyRule(rules, opt.RuleID)
	}
	if len(rules) == 0 {
		return res, nil
	}
	msgs, err := s.ListMessages(opt.TargetFolderID)
	if err != nil {
		return res, err
	}
	oofActive := s.oofActive(nowUnix)
	for _, m := range msgs {
		res.Evaluated++
		// "Apply rules now" deliberately discards forward requests: re-running rules
		// over an existing folder must not re-send (mass-forward) old mail. Forwards
		// fire only at delivery, through ApplyInboxRules.
		acted, _, err := s.applyRulesToMessage(opt.TargetFolderID, m, rules, oofActive, opt.OwnerAddrs)
		if err != nil {
			return res, err
		}
		if acted {
			res.Affected++
		}
	}
	return res, nil
}

// onlyRule narrows a rule list to the one with the given id, or to none when the
// mailbox holds no such rule. A run that names a rule which no longer exists must
// touch nothing rather than fall back to running everything.
func onlyRule(rules []Rule, id int64) []Rule {
	for _, r := range rules {
		if r.ID == id {
			return []Rule{r}
		}
	}
	return nil
}

// ApplyInboxRules applies the inbox's enabled rules to a single just-delivered
// message, in sequence order, stopping at a terminal move or delete. It is the
// delivery-time entry point. The message is already filed in the inbox before
// this runs, so a caller on the delivery path must treat a returned error as
// advisory (log and continue) rather than failing delivery, a rule must never
// be able to make a sender retry. A mailbox with no inbox rules is a no-op. The
// outbound actions (forwards, reject bounces, vacation auto-replies) are returned
// for the delivery path to enqueue (the store cannot send mail), and the caller
// applies the loop/abuse guards before sending.
func (s *Store) ApplyInboxRules(m MessageInfo, nowUnix int64) (InboxRuleActions, error) {
	return s.ApplyInboxRulesForOwner(m, nil, nowUnix)
}

// ApplyInboxRulesForOwner evaluates the inbox's enabled rules against a
// delivered message using ownerAddrs (the owner's primary SMTP address plus any
// aliases/altnames) for SentToMe/SentCcMe/SentOnlyToMe/NotSentToMe matching.
func (s *Store) ApplyInboxRulesForOwner(m MessageInfo, ownerAddrs []string, nowUnix int64) (InboxRuleActions, error) {
	inbox := int64(mapi.PrivateFIDInbox)
	rules, err := s.ListRules(inbox)
	if err != nil {
		return InboxRuleActions{}, err
	}
	if len(rules) == 0 {
		return InboxRuleActions{}, nil
	}
	_, acts, err := s.applyRulesToMessage(inbox, m, rules, s.oofActive(nowUnix), ownerAddrs)
	return acts, err
}

// oofActive reports whether the mailbox's out-of-office is active at nowUnix,
// reading the stored OOF settings. It fails closed (not active) on a read error so
// an OOF-conditional rule simply does not fire rather than firing erroneously.
func (s *Store) oofActive(nowUnix int64) bool {
	oof, err := s.GetOOFSettings()
	if err != nil {
		return false
	}
	return oof.OOFActive(nowUnix)
}

// applyRulesToMessage runs a folder's pre-loaded rules against one message,
// applying matching rules' actions in sequence order until a terminal action
// (move/delete) fires or a matching rule carries the ST_EXIT_LEVEL flag. The
// message's byte size is injected as PR_MESSAGE_SIZE so size conditions work
// against a value the property bag does not itself store. It reports whether any
// rule acted on the message.
func (s *Store) applyRulesToMessage(folderID int64, m MessageInfo, rules []Rule, oofActive bool, ownerAddrs []string) (bool, InboxRuleActions, error) {
	props, err := s.GetMessageProperties(m.ID)
	if err != nil {
		return false, InboxRuleActions{}, err
	}
	if err := s.injectRuleEvalProps(m, &props, oofActive, ownerAddrs); err != nil {
		return false, InboxRuleActions{}, err
	}

	acted := false
	var eff InboxRuleActions
	for _, r := range rules {
		if !runnableRule(r, oofActive) {
			continue
		}
		if !evalRestriction(r.Condition, props) {
			continue
		}
		terminal, sub, err := s.applyRuleActions(folderID, m.UID, r.Actions)
		for i := range sub.AutoReplies {
			sub.AutoReplies[i].RuleID = r.ID
		}
		eff.merge(sub)
		if err != nil {
			return acted, eff, err
		}
		acted = true
		if terminal || r.State&mapi.RuleStateExitLevel != 0 {
			return acted, eff, nil
		}
	}
	return acted, eff, nil
}

// runnableRule reports whether a rule may run against a message, reading the three
// PidTagRuleState bits that decide it (MS-OXORULE section 2.2.4):
//
//   - ST_ENABLED must be set, or the rule is switched off.
//   - ST_ERROR marks a rule whose last evaluation failed. A client sets it, and the rule
//     stays out until the client clears it, because re-running a rule known to be broken
//     would repeat the failure on every message.
//   - ST_ONLY_WHEN_OOF holds the rule back until the mailbox is out of office. Outlook
//     sets it on a rule the user wants only while away, and running it otherwise would
//     act on mail the user is there to read.
func runnableRule(r Rule, oofActive bool) bool {
	if !r.Enabled() || r.State&mapi.RuleStateError != 0 {
		return false
	}
	return oofActive || r.State&mapi.RuleStateOnlyWhenOOF == 0
}

// applyRuleActions applies a matched rule's action blocks to a message in
// srcFolder. It returns terminal=true once an action moves or deletes the
// message, since its uid in srcFolder is then no longer valid and no further
// rule may run against it. Unsupported action types are skipped.
func (s *Store) applyRuleActions(srcFolder int64, uid uint32, acts mapi.RuleActions) (bool, InboxRuleActions, error) {
	var eff InboxRuleActions
	for _, b := range acts.Blocks {
		terminal, err := s.applyRuleBlock(srcFolder, uid, b, &eff)
		if err != nil {
			return false, eff, err
		}
		if terminal {
			return true, eff, nil
		}
	}
	return false, eff, nil
}

// applyRuleBlock applies one action block. terminal is true when the block moved
// the message out of srcFolder, which ends rule processing because every later
// block and rule would act on a message that is no longer there.
func (s *Store) applyRuleBlock(srcFolder int64, uid uint32, b mapi.ActionBlock, eff *InboxRuleActions) (terminal bool, err error) {
	switch b.Type {
	case mapi.OpMarkAsRead:
		return false, s.markRuleMessageRead(srcFolder, uid)
	case mapi.OpTag:
		return false, s.tagRuleMessage(srcFolder, uid, b.Data)
	case mapi.OpForward:
		// Forward is non-terminal: the message stays in srcFolder. The send itself
		// is the delivery path's job (the store cannot send mail); it sends the
		// original received bytes, so the store collects only the addresses and flavor.
		if addrs := forwardAddresses(b.Data); len(addrs) > 0 {
			eff.Forwards = append(eff.Forwards, ForwardRequest{To: addrs, Flavor: b.Flavor})
		}
		return false, nil
	case mapi.OpReply:
		s.collectReplyRuleAction(b.Data, eff)
		return false, nil
	case mapi.OpDeferAction:
		collectDeferredAction(b.Data, eff)
		return false, nil
	case mapi.OpCopy:
		// Copy is non-terminal: the message stays in srcFolder, so later blocks and
		// rules still apply to the original.
		return false, s.copyRuleMessage(srcFolder, uid, b.Data)
	case mapi.OpMove:
		return s.moveRuleMessage(srcFolder, uid, b.Data)
	case mapi.OpDelete:
		return true, s.deleteOrSoftDeleteRuleMessage(srcFolder, uid, b.Flags)
	}
	return false, nil
}

func (s *Store) deleteOrSoftDeleteRuleMessage(srcFolder int64, uid uint32, flags uint32) error {
	if flags&mapi.DeleteFlagPermanent != 0 {
		return s.SoftDeleteMessage(srcFolder, uid)
	}
	return s.deleteRuleMessage(srcFolder, uid)
}

// markRuleMessageRead sets the seen flag, leaving an already-read message alone
// so the rule does not bump its change number for nothing.
func (s *Store) markRuleMessageRead(srcFolder int64, uid uint32) error {
	cur, err := s.MessageFlags(srcFolder, uid)
	if err != nil {
		return err
	}
	if cur&FlagSeen != 0 {
		return nil
	}
	return s.SetMessageFlags(srcFolder, uid, cur|FlagSeen)
}

// tagRuleMessage sets the property the action carries. The editor uses it to
// categorize (the named Keywords property), mark important (PR_IMPORTANCE), or
// flag (PR_FLAG_STATUS).
func (s *Store) tagRuleMessage(srcFolder int64, uid uint32, data any) error {
	tv, ok := data.(mapi.TaggedPropVal)
	if !ok {
		return nil
	}
	mi, err := s.MessageByUID(srcFolder, uid)
	if err != nil {
		return err
	}
	if err := s.applyCategoryMerge(mi.ID, &tv); err != nil {
		return err
	}
	var pv mapi.PropertyValues
	pv.Set(tv.Tag, tv.Value)
	if err := s.SetMessageProperties(mi.ID, pv); err != nil {
		return err
	}
	if tv.Tag == mapi.PrFlagStatus {
		if status, ok := toInt64(tv.Value); ok {
			return s.setIndexFlagged(mi.ID, status == int64(FlagStatusFlagged))
		}
	}
	return nil
}

// collectDeferredAction reads the opaque deferred-action slot hermEX rides
// reject and vacation in: a 1-byte kind tag followed by the reject reason or
// vacation body. The store only collects the request, because it cannot send
// mail; the delivery path sends the bounce or auto-reply under its own guards.
func collectDeferredAction(data any, eff *InboxRuleActions) {
	payload, ok := data.([]byte)
	if !ok || len(payload) == 0 {
		return
	}
	text := string(payload[1:])
	switch payload[0] {
	case deferKindReject:
		eff.Bounces = append(eff.Bounces, BounceRequest{Reason: text})
	case deferKindVacation:
		eff.AutoReplies = append(eff.AutoReplies, AutoReplyRequest{Message: text})
	}
}

// copyRuleMessage files a second copy into the action's destination. A copy onto
// the folder the message is already in is skipped, because a manual run over the
// rule's own destination folder would otherwise duplicate every message there.
func (s *Store) copyRuleMessage(srcFolder int64, uid uint32, data any) error {
	dst, ok := moveTargetFolder(data)
	if !ok || dst == srcFolder {
		return nil
	}
	return s.copyMessage(srcFolder, uid, dst)
}

// moveRuleMessage re-files the message into the action's destination. A move
// onto the folder the message is already in is not a no-op here: it would
// re-append the message under a fresh UID and delete the original, invalidating
// every client's cache for nothing, which a manual run over the rule's own
// destination folder would do to every message in it.
func (s *Store) moveRuleMessage(srcFolder int64, uid uint32, data any) (terminal bool, err error) {
	dst, ok := moveTargetFolder(data)
	if !ok || dst == srcFolder {
		return false, nil
	}
	if err := s.moveMessage(srcFolder, uid, dst); err != nil {
		return false, err
	}
	return true, nil
}

// deleteRuleMessage routes the message to Deleted Items, or removes it outright
// when it is already there.
func (s *Store) deleteRuleMessage(srcFolder int64, uid uint32) error {
	trash := int64(mapi.PrivateFIDDeletedItems)
	if srcFolder == trash {
		return s.SoftDeleteMessage(srcFolder, uid)
	}
	return s.moveMessage(srcFolder, uid, trash)
}

// moveTargetFolder extracts the destination folder id from a same-store
// MoveCopyAction, whose FolderEID carries an SVREID holding the folder id.
func moveTargetFolder(data any) (int64, bool) {
	mc, ok := data.(mapi.MoveCopyAction)
	if !ok {
		return 0, false
	}
	svr, ok := mc.FolderEID.(mapi.SVREID)
	if !ok {
		return 0, false
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	return int64(svr.FolderID), true
}

// moveMessage re-files a message into dst, preserving its flags and internal
// date, then removes it from src. This mirrors the copy-then-delete move the
// webmail action path performs.
func (s *Store) moveMessage(src int64, uid uint32, dst int64) error {
	_, err := s.MoveMessage(src, uid, dst)
	return err
}

// copyMessage duplicates a message into dst (a fresh uid, the wire form
// re-synthesized), preserving flags and internal date and leaving the source in
// place. It is the non-terminal counterpart of moveMessage, used by an OpCopy rule
// action.
func (s *Store) copyMessage(src int64, uid uint32, dst int64) error {
	m, err := s.MessageByUID(src, uid)
	if err != nil {
		return err
	}
	raw, err := s.GetMessageRaw(src, uid)
	if err != nil {
		return err
	}
	_, err = s.AppendMessage(dst, raw, m.InternalDate, m.Flags)
	return err
}

// MoveMessage moves a message from the src folder to dst by copying its raw
// content, date, flags, categories, and post metadata into dst and deleting the
// source. It returns the destination copy's info, whose UID is the new
// per-folder server id.
func (s *Store) MoveMessage(src int64, uid uint32, dst int64) (MessageInfo, error) {
	srcInfo, err := s.MessageByUID(src, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	info, err := s.copyMessageWithEvent(src, uid, dst, false)
	if err != nil {
		return MessageInfo{}, err
	}
	if err := s.deleteMessageWithEvent(src, uid, false); err != nil {
		return MessageInfo{}, err
	}
	s.recordEWSEvent(EWSEvent{EventType: EWSEventMoved, FolderID: dst, ItemID: info.ID, OldFolderID: src, OldItemID: srcInfo.ID})
	return info, nil
}

// The Rule* constructors below build the curated condition and action vocabulary
// the rule editor exposes. Centralizing them keeps the RESTRICTION fuzzy levels
// and the move action's SVREID encoding in one place, shared by the editor and
// the tests.

// RuleSubjectContains matches messages whose subject contains text
// (case-insensitive).
func RuleSubjectContains(text string) mapi.Restriction {
	return contentContains(mapi.PrSubject, text)
}

// RuleFromContains matches messages whose sender SMTP address contains text
// (case-insensitive).
func RuleFromContains(text string) mapi.Restriction {
	return contentContains(mapi.PrSenderSmtpAddress, text)
}

// RuleBodyContains matches messages whose body text contains text
// (case-insensitive). PR_BODY is set by the MIME import, so the condition matches
// against a property the delivered message actually carries.
func RuleBodyContains(text string) mapi.Restriction {
	return contentContains(mapi.PrBody, text)
}

// RuleToContains matches messages whose To list contains text (case-insensitive),
// tested against PR_DISPLAY_TO the MIME import sets from the To header.
func RuleToContains(text string) mapi.Restriction {
	return contentContains(mapi.PrDisplayTo, text)
}

// RuleCcContains matches messages whose Cc list contains text (case-insensitive),
// tested against PR_DISPLAY_CC the MIME import sets from the Cc header.
func RuleCcContains(text string) mapi.Restriction {
	return contentContains(mapi.PrDisplayCc, text)
}

// RuleHeaderContains matches messages whose raw transport headers contain text
// (case-insensitive). PR_TRANSPORT_MESSAGE_HEADERS carries the delivered headers,
// so a rule can match any header line.
func RuleHeaderContains(text string) mapi.Restriction {
	return contentContains(mapi.PrTransportMessageHeaders, text)
}

// RuleFlagged matches messages flagged for follow-up (PR_FLAG_STATUS == 2).
func RuleFlagged() mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopEQ,
		PropTag: mapi.PrFlagStatus,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrFlagStatus, Value: int32(2)},
	}}
}

// RuleAll combines sub-conditions so the rule matches only when EVERY one matches
// (a ResAnd node).
func RuleAll(conds ...mapi.Restriction) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResAnd, Value: append([]mapi.Restriction(nil), conds...)}
}

// RuleAny combines sub-conditions so the rule matches when ANY one matches (a
// ResOr node).
func RuleAny(conds ...mapi.Restriction) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResOr, Value: append([]mapi.Restriction(nil), conds...)}
}

// RuleNot negates a condition (a ResNot node): the rule matches when the inner
// condition does NOT match. Used to express a rule exception ("except when ...").
func RuleNot(cond mapi.Restriction) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResNot, Value: cond}
}

// RuleTextMatch builds a restriction for tag matching text according to operator:
// "contains" (or empty), "equals", "startsWith", "endsWith", or "matches" (regex).
// It returns false for unknown operators, invalid regex syntax, or patterns
// exceeding maxRestrictionRegexLen.
func RuleTextMatch(tag mapi.PropTag, operator, text string) (mapi.Restriction, bool) {
	switch strings.TrimSpace(operator) {
	case "", "contains":
		return contentContains(tag, text), true
	case "equals":
		return contentWithFuzzy(tag, text, flFullString|flIgnoreCase), true
	case "startsWith":
		return contentWithFuzzy(tag, text, flPrefix|flIgnoreCase), true
	case "endsWith":
		pat := "(?i)" + regexp.QuoteMeta(text) + "$"
		return regexRestriction(tag, pat)
	case "matches":
		return regexRestriction(tag, text)
	default:
		return mapi.Restriction{}, false
	}
}

func regexRestriction(tag mapi.PropTag, pat string) (mapi.Restriction, bool) {
	if len(pat) > maxRestrictionRegexLen {
		return mapi.Restriction{}, false
	}
	if _, err := regexp.Compile(pat); err != nil {
		return mapi.Restriction{}, false
	}
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopRE,
		PropTag: tag,
		PropVal: mapi.TaggedPropVal{Tag: tag, Value: pat},
	}}, true
}

// contentContains builds a case-insensitive substring ResContent on tag.
func contentContains(tag mapi.PropTag, text string) mapi.Restriction {
	return contentWithFuzzy(tag, text, ruleFuzzyContains)
}

func contentWithFuzzy(tag mapi.PropTag, text string, fuzzy uint32) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: fuzzy,
		PropTag:    tag,
		PropVal:    mapi.TaggedPropVal{Tag: tag, Value: text},
	}}
}

// RuleImportanceIs matches messages whose PR_IMPORTANCE equals level
// (mapi.ImportanceLow/Normal/High).
func RuleImportanceIs(level int) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopEQ,
		PropTag: mapi.PrImportance,
		// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrImportance, Value: int32(level)},
	}}
}

// RuleSensitivityIs matches messages whose PR_SENSITIVITY equals level
// (None/Personal/Private/Confidential). The MIME import sets PR_SENSITIVITY, so
// the condition tests a property the delivered message carries.
func RuleSensitivityIs(level int) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopEQ,
		PropTag: mapi.PrSensitivity,
		// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSensitivity, Value: int32(level)},
	}}
}

// RuleSizeAtLeast matches messages of at least the given byte size.
func RuleSizeAtLeast(bytes int) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopGE,
		PropTag: mapi.PrMessageSize,
		// #nosec G115 -- the value is a 32-bit MAPI property, read back at the width it was stored with
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrMessageSize, Value: int32(bytes)},
	}}
}

// RuleOOFActive matches only while the mailbox's out-of-office is active. The
// delivery/run path injects PrOOFState into the evaluated property bag exactly when
// OOF is on (and within its window), so this existence test gates a rule on it.
// PrOOFState is never a real message property, so the synthetic marker cannot
// collide with one a message carries.
func RuleOOFActive() mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PrOOFState}}
}

// RuleMarkReadAction marks a matching message as read.
func RuleMarkReadAction() mapi.ActionBlock { return mapi.ActionBlock{Type: mapi.OpMarkAsRead} }

// RuleDeleteAction moves a matching message to Deleted Items.
func RuleDeleteAction() mapi.ActionBlock { return mapi.ActionBlock{Type: mapi.OpDelete} }

// RuleMoveAction moves a matching message to the target folder. The destination
// is carried in a same-store MoveCopyAction whose SVREID holds the folder id.
func RuleMoveAction(targetFolderID int64) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpMove, Data: mapi.MoveCopyAction{
		SameStore: true,
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		FolderEID: mapi.SVREID{FolderID: mapi.EID(uint64(targetFolderID))},
	}}
}

// RuleCopyAction copies a matching message to the target folder, leaving the
// original in place. The destination is carried the same way as a move.
func RuleCopyAction(targetFolderID int64) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpCopy, Data: mapi.MoveCopyAction{
		SameStore: true,
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		FolderEID: mapi.SVREID{FolderID: mapi.EID(uint64(targetFolderID))},
	}}
}

// ForwardRequest is a forward a matched rule asked for: the addresses to send to.
// The store collects these, it cannot send mail itself, and returns them to the
// delivery path, which sends the ORIGINAL received message (not the store's
// re-exported copy, which drops headers) after its loop/abuse guards. RunRules
// ("apply rules now") discards them on purpose.
type ForwardRequest struct {
	To     []string
	Flavor uint32
}

// BounceRequest is a reject a matched rule asked for: the delivery path returns a
// bounce (DSN) carrying Reason to the message's sender. The store collects it (it
// cannot send mail) and the delivery path applies the same backscatter guards a
// bounce needs before sending.
type BounceRequest struct {
	Reason string
}

// AutoReplyRequest is a vacation/auto-reply a matched rule asked for: the delivery
// path sends a single reply carrying Message to the sender, under the same
// suppression guards (never reply to a bounce/list/auto-submitted message). RuleID
// names the rule, whose own sender history decides whether the sender was already
// answered.
type AutoReplyRequest struct {
	RuleID  int64
	Subject string
	Message string
}

// InboxRuleActions bundles the outbound actions matched rules asked the delivery
// path to perform. The store cannot send mail, so it collects these and returns
// them; RunRules ("apply rules now") discards them so re-running rules never
// re-sends old mail, while the delivery path enqueues them after its loop/abuse
// guards.
type InboxRuleActions struct {
	Forwards    []ForwardRequest
	Bounces     []BounceRequest
	AutoReplies []AutoReplyRequest
}

// merge appends another rule's collected actions onto this set.
func (a *InboxRuleActions) merge(o InboxRuleActions) {
	a.Forwards = append(a.Forwards, o.Forwards...)
	a.Bounces = append(a.Bounces, o.Bounces...)
	a.AutoReplies = append(a.AutoReplies, o.AutoReplies...)
}

// RuleForwardAction forwards (redirects) a matching message to the given
// addresses: an OpForward block whose recipients carry their SMTP addresses.
func RuleForwardAction(addresses ...string) mapi.ActionBlock {
	recips := make([]mapi.RecipientBlock, 0, len(addresses))
	for _, a := range addresses {
		recips = append(recips, mapi.RecipientBlock{PropVals: []mapi.TaggedPropVal{
			{Tag: mapi.PrSmtpAddress, Value: a},
		}})
	}
	return mapi.ActionBlock{Type: mapi.OpForward, Data: mapi.ForwardDelegateAction{Recipients: recips}}
}

// deferKind tags a deferred-action payload so the executor can tell a reject from a
// vacation. The MS rule wire format gives OpBounce only a uint32 code and OpOOFReply
// only a stored-template reference (neither carries free text), so hermEX rides the
// reject reason / vacation body in OpDeferAction's opaque bytes (the one free-text
// action slot), prefixed by a 1-byte kind tag.
const (
	deferKindReject   byte = 'R'
	deferKindVacation byte = 'V'
	deferKindNoop     byte = 'N'
)

// RuleRejectAction rejects a message: the delivery path returns a bounce (DSN)
// carrying reason to the sender. See deferKind for why this is an OpDeferAction.
func RuleRejectAction(reason string) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpDeferAction, Data: append([]byte{deferKindReject}, reason...)}
}

// RuleVacationAction auto-replies to the sender with message, under the delivery
// path's suppression guards. See deferKind for why this is an OpDeferAction.
func RuleVacationAction(message string) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpDeferAction, Data: append([]byte{deferKindVacation}, message...)}
}

// RuleSetPropAction sets one typed property on a matching message (an OpTag block):
// e.g. PR_IMPORTANCE for "mark important" or PR_FLAG_STATUS for "flag".
func RuleSetPropAction(tag mapi.PropTag, value any) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpTag, Data: mapi.TaggedPropVal{Tag: tag, Value: value}}
}

// RuleTagAction sets a property on a matching message (an OpTag block). The editor
// uses it to categorize: tag is the named Keywords property, values the categories.
func RuleTagAction(tag mapi.PropTag, values ...string) mapi.ActionBlock {
	return mapi.ActionBlock{Type: mapi.OpTag, Data: mapi.TaggedPropVal{Tag: tag, Value: values}}
}

// KeywordsPropTag resolves (creating if needed) the named Keywords property tag,
// the multi-value string property that holds a message's categories, so the rule
// editor can build a categorize action whose OpTag sets the same property the
// categories UI reads.
func (s *Store) KeywordsPropTag() (mapi.PropTag, error) {
	tag, _, err := s.namedProptag(mapi.NameKeywords, mapi.PtMvUnicode, true)
	return tag, err
}

// forwardAddresses extracts the SMTP addresses from an OpForward action's data.
func forwardAddresses(data any) []string {
	fd, ok := data.(mapi.ForwardDelegateAction)
	if !ok {
		return nil
	}
	var out []string
	for _, rb := range fd.Recipients {
		for _, pv := range rb.PropVals {
			if pv.Tag == mapi.PrSmtpAddress {
				if s, ok := pv.Value.(string); ok && s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
