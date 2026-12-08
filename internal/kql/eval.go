package kql

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Eval evaluates expr against doc using refNow and loc for date windows.
func Eval(expr Expr, doc Document, refNow time.Time, loc *time.Location) bool {
	if expr == nil {
		return true
	}
	return evalInField(expr, "", doc, refNow, loc)
}

func evalInField(expr Expr, scopeField string, doc Document, refNow time.Time, loc *time.Location) bool {
	switch n := expr.(type) {
	case MatchAllExpr:
		return true
	case TextExpr:
		return evalTextInField(n, scopeField, doc)
	case PropertyExpr:
		return evalPropertyExpr(n, doc, refNow, loc)
	case NotExpr:
		return !evalInField(n.Inner, scopeField, doc, refNow, loc)
	case AndExpr, OrExpr:
		return evalLogicalExpr(expr, scopeField, doc, refNow, loc)
	case NearExpr:
		return evalNearExpr(n, scopeField, doc)
	case GroupOpExpr:
		return evalGroupOpExpr(n, scopeField, doc)
	default:
		return false
	}
}

func evalLogicalExpr(expr Expr, scopeField string, doc Document, refNow time.Time, loc *time.Location) bool {
	if a, ok := expr.(AndExpr); ok {
		return evalInField(a.Left, scopeField, doc, refNow, loc) &&
			evalInField(a.Right, scopeField, doc, refNow, loc)
	}
	o := expr.(OrExpr)
	return evalInField(o.Left, scopeField, doc, refNow, loc) ||
		evalInField(o.Right, scopeField, doc, refNow, loc)
}

func evalTextInField(t TextExpr, field string, doc Document) bool {
	hay := fieldTextFor(field, doc)
	val := strings.TrimSpace(t.Value)
	if val == "" {
		return false
	}
	if t.Quoted {
		return matchQuotedPhrase(hay, val, t.PrefixWildcard)
	}
	if t.PrefixWildcard {
		return matchPrefixWildcard(hay, val)
	}
	if t.Exact {
		return matchExactTokenOrString(hay, val, false)
	}
	return containsFold(hay, val)
}

func evalPropertyExpr(pe PropertyExpr, doc Document, refNow time.Time, loc *time.Location) bool {
	if pe.SubExpr != nil {
		return evalInField(pe.SubExpr, pe.Field, doc, refNow, loc)
	}
	if handled, ok := evalSpecialProperty(pe, doc, refNow, loc); handled {
		return ok
	}
	hay := fieldTextFor(pe.Field, doc)
	return matchStringProperty(pe, hay)
}

func evalSpecialProperty(pe PropertyExpr, doc Document, refNow time.Time, loc *time.Location) (bool, bool) {
	switch pe.Field {
	case "hasattachment", "has":
		return true, evalHasAttachment(pe, doc.HasAttachment)
	case "isread":
		return true, evalBoolProp(pe, doc.Read)
	case "is":
		return true, evalIsProp(pe, doc)
	case "size", "larger", "smaller":
		return true, evalSizeExpr(pe, doc.Size)
	case "sent", "received", "after", "before":
		return true, evalSpecialDateProp(pe, doc, refNow, loc)
	case "kind":
		return true, evalKindProp(pe, doc)
	case "importance":
		return true, evalImportanceProp(pe, doc.Importance)
	default:
		return false, false
	}
}

func evalSpecialDateProp(pe PropertyExpr, doc Document, refNow time.Time, loc *time.Location) bool {
	ts := doc.ReceivedTime
	if pe.Field == "sent" && !doc.SentTime.IsZero() {
		ts = doc.SentTime
	} else if ts.IsZero() {
		ts = doc.SentTime
	}
	return evalDateExpr(pe, ts, refNow, loc)
}

func evalHasAttachment(pe PropertyExpr, hasAtt bool) bool {
	val := strings.ToLower(strings.TrimSpace(pe.Value))
	if pe.Field == "has" {
		if val == "attachment" || val == "attachments" {
			return negateIfNeq(pe.Op, hasAtt)
		}
		return false
	}
	b, ok := parseBoolStr(val)
	if !ok {
		return false
	}
	return negateIfNeq(pe.Op, hasAtt == b)
}

func evalBoolProp(pe PropertyExpr, actual bool) bool {
	b, ok := parseBoolStr(pe.Value)
	if !ok {
		return false
	}
	return negateIfNeq(pe.Op, actual == b)
}

func evalIsProp(pe PropertyExpr, doc Document) bool {
	switch strings.ToLower(strings.TrimSpace(pe.Value)) {
	case "read":
		return negateIfNeq(pe.Op, doc.Read)
	case "unread":
		return negateIfNeq(pe.Op, !doc.Read)
	case "flagged", "starred":
		return negateIfNeq(pe.Op, doc.Flagged)
	case "unflagged", "unstarred":
		return negateIfNeq(pe.Op, !doc.Flagged)
	default:
		return false
	}
}

func evalKindProp(pe PropertyExpr, doc Document) bool {
	want := canonicalKind(pe.Value)
	actual := canonicalKind(doc.Kind)
	if actual == "" {
		actual = inferKindFromClass(doc.ItemClass)
	}
	return negateIfNeq(pe.Op, want != "" && actual == want)
}

func evalImportanceProp(pe PropertyExpr, imp string) bool {
	actual := strings.ToLower(strings.TrimSpace(imp))
	if actual == "" {
		actual = "normal"
	}
	want := strings.ToLower(strings.TrimSpace(pe.Value))
	return negateIfNeq(pe.Op, actual == want)
}

func negateIfNeq(op string, res bool) bool {
	if op == "<>" {
		return !res
	}
	return res
}

func parseBoolStr(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "yes", "1":
		return true, true
	case "false", "no", "0":
		return false, true
	default:
		return false, false
	}
}

func canonicalKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "email", "emails", "mail":
		return "email"
	case "meeting", "meetings", "calendar", "appointment", "appointments":
		return "meetings"
	case "contact", "contacts", "people":
		return "contacts"
	case "task", "tasks":
		return "tasks"
	case "note", "notes":
		return "notes"
	default:
		return ""
	}
}

func inferKindFromClass(cls string) string {
	low := strings.ToLower(strings.TrimSpace(cls))
	switch {
	case low == "" || strings.HasPrefix(low, "ipm.note") || strings.HasPrefix(low, "ipm.post"):
		return "email"
	case strings.HasPrefix(low, "ipm.appointment") || strings.HasPrefix(low, "ipm.schedule"):
		return "meetings"
	case strings.HasPrefix(low, "ipm.contact") || strings.HasPrefix(low, "ipm.distlist"):
		return "contacts"
	case strings.HasPrefix(low, "ipm.task"):
		return "tasks"
	case strings.HasPrefix(low, "ipm.stickynote"):
		return "notes"
	default:
		return "email"
	}
}

var fieldTextExtractors = map[string]func(Document) string{
	"from":         func(d Document) string { return d.Sender },
	"to":           func(d Document) string { return d.RcptTo + " " + d.RcptCc + " " + d.RcptBcc },
	"toonly":       func(d Document) string { return d.RcptTo },
	"cc":           func(d Document) string { return d.RcptCc },
	"bcc":          func(d Document) string { return d.RcptBcc },
	"participants": func(d Document) string { return d.Sender + " " + d.RcptTo + " " + d.RcptCc + " " + d.RcptBcc },
	"subject":      func(d Document) string { return d.Subject },
	"body":         func(d Document) string { return d.Body },
	"attachment":   func(d Document) string { return d.AttachmentNames + "\n" + d.AttachmentText },
	"category":     func(d Document) string { return d.Categories },
	"itemclass":    func(d Document) string { return d.ItemClass },
	"folder":       func(d Document) string { return d.Folder },
	"messageid":    func(d Document) string { return d.MessageID },
}

func fieldTextFor(field string, doc Document) string {
	if fn, ok := fieldTextExtractors[field]; ok {
		return fn(doc)
	}
	return combinedDocText(doc)
}

func combinedDocText(doc Document) string {
	return strings.Join([]string{
		doc.Subject, doc.Sender, doc.RcptTo, doc.RcptCc, doc.RcptBcc,
		doc.Body, doc.Categories, doc.AttachmentNames, doc.AttachmentText,
	}, "\n")
}

func matchStringProperty(pe PropertyExpr, hay string) bool {
	val, wild := trimTrailingWildcard(pe.Value)
	if val == "" {
		return false
	}
	var matched bool
	switch {
	case pe.Op == "=" || pe.Op == "<>":
		matched = matchExactTokenOrString(hay, val, wild)
	case pe.Quoted:
		matched = matchQuotedPhrase(hay, val, wild)
	case wild:
		matched = matchPrefixWildcard(hay, val)
	default:
		matched = containsFold(hay, val)
	}
	return negateIfNeq(pe.Op, matched)
}

func containsFold(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func matchPrefixWildcard(hay, prefix string) bool {
	lowPrefix := strings.ToLower(prefix)
	for _, tok := range wordTokens(hay) {
		if strings.HasPrefix(tok, lowPrefix) {
			return true
		}
	}
	return false
}

func matchExactTokenOrString(hay, val string, prefix bool) bool {
	lowVal := strings.ToLower(strings.TrimSpace(val))
	lowHay := strings.ToLower(strings.TrimSpace(hay))
	if prefix {
		if strings.HasPrefix(lowHay, lowVal) {
			return true
		}
		return matchPrefixWildcard(hay, val)
	}
	if lowHay == lowVal {
		return true
	}
	qToks := wordTokens(val)
	if len(qToks) == 0 {
		return false
	}
	return hasPhraseTokens(wordTokens(hay), qToks, false)
}

func matchQuotedPhrase(hay, phrase string, prefixWild bool) bool {
	if !prefixWild && containsFold(hay, phrase) {
		return true
	}
	qToks := wordTokens(phrase)
	if len(qToks) == 0 {
		return false
	}
	return hasPhraseTokens(wordTokens(hay), qToks, prefixWild)
}

func hasPhraseTokens(hToks, qToks []string, lastPrefix bool) bool {
	if len(hToks) < len(qToks) {
		return false
	}
	for i := 0; i <= len(hToks)-len(qToks); i++ {
		if phraseSliceMatch(hToks[i:i+len(qToks)], qToks, lastPrefix) {
			return true
		}
	}
	return false
}

func phraseSliceMatch(window, qToks []string, lastPrefix bool) bool {
	for j := range qToks {
		if lastPrefix && j == len(qToks)-1 {
			if !strings.HasPrefix(window[j], qToks[j]) {
				return false
			}
			continue
		}
		if window[j] != qToks[j] {
			return false
		}
	}
	return true
}

func evalGroupOpExpr(g GroupOpExpr, field string, doc Document) bool {
	hay := fieldTextFor(field, doc)
	switch g.Kind {
	case "ALL":
		for _, t := range g.Terms {
			if !matchTextTerm(hay, t) {
				return false
			}
		}
		return len(g.Terms) > 0
	case "ANY", "WORDS":
		for _, t := range g.Terms {
			if matchTextTerm(hay, t) {
				return true
			}
		}
		return false
	case "NONE":
		for _, t := range g.Terms {
			if matchTextTerm(hay, t) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func matchTextTerm(hay, raw string) bool {
	val, wild := trimTrailingWildcard(strings.TrimPrefix(strings.TrimPrefix(raw, "+"), "-"))
	if val == "" {
		return false
	}
	if wild {
		return matchPrefixWildcard(hay, val)
	}
	return containsFold(hay, val)
}

func evalNearExpr(n NearExpr, field string, doc Document) bool {
	hayToks := wordTokens(fieldTextFor(field, doc))
	leftPos := exprMatchPositions(n.Left, hayToks)
	rightPos := exprMatchPositions(n.Right, hayToks)
	for _, lp := range leftPos {
		if nearAnyRight(lp, rightPos, n.Distance, n.Ordered) {
			return true
		}
	}
	return false
}

func nearAnyRight(lp int, rightPos []int, maxGap int, ordered bool) bool {
	for _, rp := range rightPos {
		if ordered && rp < lp {
			continue
		}
		gap := absInt(rp-lp) - 1
		if lp == rp {
			gap = 0
		}
		if gap <= maxGap {
			return true
		}
	}
	return false
}

func exprMatchPositions(e Expr, hayToks []string) []int {
	switch n := e.(type) {
	case TextExpr:
		return singleTermPositions(n.Value, n.PrefixWildcard, hayToks)
	case OrExpr:
		return append(exprMatchPositions(n.Left, hayToks), exprMatchPositions(n.Right, hayToks)...)
	case GroupOpExpr:
		if n.Kind == "ANY" || n.Kind == "WORDS" {
			return groupPositions(n.Terms, hayToks)
		}
	}
	return nil
}

func groupPositions(terms, hayToks []string) []int {
	var out []int
	for _, t := range terms {
		val, wild := trimTrailingWildcard(t)
		out = append(out, singleTermPositions(val, wild, hayToks)...)
	}
	return out
}

func singleTermPositions(raw string, wild bool, hayToks []string) []int {
	toks := wordTokens(raw)
	if len(toks) == 0 {
		return nil
	}
	var pos []int
	for i := range hayToks {
		if matchPositionAt(i, toks, wild, hayToks) {
			pos = append(pos, i)
		}
	}
	return pos
}

func matchPositionAt(i int, toks []string, wild bool, hayToks []string) bool {
	if len(toks) == 1 {
		if wild {
			return strings.HasPrefix(hayToks[i], toks[0])
		}
		return hayToks[i] == toks[0]
	}
	if i+len(toks) > len(hayToks) {
		return false
	}
	return phraseSliceMatch(hayToks[i:i+len(toks)], toks, wild)
}

func wordTokens(s string) []string {
	var words []string
	var cur []rune
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	if len(cur) > 0 {
		words = append(words, string(cur))
	}
	return words
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// RequiredTextHints returns literal text tokens that MUST appear in any document
// matching expr, safe for pre-filtering live items against SQLite FTS5 without
// producing false negatives under OR/NOT/wildcard branches.
func RequiredTextHints(expr Expr) []string {
	var hints []string
	collectRequiredHints(expr, &hints)
	return dedupeStrings(hints)
}

func collectRequiredHints(e Expr, out *[]string) {
	switch n := e.(type) {
	case TextExpr:
		if w := wordTokens(n.Value); len(w) > 0 && len([]rune(w[0])) > 2 {
			*out = append(*out, w[0])
		}
	case AndExpr:
		collectRequiredHints(n.Left, out)
		collectRequiredHints(n.Right, out)
	case NearExpr:
		collectRequiredHints(n.Left, out)
		collectRequiredHints(n.Right, out)
	case PropertyExpr:
		collectPropHints(n, out)
	}
}

func collectPropHints(n PropertyExpr, out *[]string) {
	switch n.Field {
	case "subject", "body", "from", "to", "cc", "bcc", "participants", "attachment":
		if n.SubExpr != nil {
			collectRequiredHints(n.SubExpr, out)
			return
		}
		if n.Op == ":" {
			if w := wordTokens(n.Value); len(w) > 0 && len([]rune(w[0])) > 2 {
				*out = append(*out, w[0])
			}
		}
	}
}

func dedupeStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// ParseBool parses true/false strings used across CLI and API flags.
func ParseBool(s string) (bool, error) {
	b, ok := parseBoolStr(s)
	if !ok {
		return false, strconv.ErrSyntax
	}
	return b, nil
}
