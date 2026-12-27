package imap

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/objectstore"
)

// SetMessageLimit configures the live RFC 9738 MESSAGELIMIT cap (0 disables it).
func (s *Server) SetMessageLimit(n int64) {
	if n < 0 {
		n = 0
	}
	s.messageLimit.Store(n)
}

// EffectiveMessageLimit returns the active RFC 9738 MESSAGELIMIT cap (0 = off).
func (s *Server) EffectiveMessageLimit() int64 {
	if s == nil {
		return 0
	}
	return s.messageLimit.Load()
}

// messageLimitCap returns the positive limit if active, else 0.
func (c *conn) messageLimitCap() int {
	if c == nil || c.srv == nil {
		return 0
	}
	n := c.srv.EffectiveMessageLimit()
	if n <= 0 {
		return 0
	}
	return int(n)
}

// capIndicesDesc trims idxs to at most limit highest-UID entries in descending
// UID order per RFC 9738 section 3.1. Returns capped slice, lowest included UID,
// and true if truncation occurred.
func capIndicesDesc(msgs []objectstore.MessageInfo, idxs []int, limit int) (capped []int, lastUID uint32, limited bool) {
	if limit <= 0 || len(idxs) <= limit {
		return idxs, 0, false
	}
	desc := slices.Clone(idxs)
	slices.SortFunc(desc, func(a, b int) int {
		if msgs[a].UID > msgs[b].UID {
			return -1
		}
		if msgs[a].UID < msgs[b].UID {
			return 1
		}
		return 0
	})
	desc = desc[:limit]
	return desc, msgs[desc[len(desc)-1]].UID, true
}

func lowestTopUID(msgs []objectstore.MessageInfo, idxs []int, limit int) uint32 {
	_, lastUID, capped := capIndicesDesc(msgs, idxs, limit)
	if !capped {
		return 0
	}
	return lastUID
}

// countMatchingSelected returns message indices in set (byUID or seqnum order).
func (c *conn) countMatchingSelected(set seqSet, byUID bool) []int {
	maxVal := c.sel.maxSeq()
	if byUID {
		maxVal = c.sel.maxUID()
	}
	var idxs []int
	for i := range c.sel.msgs {
		key := c.storeMsgKey(i, byUID)
		if set.contains(key, maxVal) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

// countDeletedMatchingSelected returns indices of \Deleted messages matching set.
func (c *conn) countDeletedMatchingSelected(set seqSet) []int {
	maxUID := c.sel.maxUID()
	var idxs []int
	for i := range c.sel.msgs {
		if isDeleted(c.sel.msgs[i]) && set.contains(c.sel.msgs[i].UID, maxUID) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

// countAppendGroups counts (flags? date? message) groups in APPEND args without
// consuming or storing anything, supporting atomic RFC 9738 MULTIAPPEND limits.
func countAppendGroups(rest []token) int {
	groups := 0
	for len(rest) > 0 {
		_, r2 := appendFlags(rest)
		_, r3 := appendDate(r2)
		next, ok := skipAppendLiteral(r3)
		if !ok {
			return groups
		}
		groups++
		rest = next
	}
	return groups
}

func skipAppendLiteral(args []token) ([]token, bool) {
	if len(args) >= 4 && args[0].isAtom("UTF8") && args[1].kind == tLParen && args[2].literal && args[3].kind == tRParen {
		return args[4:], true
	}
	if len(args) >= 1 && args[0].literal {
		return args[1:], true
	}
	return nil, false
}

// parseUIDAfterKey parses RFC 9738 section 3.2 UIDAFTER <uid>.
func parseUIDAfterKey(cur *tokenCursor, _ string) (matcher, error) {
	uid, err := parseStrictUIDArg(cur)
	if err != nil {
		return nil, err
	}
	return func(s *searchCtx) bool { return s.msg.UID > uid }, nil
}

// parseUIDBeforeKey parses RFC 9738 section 3.2 UIDBEFORE <uid>.
func parseUIDBeforeKey(cur *tokenCursor, _ string) (matcher, error) {
	uid, err := parseStrictUIDArg(cur)
	if err != nil {
		return nil, err
	}
	if uid <= 1 {
		return matchNone, nil
	}
	return func(s *searchCtx) bool { return s.msg.UID < uid }, nil
}

func parseStrictUIDArg(cur *tokenCursor) (uint32, error) {
	t, ok := cur.next()
	if !ok {
		return 0, errProtocol
	}
	raw, isStr := t.str()
	if !isStr || raw == "" {
		return 0, errProtocol
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n == 0 {
		return 0, errProtocol
	}
	return uint32(n), nil
}

// searchCandidateIndices returns indices to scan for SEARCH under MESSAGELIMIT.
// When limit is active, top-level UID / UIDAFTER / UIDBEFORE restrictions narrow
// the inspected universe before counting up to limit from highest to lowest UID.
func searchCandidateIndices(tgt *searchTarget, rawKeys []token, limit int) (idxs []int, lastUID uint32, limited bool) {
	all := make([]int, len(tgt.msgs))
	for i := range tgt.msgs {
		all[i] = i
	}
	if limit <= 0 {
		return all, 0, false
	}
	filtered := filterByTopLevelUIDKeys(tgt, rawKeys, all)
	return capIndicesDesc(tgt.msgs, filtered, limit)
}

func filterByTopLevelUIDKeys(tgt *searchTarget, rawKeys []token, idxs []int) []int {
	cur := &tokenCursor{toks: rawKeys}
	maxUID := tgt.maxUID()
	pred, hasFilter := collectTopLevelUIDPred(cur, maxUID)
	if !hasFilter {
		return idxs
	}
	var out []int
	for _, i := range idxs {
		if pred(tgt.msgs[i].UID) {
			out = append(out, i)
		}
	}
	return out
}

func collectTopLevelUIDPred(cur *tokenCursor, maxUID uint32) (func(uint32) bool, bool) {
	var preds []func(uint32) bool
	depth := 0
	for {
		t, ok := cur.next()
		if !ok {
			break
		}
		if nextDepth, stepped := stepParenDepth(depth, t.kind); stepped {
			depth = nextDepth
			continue
		}
		if depth != 0 {
			continue
		}
		fn, matched, abort := inspectTopLevelUIDToken(cur, t.val, maxUID)
		if abort {
			return nil, false
		}
		if matched {
			preds = append(preds, fn)
		}
	}
	return combineUIDPreds(preds)
}

func stepParenDepth(depth int, kind tokenKind) (int, bool) {
	if kind == tLParen {
		return depth + 1, true
	}
	if kind == tRParen {
		return depth - 1, true
	}
	return depth, false
}

func inspectTopLevelUIDToken(cur *tokenCursor, raw string, maxUID uint32) (func(uint32) bool, bool, bool) {
	upper := strings.ToUpper(raw)
	if upper == "OR" || upper == "NOT" {
		return nil, false, true
	}
	fn, matched := nextTopLevelUIDPred(cur, upper, maxUID)
	return fn, matched, false
}

func combineUIDPreds(preds []func(uint32) bool) (func(uint32) bool, bool) {
	if len(preds) == 0 {
		return nil, false
	}
	return func(uid uint32) bool {
		for _, p := range preds {
			if !p(uid) {
				return false
			}
		}
		return true
	}, true
}

func nextTopLevelUIDPred(cur *tokenCursor, upper string, maxUID uint32) (func(uint32) bool, bool) {
	switch upper {
	case "UID":
		return readTopLevelUIDSetPred(cur, maxUID)
	case "UIDAFTER":
		uid, err := parseStrictUIDArg(cur)
		if err != nil {
			return nil, false
		}
		return func(u uint32) bool { return u > uid }, true
	case "UIDBEFORE":
		uid, err := parseStrictUIDArg(cur)
		if err != nil {
			return nil, false
		}
		return func(u uint32) bool { return uid > 1 && u < uid }, true
	default:
		return nil, false
	}
}

func readTopLevelUIDSetPred(cur *tokenCursor, maxUID uint32) (func(uint32) bool, bool) {
	t, ok := cur.next()
	if !ok || t.val == "$" {
		return nil, false
	}
	set, err := parseSeqSet(t.val)
	if err != nil {
		return nil, false
	}
	return func(u uint32) bool { return set.contains(u, maxUID) }, true
}

// messageLimitReply builds the tagged OK/NO message text for RFC 9738.
func messageLimitReply(limit int, lastUID uint32, verb, detail string) string {
	if lastUID > 0 {
		return fmt.Sprintf("[MESSAGELIMIT %d %d] %s %s", limit, lastUID, verb, detail)
	}
	return fmt.Sprintf("[MESSAGELIMIT %d] %s %s", limit, verb, detail)
}

func copyMoveVerb(base string, byUID bool) string {
	if byUID {
		return "UID " + base
	}
	return base
}

func (c *conn) checkSortThreadLimit(tag, verb string) bool {
	limit := c.messageLimitCap()
	if limit > 0 && len(c.sel.msgs) > limit {
		c.no(tag, messageLimitReply(limit, 0, verb, fmt.Sprintf("exceeds the maximum %d-message limit", limit)))
		return true
	}
	return false
}
