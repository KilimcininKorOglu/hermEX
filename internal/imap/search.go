package imap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

// matcher tests whether a message satisfies a search key.
type matcher func(*searchCtx) bool

// searchTarget identifies the mailbox searched by SEARCH, SORT, THREAD, or
// MULTISEARCH (ESEARCH). When searchCtx.target is nil, helpers fall back to
// the connection's currently selected mailbox.
type searchTarget struct {
	st          *objectstore.Store
	folderID    int64
	path        string
	uidValidity uint32
	msgs        []objectstore.MessageInfo
	remotePub   bool
	remoteNode  int
	remoteDom   string
}

func (t *searchTarget) maxSeq() uint32 {
	if t == nil {
		return 0
	}
	// #nosec G115 -- a Go slice length bounded well below uint32
	return uint32(len(t.msgs))
}

func (t *searchTarget) maxUID() uint32 {
	if t == nil || len(t.msgs) == 0 {
		return 0
	}
	return t.msgs[len(t.msgs)-1].UID
}

func (c *conn) selectedSearchTarget() *searchTarget {
	if c == nil || c.sel == nil {
		return nil
	}
	return &searchTarget{
		st:          c.curStore(),
		folderID:    c.sel.id,
		path:        c.sel.path,
		uidValidity: c.sel.uidValidity,
		msgs:        c.sel.msgs,
		remotePub:   c.selRemotePub,
		remoteNode:  c.remotePubNode,
		remoteDom:   c.remotePubDom,
	}
}

// searchCtx evaluates search keys against one message, loading and parsing the
// raw message lazily (only header/body keys need it).
type searchCtx struct {
	seq             uint32
	msg             objectstore.MessageInfo
	c               *conn
	target          *searchTarget
	raw             []byte
	hdr             textproto.MIMEHeader
	body            []byte
	loaded          bool
	comparator      string
	threadIDs       *map[int64]string
	threadIDsLoaded *bool
}

func (s *searchCtx) resolveTarget() *searchTarget {
	if s.target != nil {
		return s.target
	}
	if s.c != nil {
		return s.c.selectedSearchTarget()
	}
	return nil
}

func (s *searchCtx) ensureThreadIDs() map[int64]string {
	if s.threadIDsLoaded != nil && *s.threadIDsLoaded {
		if s.threadIDs != nil {
			return *s.threadIDs
		}
		return nil
	}
	if s.threadIDsLoaded != nil {
		*s.threadIDsLoaded = true
	}
	tgt := s.resolveTarget()
	if tgt == nil || tgt.remotePub || tgt.st == nil {
		return nil
	}
	loaded := loadThreadIDs(tgt.st, tgt.msgs)
	if s.threadIDs != nil {
		*s.threadIDs = loaded
	}
	return loaded
}

func (s *searchCtx) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	tgt := s.resolveTarget()
	if tgt == nil {
		return
	}
	raw, err := s.c.getMessageRawFromTarget(tgt, s.msg.UID)
	if err != nil {
		s.c.event(logging.LevelError, "search.read.fail", logging.Fields{
			"folder": tgt.folderID,
			"uid":    s.msg.UID,
			"error":  err.Error(),
		})
		return
	}
	s.raw = raw
	off := bodyStart(s.raw)
	tr := textproto.NewReader(bufio.NewReader(bytes.NewReader(s.raw[:off])))
	hdr, err := tr.ReadMIMEHeader()
	if err != nil && !errors.Is(err, io.EOF) {
		s.c.event(logging.LevelWarn, "search.header.fail", logging.Fields{
			"folder": tgt.folderID,
			"uid":    s.msg.UID,
			"error":  err.Error(),
		})
	}
	s.hdr = hdr
	s.body = s.raw[off:]
}

// bodyStart returns the index of the body within a raw message.
func bodyStart(raw []byte) int {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return i + 4
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return i + 2
	}
	return len(raw)
}

func (s *searchCtx) header(name string) string {
	s.load()
	return strings.Join(s.hdr.Values(name), " ")
}

// cmdSearch handles SEARCH and (byUID) UID SEARCH.
func (c *conn) cmdSearch(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	cur := &tokenCursor{toks: args}
	ro, err := parseReturnOpts(cur)
	if err != nil {
		c.bad(tag, err.Error())
		return
	}
	if csStatus, csMsg := c.consumeSearchCharset(cur); csMsg != "" {
		if csStatus == "NO" {
			c.no(tag, csMsg)
		} else {
			c.bad(tag, csMsg)
		}
		return
	}
	rawKeys := cur.toks[cur.i:]
	m, err := parseSearchKeysMode(cur, c.uidOnly)
	if err != nil {
		c.replySearchParseErr(tag, err, "invalid SEARCH criteria")
		return
	}
	var candIDs map[int64]bool
	if !c.selRemotePub {
		candIDs = c.searchFTSCandidateIDs(rawKeys)
	}
	results, lastUID, limited := c.searchMatchesLimited(tag, rawKeys, m, byUID, candIDs)
	c.emitSearchReply(tag, byUID, ro, results, lastUID, limited)
}

func (c *conn) replySearchParseErr(tag string, err error, fallback string) {
	if errors.Is(err, errUIDRequired) {
		c.bad(tag, "[UIDREQUIRED] Message numbers are not allowed once UIDONLY is enabled")
		return
	}
	c.bad(tag, fallback)
}

func (c *conn) consumeSearchCharset(cur *tokenCursor) (status, msg string) {
	t, ok := cur.peek()
	if !ok || !t.isAtom("CHARSET") {
		return "", ""
	}
	cur.next()
	csTok, ok := cur.next()
	if !ok {
		return "BAD", "CHARSET requires a value"
	}
	cs, isStr := csTok.str()
	if !isStr || cs == "" {
		return "BAD", "invalid CHARSET"
	}
	return c.validateSearchCharsetValue(cs)
}

func (c *conn) validateSearchCharsetValue(cs string) (string, string) {
	if c.utf8Accept && !c.imap4rev2 {
		return "BAD", "CHARSET is not allowed with UTF8=ACCEPT"
	}
	if c.imap4rev2 && !strings.EqualFold(cs, "UTF-8") && !strings.EqualFold(cs, "US-ASCII") {
		return "NO", "[BADCHARSET (UTF-8 US-ASCII)] unsupported charset"
	}
	return "", ""
}

func (c *conn) emitSearchReply(tag string, byUID bool, ro searchReturnOpts, results []uint32, lastUID uint32, limited bool) {
	ascResults := results
	if limited {
		ascResults = slices.Clone(results)
		slices.Sort(ascResults)
	}
	if ro.save {
		c.saveSearchResults(ascResults, byUID, ro)
	}
	if ro.present {
		if ro.hasOutput() {
			c.writeESearch(tag, byUID, ro, ascResults)
		}
	} else if c.imap4rev2 {
		c.writeESearch(tag, byUID, searchReturnOpts{all: true}, ascResults)
	} else if len(results) == 0 {
		c.untagged("SEARCH")
	} else {
		c.untagged("SEARCH %s", ids(results))
	}
	verb := copyMoveVerb("SEARCH", byUID)
	if limited {
		lim := c.messageLimitCap()
		c.ok(tag, messageLimitReply(lim, lastUID, verb, fmt.Sprintf("completed with %d partial results", lim)))
		return
	}
	c.ok(tag, verb+" completed")
}

func (c *conn) searchMatchesLimited(tag string, rawKeys []token, m matcher, byUID bool, candIDs map[int64]bool) ([]uint32, uint32, bool) {
	tgt := c.selectedSearchTarget()
	if tgt == nil {
		return nil, 0, false
	}
	idxs, lastUID, limited := searchCandidateIndices(tgt, rawKeys, c.messageLimitCap())
	if limited {
		candIDs = nil
	}
	return c.evalSearchIndices(tag, tgt, idxs, m, byUID, candIDs), lastUID, limited
}

func (c *conn) searchMatchesInTarget(tag string, tgt *searchTarget, m matcher, byUID bool, candIDs map[int64]bool) []uint32 {
	if tgt == nil {
		return nil
	}
	idxs := make([]int, len(tgt.msgs))
	for i := range tgt.msgs {
		idxs[i] = i
	}
	return c.evalSearchIndices(tag, tgt, idxs, m, byUID, candIDs)
}

func (c *conn) evalSearchIndices(tag string, tgt *searchTarget, idxs []int, m matcher, byUID bool, candIDs map[int64]bool) []uint32 {
	var results []uint32
	var cachedThreads map[int64]string
	var threadsLoaded bool
	comp := c.effectiveComparator()
	pr := newProgressReporter(c, tag, len(idxs))
	for pos, i := range idxs {
		pr.tick(pos)
		if candIDs != nil && !candIDs[tgt.msgs[i].ID] {
			continue
		}
		// #nosec G115 -- an IMAP sequence number, an index into the target mailbox's in-memory message list
		sc := &searchCtx{
			seq: uint32(i + 1), msg: tgt.msgs[i], c: c, target: tgt,
			comparator: comp, threadIDs: &cachedThreads, threadIDsLoaded: &threadsLoaded,
		}
		if !m(sc) {
			continue
		}
		if byUID {
			results = append(results, sc.msg.UID)
		} else {
			results = append(results, sc.seq)
		}
	}
	return results
}

func (c *conn) searchFTSCandidateIDs(toks []token) map[int64]bool {
	return c.searchFTSCandidateIDsInTarget(c.selectedSearchTarget(), toks)
}

func (c *conn) searchFTSCandidateIDsInTarget(tgt *searchTarget, toks []token) map[int64]bool {
	if tgt == nil || tgt.remotePub || tgt.st == nil {
		return nil
	}
	q, ok := extractIMAPFTSQuery(toks)
	if !ok {
		return nil
	}
	candIDs, used, err := tgt.st.SearchFolderCandidateIDs(context.Background(), tgt.folderID, q)
	if err != nil {
		c.event(logging.LevelWarn, "search.fts.fail", logging.Fields{
			"folder": tgt.folderID,
			"error":  err.Error(),
		})
		return nil
	}
	if !used {
		return nil
	}
	return candIDs
}

func extractIMAPFTSQuery(toks []token) (objectstore.SearchQuery, bool) {
	var q objectstore.SearchQuery
	hasText := false
	cur := &tokenCursor{toks: toks}
	for {
		t, ok := cur.next()
		if !ok {
			return q, hasText
		}
		if t.kind == tLParen || t.kind == tRParen {
			return objectstore.SearchQuery{}, false
		}
		matched, valid := stepIMAPFTSToken(cur, strings.ToUpper(t.val), &q)
		if !valid {
			return objectstore.SearchQuery{}, false
		}
		if matched {
			hasText = true
		}
	}
}

func stepIMAPFTSToken(cur *tokenCursor, key string, q *objectstore.SearchQuery) (bool, bool) {
	if key == "NOT" || key == "OR" {
		return false, false
	}
	if _, ok := constantSearchKeys[key]; ok {
		return false, true
	}
	if key == "HEADER" {
		return false, skipTokens(cur, 2)
	}
	if isIMAPFTSOneArgSkipKey(key) {
		return false, skipTokens(cur, 1)
	}
	return applyIMAPFTSTextKey(cur, key, q)
}

func isIMAPFTSOneArgSkipKey(key string) bool {
	switch key {
	case "KEYWORD", "UNKEYWORD", "UID", "UIDAFTER", "UIDBEFORE", "LARGER", "SMALLER", "SINCE", "BEFORE", "ON",
		"SENTSINCE", "SENTBEFORE", "SENTON", "EMAILID", "THREADID", "SAVEDBEFORE", "SAVEDON", "SAVEDSINCE":
		return true
	}
	return false
}

func skipTokens(cur *tokenCursor, n int) bool {
	for range n {
		t, ok := cur.next()
		if !ok || t.kind == tLParen || t.kind == tRParen {
			return false
		}
	}
	return true
}

func applyIMAPFTSTextKey(cur *tokenCursor, key string, q *objectstore.SearchQuery) (bool, bool) {
	dst, isTextKey := imapFTSTextTarget(key, q)
	if !isTextKey {
		return false, true
	}
	v, ok := cur.next()
	if !ok {
		return false, false
	}
	allowAddr := key == "FROM" || key == "TO" || key == "CC" || key == "BCC"
	if isIMAPFTSWordSafe(v.val, allowAddr) {
		*dst = append(*dst, v.val)
		return true, true
	}
	return false, true
}

func imapFTSTextTarget(key string, q *objectstore.SearchQuery) (*[]string, bool) {
	switch key {
	case "FROM":
		return &q.From, true
	case "TO":
		return &q.ToOnly, true
	case "CC":
		return &q.Cc, true
	case "BCC":
		return &q.Bcc, true
	case "SUBJECT":
		return &q.Subject, true
	case "BODY":
		return &q.Body, true
	case "TEXT":
		return &q.General, true
	}
	return nil, false
}

func isIMAPFTSWordSafe(val string, allowAddr bool) bool {
	words := 0
	curLen := 0
	for _, r := range val {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			curLen++
			continue
		}
		if !isIMAPFTSAllowedSep(r, allowAddr) {
			return false
		}
		if curLen > 0 {
			if curLen < 3 {
				return false
			}
			words++
			curLen = 0
		}
	}
	if curLen > 0 {
		if curLen < 3 {
			return false
		}
		words++
	}
	return words > 0
}

func isIMAPFTSAllowedSep(r rune, allowAddr bool) bool {
	if r == ' ' || r == '\t' || r == '-' {
		return true
	}
	return allowAddr && (r == '@' || r == '.' || r == '_' || r == '+')
}

type searchReturnOpts struct {
	present    bool
	min        bool
	max        bool
	all        bool
	count      bool
	save       bool
	hasPartial bool
	partial    partialRange
}

func (ro searchReturnOpts) hasOutput() bool {
	return ro.min || ro.max || ro.all || ro.count || ro.hasPartial
}

// parseReturnOpts consumes an RFC 4731 / 5182 / 9394 "RETURN (...)" clause if present.
func parseReturnOpts(cur *tokenCursor) (searchReturnOpts, error) {
	t, ok := cur.peek()
	if !ok || !t.isAtom("RETURN") {
		return searchReturnOpts{}, nil
	}
	cur.next() // RETURN
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return searchReturnOpts{}, fmt.Errorf("%w: RETURN requires a list", errProtocol)
	}
	ro := searchReturnOpts{present: true}
	if err := readReturnOptTokens(cur, &ro); err != nil {
		return searchReturnOpts{}, err
	}
	return finishReturnOpts(ro)
}

func readReturnOptTokens(cur *tokenCursor, ro *searchReturnOpts) error {
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("%w: unterminated RETURN list", errProtocol)
		}
		if tok.kind == tRParen {
			return nil
		}
		if err := applyReturnOptToken(cur, tok, ro); err != nil {
			return err
		}
	}
}

func finishReturnOpts(ro searchReturnOpts) (searchReturnOpts, error) {
	if !ro.hasOutput() && !ro.save {
		ro.all = true
	}
	if ro.hasPartial && ro.all {
		return searchReturnOpts{}, fmt.Errorf("%w: PARTIAL cannot be combined with ALL", errProtocol)
	}
	return ro, nil
}

func applyReturnOptToken(cur *tokenCursor, tok token, ro *searchReturnOpts) error {
	switch strings.ToUpper(tok.val) {
	case "MIN":
		ro.min = true
	case "MAX":
		ro.max = true
	case "ALL":
		ro.all = true
	case "COUNT":
		ro.count = true
	case "SAVE":
		ro.save = true
	case "PARTIAL":
		return applyPartialReturnOpt(cur, ro)
	default:
		return fmt.Errorf("%w: unknown RETURN option %q", errProtocol, tok.val)
	}
	return nil
}

func applyPartialReturnOpt(cur *tokenCursor, ro *searchReturnOpts) error {
	if ro.hasPartial {
		return fmt.Errorf("%w: duplicate PARTIAL option", errProtocol)
	}
	rtok, ok := cur.next()
	if !ok {
		return fmt.Errorf("%w: PARTIAL requires a range", errProtocol)
	}
	rstr, ok := rtok.str()
	if !ok {
		return fmt.Errorf("%w: PARTIAL requires a range", errProtocol)
	}
	pr, err := parsePartialRange(rstr)
	if err != nil {
		return err
	}
	ro.hasPartial = true
	ro.partial = pr
	return nil
}

func (c *conn) saveSearchResults(results []uint32, byUID bool, ro searchReturnOpts) {
	selected := resultsForSave(results, ro)
	c.savedSearch = convertResultsToUIDs(selected, byUID, c.sel.msgs)
	c.savedSearchValid = true
}

func resultsForSave(results []uint32, ro searchReturnOpts) []uint32 {
	if ro.all || ro.count || (!ro.hasPartial && !ro.min && !ro.max) {
		return results
	}
	if ro.hasPartial {
		return savedPartialUnion(results, ro)
	}
	return edgeResults(results, ro.min, ro.max)
}

func edgeResults(results []uint32, wantMin, wantMax bool) []uint32 {
	if len(results) == 0 {
		return nil
	}
	var edge []uint32
	if wantMin {
		edge = append(edge, results[0])
	}
	if wantMax && (!wantMin || len(results) > 1) {
		edge = append(edge, results[len(results)-1])
	}
	return edge
}

func savedPartialUnion(results []uint32, ro searchReturnOpts) []uint32 {
	out := slices.Clone(slicePartial(results, ro.partial))
	if ro.min && len(results) > 0 && !slices.Contains(out, results[0]) {
		out = append(out, results[0])
	}
	if ro.max && len(results) > 0 && !slices.Contains(out, results[len(results)-1]) {
		out = append(out, results[len(results)-1])
	}
	slices.Sort(out)
	return out
}

func convertResultsToUIDs(vals []uint32, byUID bool, msgs []objectstore.MessageInfo) []uint32 {
	if byUID {
		return slices.Clone(vals)
	}
	out := make([]uint32, 0, len(vals))
	for _, seq := range vals {
		if seq >= 1 && int(seq) <= len(msgs) {
			out = append(out, msgs[seq-1].UID)
		}
	}
	return out
}

// writeESearch emits the RFC 4731 / 9394 ESEARCH response.
func (c *conn) writeESearch(tag string, byUID bool, ro searchReturnOpts, results []uint32) {
	b := fmt.Appendf(nil, "ESEARCH (TAG %s)", safeQuoted(tag))
	if byUID {
		b = append(b, " UID"...)
	}
	if ro.count {
		b = fmt.Appendf(b, " COUNT %d", len(results))
	}
	if len(results) > 0 {
		if ro.min {
			b = fmt.Appendf(b, " MIN %d", results[0])
		}
		if ro.max {
			b = fmt.Appendf(b, " MAX %d", results[len(results)-1])
		}
		if ro.all {
			b = fmt.Appendf(b, " ALL %s", esearchSet(results))
		}
	}
	if ro.hasPartial {
		part := slicePartial(results, ro.partial)
		if len(part) == 0 {
			b = fmt.Appendf(b, " PARTIAL (%s NIL)", ro.partial.raw)
		} else {
			b = fmt.Appendf(b, " PARTIAL (%s %s)", ro.partial.raw, esearchSet(part))
		}
	}
	c.untagged("%s", b)
}

// esearchSet compresses an ascending id list into an IMAP sequence-set, collapsing
// consecutive runs into ranges (e.g. 2,4:7,9).
func esearchSet(ns []uint32) string {
	var parts []string
	for i := 0; i < len(ns); {
		j := i
		for j+1 < len(ns) && ns[j+1] == ns[j]+1 {
			j++
		}
		if i == j {
			parts = append(parts, fmt.Sprintf("%d", ns[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%d:%d", ns[i], ns[j]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// errUIDRequired marks a sequence-set search key used when UIDONLY is enabled
// (RFC 9586 section 3.5).
var errUIDRequired = fmt.Errorf("%w: UIDREQUIRED", errProtocol)

type searchParser struct {
	rejectSeq bool
}

// parseSearchKeysMode parses a sequence of search keys joined by implicit AND,
// up to the end of input or a closing parenthesis.
func parseSearchKeysMode(cur *tokenCursor, rejectSeq bool) (matcher, error) {
	return (searchParser{rejectSeq: rejectSeq}).parseKeys(cur)
}

func (p searchParser) parseKeys(cur *tokenCursor) (matcher, error) {
	var ms []matcher
	for {
		t, ok := cur.peek()
		if !ok || t.kind == tRParen {
			break
		}
		m, err := p.parseKey(cur)
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
	}
	if len(ms) == 0 {
		return nil, errProtocol
	}
	return func(s *searchCtx) bool {
		for _, m := range ms {
			if !m(s) {
				return false
			}
		}
		return true
	}, nil
}

// parseKey parses one search key (RFC 3501 §6.4.4), recursing for NOT, OR, and
// parenthesized groups while preserving UIDONLY sequence-set rejection.
func (p searchParser) parseKey(cur *tokenCursor) (matcher, error) {
	t, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	if t.kind == tLParen {
		return p.parseParen(cur)
	}
	key := strings.ToUpper(t.val)
	if m, ok := constantSearchKeys[key]; ok {
		return m, nil
	}
	if key == "NOT" {
		return p.parseNot(cur)
	}
	if key == "OR" {
		return p.parseOr(cur)
	}
	if parse, ok := searchKeyParsers[key]; ok {
		return parse(cur, key)
	}
	return p.parseBareSeq(t.val)
}

func (p searchParser) parseParen(cur *tokenCursor) (matcher, error) {
	inner, err := p.parseKeys(cur)
	if err != nil {
		return nil, err
	}
	if end, ok := cur.next(); !ok || end.kind != tRParen {
		return nil, errProtocol
	}
	return inner, nil
}

func (p searchParser) parseNot(cur *tokenCursor) (matcher, error) {
	sub, err := p.parseKey(cur)
	if err != nil {
		return nil, err
	}
	return func(s *searchCtx) bool { return !sub(s) }, nil
}

func (p searchParser) parseOr(cur *tokenCursor) (matcher, error) {
	a, err := p.parseKey(cur)
	if err != nil {
		return nil, err
	}
	b, err := p.parseKey(cur)
	if err != nil {
		return nil, err
	}
	return func(s *searchCtx) bool { return a(s) || b(s) }, nil
}

func (p searchParser) parseBareSeq(raw string) (matcher, error) {
	if raw == "$" {
		return func(s *searchCtx) bool {
			return s.c.savedSearchValid && slices.Contains(s.c.savedSearch, s.msg.UID)
		}, nil
	}
	set, err := parseSeqSet(raw)
	if err != nil {
		return nil, errProtocol
	}
	if p.rejectSeq {
		return nil, errUIDRequired
	}
	return func(s *searchCtx) bool { return set.contains(s.seq, s.resolveTarget().maxSeq()) }, nil
}

// matchAll and matchNone are the two constant search results.
func matchAll(*searchCtx) bool  { return true }
func matchNone(*searchCtx) bool { return false }

// constantSearchKeys are the keys that take no argument and resolve to a fixed
// matcher. \Recent is never set, so NEW and RECENT never match and OLD always does.
var constantSearchKeys = map[string]matcher{
	"ALL":               matchAll,
	"ANSWERED":          flagSet(objectstore.FlagAnswered, true),
	"UNANSWERED":        flagSet(objectstore.FlagAnswered, false),
	"DELETED":           flagSet(objectstore.FlagDeleted, true),
	"UNDELETED":         flagSet(objectstore.FlagDeleted, false),
	"DRAFT":             flagSet(objectstore.FlagDraft, true),
	"UNDRAFT":           flagSet(objectstore.FlagDraft, false),
	"FLAGGED":           flagSet(objectstore.FlagFlagged, true),
	"UNFLAGGED":         flagSet(objectstore.FlagFlagged, false),
	"SEEN":              flagSet(objectstore.FlagSeen, true),
	"UNSEEN":            flagSet(objectstore.FlagSeen, false),
	"NEW":               matchNone,
	"RECENT":            matchNone,
	"OLD":               matchAll,
	"SAVEDATESUPPORTED": matchSaveDateSupported,
}

func matchSaveDateSupported(s *searchCtx) bool {
	tgt := s.resolveTarget()
	return tgt != nil && !tgt.remotePub
}

// searchKeyParsers are the keys that read further tokens. Each is handed the
// cursor and the upper-cased key, since several keys share one parser and differ
// only by it.
var searchKeyParsers = map[string]func(*tokenCursor, string) (matcher, error){
	"KEYWORD":     parseKeywordKey,
	"UNKEYWORD":   parseKeywordKey,
	"UID":         func(cur *tokenCursor, _ string) (matcher, error) { return seqMatch(cur, true) },
	"UIDAFTER":    parseUIDAfterKey,
	"UIDBEFORE":   parseUIDBeforeKey,
	"FROM":        headerMatch,
	"TO":          headerMatch,
	"CC":          headerMatch,
	"BCC":         headerMatch,
	"SUBJECT":     headerMatch,
	"HEADER":      parseHeaderKey,
	"BODY":        parseTextKey,
	"TEXT":        parseTextKey,
	"LARGER":      parseSizeKey,
	"SMALLER":     parseSizeKey,
	"SINCE":       func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, false) },
	"BEFORE":      func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, false) },
	"ON":          func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, false) },
	"SENTSINCE":   func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, true) },
	"SENTBEFORE":  func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, true) },
	"SENTON":      func(cur *tokenCursor, key string) (matcher, error) { return dateMatch(cur, key, true) },
	"SAVEDSINCE":  saveDateMatch,
	"SAVEDBEFORE": saveDateMatch,
	"SAVEDON":     saveDateMatch,
	"EMAILID":     emailIDMatch,
	"THREADID":    threadIDMatch,
}

// NOT and OR recurse back into parseSearchKey, which reads this same table, so
// they are registered here rather than in the literal above (a package-level
// literal naming them would be an initialization cycle).
func init() {
	searchKeyParsers["NOT"] = parseNotKey
	searchKeyParsers["OR"] = parseOrKey
}

// parseKeywordKey consumes the keyword and resolves to a constant: a keyword is
// never stored, so KEYWORD never matches and UNKEYWORD always does.
func parseKeywordKey(cur *tokenCursor, key string) (matcher, error) {
	// RFC 3501 6.4.4: KEYWORD and UNKEYWORD each take a flag-keyword argument.
	if t, ok := cur.next(); !ok || t.kind == tLParen || t.kind == tRParen {
		return nil, errProtocol
	}
	if key == "KEYWORD" {
		return matchNone, nil
	}
	return matchAll, nil
}

// NOT and OR are dispatched in searchParser.parseKey so UIDONLY propagates.
func parseNotKey(cur *tokenCursor, _ string) (matcher, error) {
	return (searchParser{}).parseNot(cur)
}

func parseOrKey(cur *tokenCursor, _ string) (matcher, error) {
	return (searchParser{}).parseOr(cur)
}

// parseHeaderKey matches a client-named header against a value.
func parseHeaderKey(cur *tokenCursor, _ string) (matcher, error) {
	field, ok1 := cur.next()
	value, ok2 := cur.next()
	if !ok1 || !ok2 {
		return nil, errProtocol
	}
	return headerContains(field.val, value.val), nil
}

// parseTextKey matches a substring against the body (BODY) or the whole message
// including its headers (TEXT) using the active RFC 5255 comparator.
func parseTextKey(cur *tokenCursor, key string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	needle := v.val
	if key == "BODY" {
		return func(s *searchCtx) bool {
			s.load()
			return compContains(s.comparator, string(s.body), needle)
		}, nil
	}
	return func(s *searchCtx) bool {
		s.load()
		return compContains(s.comparator, decodeMIMEHeaderWords(string(s.raw)), needle)
	}, nil
}

// parseSizeKey matches messages above (LARGER) or below (SMALLER) a byte count.
func parseSizeKey(cur *tokenCursor, key string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	n, err := strconv.ParseInt(v.val, 10, 64)
	if err != nil {
		return nil, errProtocol
	}
	larger := key == "LARGER"
	return func(s *searchCtx) bool {
		if larger {
			return s.msg.Size > n
		}
		return s.msg.Size < n
	}, nil
}

// flagSet matches messages whose flag bit is set (or clear, when want=false).
func flagSet(bit int64, want bool) matcher {
	return func(s *searchCtx) bool { return (s.msg.Flags&bit != 0) == want }
}

// seqMatch parses a sequence set and matches by UID (uid=true) or message
// number.
func seqMatch(cur *tokenCursor, uid bool) (matcher, error) {
	t, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	if t.val == "$" {
		return func(s *searchCtx) bool {
			return s.c.savedSearchValid && slices.Contains(s.c.savedSearch, s.msg.UID)
		}, nil
	}
	set, err := parseSeqSet(t.val)
	if err != nil {
		return nil, err
	}
	return func(s *searchCtx) bool {
		tgt := s.resolveTarget()
		if uid {
			return set.contains(s.msg.UID, tgt.maxUID())
		}
		return set.contains(s.seq, tgt.maxSeq())
	}, nil
}

// headerMatch reads the search string and matches it against a named header.
func headerMatch(cur *tokenCursor, field string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	return headerContains(field, v.val), nil
}

// headerContains matches messages whose MIME-decoded header field contains
// needle using the active RFC 5255 comparator. Per RFC 3501, an empty needle
// matches any message that merely HAS the field.
func headerContains(field, needle string) matcher {
	return func(s *searchCtx) bool {
		s.load()
		vals := s.hdr.Values(field)
		if len(vals) == 0 {
			return false
		}
		return compContains(s.comparator, decodeMIMEHeaderWords(strings.Join(vals, " ")), needle)
	}
}

// dateMatch parses a date and compares it against the internal date (sent=false)
// or the Date header (sent=true).
func dateMatch(cur *tokenCursor, key string, sent bool) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	d, err := time.Parse("2-Jan-2006", v.val)
	if err != nil {
		return nil, errProtocol
	}
	return func(s *searchCtx) bool {
		var t time.Time
		if sent {
			parsed, err := mail.ParseDate(s.header("Date"))
			if err != nil {
				return false
			}
			t = parsed
		} else {
			t = s.msg.InternalDate
		}
		day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		switch key {
		case "SINCE", "SENTSINCE":
			return !day.Before(d)
		case "BEFORE", "SENTBEFORE":
			return day.Before(d)
		default: // ON / SENTON
			return day.Equal(d)
		}
	}, nil
}

func saveDateMatch(cur *tokenCursor, key string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	d, err := time.Parse("2-Jan-2006", v.val)
	if err != nil {
		return nil, errProtocol
	}
	return func(s *searchCtx) bool {
		t := s.msg.SaveDate
		if t.IsZero() {
			// RFC 8514 §4.3: fall back to INTERNALDATE when save date is unavailable.
			t = s.msg.InternalDate
		}
		day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		switch key {
		case "SAVEDSINCE":
			return !day.Before(d)
		case "SAVEDBEFORE":
			return day.Before(d)
		default: // SAVEDON
			return day.Equal(d)
		}
	}, nil
}

func emailIDMatch(cur *tokenCursor, _ string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	target, ok := v.str()
	if !ok || target == "" {
		return nil, errProtocol
	}
	return func(s *searchCtx) bool {
		tgt := s.resolveTarget()
		if tgt == nil {
			return false
		}
		if tgt.remotePub {
			return fmt.Sprintf("Mrem_%d", s.msg.ID) == target
		}
		return emailIDOf(tgt.st, s.msg) == target
	}, nil
}

func threadIDMatch(cur *tokenCursor, _ string) (matcher, error) {
	v, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	target, ok := v.str()
	if !ok || target == "" {
		return nil, errProtocol
	}
	return func(s *searchCtx) bool {
		tmap := s.ensureThreadIDs()
		if len(tmap) == 0 {
			return false
		}
		return tmap[s.msg.ID] == target
	}, nil
}
