package imap

import (
	"bytes"
	"fmt"
	"hermex/internal/directory"
	"html"
	"strconv"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
)

// fetchItem is one parsed FETCH data item to produce for each message.
type fetchItem struct {
	kind    string       // FLAGS, UID, ENVELOPE, INTERNALDATE, RFC822.SIZE, BODY, BODYSTRUCTURE, SECTION, EMAILID, THREADID, SAVEDATE, PREVIEW
	peek    bool         // SECTION: BODY.PEEK (does not set \Seen)
	lazy    bool         // PREVIEW (LAZY)
	section mime.Section // SECTION: which part to extract
	name    string       // SECTION: echoed item name, e.g. BODY[HEADER] or RFC822.TEXT
	partial *[2]int      // SECTION: optional <start.count>
}

// parseTaggedSeqArg parses a sequence-set token, resolving RFC 5182 '$'
// against the saved search result or answering tag BAD / tag NO [NOTSAVED].

// cmdFetch handles FETCH and (when byUID) UID FETCH.
func (c *conn) cmdFetch(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if len(args) < 2 {
		c.bad(tag, "FETCH requires a sequence set and items")
		return
	}
	set, handled := c.parseTaggedSeqArg(tag, args[0], byUID)
	if !handled {
		return
	}
	itemArgs, mods, ok := parseFetchModifiers(args[1:], byUID)
	if !ok {
		c.bad(tag, "invalid FETCH modifier")
		return
	}
	items, err := parseFetchItems(itemArgs)
	if err != nil {
		c.bad(tag, "invalid FETCH items")
		return
	}
	items = c.completeFetchItems(items, byUID, mods.changedSince)
	c.refreshSelectedFlags(items, mods)
	modseqs, err := c.loadFetchModSeqs(items, mods.changedSince)
	if err != nil {
		c.no(tag, "cannot read message modseqs")
		return
	}
	threadIDs := c.loadFetchThreadIDs(items)
	lastUID, limited, refused := c.writeFetches(tag, set, byUID, items, modseqs, threadIDs, mods)
	if refused {
		return
	}
	c.auditMailboxAction(directory.MailboxAuditActionRead, map[string]any{
		"folder": c.sel.path,
		"count":  len(c.sel.msgs),
	})

	verb := copyMoveVerb("FETCH", byUID)
	if limited {
		lim := c.messageLimitCap()
		c.ok(tag, messageLimitReply(lim, lastUID, verb, fmt.Sprintf("completed with %d partial results", lim)))
		return
	}
	c.ok(tag, verb+" completed")
}

func (c *conn) parseTaggedSeqArg(tag string, t token, byUID bool) (seqSet, bool) {
	s, ok := t.str()
	if !ok {
		c.bad(tag, "invalid sequence set")
		return nil, false
	}
	if s == "$" {
		ss, savedOK := c.savedSeqSet(byUID)
		if !savedOK {
			c.no(tag, "[NOTSAVED] no saved search result")
			return nil, false
		}
		return ss, true
	}
	set, err := parseSeqSet(s)
	if err != nil {
		c.bad(tag, "invalid sequence set")
		return nil, false
	}
	return set, true
}

func (c *conn) savedSeqSet(byUID bool) (seqSet, bool) {
	if !c.savedSearchValid {
		return nil, false
	}
	if byUID || c.sel == nil {
		ss := make(seqSet, 0, len(c.savedSearch))
		for _, uid := range c.savedSearch {
			ss = append(ss, seqRange{lo: uint64(uid), hi: uint64(uid)})
		}
		return ss, true
	}
	want := make(map[uint32]bool, len(c.savedSearch))
	for _, uid := range c.savedSearch {
		want[uid] = true
	}
	var ss seqSet
	for i := range c.sel.msgs {
		if want[c.sel.msgs[i].UID] {
			seq := uint64(i + 1)
			ss = append(ss, seqRange{lo: seq, hi: seq})
		}
	}
	return ss, true
}

func fetchNeedsFreshFlags(items []fetchItem, mods fetchModifiers) bool {
	if mods.changedSince > 0 {
		return true
	}
	for i := range items {
		it := items[i]
		if it.kind == "FLAGS" || it.kind == "MODSEQ" || (it.kind == "SECTION" && !it.peek) {
			return true
		}
	}
	return false
}

// refreshSelectedFlags updates in-memory flags from the store for messages
// already in the selected view without emitting EXPUNGE/EXISTS, so FETCH
// reflects external flag changes (RFC 9051 §5.2) and non-peek \Seen writes do
// not clobber them while keeping sequence numbers stable (RFC 9051 §7.5.1).
func (c *conn) refreshSelectedFlags(items []fetchItem, mods fetchModifiers) {
	if c.sel == nil || len(c.sel.msgs) == 0 || !fetchNeedsFreshFlags(items, mods) {
		return
	}
	fresh, err := c.reloadSelected()
	if err != nil {
		c.event(logging.LevelError, "fetch.flags.refresh.fail", logging.Fields{
			"folder": c.sel.path,
			"error":  err.Error(),
		})
		return
	}
	byUID := make(map[uint32]int64, len(fresh.msgs))
	for i := range fresh.msgs {
		byUID[fresh.msgs[i].UID] = fresh.msgs[i].Flags
	}
	for i := range c.sel.msgs {
		if flags, ok := byUID[c.sel.msgs[i].UID]; ok {
			c.sel.msgs[i].Flags = flags
		}
	}
}

func (c *conn) loadFetchThreadIDs(items []fetchItem) map[int64]string {
	if !hasKind(items, "THREADID") || c.selRemotePub {
		return nil
	}
	return loadThreadIDs(c.curStore(), c.sel.msgs)
}

// loadFetchModSeqs reads per-UID modseqs only when a FETCH item or modifier
// requires them.
func (c *conn) loadFetchModSeqs(items []fetchItem, changedSince uint64) (map[uint32]uint64, error) {
	if changedSince == 0 && !hasKind(items, "MODSEQ") {
		return nil, nil
	}
	return c.modseqMap()
}

// completeFetchItems adds the items the protocol requires beyond what the client
// listed: a UID FETCH always returns UID, and CHANGEDSINCE (RFC 7162) enables
// CONDSTORE and forces MODSEQ into the response.
func (c *conn) completeFetchItems(items []fetchItem, byUID bool, changedSince uint64) []fetchItem {
	if byUID && !hasKind(items, "UID") {
		items = append(items, fetchItem{kind: "UID"})
	}
	if changedSince > 0 {
		c.condstore = true
		if !hasKind(items, "MODSEQ") {
			items = append(items, fetchItem{kind: "MODSEQ"})
		}
	}
	return items
}

// writeFetches emits one FETCH (or UIDFETCH under UIDONLY) response per message
// in the set, applying PARTIAL first (RFC 9394 §3.4), then MESSAGELIMIT
// (RFC 9738 §3.1), and CHANGEDSINCE afterward.
func (c *conn) writeFetches(tag string, set seqSet, byUID bool, items []fetchItem, modseqs map[uint32]uint64, threadIDs map[int64]string, mods fetchModifiers) (lastUID uint32, limited, refused bool) {
	idxs := c.matchingFetchIndices(set, byUID, mods)
	limit := c.messageLimitCap()
	if limit > 0 && mods.hasPartial && len(idxs) > limit {
		c.no(tag, messageLimitReply(limit, 0, copyMoveVerb("FETCH", byUID), fmt.Sprintf("exceeds the maximum %d-message limit", limit)))
		return 0, false, true
	}
	idxs, lastUID, limited = capIndicesDesc(c.sel.msgs, idxs, limit)
	pr := newProgressReporter(c, tag, len(idxs))
	for pos, i := range idxs {
		pr.tick(pos)
		// #nosec G115 -- an IMAP sequence number, an index into the selected mailbox's in-memory message list
		seq := uint32(i + 1)
		if mods.changedSince > 0 && modseqs[c.sel.msgs[i].UID] <= mods.changedSince {
			continue // unchanged since the client's modseq
		}
		c.writeFetch(seq, i, items, modseqs, threadIDs)
	}
	return lastUID, limited, false
}

func (c *conn) matchingFetchIndices(set seqSet, byUID bool, mods fetchModifiers) []int {
	maxVal := c.sel.maxSeq()
	if byUID {
		maxVal = c.sel.maxUID()
	}
	var idxs []int
	for i := range c.sel.msgs {
		// #nosec G115 -- an IMAP sequence number, an index into the selected mailbox's in-memory message list
		key := uint32(i + 1)
		if byUID {
			key = c.sel.msgs[i].UID
		}
		if set.contains(key, maxVal) {
			idxs = append(idxs, i)
		}
	}
	if mods.hasPartial {
		idxs = slicePartial(idxs, mods.partial)
	}
	return idxs
}

// cmdUID dispatches the UID variant of a data command (RFC 3501 §6.4.8), where
// the sequence set names UIDs and the response always carries UID.
func (c *conn) cmdUID(tag string, args []token) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	sub, ok := arg0(args)
	if !ok {
		c.bad(tag, "UID requires a command")
		return
	}
	handler, ok := uidSubcommands[strings.ToUpper(sub)]
	if !ok {
		c.bad(tag, "UID "+sub+" not supported")
		return
	}
	handler(c, tag, args[1:])
}

// uidSubcommands routes the data commands that take a UID form. Each is the same
// handler the non-UID form uses, with the flag that makes its sequence set name
// UIDs; EXPUNGE has no non-UID form and is its own handler.
var uidSubcommands = map[string]func(c *conn, tag string, args []token){
	"FETCH":   func(c *conn, tag string, args []token) { c.cmdFetch(tag, args, true) },
	"STORE":   func(c *conn, tag string, args []token) { c.cmdStore(tag, args, true) },
	"SEARCH":  func(c *conn, tag string, args []token) { c.cmdSearch(tag, args, true) },
	"ESEARCH": (*conn).cmdESearch,
	"COPY":    func(c *conn, tag string, args []token) { c.cmdCopy(tag, args, true) },
	"EXPUNGE": (*conn).cmdUIDExpunge,
	"MOVE":    func(c *conn, tag string, args []token) { c.cmdMove(tag, args, true) },
	"REPLACE": func(c *conn, tag string, args []token) { c.cmdReplace(tag, args, true) },
	"SORT":    func(c *conn, tag string, args []token) { c.cmdSort(tag, args, true) },
	"THREAD":  func(c *conn, tag string, args []token) { c.cmdThread(tag, args, true) },
	"CONVERT": func(c *conn, tag string, args []token) { c.cmdConvert(tag, args, true) },
}

func hasKind(items []fetchItem, kind string) bool {
	for _, it := range items {
		if it.kind == kind {
			return true
		}
	}
	return false
}

// writeFetch renders and writes one message's FETCH response. It loads and
// parses the message only when an item actually needs the body or structure,
// and applies the \Seen side effect of a non-peek body fetch.
func (c *conn) writeFetch(seq uint32, idx int, items []fetchItem, modseqs map[uint32]uint64, threadIDs map[int64]string) {
	msg := c.sel.msgs[idx]
	r := &fetchRenderer{c: c, msg: msg, threadIDs: threadIDs}

	var fields []string
	setSeen := false
	for _, it := range items {
		field, ok, reads := r.field(it, modseqs)
		if !ok {
			continue
		}
		fields = append(fields, field)
		setSeen = setSeen || reads
	}

	// A read-only selection (EXAMINE, or a public folder the caller cannot post to)
	// must not implicitly set \Seen, and must never write to the public store.
	if setSeen && !c.readOnly && msg.Flags&objectstore.FlagSeen == 0 {
		if c.markSeenSelected(&c.sel.msgs[idx]) {
			msg.Flags = c.sel.msgs[idx].Flags
			fields = setFlagsField(fields, msg.Flags)
		}
	}

	c.emitFetchLine(seq, msg.UID, fields)
	c.flush()
}

func (c *conn) emitFetchLine(seq, uid uint32, fields []string) {
	if c.uidOnly {
		c.wf("* %d UIDFETCH (%s)\r\n", uid, strings.Join(fields, " "))
		return
	}
	c.wf("* %d FETCH (%s)\r\n", seq, strings.Join(fields, " "))
}

// fetchRenderer renders one message's FETCH fields, loading the raw message and
// parsing its structure only when a requested item actually needs them.
type fetchRenderer struct {
	c         *conn
	msg       objectstore.MessageInfo
	threadIDs map[int64]string
	raw       []byte
	rawLoaded bool
	structure *mime.Part
}

// loadRaw returns the message's wire form, reading it once.
func (r *fetchRenderer) loadRaw() []byte {
	if !r.rawLoaded {
		raw, err := r.c.selGetMessageRaw(r.msg.UID)
		if err != nil {
			r.c.event(logging.LevelError, "fetch.read.fail", logging.Fields{
				"folder": r.c.sel.id,
				"uid":    r.msg.UID,
				"error":  err.Error(),
			})
		}
		if r.c.srv != nil && r.c.srv.IRM != nil && !r.c.selRemotePub {
			if lic, protect := irm.ShouldProtectClassicProtocol(r.c.srv.IRM, r.c.curStore(), r.msg.ID, raw, r.c.user, time.Now()); protect {
				raw = irm.BuildProtectedPlaceholderMIME(raw, lic)
			}
		}
		r.raw = raw
		r.rawLoaded = true
	}
	return r.raw
}

// need returns the message's parsed MIME structure, parsing it once.
func (r *fetchRenderer) need() *mime.Part {
	if r.structure == nil {
		r.structure = mime.ParseStructure(r.loadRaw())
	}
	return r.structure
}

// field renders one requested item. ok is false for an item this server does not
// serve, and reads is true when the item read the body, which implicitly sets
// \Seen unless the client asked with .PEEK.
func (r *fetchRenderer) field(it fetchItem, modseqs map[uint32]uint64) (field string, ok, reads bool) {
	switch it.kind {
	case "SECTION":
		data, found := r.need().Extract(it.section)
		if !found {
			data = []byte{}
		}
		return it.name + " " + literalize(string(applyPartial(data, it.partial))), true, !it.peek
	case "BINARY":
		data, found := extractBinary(r.need(), it.section.Path)
		if !found {
			data = []byte{}
		}
		return it.name + " " + binaryLiteral(applyPartial(data, it.partial)), true, !it.peek
	case "BINARY.SIZE":
		sz := 0
		if data, found := extractBinary(r.need(), it.section.Path); found {
			sz = len(data)
		}
		return fmt.Sprintf("%s %d", it.name, sz), true, false
	}
	field, ok = r.metaField(it, modseqs)
	return field, ok, false
}

// metaField renders the items that describe the message rather than read a part
// of its body.
func (r *fetchRenderer) metaField(it fetchItem, modseqs map[uint32]uint64) (string, bool) {
	switch it.kind {
	case "UID":
		return fmt.Sprintf("UID %d", r.msg.UID), true
	case "MODSEQ":
		return fmt.Sprintf("MODSEQ (%d)", modseqs[r.msg.UID]), true
	case "FLAGS":
		return fmt.Sprintf(`FLAGS (%s)`, formatFlags(r.msg.Flags, false)), true
	case "INTERNALDATE":
		return `INTERNALDATE ` + quoteString(r.msg.InternalDate.Format("02-Jan-2006 15:04:05 -0700")), true
	case "RFC822.SIZE":
		return fmt.Sprintf("RFC822.SIZE %d", r.msg.Size), true
	case "ENVELOPE":
		return r.renderEnvelopeField(), true
	case "BODY":
		return "BODY " + renderBodyStructure(r.need(), false), true
	case "BODYSTRUCTURE":
		return "BODYSTRUCTURE " + renderBodyStructure(r.need(), true), true
	default:
		return r.extMetaField(it)
	}
}

func (r *fetchRenderer) extMetaField(it fetchItem) (string, bool) {
	switch it.kind {
	case "EMAILID":
		if r.c.selRemotePub {
			return fmt.Sprintf("EMAILID (Mrem_%d)", r.msg.ID), true
		}
		return fmt.Sprintf("EMAILID (%s)", emailIDOf(r.c.curStore(), r.msg)), true
	case "THREADID":
		tid := r.threadIDs[r.msg.ID]
		if tid == "" {
			return "THREADID NIL", true
		}
		return fmt.Sprintf("THREADID (%s)", tid), true
	case "SAVEDATE":
		if r.msg.SaveDate.IsZero() {
			return "SAVEDATE NIL", true
		}
		return "SAVEDATE " + quoteString(r.msg.SaveDate.Format("02-Jan-2006 15:04:05 -0700")), true
	case "PREVIEW":
		return r.renderPreviewField(it.lazy), true
	}
	return "", false
}

func (r *fetchRenderer) renderPreviewField(lazy bool) string {
	if r.msg.Preview != "" {
		return "PREVIEW " + r.c.wireString(r.msg.Preview)
	}
	if lazy {
		return "PREVIEW NIL"
	}
	p := computePreviewFromPart(r.need())
	if p == "" {
		return `PREVIEW ""`
	}
	return "PREVIEW " + r.c.wireString(p)
}

// renderEnvelopeField parses and renders the message ENVELOPE, recording any
// parse failure before falling back to the all-NIL envelope.
func (r *fetchRenderer) renderEnvelopeField() string {
	env, err := mime.ParseEnvelope(r.loadRaw())
	if err != nil {
		r.c.event(logging.LevelWarn, "fetch.envelope.fail", logging.Fields{
			"folder": r.c.sel.id,
			"uid":    r.msg.UID,
			"error":  err.Error(),
		})
	}
	return "ENVELOPE " + renderEnvelope(env)
}

// markSeen sets \Seen on a message as the side effect of a body read, and reports
// whether the store took it. The write must be believed before the session is: if
// it fails and the cached row is updated anyway, the client is told the message is
// read while the store still holds it unread, so it disappears from the unread view
// now and comes back on the next SELECT. The failure is recorded because nothing
// else surfaces it: the read itself succeeds either way.
func (c *conn) markSeenSelected(msg *objectstore.MessageInfo) bool {
	if c.selRemotePub {
		flags := msg.Flags | objectstore.FlagSeen
		if err := c.selSetMessageFlags(msg.UID, flags); err != nil {
			c.event(logging.LevelError, "fetch.seen.fail", logging.Fields{
				"folder": c.sel.id,
				"uid":    msg.UID,
				"error":  err.Error(),
			})
			return false
		}
		msg.Flags = flags
		return true
	}
	return c.markSeen(msg, c.curStore())
}

func (c *conn) markSeen(msg *objectstore.MessageInfo, st *objectstore.Store) bool {
	flags := msg.Flags | objectstore.FlagSeen
	if err := st.SetMessageFlags(c.sel.id, msg.UID, flags); err != nil {
		c.event(logging.LevelError, "fetch.seen.fail", logging.Fields{
			"folder": c.sel.id,
			"uid":    msg.UID,
			"error":  err.Error(),
		})
		return false
	}
	msg.Flags = flags
	return true
}

func setFlagsField(fields []string, flags int64) []string {
	field := fmt.Sprintf(`FLAGS (%s)`, formatFlags(flags, false))
	for i := range fields {
		if strings.HasPrefix(fields[i], "FLAGS ") {
			fields[i] = field
			return fields
		}
	}
	return append(fields, field)
}

// extractBinary returns a body part decoded from its Content-Transfer-Encoding
// (RFC 3516 BINARY). An empty path addresses the whole message body.
func extractBinary(msg *mime.Part, path []int) ([]byte, bool) {
	part, ok := msg.PartAt(path)
	if !ok {
		return nil, false
	}
	data, err := part.DecodedContent()
	if err != nil {
		return nil, false
	}
	return data, true
}

// binaryLiteral renders decoded data as a FETCH literal, using the literal8
// syntax (~{n}) when the data contains a NUL octet (RFC 3516 / RFC 3501 literal8).
func binaryLiteral(data []byte) string {
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Sprintf("~{%d}\r\n%s", len(data), data)
	}
	return fmt.Sprintf("{%d}\r\n%s", len(data), data)
}

// applyPartial trims data to the requested <start.count> octet window.
//
// The window is computed so no value the client can send produces an out-of-range
// slice: a negative bound or an addition that wraps would panic, and a panic on the
// FETCH path takes the connection down rather than the command. parsePartial
// already refuses a negative or over-wide number, and the count is clamped against
// the remaining bytes instead of added to the start.
func applyPartial(data []byte, partial *[2]int) []byte {
	if partial == nil {
		return data
	}
	start, count := partial[0], partial[1]
	if start < 0 || count < 0 || start >= len(data) {
		return []byte{}
	}
	return data[start : start+min(count, len(data)-start)]
}

// --- FETCH item parsing ---

var fetchMacros = map[string][]string{
	"ALL":  {"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"},
	"FAST": {"FLAGS", "INTERNALDATE", "RFC822.SIZE"},
	"FULL": {"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"},
}

// parseFetchItems parses the FETCH item argument: a macro, a single item, or a
// parenthesized list of items.
func parseFetchItems(args []token) ([]fetchItem, error) {
	cur := &tokenCursor{toks: args}
	first, ok := cur.peek()
	if !ok {
		return nil, errProtocol
	}
	if first.kind == tLParen {
		cur.next()
		var items []fetchItem
		for {
			t, ok := cur.peek()
			if !ok {
				return nil, errProtocol
			}
			if t.kind == tRParen {
				break
			}
			it, err := parseOneItem(cur)
			if err != nil {
				return nil, err
			}
			items = append(items, it...)
		}
		return items, nil
	}
	if name, ok := first.str(); ok {
		if macro, isMacro := fetchMacros[strings.ToUpper(name)]; isMacro {
			cur.next()
			return expandNames(macro), nil
		}
	}
	return parseOneItem(cur)
}

// expandNames turns a list of plain item names into fetchItems.
func expandNames(names []string) []fetchItem {
	out := make([]fetchItem, 0, len(names))
	for _, n := range names {
		out = append(out, fetchItem{kind: strings.ToUpper(n)})
	}
	return out
}

// parseOneItem parses a single FETCH item (which may span several tokens for a
// BODY[...] section). It returns a slice to allow RFC822 aliases to expand.
func parseOneItem(cur *tokenCursor) ([]fetchItem, error) {
	t, ok := cur.next()
	if !ok {
		return nil, errProtocol
	}
	name, ok := t.str()
	if !ok {
		return nil, errProtocol
	}
	upper := strings.ToUpper(name)
	if item, ok := plainFetchItems[upper]; ok {
		return []fetchItem{item}, nil
	}
	if upper == "PREVIEW" {
		return parsePreviewItem(cur)
	}
	if items, handled, err := parseSectionItem(cur, upper); handled {
		return items, err
	}
	return nil, fmt.Errorf("%w: unknown FETCH item %q", errProtocol, name)
}

func parsePreviewItem(cur *tokenCursor) ([]fetchItem, error) {
	next, ok := cur.peek()
	if !ok || next.kind != tLParen {
		return []fetchItem{{kind: "PREVIEW"}}, nil
	}
	cur.next()
	lazy := false
	for {
		tok, ok := cur.next()
		if !ok {
			return nil, fmt.Errorf("%w: unterminated PREVIEW modifiers", errProtocol)
		}
		if tok.kind == tRParen {
			return []fetchItem{{kind: "PREVIEW", lazy: lazy}}, nil
		}
		if tok.isAtom("LAZY") {
			lazy = true
			continue
		}
		return nil, fmt.Errorf("%w: unknown PREVIEW modifier %q", errProtocol, tok.val)
	}
}

// parseSectionItem parses BODY/BODY.PEEK/BINARY/BINARY.PEEK/BINARY.SIZE items.
func parseSectionItem(cur *tokenCursor, upper string) ([]fetchItem, bool, error) {
	hasSection := sectionFollows(cur)
	switch upper {
	case "BODY", "BODY.PEEK":
		if !hasSection {
			if upper == "BODY.PEEK" {
				return nil, true, errProtocol // BODY.PEEK must carry a section
			}
			return []fetchItem{{kind: "BODY"}}, true, nil // BODY without section = BODYSTRUCTURE
		}
		items, err := parseBodySection(cur, upper == "BODY.PEEK")
		return items, true, err
	case "BINARY", "BINARY.PEEK":
		if !hasSection {
			return nil, true, errProtocol // BINARY requires a section
		}
		items, err := parseBinarySection(cur, upper == "BINARY.PEEK", false)
		return items, true, err
	case "BINARY.SIZE":
		if !hasSection {
			return nil, true, errProtocol
		}
		items, err := parseBinarySection(cur, true, true) // SIZE is metadata; never sets \Seen
		return items, true, err
	}
	return nil, false, nil
}

// sectionFollows reports whether the next token opens a section specifier.
func sectionFollows(cur *tokenCursor) bool {
	next, ok := cur.peek()
	return ok && next.kind == tLBracket
}

// plainFetchItems are the items that carry no section and resolve to one fixed
// item. The RFC822 family is the pre-IMAP4rev1 spelling of a whole-message or
// header/text section fetch; RFC822.HEADER peeks, since reading headers alone
// does not mark a message read.
var plainFetchItems = map[string]fetchItem{
	"FLAGS":         {kind: "FLAGS"},
	"INTERNALDATE":  {kind: "INTERNALDATE"},
	"RFC822.SIZE":   {kind: "RFC822.SIZE"},
	"ENVELOPE":      {kind: "ENVELOPE"},
	"BODYSTRUCTURE": {kind: "BODYSTRUCTURE"},
	"UID":           {kind: "UID"},
	"MODSEQ":        {kind: "MODSEQ"},
	"EMAILID":       {kind: "EMAILID"},
	"THREADID":      {kind: "THREADID"},
	"SAVEDATE":      {kind: "SAVEDATE"},
	"RFC822":        {kind: "SECTION", name: "RFC822", section: mime.Section{}},
	"RFC822.HEADER": {kind: "SECTION", peek: true, name: "RFC822.HEADER", section: mime.Section{Specifier: "HEADER"}},
	"RFC822.TEXT":   {kind: "SECTION", name: "RFC822.TEXT", section: mime.Section{Specifier: "TEXT"}},
}

// parseBinarySection parses BINARY[part]/BINARY.PEEK[part]/BINARY.SIZE[part]
// (RFC 3516). Only a numeric part path is valid, BINARY does not take the
// HEADER/TEXT/MIME specifiers that BODY does.
func parseBinarySection(cur *tokenCursor, peek, sizeOnly bool) ([]fetchItem, error) {
	cur.next() // consume '['
	sec, err := parseSectionSpec(cur)
	if err != nil {
		return nil, err
	}
	if sec.Specifier != "" {
		return nil, fmt.Errorf("%w: BINARY section must be a part number", errProtocol)
	}
	t, ok := cur.next()
	if !ok || t.kind != tRBracket {
		return nil, fmt.Errorf("%w: unterminated binary section", errProtocol)
	}
	label := "BINARY"
	if sizeOnly {
		label = "BINARY.SIZE"
	}
	item := fetchItem{kind: label, peek: peek, section: sec}
	if !sizeOnly {
		if item.partial, err = parseTrailingPartial(cur); err != nil {
			return nil, err
		}
	}
	item.name = label + "[" + sectionString(sec) + "]"
	if item.partial != nil {
		item.name += fmt.Sprintf("<%d>", item.partial[0])
	}
	return []fetchItem{item}, nil
}

// parseBodySection parses BODY[...]<partial> starting at the '['.
func parseBodySection(cur *tokenCursor, peek bool) ([]fetchItem, error) {
	cur.next() // consume '['
	sec, err := parseSectionSpec(cur)
	if err != nil {
		return nil, err
	}
	t, ok := cur.next()
	if !ok || t.kind != tRBracket {
		return nil, fmt.Errorf("%w: unterminated body section", errProtocol)
	}
	item := fetchItem{kind: "SECTION", peek: peek, section: sec}
	if item.partial, err = parseTrailingPartial(cur); err != nil {
		return nil, err
	}
	item.name = "BODY[" + sectionString(sec) + "]"
	if item.partial != nil {
		item.name += fmt.Sprintf("<%d>", item.partial[0])
	}
	return []fetchItem{item}, nil
}

// parseTrailingPartial consumes a <offset.count> partial specifier when one
// follows the section, and answers nil when none does.
func parseTrailingPartial(cur *tokenCursor) (*[2]int, error) {
	p, ok := cur.peek()
	if !ok || p.kind != tAtom || !strings.HasPrefix(p.val, "<") {
		return nil, nil
	}
	cur.next()
	return parsePartial(p.val)
}

// parseSectionSpec parses the tokens inside BODY[...] into a mime.Section.
func parseSectionSpec(cur *tokenCursor) (mime.Section, error) {
	t, ok := cur.peek()
	if !ok {
		return mime.Section{}, errProtocol
	}
	if t.kind == tRBracket {
		return mime.Section{}, nil // BODY[]
	}
	spec, ok := t.str()
	if !ok {
		return mime.Section{}, errProtocol
	}
	cur.next()
	sec := splitSpec(spec)
	// HEADER.FIELDS / HEADER.FIELDS.NOT carry a parenthesized field list.
	if strings.HasPrefix(strings.ToUpper(sec.Specifier), "HEADER.FIELDS") {
		fields, err := parseFieldList(cur)
		if err != nil {
			return mime.Section{}, err
		}
		sec.Fields = fields
	}
	return sec, nil
}

// splitSpec parses a section specifier like "1.2.MIME" or "HEADER.FIELDS" into
// its numeric path and trailing keyword.
func splitSpec(spec string) mime.Section {
	var sec mime.Section
	parts := strings.Split(spec, ".")
	i := 0
	for i < len(parts) {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			break
		}
		sec.Path = append(sec.Path, n)
		i++
	}
	if i < len(parts) {
		sec.Specifier = strings.ToUpper(strings.Join(parts[i:], "."))
	}
	return sec
}

// parseFieldList reads a parenthesized header-field-name list.
func parseFieldList(cur *tokenCursor) ([]string, error) {
	t, ok := cur.next()
	if !ok || t.kind != tLParen {
		return nil, fmt.Errorf("%w: HEADER.FIELDS requires a field list", errProtocol)
	}
	var fields []string
	for {
		t, ok := cur.next()
		if !ok {
			return nil, errProtocol
		}
		if t.kind == tRParen {
			return fields, nil
		}
		if s, ok := t.str(); ok {
			fields = append(fields, s)
		}
	}
}

// parsePartial parses a "<start.count>" partial specifier. RFC 3501 writes it as
// `number "." nz-number`, and both are 32-bit unsigned, so both are read at that
// width: a negative or over-wide value is a protocol error here rather than a
// number the octet window later computes with.
func parsePartial(s string) (*[2]int, error) {
	inner := strings.TrimSuffix(strings.TrimPrefix(s, "<"), ">")
	a, b, found := strings.Cut(inner, ".")
	if !found {
		return nil, fmt.Errorf("%w: bad partial %q", errProtocol, s)
	}
	start, err := strconv.ParseUint(a, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: bad partial %q", errProtocol, s)
	}
	count, err := strconv.ParseUint(b, 10, 32)
	if err != nil || count == 0 { // RFC 3501 section 9: the count is an nz-number

		return nil, fmt.Errorf("%w: bad partial %q", errProtocol, s)
	}
	return &[2]int{int(start), int(count)}, nil
}

// sectionString renders a mime.Section back to its BODY[...] inner text.
func sectionString(s mime.Section) string {
	var b []byte
	for i, n := range s.Path {
		if i > 0 {
			b = append(b, '.')
		}
		b = strconv.AppendInt(b, int64(n), 10)
	}
	if s.Specifier != "" {
		if len(s.Path) > 0 {
			b = append(b, '.')
		}
		b = append(b, s.Specifier...)
		if len(s.Fields) > 0 {
			b = append(b, " ("...)
			b = append(b, strings.Join(s.Fields, " ")...)
			b = append(b, ')')
		}
	}
	return string(b)
}

func computePreviewFromPart(root *mime.Part) string {
	if root == nil {
		return ""
	}
	if plain := findBodyPreviewText(root, "plain"); plain != "" {
		return collapsePreviewRunes(plain, 200)
	}
	if htmlRaw := findBodyPreviewText(root, "html"); htmlRaw != "" {
		return collapsePreviewRunes(stripPreviewHTML(htmlRaw), 200)
	}
	return ""
}

func findBodyPreviewText(p *mime.Part, subtype string) string {
	if p == nil || p.Disposition == "attachment" {
		return ""
	}
	if p.Type == "text" && p.Subtype == subtype {
		b, err := p.DecodedContent()
		if err != nil {
			return ""
		}
		return string(b)
	}
	if p.Type == "multipart" {
		for _, ch := range p.Children {
			if txt := findBodyPreviewText(ch, subtype); strings.TrimSpace(txt) != "" {
				return txt
			}
		}
	}
	return ""
}

func stripPreviewHTML(s string) string {
	var b []byte
	inTag := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '<':
			inTag = true
		case s[i] == '>':
			inTag = false
			b = append(b, ' ')
		case !inTag:
			b = append(b, s[i])
		}
	}
	return html.UnescapeString(string(b))
}

func collapsePreviewRunes(s string, maxRunes int) string {
	norm := strings.Join(strings.Fields(s), " ")
	runes := []rune(norm)
	if len(runes) <= maxRunes {
		return norm
	}
	return string(runes[:maxRunes])
}
