package imap

import (
	"strconv"
	"strings"

	"hermex/internal/logging"
)

// CONDSTORE/QRESYNC (RFC 7162). MODSEQ is the objectstore's IMAP-local per-message
// modification sequence (one space per folder). A session reports it once enabled,
// which happens via ENABLE, a SELECT (CONDSTORE), or any CHANGEDSINCE/UNCHANGEDSINCE
// reference.

// cmdEnable handles ENABLE (RFC 5161): it turns on the named per-session
// extensions. Only CONDSTORE/QRESYNC carry session state here.
func (c *conn) cmdEnable(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	var enabled []string
	for _, a := range args {
		if tok := c.enableOneCap(strings.ToUpper(a.val)); tok != "" {
			enabled = append(enabled, tok)
		}
	}
	if len(enabled) > 0 {
		c.untagged("ENABLED %s", strings.Join(enabled, " "))
	}
	c.ok(tag, "ENABLE completed")
}

func (c *conn) enableOneCap(name string) string {
	switch name {
	case "CONDSTORE":
		c.condstore = true
		return "CONDSTORE"
	case "QRESYNC":
		c.condstore = true
		c.qresync = true
		return "QRESYNC"
	case "UTF8=ACCEPT":
		c.utf8Accept = true
		return "UTF8=ACCEPT"
	case "IMAP4REV2":
		c.imap4rev2 = true
		c.utf8Accept = true
		return "IMAP4rev2"
	case "METADATA":
		c.metadataEnabled = true
		return "METADATA"
	case "UIDONLY":
		c.uidOnly = true
		return "UIDONLY"
	}
	return ""
}

// modseqMap reads the selected folder's per-UID modification sequences fresh, so a
// STORE reports the new modseq it just assigned (never a cached SELECT snapshot).
func (c *conn) modseqMap() (map[uint32]uint64, error) {
	if c.selRemotePub {
		return c.remoteModSeqMap()
	}
	m, err := c.curStore().MessageModSeqs(c.sel.id)
	if err != nil {
		c.event(logging.LevelError, "condstore.modseq.fail", logging.Fields{"folder": c.sel.id, "error": err.Error()})
		return nil, err
	}
	return m, nil
}

// highestModSeq returns the selected folder's HIGHESTMODSEQ and whether it was
// read cleanly.
func (c *conn) highestModSeq() (uint64, bool) {
	if c.selRemotePub {
		return c.remoteHighestModSeq()
	}
	hi, err := c.curStore().FolderHighestModSeq(c.sel.id)
	if err != nil {
		c.event(logging.LevelError, "condstore.highestmodseq.fail", logging.Fields{"folder": c.sel.id, "error": err.Error()})
		return 0, false
	}
	return hi, true
}

// selectEnablesCondstore reports whether a SELECT/EXAMINE parameter list carries
// (CONDSTORE) or (QRESYNC ...), which switch the session into CONDSTORE mode.
func selectEnablesCondstore(args []token) bool {
	for _, a := range args {
		if a.kind == tAtom && (strings.EqualFold(a.val, "CONDSTORE") || strings.EqualFold(a.val, "QRESYNC")) {
			return true
		}
	}
	return false
}

// parseQResync extracts a SELECT (QRESYNC (uidvalidity modseq ...)) parameter
// (RFC 7162), returning the client's last-known UIDVALIDITY and modseq. Any
// known-uid / seq-match data that follows is accepted and ignored, the server
// resolves VANISHED and changes from the modseq alone.
func parseQResyncWithSeqMatch(args []token) (uidvalidity uint32, modseq uint64, hasSeqMatch, present bool) {
	for i, t := range args {
		if t.kind != tAtom || !strings.EqualFold(t.val, "QRESYNC") {
			continue
		}
		if i+3 < len(args) && args[i+1].kind == tLParen {
			uv, e1 := strconv.ParseUint(args[i+2].val, 10, 32)
			ms, e2 := strconv.ParseUint(args[i+3].val, 10, 64)
			if e1 == nil && e2 == nil {
				return uint32(uv), ms, qresyncHasSeqMatch(args[i+4:]), true
			}
		}
	}
	return 0, 0, false, false
}

func qresyncHasSeqMatch(rest []token) bool {
	for _, t := range rest {
		if t.kind == tRParen {
			return false
		}
		if t.kind == tLParen {
			return true
		}
	}
	return false
}

// emitQResync emits the QRESYNC SELECT payload (RFC 7162): VANISHED (EARLIER) for
// UIDs expunged since the client's modseq, then a FETCH for each surviving message
// changed since then. It is a no-op when the client's UIDVALIDITY no longer matches
// (the client must then do a full resync).
func (c *conn) emitQResync(sel *selectedMailbox) {
	if c.qrUIDValidity != sel.uidValidity {
		return
	}
	if !c.selRemotePub {
		vanished, err := c.curStore().VanishedSince(sel.id, c.qrModSeq)
		if err != nil {
			c.event(logging.LevelError, "condstore.vanished.fail", logging.Fields{"folder": sel.id, "error": err.Error()})
		} else if len(vanished) > 0 {
			c.untagged("VANISHED (EARLIER) %s", esearchSet(vanished))
		}
	}
	modseqs, err := c.modseqMap()
	if err != nil {
		return
	}
	for i := range sel.msgs {
		if modseqs[sel.msgs[i].UID] > c.qrModSeq {
			if c.uidOnly {
				c.untagged("%d UIDFETCH (UID %d FLAGS (%s) MODSEQ (%d))",
					sel.msgs[i].UID, sel.msgs[i].UID, formatFlags(sel.msgs[i].Flags, false), modseqs[sel.msgs[i].UID])
			} else {
				c.untagged("%d FETCH (UID %d FLAGS (%s) MODSEQ (%d))",
					uint32(i+1), sel.msgs[i].UID, formatFlags(sel.msgs[i].Flags, false), modseqs[sel.msgs[i].UID])
			}
		}
	}
}

type fetchModifiers struct {
	changedSince uint64
	hasPartial   bool
	partial      partialRange
}

func parseFetchModifiers(args []token, byUID bool) ([]token, fetchModifiers, bool) {
	lastOpen := lastTopLevelParen(args)
	if lastOpen < 0 {
		return args, fetchModifiers{}, true
	}
	inner := modifierInnerTokens(args[lastOpen+1:])
	if len(inner) == 0 || !isFetchModifierHead(inner[0]) {
		return args, fetchModifiers{}, true
	}
	mods, ok := parseModifierTokens(inner, byUID)
	if !ok {
		return nil, fetchModifiers{}, false
	}
	return args[:lastOpen], mods, true
}

func modifierInnerTokens(toks []token) []token {
	for i, t := range toks {
		if t.kind == tRParen {
			return toks[:i]
		}
	}
	return toks
}

func isFetchModifierHead(t token) bool {
	return t.kind == tAtom && (strings.EqualFold(t.val, "CHANGEDSINCE") || strings.EqualFold(t.val, "PARTIAL"))
}

func parseModifierTokens(inner []token, byUID bool) (fetchModifiers, bool) {
	var mods fetchModifiers
	for i := 0; i < len(inner); {
		key := strings.ToUpper(inner[i].val)
		if inner[i].kind != tAtom {
			return fetchModifiers{}, false
		}
		step, ok := applyOneFetchModifier(inner[i:], key, byUID, &mods)
		if !ok {
			return fetchModifiers{}, false
		}
		i += step
	}
	return mods, true
}

func applyOneFetchModifier(rest []token, key string, byUID bool, mods *fetchModifiers) (int, bool) {
	switch key {
	case "CHANGEDSINCE":
		if len(rest) < 2 {
			return 0, false
		}
		n, err := strconv.ParseUint(rest[1].val, 10, 64)
		if err != nil {
			return 0, false
		}
		mods.changedSince = n
		return 2, true
	case "VANISHED":
		return 1, mods.changedSince > 0
	case "PARTIAL":
		if !byUID || mods.hasPartial || len(rest) < 2 {
			return 0, false
		}
		pr, err := parsePartialRange(rest[1].val)
		if err != nil {
			return 0, false
		}
		mods.hasPartial = true
		mods.partial = pr
		return 2, true
	default:
		return 0, false
	}
}

// lastTopLevelParen returns the index of the last '(' at nesting depth zero, or
// -1 when the tokens carry none. That group is where a FETCH modifier list sits.
func lastTopLevelParen(args []token) int {
	depth, lastOpen := 0, -1
	for i, t := range args {
		switch t.kind {
		case tLParen:
			if depth == 0 {
				lastOpen = i
			}
			depth++
		case tRParen:
			depth--
		}
	}
	return lastOpen
}

// parseUnchangedSince extracts the (UNCHANGEDSINCE n) STORE modifier (RFC 7162) if
// it leads the STORE arguments after the sequence set, returning the modseq, the
// remaining tokens, and ok=false on a malformed modifier.
func parseUnchangedSince(args []token) (rest []token, modseq uint64, present bool, ok bool) {
	if len(args) < 1 || args[0].kind != tLParen {
		return args, 0, false, true
	}
	// args = [ ( UNCHANGEDSINCE n ) flag-args... ]
	if len(args) < 4 || args[1].kind != tAtom || !strings.EqualFold(args[1].val, "UNCHANGEDSINCE") {
		return args, 0, false, true
	}
	n, err := strconv.ParseUint(args[2].val, 10, 64)
	if err != nil || args[3].kind != tRParen {
		return nil, 0, false, false
	}
	return args[4:], n, true, true
}
