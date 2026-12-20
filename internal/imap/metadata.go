package imap

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const (
	maxMetadataValueBytes       = 64 << 10 // >= 1024 per RFC 5464 §4.1
	maxMetadataEntriesPerTarget = 64       // >= 10 per RFC 5464 §4.1
)

type serverMetadataStore interface {
	GetIMAPServerMetadata(entry string) (string, bool, error)
	ListIMAPServerMetadata(prefix string) ([]directory.IMAPMetadataEntry, error)
	SetIMAPServerMetadata(entry string, value *string) error
}

type adminChecker interface {
	UserID(login string) (int64, bool, error)
	AdminRoles(userID int64) ([]directory.AdminRole, error)
}

func (s *Server) metadataDirectory() serverMetadataStore {
	if ms, ok := s.SieveDir.(serverMetadataStore); ok {
		return ms
	}
	if ms, ok := s.Auth.(serverMetadataStore); ok {
		return ms
	}
	if ms, ok := s.Accounts.(serverMetadataStore); ok {
		return ms
	}
	return nil
}

func (c *conn) isSystemAdminUser() bool {
	var chk adminChecker
	if ac, ok := c.srv.Auth.(adminChecker); ok {
		chk = ac
	} else if ac, ok := c.srv.SieveDir.(adminChecker); ok {
		chk = ac
	}
	if chk == nil {
		return false
	}
	uid, found, err := chk.UserID(c.user)
	if err != nil || !found {
		return false
	}
	roles, err := chk.AdminRoles(uid)
	if err != nil {
		return false
	}
	for _, r := range roles {
		if r.Role == directory.AdminSystem {
			return true
		}
	}
	return false
}

// validMetadataEntryName enforces RFC 5464 §3.2 annotation naming rules.
func validMetadataEntryName(entry string) bool {
	if !hasSafeMetadataChars(entry) {
		return false
	}
	low := strings.ToLower(entry)
	if !strings.HasPrefix(low, "/shared/") && !strings.HasPrefix(low, "/private/") && low != "/shared" && low != "/private" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(low, "/"), "/")
	if len(parts) < 1 {
		return false
	}
	return len(parts) < 2 || parts[1] != "vendor" || len(parts) >= 4
}

func hasSafeMetadataChars(entry string) bool {
	if entry == "" || strings.HasSuffix(entry, "/") || strings.Contains(entry, "//") {
		return false
	}
	for i := 0; i < len(entry); i++ {
		ch := entry[i]
		if ch <= 0x1f || ch == 0x7f || ch >= 0x80 || ch == '*' || ch == '%' {
			return false
		}
	}
	return true
}

type getMetadataOpts struct {
	maxSize int
	depth   string // "0", "1", "infinity"
}

func (c *conn) cmdGetMetadata(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	opts, rest, badMsg := parseGetMetadataOpts(args)
	if badMsg != "" {
		c.bad(tag, badMsg)
		return
	}
	if len(rest) < 2 {
		c.bad(tag, "GETMETADATA requires mailbox and entries")
		return
	}
	rawMbox, ok := rest[0].str()
	if !ok {
		c.bad(tag, "GETMETADATA requires mailbox string")
		return
	}
	entries, ok := parseMetadataEntryList(rest[1:])
	if !ok {
		c.bad(tag, "GETMETADATA requires valid entry specifier(s)")
		return
	}
	if rawMbox == "" {
		c.execServerGetMetadata(tag, opts, entries)
		return
	}
	c.execMailboxGetMetadata(tag, rawMbox, opts, entries)
}

func parseGetMetadataOpts(args []token) (getMetadataOpts, []token, string) {
	opts := getMetadataOpts{depth: "0"}
	if len(args) == 0 || args[0].kind != tLParen {
		return opts, args, ""
	}
	end := -1
	for i := 1; i < len(args); i++ {
		if args[i].kind == tRParen {
			end = i
			break
		}
	}
	if end < 0 {
		return opts, nil, "unclosed GETMETADATA option list"
	}
	inner := args[1:end]
	for i := 0; i < len(inner); i += 2 {
		if i+1 >= len(inner) {
			return opts, nil, "GETMETADATA option missing value"
		}
		if errMsg := applyOneMetadataOpt(&opts, inner[i], inner[i+1]); errMsg != "" {
			return opts, nil, errMsg
		}
	}
	return opts, args[end+1:], ""
}

func applyOneMetadataOpt(opts *getMetadataOpts, key, val token) string {
	k, ok := key.str()
	if !ok {
		return "invalid GETMETADATA option"
	}
	v, ok := val.str()
	if !ok {
		return "invalid GETMETADATA option value"
	}
	switch strings.ToUpper(k) {
	case "MAXSIZE":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return "invalid MAXSIZE value"
		}
		opts.maxSize = n
	case "DEPTH":
		low := strings.ToLower(v)
		if low != "0" && low != "1" && low != "infinity" {
			return "DEPTH must be 0, 1, or infinity"
		}
		opts.depth = low
	default:
		return "unsupported GETMETADATA option"
	}
	return ""
}

func parseMetadataEntryList(args []token) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	if args[0].kind != tLParen {
		return parseSingleMetadataEntry(args)
	}
	if len(args) < 3 || args[len(args)-1].kind != tRParen {
		return nil, false
	}
	out := make([]string, 0, len(args)-2)
	for _, tok := range args[1 : len(args)-1] {
		s, ok := validMetadataToken(tok)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, len(out) > 0
}

func parseSingleMetadataEntry(args []token) ([]string, bool) {
	if len(args) != 1 {
		return nil, false
	}
	s, ok := validMetadataToken(args[0])
	if !ok {
		return nil, false
	}
	return []string{s}, true
}

func validMetadataToken(tok token) (string, bool) {
	s, ok := tok.str()
	if !ok || !validMetadataEntryName(s) {
		return "", false
	}
	return strings.ToLower(s), true
}

func (c *conn) execServerGetMetadata(tag string, opts getMetadataOpts, reqEntries []string) {
	ms := c.srv.metadataDirectory()
	var pairs []metaKV
	maxSkipped := 0
	seen := map[string]bool{}
	for _, entry := range reqEntries {
		if entry == "/shared/admin" && (ms == nil) {
			addMetaKV(&pairs, seen, "/shared/admin", "mailto:postmaster@"+domainOfAddr(c.user), opts.maxSize, &maxSkipped)
			continue
		}
		if ms == nil {
			continue
		}
		rows, err := ms.ListIMAPServerMetadata(prefixForDepth(entry, opts.depth))
		if err != nil {
			c.no(tag, "cannot read server metadata")
			return
		}
		for _, r := range rows {
			if matchDepth(entry, r.Name, opts.depth) {
				addMetaKV(&pairs, seen, r.Name, r.Value, opts.maxSize, &maxSkipped)
			}
		}
	}
	if len(pairs) > 0 {
		c.untagged("METADATA \"\" %s", formatMetadataPairs(pairs))
	}
	c.finishGetMetadataOK(tag, maxSkipped)
}

func (c *conn) execMailboxGetMetadata(tag, rawMbox string, opts getMetadataOpts, reqEntries []string) {
	name, decOK := c.decodeMailboxName(rawMbox)
	if !decOK {
		c.no(tag, "invalid mailbox name")
		return
	}
	af := c.resolveACLFolder(name)
	if af == nil || af.remote {
		c.no(tag, "no such mailbox")
		return
	}
	if !af.ownPrivate {
		rights, err := af.st.ResolvePermission(af.fid, c.user)
		if err != nil || rights&mapi.FrightsReadAny == 0 {
			c.no(tag, "[NOPERM] access denied")
			return
		}
	}
	pairs, maxSkipped, err := collectMailboxMetadata(af.st, af.fid, opts, reqEntries)
	if err != nil {
		c.no(tag, "cannot read mailbox metadata")
		return
	}
	if len(pairs) > 0 {
		c.untagged("METADATA %s %s", c.wireMailbox(name), formatMetadataPairs(pairs))
	}
	c.finishGetMetadataOK(tag, maxSkipped)
}

func collectMailboxMetadata(st *objectstore.Store, fid int64, opts getMetadataOpts, reqEntries []string) ([]metaKV, int, error) {
	var pairs []metaKV
	maxSkipped := 0
	seen := map[string]bool{}
	for _, entry := range reqEntries {
		rows, err := st.ListIMAPMetadata(fid, prefixForDepth(entry, opts.depth))
		if err != nil {
			return nil, 0, err
		}
		for _, r := range rows {
			if matchDepth(entry, r.Name, opts.depth) {
				addMetaKV(&pairs, seen, r.Name, r.Value, opts.maxSize, &maxSkipped)
			}
		}
	}
	return pairs, maxSkipped, nil
}

func (c *conn) finishGetMetadataOK(tag string, maxSkipped int) {
	if maxSkipped > 0 {
		c.ok(tag, fmt.Sprintf("[METADATA LONGENTRIES %d] GETMETADATA completed", maxSkipped))
		return
	}
	c.ok(tag, "GETMETADATA completed")
}

type metaKV struct {
	name string
	val  string
}

func addMetaKV(dst *[]metaKV, seen map[string]bool, name, val string, maxSize int, maxSkipped *int) {
	if seen[name] {
		return
	}
	if maxSize > 0 && len(val) > maxSize {
		if len(val) > *maxSkipped {
			*maxSkipped = len(val)
		}
		return
	}
	seen[name] = true
	*dst = append(*dst, metaKV{name: name, val: val})
}

func prefixForDepth(entry, depth string) string {
	return strings.ToLower(strings.TrimSpace(entry))
}

func matchDepth(req, actual, depth string) bool {
	if actual == req {
		return true
	}
	if depth == "0" || !strings.HasPrefix(actual, req+"/") {
		return false
	}
	if depth == "infinity" {
		return true
	}
	rest := strings.TrimPrefix(actual, req+"/")
	return !strings.Contains(rest, "/")
}

func formatMetadataPairs(pairs []metaKV) string {
	parts := make([]string, 0, len(pairs)*2)
	for _, p := range pairs {
		parts = append(parts, safeQuoted(p.name), imapStr(p.val))
	}
	return "(" + strings.Join(parts, " ") + ")"
}

type metaSetItem struct {
	entry string
	val   *string
}

func (c *conn) cmdSetMetadata(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if len(args) < 4 {
		c.bad(tag, "SETMETADATA requires mailbox and entry-value list")
		return
	}
	rawMbox, ok := args[0].str()
	if !ok {
		c.bad(tag, "SETMETADATA requires mailbox string")
		return
	}
	items, errMsg := parseSetMetadataItems(args[1:])
	if errMsg != "" {
		c.bad(tag, errMsg)
		return
	}
	if rawMbox == "" {
		c.execServerSetMetadata(tag, items)
		return
	}
	c.execMailboxSetMetadata(tag, rawMbox, items)
}

func parseSetMetadataItems(rest []token) ([]metaSetItem, string) {
	if len(rest) < 4 || rest[0].kind != tLParen || rest[len(rest)-1].kind != tRParen {
		return nil, "SETMETADATA requires parenthesized entry/value list"
	}
	inner := rest[1 : len(rest)-1]
	if len(inner) == 0 || len(inner)%2 != 0 {
		return nil, "SETMETADATA requires entry/value pairs"
	}
	items := make([]metaSetItem, 0, len(inner)/2)
	for i := 0; i < len(inner); i += 2 {
		it, errMsg := parseOneMetadataSetItem(inner[i], inner[i+1])
		if errMsg != "" {
			return nil, errMsg
		}
		items = append(items, it)
	}
	return items, ""
}

func parseOneMetadataSetItem(entryTok, valTok token) (metaSetItem, string) {
	entry, ok := validMetadataToken(entryTok)
	if !ok {
		return metaSetItem{}, "invalid metadata entry name"
	}
	if valTok.kind == tAtom && strings.EqualFold(valTok.val, "NIL") && !valTok.literal {
		return metaSetItem{entry: entry, val: nil}, ""
	}
	v, ok := valTok.str()
	if !ok {
		return metaSetItem{}, "metadata value must be string or NIL"
	}
	return metaSetItem{entry: entry, val: &v}, ""
}

func (c *conn) execServerSetMetadata(tag string, items []metaSetItem) {
	if !c.isSystemAdminUser() {
		c.no(tag, "[NOPERM] system admin privileges required for server metadata")
		return
	}
	ms := c.srv.metadataDirectory()
	if ms == nil {
		c.no(tag, "server metadata unavailable")
		return
	}
	if code := validateSetMetadataItems(items, true); code != "" {
		c.no(tag, code)
		return
	}
	existing, err := ms.ListIMAPServerMetadata("")
	if err != nil {
		c.no(tag, "cannot read server metadata")
		return
	}
	if exceedsMetadataCount(existingNamesFromDir(existing), items) {
		c.no(tag, "[METADATA TOOMANY] too many metadata entries")
		return
	}
	for _, it := range items {
		if err := ms.SetIMAPServerMetadata(it.entry, it.val); err != nil {
			c.no(tag, "failed storing server metadata")
			return
		}
	}
	c.srv.broadcastServerMetaChange()
	c.syncNotifyAfterSelfMutation()
	c.emitMetadataUnsolicited("", items)
	c.ok(tag, "SETMETADATA completed")
}

func (c *conn) execMailboxSetMetadata(tag, rawMbox string, items []metaSetItem) {
	name, af, ok := c.resolveWritableMetadataFolder(tag, rawMbox)
	if !ok {
		return
	}
	if code := validateSetMetadataItems(items, false); code != "" {
		c.no(tag, code)
		return
	}
	existing, err := af.st.ListIMAPMetadata(af.fid, "")
	if err != nil {
		c.no(tag, "cannot read mailbox metadata")
		return
	}
	if exceedsMetadataCount(existingNamesFromStore(existing), items) {
		c.no(tag, "[METADATA TOOMANY] too many metadata entries")
		return
	}
	for _, it := range items {
		if err := af.st.SetIMAPMetadata(af.fid, it.entry, it.val); err != nil {
			c.no(tag, "failed storing mailbox metadata")
			return
		}
	}
	c.syncNotifyAfterSelfMutation()
	c.emitMetadataUnsolicited(c.wireMailbox(name), items)
	c.ok(tag, "SETMETADATA completed")
}

func (c *conn) resolveWritableMetadataFolder(tag, rawMbox string) (string, *aclFolder, bool) {
	name, decOK := c.decodeMailboxName(rawMbox)
	if !decOK {
		c.no(tag, "invalid mailbox name")
		return "", nil, false
	}
	af := c.resolveACLFolder(name)
	if af == nil || af.remote {
		c.no(tag, "no such mailbox")
		return "", nil, false
	}
	if !af.ownPrivate {
		rights, err := af.st.ResolvePermission(af.fid, c.user)
		if err != nil || rights&(mapi.FrightsEditAny|mapi.FrightsOwner) == 0 {
			c.no(tag, "[NOPERM] insufficient rights")
			return "", nil, false
		}
	}
	return name, af, true
}

func validateSetMetadataItems(items []metaSetItem, isServer bool) string {
	for _, it := range items {
		if isServer && strings.HasPrefix(it.entry, "/private") {
			return "[METADATA NOPRIVATE] private server metadata not supported"
		}
		if isServer && it.entry == "/shared/admin" {
			return "[NOPERM] /shared/admin is read-only"
		}
		if it.val != nil && len(*it.val) > maxMetadataValueBytes {
			return fmt.Sprintf("[METADATA MAXSIZE %d] metadata value too large", maxMetadataValueBytes)
		}
	}
	return ""
}

func existingNamesFromDir(entries []directory.IMAPMetadataEntry) map[string]bool {
	m := make(map[string]bool, len(entries))
	for _, e := range entries {
		m[e.Name] = true
	}
	return m
}

func existingNamesFromStore(entries []objectstore.IMAPMetadataEntry) map[string]bool {
	m := make(map[string]bool, len(entries))
	for _, e := range entries {
		m[e.Name] = true
	}
	return m
}

func exceedsMetadataCount(existing map[string]bool, items []metaSetItem) bool {
	sim := make(map[string]bool, len(existing)+len(items))
	maps.Copy(sim, existing)
	for _, it := range items {
		if it.val == nil {
			delete(sim, it.entry)
		} else {
			sim[it.entry] = true
		}
	}
	return len(sim) > maxMetadataEntriesPerTarget
}

func (c *conn) emitMetadataUnsolicited(mboxWire string, items []metaSetItem) {
	if !c.metadataEnabled {
		return
	}
	names := make([]string, 0, len(items))
	for _, it := range items {
		names = append(names, safeQuoted(it.entry))
	}
	target := `""`
	if mboxWire != "" {
		target = mboxWire
	}
	c.untagged("METADATA %s %s", target, strings.Join(names, " "))
}

func domainOfAddr(addr string) string {
	if _, dom, ok := strings.Cut(strings.TrimSpace(addr), "@"); ok {
		return dom
	}
	return ""
}
