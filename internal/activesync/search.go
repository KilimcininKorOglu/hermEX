package activesync

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// Search Status values (MS-ASCMD 2.2.3.166.3): the overall command status and the
// per-store status carried in the response.
const (
	srStatusOK          = 1 // the command succeeded
	srStatusServerError = 3 // the request carried no store to search
	srStoreOK           = 1 // the store search succeeded
	srStoreReqInvalid   = 2 // the store/query is not supported here
	srStoreServerError  = 3 // the store could not be searched
)

// logSearchFail records a store search the server could not run.
func (s *Server) logSearchFail(sess *session, err error) {
	s.logDirectoryFail("search.gal.fail", sess, err)
}

// logResolveFail records a recipient resolution the server could not run.
func (s *Server) logResolveFail(sess *session, err error) {
	s.logDirectoryFail("resolve.gal.fail", sess, err)
}

// logDirectoryFail records an address-book read that failed.
func (s *Server) logDirectoryFail(name string, sess *session, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.ActiveSync,
		Name:       name,
		User:       sess.user,
		RemoteAddr: sess.tel.IP,
		Fields:     logging.Fields{"error": err.Error()},
	})
}

// handleSearch answers Search ([MS-ASCMD] 2.2.2.16). The GAL store resolves the
// Query against the directory address book; the Mailbox store scans the caller's
// own mail folders for messages matching the query's FreeText. A DocumentLibrary
// search reports a request-invalid store status (hermEX has no document store)
// rather than silently claiming an empty result.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	store := root.Child(wbxml.SRStore)
	if store == nil {
		writeWBXML(w, searchStatus(srStatusServerError))
		return
	}
	name := store.ChildText(wbxml.SRName)

	switch {
	case strings.EqualFold(name, "GAL"):
		s.handleGALSearch(w, store, sess)
	case strings.EqualFold(name, "Mailbox"):
		s.handleMailboxSearch(w, store, sess)
	default:
		writeWBXML(w, searchGALReply(srStoreReqInvalid, nil, 0, 0))
	}
}

// handleMailboxSearch scans the caller's OWN mailbox (the authenticated session,
// never a client-supplied identity; OWASP A01) for messages whose subject, sender,
// or body match the query's FreeText. Matches are sorted newest-first and the
// requested Range is sliced out (the handler is stateless, so the sort makes paging
// deterministic across requests). Each hit renders the listing properties + the body
// in the requested representation, the same render the Sync command uses, so the
// device can show and open a result without a second fetch.
func (s *Server) handleMailboxSearch(w http.ResponseWriter, store *wbxml.Node, sess *session) {
	opts := store.Child(wbxml.SROptions)
	pref := parseBodyPrefFromOptions(opts)
	deep := opts != nil && opts.Child(wbxml.SRDeepTraversal) != nil
	rebuild := opts != nil && opts.Child(wbxml.SRRebuildResults) != nil

	lo, hi, status := searchRange(store)
	if status != srStoreOK {
		writeWBXML(w, mailboxSearchReply(status, nil, 0, 0, 0))
		return
	}

	query := store.Child(wbxml.SRQuery)
	if query == nil || len(query.Children) == 0 {
		writeWBXML(w, mailboxSearchReply(srStoreOK, nil, 0, 0, 0))
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		writeWBXML(w, mailboxSearchReply(srStatusServerError, nil, 0, 0, 0))
		return
	}
	defer s.closeStore(sess.user, st)

	if rebuild {
		if _, rerr := st.RebuildSearchIndex(context.Background()); rerr != nil {
			s.recordSwallowed(sess, "search.rebuild.fail", rerr)
		}
	}
	hits, qStatus := runStructuredMailboxSearch(st, query, deep)
	if qStatus != srStoreOK {
		writeWBXML(w, mailboxSearchReply(qStatus, nil, 0, 0, 0))
		return
	}

	s.renderMailboxSearchPage(w, st, sess, pref, hits, lo, hi)
}

func (s *Server) renderMailboxSearchPage(w http.ResponseWriter, st *objectstore.Store, sess *session, pref bodyPref, hits []searchHit, lo, hi int) {
	total := len(hits)
	lo = min(max(lo, 0), total)
	end := max(min(hi+1, total), lo)
	page := hits[lo:end]

	results := make([]*wbxml.Node, 0, len(page))
	for _, h := range page {
		collID := strconv.FormatInt(h.fid, 10)
		sid := strconv.FormatUint(uint64(h.m.UID), 10)
		raw, err := st.GetMessageRaw(h.fid, h.m.UID)
		if err != nil {
			s.recordSwallowed(sess, "search.read.fail", err)
			writeWBXML(w, mailboxSearchReply(srStatusServerError, nil, 0, 0, 0))
			return
		}
		cls := messageSyncClass(st, h.m.ID)
		var appdata *wbxml.Node
		if cls == syncClassSMS {
			appdata = smsAppData(st, raw, h.m, pref)
		} else {
			rc := mailRender{st: st, pref: pref, protocol: sess.protocol, folderID: h.fid, irm: s.IRM, user: sess.user}
			appdata = emailAppData(rc, raw, h.m, collID, sid)
		}
		results = append(results, wbxml.Elem(wbxml.SRResult,
			wbxml.Str(wbxml.ASClass, cls),
			wbxml.Str(wbxml.SRLongId, collID+":"+sid),
			wbxml.Str(wbxml.ASCollectionID, collID),
			&wbxml.Node{Tag: wbxml.SRProperties, Children: appdata.Children}))
	}

	rangeHi := lo
	if len(page) > 0 {
		rangeHi = lo + len(page) - 1
	}
	writeWBXML(w, mailboxSearchReply(srStoreOK, results, lo, rangeHi, total))
}

// searchHit is one Mailbox-search match: the folder it lives in and its index row.
type searchHit struct {
	fid int64
	m   objectstore.MessageInfo
}

func findHasDeepTraversal(opts *wbxml.Node) bool {
	return opts != nil && opts.Child(wbxml.FNDDeepTraversal) != nil
}

// mailboxSearchHits queries the caller's mail folders via the mailbox FTS5 index
// for messages matching the (already lowercased) freetext and returns them sorted
// newest-first. A non-empty folderFilter (a numeric CollectionId) narrows the scan
// to that folder (and its descendants when deepTraversal is set). Shared by the
// Search and Find commands.
func mailboxSearchHits(st *objectstore.Store, freetext, folderFilter string, deepTraversal bool) []searchHit {
	folders, ok := resolveASFolderIDs(st, folderFilter, deepTraversal)
	if !ok || len(folders) == 0 {
		return nil
	}
	terms := strings.Fields(freetext)
	if len(terms) == 0 {
		return nil
	}
	res, err := st.SearchMessages(context.Background(), objectstore.SearchQuery{
		FolderIDs: folders,
		General:   terms,
		Limit:     0,
	})
	if err != nil {
		return nil
	}
	hits := make([]searchHit, 0, len(res.Hits))
	for _, h := range res.Hits {
		hits = append(hits, searchHit{fid: h.FolderID, m: h.Message})
	}
	return hits
}

func resolveASFolderIDs(st *objectstore.Store, folderFilter string, deepTraversal bool) ([]int64, bool) {
	if folderFilter != "" {
		fid, err := strconv.ParseInt(folderFilter, 10, 64)
		if err != nil {
			return nil, false
		}
		if !deepTraversal {
			return []int64{fid}, true
		}
		return subtreeASFolderIDs(st, fid)
	}
	return allASMailFolderIDs(st)
}

func subtreeASFolderIDs(st *objectstore.Store, rootID int64) ([]int64, bool) {
	all, err := st.FolderPaths()
	if err != nil {
		return nil, false
	}
	byParent := make(map[int64][]int64)
	exists := false
	for _, f := range all {
		if f.ID == rootID {
			exists = true
		}
		if f.ParentID != nil {
			byParent[*f.ParentID] = append(byParent[*f.ParentID], f.ID)
		}
	}
	if !exists {
		return nil, false
	}
	return collectSubtreeIDs(rootID, byParent), true
}

func collectSubtreeIDs(rootID int64, byParent map[int64][]int64) []int64 {
	var out []int64
	queue := []int64{rootID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out = append(out, cur)
		queue = append(queue, byParent[cur]...)
	}
	return out
}

func allASMailFolderIDs(st *objectstore.Store) ([]int64, bool) {
	all, err := st.FolderPaths()
	if err != nil {
		return nil, false
	}
	var out []int64
	for _, f := range all {
		if isASMailFolder(st, f.ID) {
			out = append(out, f.ID)
		}
	}
	return out, true
}

func isASMailFolder(st *objectstore.Store, fid int64) bool {
	switch fid {
	case int64(mapi.PrivateFIDInbox),
		int64(mapi.PrivateFIDSentItems),
		int64(mapi.PrivateFIDDraft),
		int64(mapi.PrivateFIDDeletedItems),
		int64(mapi.PrivateFIDJunk),
		int64(mapi.PrivateFIDArchive),
		int64(mapi.PrivateFIDSnoozed):
		return true
	}
	if fid < mapi.PrivateFIDUnassignedStart {
		return false
	}
	props, err := st.GetFolderProperties(fid)
	if err != nil {
		return false
	}
	cls, has := props.GetAnyCharset(mapi.PrContainerClass)
	clsStr, isStr := cls.(string)
	if !has || !isStr || clsStr == "" {
		return true
	}
	return strings.EqualFold(clsStr, "IPF.Note")
}

// searchRangeMax is the most rows one Mailbox or GAL Search may ask for
// ([MS-ASCMD] 2.2.3.143.3 Range (Search): default 0-99, maximum 100).
const searchRangeMax = 100

// srStoreRangeExceeded is the Store Status for a Range asking for more rows than
// the store's maximum ([MS-ASCMD] 2.2.3.143.3, Status 12).
const srStoreRangeExceeded = 12

// searchRange reads a store's Options>Range, "m-n" with zero-based indexes
// ([MS-ASCMD] 2.2.3.143.3). No Range is the default 0-99. A value that is not two
// numbers with m <= n is an invalid search parameter (Store Status 2), and one
// asking for more than searchRangeMax rows exceeds the maximum range (Status 12).
// A range that starts past 0 is a later page and is allowed, up to the index
// bound the same specification sets for Find (findRangeMax); Range (Search)
// names none, and an unbounded index would overflow hi+1 and ask the address
// book for any number of rows. It returns the
// bounds and srStoreOK, or the Store Status to answer.
func searchRange(store *wbxml.Node) (int, int, int) {
	opts := store.Child(wbxml.SROptions)
	if opts == nil || opts.Child(wbxml.SRRange) == nil {
		return 0, searchRangeMax - 1, srStoreOK
	}
	lo, hi, ok := strings.Cut(opts.ChildText(wbxml.SRRange), "-")
	if !ok {
		return 0, 0, srStoreReqInvalid
	}
	l, errl := strconv.Atoi(strings.TrimSpace(lo))
	h, errh := strconv.Atoi(strings.TrimSpace(hi))
	switch {
	case errl != nil || errh != nil || l < 0 || h < l:
		return 0, 0, srStoreReqInvalid
	case h-l >= searchRangeMax:
		return 0, 0, srStoreRangeExceeded
	case h > findRangeMax:
		return 0, 0, srStoreReqInvalid
	}
	return l, h, srStoreOK
}

// descendantText returns the text of the first descendant carrying tag, searching
// the subtree depth-first. The mailbox query nests FreeText (and an optional
// CollectionId folder filter) inside Query>And, so a recursive lookup avoids
// assuming a fixed nesting depth.
func descendantText(n *wbxml.Node, tag wbxml.Tag) string {
	if n == nil {
		return ""
	}
	for _, ch := range n.Children {
		if ch.Tag == tag {
			return ch.Text
		}
		if t := descendantText(ch, tag); t != "" {
			return t
		}
	}
	return ""
}

// handleGALSearch resolves a GAL Query (the text content of the Query element)
// against the directory address book and returns the rows its Range names.
func (s *Server) handleGALSearch(w http.ResponseWriter, store *wbxml.Node, sess *session) {
	lo, hi, status := searchRange(store)
	if status != srStoreOK {
		writeWBXML(w, searchGALReply(status, nil, 0, 0))
		return
	}
	query := store.ChildText(wbxml.SRQuery)
	var entries []directory.GALEntry
	if gal, ok := s.accounts.(directory.GAL); ok && query != "" {
		var err error
		if entries, err = gal.SearchGAL(sess.user, query, hi+1, directory.HideFromGAL); err != nil {
			// A directory failure is a server error, never an empty address book.
			s.logSearchFail(sess, err)
			writeWBXML(w, searchGALReply(srStoreServerError, nil, 0, 0))
			return
		}
		// Withhold the addresses the operator hid from the address book.
		entries = directory.VisibleGAL(entries)
	}
	total, err := galSearchTotal(s.accounts, sess.user, query, entries, hi)
	if err != nil {
		s.logSearchFail(sess, err)
		writeWBXML(w, searchGALReply(srStoreServerError, nil, 0, 0))
		return
	}
	n := len(entries)
	lo = min(lo, n)
	writeWBXML(w, searchGALReply(srStoreOK, entries[lo:min(hi+1, n)], lo, total))
}

// galSearchTotal is the Total a GAL Search reports: every visible match, not the
// rows read for the page. A page read in full (hi+1 rows) may stop short of the
// matches, so the directory counts them; a directory that cannot count leaves
// the Total at the rows read.
func galSearchTotal(accounts any, caller, query string, entries []directory.GALEntry, hi int) (int, error) {
	counter, ok := accounts.(directory.GALCounter)
	if len(entries) <= hi || !ok {
		return len(entries), nil
	}
	return counter.CountGAL(caller, query, directory.HideFromGAL)
}

func galEntryProps(e directory.GALEntry) []*wbxml.Node {
	props := []*wbxml.Node{
		wbxml.Str(wbxml.GALDisplayName, e.DisplayName),
	}
	if e.OfficeLocation != "" {
		props = append(props, wbxml.Str(wbxml.GALOffice, e.OfficeLocation))
	}
	props = append(props,
		wbxml.Str(wbxml.GALFirstName, ""),
		wbxml.Str(wbxml.GALLastName, ""),
		wbxml.Str(wbxml.GALEmailAddress, e.Address),
	)
	return props
}

// searchGALReply builds a Search reply for the GAL store: the overall success, then
// a Store carrying its status, a Result per GAL match in the page starting at
// index lo, and (when non-empty) the returned Range and Total.
func searchGALReply(storeStatus int, entries []directory.GALEntry, lo, total int) *wbxml.Node {
	store := []*wbxml.Node{wbxml.Str(wbxml.SRStatus, strconv.Itoa(storeStatus))}
	for i := range entries {
		// FirstName/LastName are emitted (empty) because some clients will not
		// render an entry without them; the GALEntry model carries no name parts.
		store = append(store, wbxml.Elem(wbxml.SRResult,
			wbxml.Elem(wbxml.SRProperties, galEntryProps(entries[i])...)))
	}
	if len(entries) > 0 {
		store = append(store,
			wbxml.Str(wbxml.SRRange, strconv.Itoa(lo)+"-"+strconv.Itoa(lo+len(entries)-1)),
			wbxml.Str(wbxml.SRTotal, strconv.Itoa(total)))
	}
	return wbxml.Elem(wbxml.SRSearch,
		wbxml.Str(wbxml.SRStatus, strconv.Itoa(srStatusOK)),
		wbxml.Elem(wbxml.SRResponse, wbxml.Elem(wbxml.SRStore, store...)))
}

// mailboxSearchReply builds a Search reply for the Mailbox store: the overall
// success, then a Store carrying its status, the rendered Results, and (when any
// matched) the returned Range and Total.
func mailboxSearchReply(storeStatus int, results []*wbxml.Node, lo, hi, total int) *wbxml.Node {
	store := []*wbxml.Node{wbxml.Str(wbxml.SRStatus, strconv.Itoa(storeStatus))}
	store = append(store, results...)
	if total > 0 {
		store = append(store,
			wbxml.Str(wbxml.SRRange, strconv.Itoa(lo)+"-"+strconv.Itoa(hi)),
			wbxml.Str(wbxml.SRTotal, strconv.Itoa(total)))
	}
	return wbxml.Elem(wbxml.SRSearch,
		wbxml.Str(wbxml.SRStatus, strconv.Itoa(srStatusOK)),
		wbxml.Elem(wbxml.SRResponse, wbxml.Elem(wbxml.SRStore, store...)))
}

// searchStatus builds a bare Search status reply (e.g. a request that named no
// store to search).
func searchStatus(code int) *wbxml.Node {
	return wbxml.Elem(wbxml.SRSearch, wbxml.Str(wbxml.SRStatus, strconv.Itoa(code)))
}
