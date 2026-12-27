package activesync

import (
	"bytes"
	"context"
	"net/http"
	"net/mail"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// Find Status values (MS-ASCMD, Find Since 16.1): the overall command status and
// the per-Response status. The Find status set has no server-error code, so a
// store-open or directory failure is reported as invalid-request.
const (
	findStatusSuccess        = 1
	findStatusInvalidRequest = 2

	findQueryMaxLen    = 256    // MS-ASCMD §6.7 Query maxLength
	findPictureMaxSize = 102400 // MS-ASCMD §2.2.3.105.1 MaxSize cap (100 KB)
)

// findPreviewPref renders a bounded plain-text body for each Find hit. Find carries
// no BodyPreference (results are previews the client expands on open), so a full
// MIME per hit would bloat a paged result; a truncated plain body keeps it light.
var findPreviewPref = bodyPref{typ: bodyTypePlain, truncation: 512}

// handleFind answers Find ([MS-ASCMD] 2.2.1.2, Since 16.1), serving both
// MailboxSearchCriterion (over the caller's own mailbox) and GALSearchCriterion
// (over the directory Global Address List).
func (s *Server) handleFind(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	exec := root.Child(wbxml.FNDExecuteSearch)
	if exec == nil {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	mbx := exec.Child(wbxml.FNDMailboxSearchCriterion)
	gal := exec.Child(wbxml.FNDGalSearchCriterion)
	if (mbx == nil) == (gal == nil) {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	if mbx != nil {
		s.handleMailboxFind(w, mbx, sess)
		return
	}
	s.handleGALFind(w, gal, sess)
}

func (s *Server) handleMailboxFind(w http.ResponseWriter, mbx *wbxml.Node, sess *session) {
	query := mbx.Child(wbxml.FNDQuery)
	freetext := strings.ToLower(strings.TrimSpace(descendantText(query, wbxml.FNDFreeText)))
	folderFilter := descendantText(query, wbxml.ASCollectionID)
	deep := findHasDeepTraversal(mbx.Child(wbxml.FNDOptions))

	lo, hi, ok := findRange(mbx.Child(wbxml.FNDOptions))
	if !ok {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	if freetext == "" {
		writeWBXML(w, findReply("Mailbox", nil, 0, 0, 0))
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	defer s.closeStore(sess.user, st)

	hits := mailboxSearchHits(st, freetext, folderFilter, deep)
	total := len(hits)
	lo = min(max(lo, 0), total)
	end := max(min(hi+1, total), lo)
	page := hits[lo:end]

	results, ok := s.mailboxFindResults(st, sess, page)
	if !ok {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	writeWBXML(w, findReply("Mailbox", results, lo, pageRangeHi(lo, len(page)), total))
}

func (s *Server) mailboxFindResults(st *objectstore.Store, sess *session, page []searchHit) ([]*wbxml.Node, bool) {
	results := make([]*wbxml.Node, 0, len(page))
	for _, h := range page {
		collID := strconv.FormatInt(h.fid, 10)
		sid := strconv.FormatUint(uint64(h.m.UID), 10)
		raw, err := st.GetMessageRaw(h.fid, h.m.UID)
		if err != nil {
			s.recordSwallowed(sess, "find.read.fail", err)
			return nil, false
		}
		cls := messageSyncClass(st, h.m.ID)
		var appdata *wbxml.Node
		if cls == syncClassSMS {
			appdata = smsAppData(st, raw, h.m, findPreviewPref)
		} else {
			rc := mailRender{st: st, pref: findPreviewPref, protocol: sess.protocol, folderID: h.fid, irm: s.IRM, user: sess.user}
			appdata = emailAppData(rc, raw, h.m, collID, sid)
			appendFindExtraProps(appdata, h.m, raw)
		}
		results = append(results, wbxml.Elem(wbxml.FNDResult,
			wbxml.Str(wbxml.ASClass, cls),
			wbxml.Str(wbxml.ASServerID, sid),
			wbxml.Str(wbxml.ASCollectionID, collID),
			&wbxml.Node{Tag: wbxml.FNDProperties, Children: appdata.Children}))
	}
	return results, true
}

func appendFindExtraProps(appdata *wbxml.Node, m objectstore.MessageInfo, raw []byte) {
	appdata.Children = append(appdata.Children,
		wbxml.Str(wbxml.FNDPreview, m.Preview),
		wbxml.Str(wbxml.FNDHasAttachments, boolStr(m.HasAttachments)),
	)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return
	}
	if cc := formatDisplayHeaderAddresses(msg.Header, "Cc"); cc != "" {
		appdata.Children = append(appdata.Children, wbxml.Str(wbxml.FNDDisplayCc, cc))
	}
	if bcc := formatDisplayHeaderAddresses(msg.Header, "Bcc"); bcc != "" {
		appdata.Children = append(appdata.Children, wbxml.Str(wbxml.FNDDisplayBcc, bcc))
	}
}

func formatDisplayHeaderAddresses(h mail.Header, field string) string {
	list, err := h.AddressList(field)
	if err != nil || len(list) == 0 {
		return strings.TrimSpace(h.Get(field))
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		if a.Name != "" {
			out = append(out, a.Name)
		} else {
			out = append(out, a.Address)
		}
	}
	return strings.Join(out, "; ")
}

func (s *Server) handleGALFind(w http.ResponseWriter, crit *wbxml.Node, sess *session) {
	queryNode := crit.Child(wbxml.FNDQuery)
	if queryNode == nil || len(queryNode.Text) > findQueryMaxLen {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	opts := crit.Child(wbxml.FNDOptions)
	lo, hi, ok := findRange(opts)
	picOpt := parseFindPictureOpts(opts)
	if !ok || picOpt.invalid {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}

	query := strings.TrimSpace(queryNode.Text)
	if query == "" {
		writeWBXML(w, findReply("GAL", nil, 0, 0, 0))
		return
	}
	entries, total, ok := s.queryGALFind(sess, query, hi)
	if !ok {
		writeWBXML(w, findStatus(findStatusInvalidRequest))
		return
	}
	n := len(entries)
	lo = min(lo, n)
	page := entries[lo:min(hi+1, n)]
	results := s.galFindResults(sess, page, picOpt)
	writeWBXML(w, findReply("GAL", results, lo, pageRangeHi(lo, len(page)), total))
}

func (s *Server) queryGALFind(sess *session, query string, hi int) ([]directory.GALEntry, int, bool) {
	gal, ok := s.accounts.(directory.GAL)
	if !ok {
		return nil, 0, true
	}
	entries, err := gal.SearchGAL(sess.user, query, hi+1, directory.HideFromGAL)
	if err != nil {
		s.logDirectoryFail("find.gal.fail", sess, err)
		return nil, 0, false
	}
	entries = directory.VisibleGAL(entries)
	total, err := galSearchTotal(s.accounts, sess.user, query, entries, hi)
	if err != nil {
		s.logDirectoryFail("find.gal.fail", sess, err)
		return nil, 0, false
	}
	return entries, total, true
}

func parseFindPictureOpts(opts *wbxml.Node) pictureOpts {
	var o pictureOpts
	if opts == nil {
		return o
	}
	pic := opts.Child(wbxml.FNDPicture)
	if pic == nil {
		return o
	}
	o.want = true
	for _, c := range pic.Children {
		switch c.Tag {
		case wbxml.FNDMaxSize:
			o.maxSize = o.pictureCap(c.Text)
			if o.maxSize > findPictureMaxSize {
				o.invalid = true
			}
		case wbxml.FNDMaxPictures:
			o.maxPictures = o.pictureCap(c.Text)
		}
	}
	return o
}

func (s *Server) galFindResults(sess *session, entries []directory.GALEntry, picOpt pictureOpts) []*wbxml.Node {
	fail := func(stage string, err error) { s.logDirectoryFail("find."+stage+".fail", sess, err) }
	pictures := 0
	results := make([]*wbxml.Node, 0, len(entries))
	for i := range entries {
		e := entries[i]
		props := galEntryProps(e)
		if picOpt.want {
			props = append(props, s.galFindPicture(e, picOpt, &pictures, fail))
		}
		results = append(results, wbxml.Elem(wbxml.FNDResult, wbxml.Elem(wbxml.FNDProperties, props...)))
	}
	return results
}

func (s *Server) galFindPicture(e directory.GALEntry, opt pictureOpts, pictures *int, fail storeFail) *wbxml.Node {
	photo := s.recipientGALPhoto(e, fail)
	if len(photo) == 0 {
		return wbxml.Elem(wbxml.GALPicture, wbxml.Str(wbxml.GALStatus, strconv.Itoa(rrPictureNone)))
	}
	if opt.maxSize > 0 && len(photo) > opt.maxSize {
		return wbxml.Elem(wbxml.GALPicture, wbxml.Str(wbxml.GALStatus, strconv.Itoa(rrPictureTooLarge)))
	}
	if opt.maxPictures > 0 && *pictures >= opt.maxPictures {
		return wbxml.Elem(wbxml.GALPicture, wbxml.Str(wbxml.GALStatus, strconv.Itoa(rrPictureLimit)))
	}
	*pictures++
	return wbxml.Elem(wbxml.GALPicture,
		wbxml.Str(wbxml.GALStatus, strconv.Itoa(rrPictureOK)),
		wbxml.Opaque(wbxml.GALData, photo))
}

func (s *Server) recipientGALPhoto(e directory.GALEntry, fail storeFail) []byte {
	if s != nil && s.Bridge != nil && e.Address != "" {
		if nodeID, remote := s.Bridge.ResolveUserRemote(e.Address); remote {
			photo, err := s.Bridge.GetPhoto(context.Background(), nodeID, e.Address)
			if err != nil {
				fail("photo", err)
				return nil
			}
			return photo
		}
		if e.Homeserver != 0 && !s.Bridge.IsLocalNode(e.Homeserver) {
			photo, err := s.Bridge.GetPhoto(context.Background(), e.Homeserver, e.Address)
			if err != nil {
				fail("photo", err)
				return nil
			}
			return photo
		}
	}
	return recipientPhoto(e.StorePath, fail)
}

func pageRangeHi(lo, pageLen int) int {
	if pageLen == 0 {
		return lo
	}
	return lo + pageLen - 1
}

// findRangeMax is the highest index a Find Range may name (MS-ASCMD Range (Find):
// 0 <= m <= n <= 999).
const findRangeMax = 999

// findRange reads the Options>Range of a Find request. No Range is the default
// 0-99 page. A Range must be m-n with 0 <= m <= n <= findRangeMax; ok is false
// for any other value, which the command answers as an invalid request.
func findRange(opts *wbxml.Node) (lo, hi int, ok bool) {
	if opts == nil || opts.Child(wbxml.FNDRange) == nil {
		return 0, searchRangeMax - 1, true
	}
	m, n, found := strings.Cut(opts.ChildText(wbxml.FNDRange), "-")
	lo, errLo := strconv.Atoi(m)
	hi, errHi := strconv.Atoi(n)
	if !found || errLo != nil || errHi != nil || lo < 0 || hi < lo || hi > findRangeMax {
		return 0, 0, false
	}
	return lo, hi, true
}

// findStatus builds a bare Find reply carrying only the overall status, for a
// malformed or unsupported request.
func findStatus(code int) *wbxml.Node {
	return wbxml.Elem(wbxml.FNDFind, wbxml.Str(wbxml.FNDStatus, strconv.Itoa(code)))
}

// findReply builds a successful Find reply: the overall success, then a Response
// naming the store ("Mailbox" or "GAL"), its status, the rendered Results, and
// (when any matched) the returned Range and Total.
func findReply(storeName string, results []*wbxml.Node, lo, hi, total int) *wbxml.Node {
	resp := []*wbxml.Node{
		wbxml.Str(wbxml.IOStore, storeName),
		wbxml.Str(wbxml.FNDStatus, strconv.Itoa(findStatusSuccess)),
	}
	resp = append(resp, results...)
	if total > 0 {
		resp = append(resp,
			wbxml.Str(wbxml.FNDRange, strconv.Itoa(lo)+"-"+strconv.Itoa(hi)),
			wbxml.Str(wbxml.FNDTotal, strconv.Itoa(total)))
	}
	return wbxml.Elem(wbxml.FNDFind,
		wbxml.Str(wbxml.FNDStatus, strconv.Itoa(findStatusSuccess)),
		wbxml.Elem(wbxml.FNDResponse, resp...))
}
