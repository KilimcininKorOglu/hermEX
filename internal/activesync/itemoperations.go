package activesync

import (
	"encoding/binary"
	"log"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// ItemOperations status codes (MS-ASCMD 2.2.3.177.8, MS-ASCON 2.2.2.10).
const (
	ioStatusSuccess      = "1"
	ioStatusProtocol     = "2"   // protocol violation / XML validation error
	ioStatusServer       = "3"   // server error
	ioStatusNotFound     = "6"   // conversation or destination folder does not exist
	ioStatusBadRange     = "8"   // byte-range is invalid or too large
	ioStatusEmptyFile    = "10"  // empty file
	ioStatusConvFail     = "14"  // mailbox fetch provider: the item failed conversion
	ioStatusBadAttID     = "15"  // attachment fetch provider: attachment or attachment ID is invalid
	ioStatusPartial      = "17"  // partial success
	ioStatusInvalidCombo = "105" // destination cannot be Recipient Cache, Outbox, or Drafts
	ioStatusNoMoveAlways = "155" // MoveAlways element missing from Move request
	ioStatusInvalidDest  = "156" // destination folder is not of type IPF.Note
)

type multipartBuilder struct {
	enabled bool
	parts   [][]byte
}

func (m *multipartBuilder) addPart(data []byte) string {
	idx := len(m.parts) + 1
	m.parts = append(m.parts, data)
	return strconv.Itoa(idx)
}

// handleItemOperations answers the MS-ASCMD ItemOperations command: a batch of
// Fetch (a mailbox message by CollectionId/ServerId or LongId, or an attachment
// by FileReference, with BodyPreference/Range/Schema/Multipart support),
// EmptyFolderContents, and Move operations.
func (s *Server) handleItemOperations(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.failRequest(w, r, "itemoperations.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	defer s.closeStore(sess.user, st)

	mp := &multipartBuilder{
		enabled: strings.EqualFold(strings.TrimSpace(r.Header.Get("MS-ASAcceptMultiPart")), "T"),
	}
	var responses []*wbxml.Node
	for _, op := range root.Children {
		switch op.Tag {
		case wbxml.IOFetch:
			if ref := op.ChildText(wbxml.ABFileReference); ref != "" {
				responses = append(responses, fetchAttachment(st, op, ref, mp))
			} else {
				responses = append(responses, s.fetchMessage(st, sess, op, mp))
			}
		case wbxml.IOEmptyFolderContents:
			responses = append(responses, emptyFolderContents(st, op))
		case wbxml.IOMove:
			responses = append(responses, moveConversation(st, op))
		}
	}
	respTree := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Str(wbxml.IOStatus, ioStatusSuccess),
		wbxml.Elem(wbxml.IOResponse, responses...))
	if mp.enabled && len(mp.parts) > 0 {
		writeMultipartWBXML(w, respTree, mp.parts)
		return
	}
	writeWBXML(w, respTree)
}

func writeMultipartWBXML(w http.ResponseWriter, root *wbxml.Node, extraParts [][]byte) {
	part0 := wbxml.Marshal(root)
	allParts := make([][]byte, 0, 1+len(extraParts))
	allParts = append(allParts, part0)
	allParts = append(allParts, extraParts...)

	// #nosec G115 -- part count is bounded by mailbox fetch request limits
	count := uint32(len(allParts))
	headerLen := 4 + len(allParts)*8
	buf := make([]byte, 0, headerLen+len(part0))
	buf = binary.LittleEndian.AppendUint32(buf, count)

	// #nosec G115 -- serialized multipart header length is bounded
	offset := uint32(headerLen)
	for _, p := range allParts {
		buf = binary.LittleEndian.AppendUint32(buf, offset)
		// #nosec G115 -- part size is bounded well below uint32 max by MaxRequestBody/message size limits
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(p)))
		// #nosec G115 -- cumulative offset fits in uint32 for EAS message payloads
		offset += uint32(len(p))
	}
	for _, p := range allParts {
		buf = append(buf, p...)
	}
	w.Header().Set("Content-Type", "application/vnd.ms-sync.multipart")
	if _, err := w.Write(buf); err != nil {
		log.Printf("activesync: write multipart reply: %v", err)
	}
}

func emptyFolderContents(st *objectstore.Store, op *wbxml.Node) *wbxml.Node {
	collID := op.ChildText(wbxml.ASCollectionID)
	folderID, err := strconv.ParseInt(collID, 10, 64)
	if collID == "" || err != nil {
		return wbxml.Elem(wbxml.IOEmptyFolderContents, wbxml.Str(wbxml.IOStatus, ioStatusProtocol))
	}
	deleteSubs := false
	if opts := op.Child(wbxml.IOOptions); opts != nil && opts.Child(wbxml.IODeleteSubFolders) != nil {
		deleteSubs = true
	}
	if err := emptyFolder(st, folderID, deleteSubs); err != nil {
		return wbxml.Elem(wbxml.IOEmptyFolderContents,
			wbxml.Str(wbxml.IOStatus, ioStatusConvFail),
			wbxml.Str(wbxml.ASCollectionID, collID))
	}
	return wbxml.Elem(wbxml.IOEmptyFolderContents,
		wbxml.Str(wbxml.IOStatus, ioStatusSuccess),
		wbxml.Str(wbxml.ASCollectionID, collID))
}

func deleteFolderItems(st *objectstore.Store, folderID int64) error {
	_, isObject, err := objectClassFor(st, folderID)
	if err != nil {
		return err
	}
	if isObject {
		return deleteObjectFolderItems(st, folderID)
	}
	return deleteMailFolderItems(st, folderID)
}

func deleteObjectFolderItems(st *objectstore.Store, folderID int64) error {
	objs, err := st.ListFolderObjects(folderID)
	if err != nil {
		return err
	}
	for _, o := range objs {
		if err := st.SoftDeleteObject(o.ID); err != nil {
			return err
		}
	}
	return nil
}

func deleteMailFolderItems(st *objectstore.Store, folderID int64) error {
	msgs, err := st.ListMessages(folderID)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if err := st.SoftDeleteMessage(folderID, m.UID); err != nil {
			return err
		}
	}
	return nil
}

func emptyFolder(st *objectstore.Store, folderID int64, deleteSubs bool) error {
	if err := deleteFolderItems(st, folderID); err != nil {
		return err
	}
	if !deleteSubs {
		return nil
	}
	folders, err := st.ListFolders()
	if err != nil {
		return err
	}
	for _, f := range folders {
		if f.ParentID != nil && *f.ParentID == folderID {
			if err := st.DeleteFolder(f.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) fetchMessage(st *objectstore.Store, sess *session, fetch *wbxml.Node, mp *multipartBuilder) *wbxml.Node {
	collID, serverID, longID, folderID, ok := resolveFetchIDs(fetch)
	if !ok {
		return wbxml.Elem(wbxml.IOFetch, wbxml.Str(wbxml.IOStatus, ioStatusProtocol))
	}
	if cls, isObject, err := objectClassFor(st, folderID); err == nil && isObject {
		return fetchObjectItem(st, cls, collID, serverID, longID, fetch.Child(wbxml.IOOptions))
	}
	uid64, uerr := strconv.ParseUint(serverID, 10, 32)
	if uerr != nil {
		return wbxml.Elem(wbxml.IOFetch, wbxml.Str(wbxml.IOStatus, ioStatusProtocol))
	}
	uid := uint32(uid64)
	raw, err := st.GetMessageRaw(folderID, uid)
	if err != nil {
		return fetchIdentityError(ioStatusConvFail, collID, serverID, longID)
	}
	info, infoErr := st.MessageByUID(folderID, uid)
	if infoErr != nil {
		info = objectstore.MessageInfo{UID: uid}
	}
	opts := fetch.Child(wbxml.IOOptions)
	props, errStatus := s.buildFetchMessageProps(st, sess, folderID, collID, serverID, raw, info, opts, mp)
	if errStatus != "" {
		return fetchIdentityError(errStatus, collID, serverID, longID)
	}
	return buildFetchSuccessNodeWithClass(collID, serverID, longID, messageSyncClass(st, info.ID), props)
}

func resolveFetchIDs(fetch *wbxml.Node) (collID, serverID, longID string, folderID int64, ok bool) {
	longID = fetch.ChildText(wbxml.SRLongId)
	if longID != "" {
		c, s, cutOK := strings.Cut(longID, ":")
		if !cutOK {
			return "", "", longID, 0, false
		}
		collID, serverID = c, s
	} else {
		collID = fetch.ChildText(wbxml.ASCollectionID)
		serverID = fetch.ChildText(wbxml.ASServerID)
	}
	fid, ferr := strconv.ParseInt(collID, 10, 64)
	if collID == "" || serverID == "" || ferr != nil {
		return collID, serverID, longID, 0, false
	}
	return collID, serverID, longID, fid, true
}

func fetchObjectItem(st *objectstore.Store, cls objectClass, collID, serverID, longID string, opts *wbxml.Node) *wbxml.Node {
	objectID, err := strconv.ParseInt(serverID, 10, 64)
	if err != nil || objectID <= 0 {
		return wbxml.Elem(wbxml.IOFetch, wbxml.Str(wbxml.IOStatus, ioStatusProtocol))
	}
	if fid, ferr := st.MessageFolder(objectID); ferr != nil || fid != cls.folderID {
		return fetchIdentityError(ioStatusNotFound, collID, serverID, longID)
	}
	if cls.base == int64(mapi.PrivateFIDContacts) && isDistListObject(st, objectID) {
		return fetchIdentityError(ioStatusNotFound, collID, serverID, longID)
	}
	pref := parseBodyPrefFromOptions(opts)
	octx := objectSyncCtx{st: st, cls: cls, collID: collID, pref: pref}
	data, err := octx.appDataFunc()(st, objectID)
	if err != nil || data == nil {
		return fetchIdentityError(ioStatusConvFail, collID, serverID, longID)
	}
	props := data.Children
	if schema := schemaNode(opts); schema != nil {
		props = filterByFetchSchema(props, schema)
	}
	return buildFetchSuccessNodeWithClass(collID, serverID, longID, classNameForObject(cls.base), props)
}

func buildFetchSuccessNodeWithClass(collID, serverID, longID, className string, props []*wbxml.Node) *wbxml.Node {
	children := []*wbxml.Node{wbxml.Str(wbxml.IOStatus, ioStatusSuccess)}
	if longID != "" {
		children = append(children, wbxml.Str(wbxml.SRLongId, longID))
	} else {
		children = append(children,
			wbxml.Str(wbxml.ASCollectionID, collID),
			wbxml.Str(wbxml.ASServerID, serverID),
		)
	}
	children = append(children,
		wbxml.Str(wbxml.ASClass, className),
		wbxml.Elem(wbxml.IOProperties, props...),
	)
	return wbxml.Elem(wbxml.IOFetch, children...)
}

func fetchIdentityError(status, collID, serverID, longID string) *wbxml.Node {
	children := []*wbxml.Node{wbxml.Str(wbxml.IOStatus, status)}
	if longID != "" {
		children = append(children, wbxml.Str(wbxml.SRLongId, longID))
	} else {
		children = append(children,
			wbxml.Str(wbxml.ASCollectionID, collID),
			wbxml.Str(wbxml.ASServerID, serverID),
		)
	}
	return wbxml.Elem(wbxml.IOFetch, children...)
}

func (s *Server) buildFetchMessageProps(st *objectstore.Store, sess *session, folderID int64,
	collID, serverID string, raw []byte, info objectstore.MessageInfo, opts *wbxml.Node, mp *multipartBuilder) ([]*wbxml.Node, string) {
	pref := parseBodyPrefFromOptions(opts)
	if opts == nil || opts.Child(wbxml.ABBodyPreference) == nil {
		pref.typ = bodyTypeMIME
	}
	var appdata *wbxml.Node
	if isSMSMessage(st, info.ID) {
		appdata = smsAppData(st, raw, info, pref)
	} else {
		rc := mailRender{
			st:       st,
			pref:     pref,
			protocol: sess.protocol,
			folderID: folderID,
			irm:      s.IRM,
			user:     sess.user,
		}
		appdata = emailAppData(rc, raw, info, collID, serverID)
	}
	bodyNode := appdata.Child(wbxml.ABBody)

	if rngText := fetchRangeOption(opts); rngText != "" {
		return applyMessageByteRange(bodyNode, rngText, mp)
	}
	if mp.enabled && bodyNode != nil {
		convertBodyToMultipartPart(bodyNode, mp)
	}
	if schema := schemaNode(opts); schema != nil {
		return filterByFetchSchema(appdata.Children, schema), ""
	}
	if opts == nil {
		return []*wbxml.Node{bodyNode}, ""
	}
	return appdata.Children, ""
}

func applyMessageByteRange(bodyNode *wbxml.Node, rngText string, mp *multipartBuilder) ([]*wbxml.Node, string) {
	if bodyNode == nil {
		return nil, ioStatusEmptyFile
	}
	dataNode := bodyNode.Child(wbxml.ABData)
	if dataNode == nil {
		return nil, ioStatusEmptyFile
	}
	payload := dataNode.Opaque
	if len(payload) == 0 && dataNode.Text != "" {
		payload = []byte(dataNode.Text)
	}
	lo, hi, stCode := parseFetchByteRange(rngText, len(payload))
	if stCode != "" {
		return nil, stCode
	}
	sliced := payload[lo : hi+1]
	dataNode.Opaque = sliced
	dataNode.Text = ""
	if mp.enabled {
		partIdx := mp.addPart(sliced)
		replaceDataWithPart(bodyNode, wbxml.ABData, partIdx)
	}
	return []*wbxml.Node{
		wbxml.Str(wbxml.IORange, strconv.Itoa(lo)+"-"+strconv.Itoa(hi)),
		wbxml.Str(wbxml.IOTotal, strconv.Itoa(len(payload))),
		bodyNode,
	}, ""
}

func convertBodyToMultipartPart(bodyNode *wbxml.Node, mp *multipartBuilder) {
	dn := bodyNode.Child(wbxml.ABData)
	if dn == nil {
		return
	}
	payload := dn.Opaque
	if len(payload) == 0 && dn.Text != "" {
		payload = []byte(dn.Text)
	}
	partIdx := mp.addPart(payload)
	replaceDataWithPart(bodyNode, wbxml.ABData, partIdx)
}

func replaceDataWithPart(parent *wbxml.Node, dataTag wbxml.Tag, partIdx string) {
	kept := make([]*wbxml.Node, 0, len(parent.Children))
	for _, ch := range parent.Children {
		if ch.Tag == dataTag {
			kept = append(kept, wbxml.Str(wbxml.IOPart, partIdx))
			continue
		}
		kept = append(kept, ch)
	}
	parent.Children = kept
}

func schemaNode(opts *wbxml.Node) *wbxml.Node {
	if opts == nil {
		return nil
	}
	return opts.Child(wbxml.IOSchema)
}

func filterByFetchSchema(children []*wbxml.Node, schema *wbxml.Node) []*wbxml.Node {
	allowed := map[wbxml.Tag]bool{}
	for _, ch := range schema.Children {
		allowed[ch.Tag] = true
	}
	var out []*wbxml.Node
	for _, ch := range children {
		if ch != nil && allowed[ch.Tag] {
			out = append(out, ch)
		}
	}
	return out
}

func fetchRangeOption(opts *wbxml.Node) string {
	if opts == nil {
		return ""
	}
	return strings.TrimSpace(opts.ChildText(wbxml.IORange))
}

func fetchAttachment(st *objectstore.Store, fetch *wbxml.Node, ref string, mp *multipartBuilder) *wbxml.Node {
	data, contentType, ok := resolveAttachment(st, ref)
	if !ok {
		return attachmentError(ref, ioStatusBadAttID)
	}
	rngText := fetchRangeOption(fetch.Child(wbxml.IOOptions))
	var extraProps []*wbxml.Node
	payload := data
	if rngText != "" {
		lo, hi, stCode := parseFetchByteRange(rngText, len(data))
		if stCode != "" {
			return attachmentError(ref, stCode)
		}
		payload = data[lo : hi+1]
		extraProps = append(extraProps,
			wbxml.Str(wbxml.IORange, strconv.Itoa(lo)+"-"+strconv.Itoa(hi)),
			wbxml.Str(wbxml.IOTotal, strconv.Itoa(len(data))),
		)
	}
	props := []*wbxml.Node{wbxml.Str(wbxml.ABContentType, contentType)}
	props = append(props, extraProps...)
	if mp.enabled {
		partIdx := mp.addPart(payload)
		props = append(props, wbxml.Str(wbxml.IOPart, partIdx))
	} else {
		props = append(props, wbxml.Opaque(wbxml.IOData, payload))
	}
	return wbxml.Elem(wbxml.IOFetch,
		wbxml.Str(wbxml.IOStatus, ioStatusSuccess),
		wbxml.Str(wbxml.ABFileReference, ref),
		wbxml.Elem(wbxml.IOProperties, props...))
}

func parseFetchByteRange(spec string, total int) (lo, hi int, errStatus string) {
	if total == 0 {
		return 0, 0, ioStatusEmptyFile
	}
	mStr, nStr, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, ioStatusBadRange
	}
	m, errM := strconv.Atoi(strings.TrimSpace(mStr))
	n, errN := strconv.Atoi(strings.TrimSpace(nStr))
	if errM != nil || errN != nil || m < 0 || n < m || m >= total {
		return 0, 0, ioStatusBadRange
	}
	if n >= total {
		n = total - 1
	}
	return m, n, ""
}

func attachmentError(ref, status string) *wbxml.Node {
	return wbxml.Elem(wbxml.IOFetch,
		wbxml.Str(wbxml.IOStatus, status),
		wbxml.Str(wbxml.ABFileReference, ref))
}
