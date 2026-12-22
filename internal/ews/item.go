package ews

import (
	"strconv"

	"encoding/base64"
	"encoding/xml"
	"errors"
	"hermex/internal/directory"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxtask"
)

// --- request types ---

type getItemRequest struct {
	Shape   itemShape `xml:"ItemShape"`
	ItemIDs itemRefs  `xml:"ItemIds"`
}

type findItemRequest struct {
	Traversal            string              `xml:"Traversal,attr"`
	Shape                itemShape           `xml:"ItemShape"`
	IndexedPage          *indexedPageView    `xml:"IndexedPageItemView"`
	FractionalPage       *fractionalPageView `xml:"FractionalPageItemView"`
	SeekToConditionPage  *seekToPageView     `xml:"SeekToConditionPageItemView"`
	CalendarView         *calendarView       `xml:"CalendarView"`
	ContactsView         *contactsView       `xml:"ContactsView"`
	GroupBy              *groupBySpec        `xml:"GroupBy"`
	DistinguishedGroupBy *distGroupBySpec    `xml:"DistinguishedGroupBy"`
	Restriction          *oxews.Restriction  `xml:"Restriction"`
	SortOrder            *sortOrderSpec      `xml:"SortOrder"`
	ParentFolderIDs      folderRefs          `xml:"ParentFolderIds"`
	QueryString          *queryStringSpec    `xml:"QueryString"`
}

type getAttachmentRequest struct {
	Shape         *attachmentShape `xml:"AttachmentShape"`
	AttachmentIDs struct {
		IDs []refID `xml:"AttachmentId"`
	} `xml:"AttachmentIds"`
}

type attachmentShape struct {
	IncludeMimeContent bool `xml:"IncludeMimeContent"`
}

// --- response types ---

type getItemResponse struct {
	XMLName  xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetItemResponse"`
	Messages []itemResponseMessage `xml:"ResponseMessages>GetItemResponseMessage"`
}

type findItemResponse struct {
	XMLName  xml.Name                  `xml:"http://schemas.microsoft.com/exchange/services/2006/messages FindItemResponse"`
	Messages []findItemResponseMessage `xml:"ResponseMessages>FindItemResponseMessage"`
}

type getAttachmentResponse struct {
	XMLName  xml.Name                       `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetAttachmentResponse"`
	Messages []getAttachmentResponseMessage `xml:"ResponseMessages>GetAttachmentResponseMessage"`
}

type conflictResultsElem struct {
	Count int `xml:"Count"`
}

type itemResponseMessage struct {
	ResponseClass   string               `xml:"ResponseClass,attr"`
	ResponseCode    string               `xml:"ResponseCode"`
	Items           *itemsWrap           `xml:"Items,omitempty"`
	ConflictResults *conflictResultsElem `xml:"ConflictResults,omitempty"`
}

type findItemResponseMessage struct {
	ResponseClass  string             `xml:"ResponseClass,attr"`
	ResponseCode   string             `xml:"ResponseCode"`
	RootFolder     *findItemRoot      `xml:"RootFolder,omitempty"`
	HighlightTerms []highlightTermXML `xml:"HighlightTerms>Term,omitempty"`
}

type getAttachmentResponseMessage struct {
	ResponseClass string           `xml:"ResponseClass,attr"`
	ResponseCode  string           `xml:"ResponseCode"`
	Attachments   *attachmentsWrap `xml:"Attachments,omitempty"`
}

// itemsWrap holds an <Items> list; each child carries its own types-namespace
// element name, so a folder of tasks serializes as <t:Task> and a folder of mail as
// <t:Message>.
type itemsWrap struct {
	Messages          []oxews.Message
	MeetingRequests   []oxews.MeetingRequest
	Tasks             []oxews.Task
	CalendarItems     []oxews.CalendarItem
	Contacts          []oxews.Contact
	DistributionLists []oxews.DistributionList
	BaseItems         []oxews.Item
}

type findItemRoot struct {
	IndexedPagingOffset     *int `xml:"IndexedPagingOffset,attr,omitempty"`
	NumeratorOffset         *int `xml:"NumeratorOffset,attr,omitempty"`
	AbsoluteDenominator     *int `xml:"AbsoluteDenominator,attr,omitempty"`
	TotalItemsInView        int  `xml:"TotalItemsInView,attr"`
	IncludesLastItemInRange bool `xml:"IncludesLastItemInRange,attr"`
	// In Find* responses the collection under m:RootFolder is in the types
	// namespace (t:Items) or (t:Groups).
	Items  *itemsWrap      `xml:"http://schemas.microsoft.com/exchange/services/2006/types Items,omitempty"`
	Groups *findGroupsWrap `xml:"http://schemas.microsoft.com/exchange/services/2006/types Groups,omitempty"`
}

// attachmentsWrap holds an <Attachments> list of types-namespace File and Item
// attachments.
type attachmentsWrap struct {
	Files []oxews.FileAttachment `xml:"http://schemas.microsoft.com/exchange/services/2006/types FileAttachment"`
	Items []oxews.ItemAttachment `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemAttachment"`
}

// --- handlers ---

// handleFindItem answers FindItem: it lists each parent folder's messages as
// summary items (no body, index-projected fields).
func (s *Server) handleFindItem(w http.ResponseWriter, inner []byte, sess *session) {
	var req findItemRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "FindItem: invalid request", err)
		return
	}
	traversal, okTrav := validFindTraversal(req.Traversal)
	if !okTrav {
		s.soapFault(w, "ErrorInvalidRequest", "FindItem: invalid Traversal", nil)
		return
	}
	req.Traversal = traversal
	fields, err := extendedFields(req.Shape)
	if err != nil {
		s.soapFault(w, "ErrorInvalidExtendedProperty", "FindItem: invalid extended property", err)
		return
	}
	aqs, hlTerms, code := compileFindAQS(req.QueryString, req.Restriction != nil)
	if code != "" {
		writeResponse(w, findItemResponse{Messages: []findItemResponseMessage{findItemError(code)}})
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	var msgs []findItemResponseMessage
	for _, tgt := range resolveTargets(req.ParentFolderIDs) {
		msgs = append(msgs, finalizeFindTarget(cache, sess, tgt, fields, req, aqs, hlTerms))
	}
	writeResponse(w, findItemResponse{Messages: msgs})
}

func finalizeFindTarget(cache *storeCache, sess *session, tgt folderTarget, fields []extField, req findItemRequest, aqs *kql.Query, hlTerms []highlightTermXML) findItemResponseMessage {
	msg := findItemForTarget(cache, sess, tgt, fields, req, aqs)
	if msg.RootFolder == nil {
		return msg
	}
	if len(hlTerms) > 0 {
		msg.HighlightTerms = hlTerms
	}
	return msg
}

func finalizeFindResponse(st *objectstore.Store, msg findItemResponseMessage, req findItemRequest) findItemResponseMessage {
	if msg.RootFolder != nil && req.CalendarView == nil {
		if errCode := applyFindSortAndGroup(st, msg.RootFolder, req); errCode != "" {
			return findItemError(errCode)
		}
	}
	return msg
}

// findItemForTarget lists one requested folder, keeping the items the request's
// restriction or AQS query matches.
func findItemForTarget(cache *storeCache, sess *session, tgt folderTarget, fields []extField, req findItemRequest, aqs *kql.Query) findItemResponseMessage {
	restr := req.Restriction
	// A recoverable (Recoverable Items dumpster) target is intentionally ok=false so
	// every other handler still reports ErrorFolderNotFound; FindItem serves it.
	if !tgt.ok && !tgt.recoverable {
		return findItemError(tgt.code)
	}
	if tgt.public {
		return findItemFound(&findItemRoot{IncludesLastItemInRange: true, Items: &itemsWrap{}})
	}
	if tgt.recoverable {
		return recoverableItemsFor(cache, sess, tgt, fields, restr, aqs, req)
	}
	st, _, isOwn, code := cache.openTarget(sess, tgt)
	if code == codePublicAbsent {
		code = "ErrorFolderNotFound"
	}
	if code != "" {
		return findItemError(code)
	}
	if !isOwn {
		if visCode := folderVisibleAccess(st, tgt.fid, sess.user); visCode != "" {
			return findItemError(visCode)
		}
	}
	return listFolderWithShape(st, sess.user, tgt, isOwn, fields, restr, req, aqs)
}

func listFolderWithShape(st *objectstore.Store, user string, tgt folderTarget, isOwn bool, fields []extField, restr *oxews.Restriction, req findItemRequest, aqs *kql.Query) findItemResponseMessage {
	filter, code := restrictionReader{st: st}.read(restr)
	if code != "" {
		return findItemError(code)
	}
	return finalizeFindResponse(st, itemListing{
		st:           st,
		idMailbox:    delegatedMailbox(tgt, isOwn),
		fields:       fields,
		filter:       filter,
		aqs:          aqs,
		traversal:    req.Traversal,
		view:         req.CalendarView,
		contactsView: req.ContactsView,
		mime:         req.Shape.wantsMimeContent(),
		photo:        req.Shape.wantsContactPhoto(),
		allowPrivate: canViewPrivateInMailbox(st, user, isOwn || tgt.mailbox == publicMailboxToken),
	}.folder(tgt.fid), req)
}

// recoverableItemsFor lists one of the Recoverable Items sub-containers
// (Deletions, Purges, Versions, DiscoveryHolds). Regular callers see only their
// own Deletions; DiscoveryManagement callers may inspect all layers including
// Purges, Versions, and DiscoveryHolds.
func recoverableItemsFor(cache *storeCache, sess *session, tgt folderTarget, fields []extField, restr *oxews.Restriction, aqs *kql.Query, req findItemRequest) findItemResponseMessage {
	state := tgt.recoverableState
	if state == 0 {
		state = objectstore.DeletedStateRecoverable
	}
	isDiscovery := cache.s.isDiscoveryCaller(sess.realUser)
	if state > objectstore.DeletedStateRecoverable && !isDiscovery {
		return findItemError("ErrorAccessDenied")
	}
	st, _, isOwn, code := cache.openTarget(sess, tgt)
	if code != "" {
		return findItemError(code)
	}
	if !isOwn && !isDiscovery {
		return findItemError("ErrorAccessDenied")
	}
	filter, code := restrictionReader{st: st}.read(restr)
	if code != "" {
		return findItemError(code)
	}
	found, err := loadRecoverableFoundInfos(st, state)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	return finalizeFindResponse(st, itemListing{
		st:           st,
		idMailbox:    delegatedMailbox(tgt, isOwn),
		fields:       fields,
		filter:       filter,
		aqs:          aqs,
		allowPrivate: true,
	}.foundMail(found), req)
}

func loadRecoverableFoundInfos(st *objectstore.Store, state int) ([]foundInfo, error) {
	if state == objectstore.DeletedStateRecoverable {
		items, err := st.ListAllSoftDeleted()
		if err != nil {
			return nil, err
		}
		found := make([]foundInfo, len(items))
		for i, it := range items {
			found[i] = foundInfo{folder: it.FolderID, info: it.Info}
		}
		return found, nil
	}
	items, err := st.ListByDeletedState(state, 0)
	if err != nil {
		return nil, err
	}
	found := make([]foundInfo, len(items))
	for i, it := range items {
		found[i] = foundInfo{
			folder: it.FolderID,
			info: objectstore.MessageInfo{
				ID:           it.MessageID,
				Subject:      it.Subject,
				Sender:       it.Sender,
				Size:         it.Size,
				InternalDate: it.DeliveryTime,
			},
		}
	}
	return found, nil
}

// folder lists one folder's items in the shape its class calls for. Tasks and
// notes live in the object store (versioned by change number), not the IMAP
// index, so they are listed as folder objects rather than messages.
func (l itemListing) folder(fid int64) findItemResponseMessage {
	if resp, ok := listTraversalFolder(l, fid); ok {
		return resp
	}
	kind, err := folderKind(l.st, fid)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	if l.view != nil && kind != kindCalendar {
		return findItemError("ErrorCalendarFolderIsInvalidForCalendarView")
	}
	switch kind {
	case kindTask:
		return l.tasks(fid)
	case kindNote:
		return l.notes(fid)
	case kindCalendar:
		return l.calendar(fid)
	case kindContact:
		return l.contacts(fid)
	}
	if resp, ok := l.search(fid); ok {
		return resp
	}
	return l.mail(fid)
}

type itemListing struct {
	st        *objectstore.Store
	idMailbox string
	fields    []extField
	filter    *mapi.Restriction
	aqs       *kql.Query
	traversal string
	// view is the request's CalendarView: a calendar is then listed as the single
	// items and series occurrences in its window rather than as stored objects.
	view         *calendarView
	contactsView *contactsView
	mime         bool
	photo        bool
	allowPrivate bool
}

func (l itemListing) keepsItem(fid, msgID int64, info *objectstore.MessageInfo, matched map[int64]bool) bool {
	if !l.allowPrivate && isPrivateMessage(l.st, msgID) {
		return false
	}
	return kept(matched, msgID) && matchesAQSMessage(l.st, fid, msgID, info, l.aqs)
}

// matching returns the ids of the given items the filter keeps, or nil when the
// request names no filter.
func (l itemListing) matching(ids []int64) (map[int64]bool, error) {
	if l.filter == nil {
		return nil, nil
	}
	return l.st.MatchMessages(ids, *l.filter)
}

// kept reports whether a matching set keeps id; a nil set keeps every item.
func kept(matched map[int64]bool, id int64) bool {
	return matched == nil || matched[id]
}

// tasks lists a task folder, whose items live in the object store only.
func (l itemListing) tasks(fid int64) findItemResponseMessage {
	objs, matched, code := l.objects(fid)
	if code != "" {
		return findItemError(code)
	}
	tasks := make([]oxews.Task, 0, len(objs))
	for _, o := range objs {
		if l.keepsItem(fid, o.ID, nil, matched) {
			tk := taskSummary(l.st, fid, o.ID, l.idMailbox)
			tk.ExtendedProperties = readExtended(l.st, o.ID, l.fields)
			tasks = append(tasks, tk)
		}
	}
	return findItemFound(&findItemRoot{
		TotalItemsInView:        len(tasks),
		IncludesLastItemInRange: true,
		Items:                   &itemsWrap{Tasks: tasks},
	})
}

// notes lists a notes folder, whose items live in the object store only.
func (l itemListing) notes(fid int64) findItemResponseMessage {
	objs, matched, code := l.objects(fid)
	if code != "" {
		return findItemError(code)
	}
	notes := make([]oxews.Item, 0, len(objs))
	for _, o := range objs {
		if l.keepsItem(fid, o.ID, nil, matched) {
			note := noteSummary(l.st, fid, o.ID, l.idMailbox)
			note.ExtendedProperties = readExtended(l.st, o.ID, l.fields)
			notes = append(notes, note)
		}
	}
	return findItemFound(&findItemRoot{
		TotalItemsInView:        len(notes),
		IncludesLastItemInRange: true,
		Items:                   &itemsWrap{BaseItems: notes},
	})
}

// objects reads a folder's object-store items and the ones the filter keeps.
func (l itemListing) objects(fid int64) ([]objectstore.FolderObject, map[int64]bool, string) {
	objs, err := l.st.ListFolderObjects(fid)
	if err != nil {
		return nil, nil, "ErrorInternalServerError"
	}
	ids := make([]int64, len(objs))
	for i, o := range objs {
		ids[i] = o.ID
	}
	matched, err := l.matching(ids)
	if err != nil {
		return nil, nil, "ErrorInternalServerError"
	}
	return objs, matched, ""
}

// mail lists a mail folder from the IMAP index.
func (l itemListing) mail(fid int64) findItemResponseMessage {
	items, err := l.st.ListMessages(fid)
	if err != nil {
		return findItemError("ErrorItemNotFound")
	}
	ids := make([]int64, len(items))
	for i, info := range items {
		ids[i] = info.ID
	}
	matched, err := l.matching(ids)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	elems := make([]oxews.Message, 0, len(items))
	for i := range items {
		info := items[i]
		if l.keepsItem(fid, info.ID, &info, matched) {
			elems = append(elems, summaryWith(l.st, fid, info, l.idMailbox, l.fields))
		}
	}
	return findItemFound(&findItemRoot{
		TotalItemsInView:        len(elems),
		IncludesLastItemInRange: true,
		Items:                   &itemsWrap{Messages: elems},
	})
}

// search lists the mail a search folder finds, and reports false for any other
// folder. Each item keeps the id of the folder it lives in, so a GetItem, an
// update or a move on a result reaches the message itself.
func (l itemListing) search(fid int64) (findItemResponseMessage, bool) {
	search, err := l.st.IsSearchFolder(fid)
	if errors.Is(err, objectstore.ErrNotFound) || (err == nil && !search) {
		return findItemResponseMessage{}, false
	}
	if err != nil {
		return findItemError("ErrorInternalServerError"), true
	}
	found, err := l.st.SearchFolderMessages(fid)
	if err != nil {
		return findItemError("ErrorInternalServerError"), true
	}
	infos := make([]foundInfo, len(found))
	for i, m := range found {
		infos[i] = foundInfo{folder: m.Folder, info: m.MessageInfo}
	}
	return l.foundMail(infos), true
}

// foundInfo is a listed message with the folder it lives in.
type foundInfo struct {
	folder int64
	info   objectstore.MessageInfo
}

// foundMail renders messages that live in several folders, as a search folder
// and the Recoverable Items dumpster hold.
func (l itemListing) foundMail(found []foundInfo) findItemResponseMessage {
	ids := make([]int64, len(found))
	for i, m := range found {
		ids[i] = m.info.ID
	}
	matched, err := l.matching(ids)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	elems := make([]oxews.Message, 0, len(found))
	for i := range found {
		m := found[i]
		if l.keepsItem(m.folder, m.info.ID, &m.info, matched) {
			elems = append(elems, summaryWith(l.st, m.folder, m.info, l.idMailbox, l.fields))
		}
	}
	return findItemFound(&findItemRoot{
		TotalItemsInView:        len(elems),
		IncludesLastItemInRange: true,
		Items:                   &itemsWrap{Messages: elems},
	})
}

// folderVisibleAccess reports the response code refusing a caller who cannot see
// a folder they do not own; an empty code means the folder is visible to them.
func folderVisibleAccess(st *objectstore.Store, fid int64, user string) string {
	rights, err := st.ResolvePermission(fid, user)
	if err != nil {
		return "ErrorInternalServerError"
	}
	if rights&mapi.FrightsVisible == 0 {
		return "ErrorAccessDenied"
	}
	return ""
}

// delegatedMailbox returns the mailbox to stamp into the item ids: empty for the
// caller's own mailbox, the target's for a delegated one, so the client reopens
// the right mailbox on a follow-up.
func delegatedMailbox(tgt folderTarget, isOwn bool) string {
	if isOwn && tgt.mailbox != archiveMailboxToken {
		return ""
	}
	return tgt.mailbox
}

// findItemError builds a FindItem error response message.
func findItemError(code string) findItemResponseMessage {
	return findItemResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// findItemFound builds a FindItem success response message over one root folder.
func findItemFound(root *findItemRoot) findItemResponseMessage {
	return findItemResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", RootFolder: root}
}

// handleGetItem answers GetItem: each requested item is opened, its body read
// from the message's RFC822 form (the store keeps no HTML body property), and
// rendered as a full <t:Message>.
func (s *Server) handleGetItem(w http.ResponseWriter, inner []byte, sess *session) {
	var req getItemRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetItem: invalid request", err)
		return
	}
	fields, err := extendedFields(req.Shape)
	if err != nil {
		s.soapFault(w, "ErrorInvalidExtendedProperty", "GetItem: invalid extended property", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	var msgs []itemResponseMessage
	for _, ref := range req.ItemIDs.Items {
		token, code := resolveItemRef(cache, sess, ref)
		if code != "" {
			msgs = append(msgs, itemError(code))
			continue
		}
		msgs = append(msgs, s.getOneItem(cache, sess, token, fields, req.Shape))
	}
	writeResponse(w, getItemResponse{Messages: msgs})
}

// getOneItem renders one requested item in the shape its class calls for.
func (s *Server) getOneItem(cache *storeCache, sess *session, itemID string, fields []extField, shape itemShape) itemResponseMessage {
	id, err := oxews.DecodeAnyItemID(itemID)
	if err != nil {
		return itemError("ErrorInvalidRequest")
	}
	// The id self-encodes its mailbox: an own-mailbox id (empty) opens the caller's
	// store, a delegated id opens the target and is gated on the caller's read access.
	st, _, isOwn, code := cache.open(sess, id.Mailbox)
	if code == codePublicAbsent {
		code = "ErrorItemNotFound" // a public item whose domain store is gone
	}
	if code != "" {
		return itemError(code)
	}
	if !isOwn {
		if aCode := authorizeGetItem(st, id, sess.user); aCode != "" {
			return itemError(aCode)
		}
	}
	msg, err := st.OpenMessage(id.MessageID)
	if err != nil {
		return itemError("ErrorItemNotFound")
	}
	s.auditEWSMailboxAction(sess, id.Mailbox, isOwn, directory.MailboxAuditActionRead, map[string]any{
		"message_id": itemID,
		"folder":     strconv.FormatInt(id.FolderID, 10),
	})
	hasAttach, err := st.HasAttachments(id.MessageID)
	if err != nil {
		st.LogSwallowedError("ews.has_attachments", err)
	}
	key := changeKey(st, id.MessageID)
	if resp, ok := objectItem(st, id, itemID, key, msg, hasAttach, fields, shape); ok {
		return resp
	}
	var hdrs *oxews.HeaderList
	if shape.wantsHeaders() {
		hdrs = oxews.MessageHeaders(msg.Props)
	}
	return s.mailItem(st, sess.user, id, itemID, key, msg, hasAttach, mailExtras{
		ext:       readExtended(st, id.MessageID, fields),
		headers:   hdrs,
		mime:      shape.wantsMimeContent(),
		rmLicense: s.wantsRMLicense(shape),
	})
}

func authorizeGetItem(st *objectstore.Store, id oxews.ItemID, user string) string {
	if code := checkItemAccess(st, id, user, mapi.FrightsReadAny); code != "" {
		return code
	}
	return checkPrivateItemAccess(st, id.Mailbox, user, id.MessageID)
}

// objectItem renders an item that lives in the object store only, in the shape
// its class calls for: a task, a sticky note or a calendar item. ok is false for
// any other class, which is rendered from its mail form.
func objectItem(st *objectstore.Store, id oxews.ItemID, itemID, key string,
	msg *oxcmail.Message, hasAttach bool, fields []extField, shape itemShape) (itemResponseMessage, bool) {
	class := itemClass(msg.Props)
	switch {
	case class == oxtask.MessageClass:
		// A task is rendered as <t:Task> from its shared properties, not the mail
		// MIME path (a task has no RFC822 form).
		tk, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
		if err != nil {
			st.LogSwallowedError("ews.task_props", err)
		}
		elem := oxews.BuildTask(tk, oxews.ItemMeta{ItemID: itemID, ChangeKey: key, HasAttachments: hasAttach})
		elem.ExtendedProperties = readExtended(st, id.MessageID, fields)
		if shape.wantsMimeContent() {
			elem.MimeContent = exportTaskMime(st, msg)
		}
		return itemFound(&itemsWrap{Tasks: []oxews.Task{elem}}), true
	case class == oxews.NoteClass:
		// A sticky note is rendered as a base <t:Item> (EWS has no Note type) from
		// its shared properties.
		elem := buildNoteItem(st, msg.Props, itemID, key)
		elem.ExtendedProperties = readExtended(st, id.MessageID, fields)
		return itemFound(&itemsWrap{BaseItems: []oxews.Item{elem}}), true
	case isAppointment(class):
		return calendarItemResponse(st, id, itemID, fields, shape.wantsMimeContent()), true
	case isContactClass(class), isDistListClass(class):
		return contactItemResponse(st, id, itemID, fields, shape.wantsMimeContent(), shape.wantsContactPhoto()), true
	}
	return itemResponseMessage{}, false
}

// mailExtras are the shape-requested parts of a mail item: its extended
// properties and, when asked for, its internet message headers or MimeContent.
type mailExtras struct {
	ext       []oxews.ExtendedProperty
	headers   *oxews.HeaderList
	mime      bool
	rmLicense bool
}

// mailItem renders a stored mail item: an ordinary message as <t:Message>, and a
// delivered invitation as <t:MeetingRequest>, so a client can tell the invitation
// from ordinary mail and offer Accept / Tentative / Decline.
func (s *Server) mailItem(st *objectstore.Store, viewer string, id oxews.ItemID, itemID, changeKey string,
	msg *oxcmail.Message, hasAttach bool, extra mailExtras) itemResponseMessage {
	info, err := st.MessageByUID(id.FolderID, id.UID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		st.LogSwallowedError("ews.message_by_uid", err)
	}
	raw, body, bodyType := loadMailBody(st, id)
	lic, hasIRM := s.resolveItemIRM(st, id.MessageID, raw, viewer)
	if extra.mime && hasIRM && irm.CheckAction(lic, irm.ActionExport) != nil {
		return itemError("ErrorAccessDenied")
	}
	meta := buildMailItemMeta(st, id, itemID, changeKey, msg, info, hasAttach, body, bodyType)
	var mc *oxews.MimeContent
	if extra.mime && len(raw) > 0 {
		mc = &oxews.MimeContent{CharacterSet: "UTF-8", Content: base64.StdEncoding.EncodeToString(raw)}
	}
	return s.wrapMailItemResponse(st, msg, meta, extra, mc, lic, hasIRM)
}

func loadMailBody(st *objectstore.Store, id oxews.ItemID) ([]byte, string, string) {
	got, err := st.GetMessageRaw(id.FolderID, id.UID)
	if err != nil {
		return nil, "", "Text"
	}
	body, bodyType := bodyFromRaw(got)
	return got, body, bodyType
}

func buildMailItemMeta(st *objectstore.Store, id oxews.ItemID, itemID, changeKey string, msg *oxcmail.Message, info objectstore.MessageInfo, hasAttach bool, body, bodyType string) oxews.ItemMeta {
	meta := oxews.ItemMeta{
		ItemID:         itemID,
		FolderID:       id.FolderID,
		MessageID:      id.MessageID,
		Mailbox:        id.Mailbox,
		ChangeKey:      changeKey,
		ItemClass:      itemClass(msg.Props),
		IsRead:         info.Flags&objectstore.FlagSeen != 0,
		HasAttachments: hasAttach,
		Received:       info.InternalDate,
		Size:           int(info.Size),
		Body:           body,
		BodyType:       bodyType,
	}
	populateMailItemMeta(st, id, msg, &meta)
	populateItemRetentionMeta(st, id.MessageID, &meta)
	return meta
}

func (s *Server) wrapMailItemResponse(st *objectstore.Store, msg *oxcmail.Message, meta oxews.ItemMeta, extra mailExtras, mc *oxews.MimeContent, lic irm.License, hasIRM bool) itemResponseMessage {
	if meta.ItemClass == oxews.MeetingRequestClass {
		mr := oxews.BuildMeetingRequest(msg, meta, meetingMeta(st, msg))
		mr.ExtendedProperties = extra.ext
		mr.InternetMessageHeaders = extra.headers
		mr.MimeContent = mc
		return itemFound(&itemsWrap{MeetingRequests: []oxews.MeetingRequest{mr}})
	}
	m := oxews.BuildItem(msg, meta)
	m.ExtendedProperties = extra.ext
	m.InternetMessageHeaders = extra.headers
	m.MimeContent = mc
	if extra.rmLicense && hasIRM {
		m.RightsManagementLicense = toEWSLicenseData(lic)
	}
	return itemFound(&itemsWrap{Messages: []oxews.Message{m}})
}

// itemFound builds a GetItem success response message over one rendered item.
func itemFound(items *itemsWrap) itemResponseMessage {
	return itemResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Items: items}
}

// handleGetAttachment answers GetAttachment: each attachment id is resolved to
// its message and index, and the full FileAttachment (with base64 content) is
// returned.
func (s *Server) handleGetAttachment(w http.ResponseWriter, inner []byte, sess *session) {
	var req getAttachmentRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetAttachment: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	includeMime := req.Shape != nil && req.Shape.IncludeMimeContent
	var msgs []getAttachmentResponseMessage
	for _, ref := range req.AttachmentIDs.IDs {
		msgs = append(msgs, s.getOneAttachment(cache, sess, ref.ID, includeMime))
	}
	writeResponse(w, getAttachmentResponse{Messages: msgs})
}

// getOneAttachment resolves one attachment id to its content.
func (s *Server) getOneAttachment(cache *storeCache, sess *session, attachmentID string, includeMime bool) getAttachmentResponseMessage {
	folderID, mid, idx, mailbox, err := oxews.DecodeAttachmentID(attachmentID)
	if err != nil {
		return getAttachmentError("ErrorInvalidRequest")
	}
	// The id self-encodes its mailbox and parent folder; a delegated attachment is
	// gated on read access to that folder (reference: GetAttachment checks
	// frightsReadAny on the attachment's parent folder).
	st, _, isOwn, code := cache.open(sess, mailbox)
	if code == codePublicAbsent {
		code = "ErrorItemNotFound" // a public attachment whose domain store is gone
	}
	if code != "" {
		return getAttachmentError(code)
	}
	if !isOwn {
		id := oxews.ItemID{FolderID: folderID, MessageID: mid, Mailbox: mailbox}
		if code := checkItemAccess(st, id, sess.user, mapi.FrightsReadAny); code != "" {
			return getAttachmentError(code)
		}
	}
	return s.renderOneAttachment(st, sess.user, folderID, mid, idx, mailbox, includeMime)
}

func (s *Server) renderOneAttachment(st *objectstore.Store, viewer string, folderID, mid int64, idx int, mailbox string, includeMime bool) getAttachmentResponseMessage {
	msg, err := st.OpenMessage(mid)
	if err != nil || idx < 0 || idx >= len(msg.Attachments) {
		return getAttachmentError("ErrorItemNotFound")
	}
	if code := s.checkItemActionIRM(st, mid, nil, viewer, irm.ActionExtract); code != "" {
		return getAttachmentError(code)
	}
	att := msg.Attachments[idx]
	if oxews.IsEmbeddedAttachment(att) {
		ia := buildEmbeddedItemAttachment(st, folderID, mid, idx, att, mailbox, includeMime)
		return getAttachmentFound(&attachmentsWrap{Items: []oxews.ItemAttachment{ia}})
	}
	fa := oxews.BuildAttachmentContent(folderID, mid, idx, att, mailbox)
	return getAttachmentFound(&attachmentsWrap{Files: []oxews.FileAttachment{fa}})
}

// getAttachmentError builds a GetAttachment error response message.
func getAttachmentError(code string) getAttachmentResponseMessage {
	return getAttachmentResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// getAttachmentFound builds a GetAttachment success response message.
func getAttachmentFound(atts *attachmentsWrap) getAttachmentResponseMessage {
	return getAttachmentResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Attachments: atts}
}

// --- helpers ---

// bodyFromRaw extracts the displayable body from a message's RFC822 bytes,
// preferring HTML over plain text. The store keeps no HTML body property, so the
// body is read from the MIME structure (the webmail reader's proven path).
func bodyFromRaw(raw []byte) (content, bodyType string) {
	root := mime.ParseStructure(raw)
	if p := findBodyPart(root, "html"); p != nil {
		if txt, err := p.DecodedText(); err == nil {
			return txt, "HTML"
		}
	}
	if p := findBodyPart(root, "plain"); p != nil {
		if txt, err := p.DecodedText(); err == nil {
			return txt, "Text"
		}
	}
	return "", "Text"
}

// findBodyPart finds the first non-attachment text part of the given subtype.
func findBodyPart(p *mime.Part, subtype string) *mime.Part {
	if p == nil {
		return nil
	}
	if p.Type == "text" && p.Subtype == subtype && p.Disposition != "attachment" {
		return p
	}
	for _, c := range p.Children {
		if r := findBodyPart(c, subtype); r != nil {
			return r
		}
	}
	return nil
}

// itemSummary builds a summary <t:Message> for an indexed message in the given
// folder, shared by FindItem and SyncFolderItems. mailbox is the target mailbox SMTP
// when the folder lives in another mailbox (so the minted item id reopens it later);
// empty for the caller's own mailbox.
//
// The paperclip comes from the index row, not a per-row Store.HasAttachments query:
// the index column answers the same question and a listing must not pay a store query
// per row for a value it already carries.
func itemSummary(st *objectstore.Store, folderID int64, info objectstore.MessageInfo, mailbox string) oxews.Message {
	name, email := splitAddress(info.Sender)
	return oxews.BuildSummary(oxews.SummaryMeta{
		ItemID:         oxews.EncodeItemID(oxews.ItemID{FolderID: folderID, MessageID: info.ID, UID: info.UID, Mailbox: mailbox}),
		ChangeKey:      changeKey(st, info.ID),
		ItemClass:      storedClass(st, info.ID),
		Subject:        info.Subject,
		SenderName:     name,
		SenderEmail:    email,
		Received:       info.InternalDate,
		Size:           int(info.Size),
		IsRead:         info.Flags&objectstore.FlagSeen != 0,
		HasAttachments: info.HasAttachments,
	})
}

// summaryWith builds a listing row with the extended properties the request's
// shape asked for.
func summaryWith(st *objectstore.Store, folderID int64, info objectstore.MessageInfo, mailbox string, fields []extField) oxews.Message {
	m := itemSummary(st, folderID, info, mailbox)
	m.ExtendedProperties = readExtended(st, info.ID, fields)
	return m
}

// storedClass reads one message's class for a listing row. A summary row carries it
// so a client can tell a meeting request, a response or a cancellation from ordinary
// mail without opening the item. It costs one property read per row, the same order
// as the HasAttachments read the same summary already makes.
func storedClass(st *objectstore.Store, messageID int64) string {
	pv, err := st.GetMessageProperties(messageID, mapi.PrMessageClass)
	if err != nil {
		return ""
	}
	return itemClass(pv)
}

// itemClass returns a stored message's class.
func itemClass(props mapi.PropertyValues) string {
	if v, ok := props.Get(mapi.PrMessageClass); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// taskSummary builds a <t:Task> for FindItem on the Tasks folder from a stored
// object. The folder is small, so reading each task's shared properties for a
// complete summary is acceptable.
func taskSummary(st *objectstore.Store, folderID, objectID int64, mailbox string) oxews.Task {
	meta := oxews.ItemMeta{
		ItemID:    oxews.EncodeItemID(oxews.ItemID{FolderID: folderID, MessageID: objectID, Mailbox: mailbox}),
		ChangeKey: changeKey(st, objectID),
	}
	if msg, err := st.OpenMessage(objectID); err == nil {
		tk, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
		if err != nil {
			st.LogSwallowedError("ews.task_props", err)
		}
		return oxews.BuildTask(tk, meta)
	}
	return oxews.Task{ItemID: oxews.ItemIDElem{ID: meta.ItemID, ChangeKey: meta.ChangeKey}}
}

// buildNoteItem renders a stored sticky note as an EWS base <t:Item>.
func buildNoteItem(st *objectstore.Store, props mapi.PropertyValues, itemID, changeKey string) oxews.Item {
	return oxews.BuildNote(
		oxews.ItemMeta{ItemID: itemID, ChangeKey: changeKey},
		strProp(props, mapi.PrSubject),
		strProp(props, mapi.PrBody),
		noteKeywords(st, props),
		ntTime(props, mapi.PrLastModificationTime),
	)
}

// noteSummary builds a <t:Item> for FindItem on the Notes folder from a stored object.
func noteSummary(st *objectstore.Store, folderID, objectID int64, mailbox string) oxews.Item {
	itemID := oxews.EncodeItemID(oxews.ItemID{FolderID: folderID, MessageID: objectID, Mailbox: mailbox})
	key := changeKey(st, objectID)
	if msg, err := st.OpenMessage(objectID); err == nil {
		return buildNoteItem(st, msg.Props, itemID, key)
	}
	return oxews.Item{ItemID: oxews.ItemIDElem{ID: itemID, ChangeKey: key}, ItemClass: oxews.NoteClass}
}

// strProp reads a string (or []byte text) property as a string.
func strProp(props mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := props.Get(tag); ok {
		switch s := v.(type) {
		case string:
			return s
		case []byte:
			return string(s)
		}
	}
	return ""
}

// ntTime reads a PtSysTime property as a UTC time, or the zero time when absent.
func ntTime(props mapi.PropertyValues, tag mapi.PropTag) time.Time {
	if v, ok := props.Get(tag); ok {
		if nt, ok := v.(uint64); ok {
			return mapi.NTTimeToUnix(nt).UTC()
		}
	}
	return time.Time{}
}

// noteKeywords reads a message's category keywords (the shared multivalue named
// property).
func noteKeywords(st *objectstore.Store, props mapi.PropertyValues) []string {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameKeywords})
	if err != nil || ids[0] == 0 {
		return nil
	}
	if v, ok := props.Get(mapi.MakeTag(ids[0], mapi.PtMvUnicode)); ok {
		if cats, ok := v.([]string); ok {
			return cats
		}
	}
	return nil
}

// splitAddress splits a formatted originator ("Name <addr>") into name + email.
func splitAddress(s string) (name, email string) {
	if s == "" {
		return "", ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return a.Name, a.Address
	}
	// ParseAddress rejects a display name that is itself a bare address (an
	// unquoted '@', which the index emits for a sender with no display name, e.g.
	// "ops@x <ops@x>"); fall back to the angle-addr so the summary carries a clean
	// EmailAddress rather than the whole malformed string.
	if i := strings.LastIndex(s, "<"); i >= 0 {
		if j := strings.Index(s[i:], ">"); j > 1 {
			return "", strings.TrimSpace(s[i+1 : i+j])
		}
	}
	return "", s
}
