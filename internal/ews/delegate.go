package ews

import (
	"encoding/xml"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Delegate management (MS-OXWSDLGM). A mailbox's delegate list and the per-folder
// permissions that back it are configured here; the ROP logon path (send-on-behalf
// and per-folder enforcement) reads the same store state. v1 manages only the
// authenticated user's own mailbox: an operation naming another principal's mailbox
// is refused rather than silently acting on the caller's own list.

// --- request types (namespace-agnostic local-name tags, like the package's other
// request parsers, so a client's prefix/namespace choice does not matter) ---

// getDelegateRequest is the GetDelegate operation ([MS-OXWSDLGM] 2.2.4.4): the
// Mailbox names the principal whose delegate list is read, and IncludePermissions
// asks for each delegate's per-folder permission levels.
type getDelegateRequest struct {
	XMLName            xml.Name            `xml:"GetDelegate"`
	IncludePermissions bool                `xml:"IncludePermissions,attr"`
	Mailbox            delegateMailbox     `xml:"Mailbox"`
	UserIds            []delegateReqUserId `xml:"UserIds>UserId"`
}

// delegateMailbox is an EmailAddressType: the principal's SMTP address rides in the
// EmailAddress child (types namespace on the wire, matched namespace-agnostically).
type delegateMailbox struct {
	EmailAddress string `xml:"EmailAddress"`
}

// delegateReqUserId is a request-side UserIdType: only the PrimarySmtpAddress is
// consulted (the identity key the delegate list and folder ACLs are stored under).
type delegateReqUserId struct {
	PrimarySmtpAddress string `xml:"PrimarySmtpAddress"`
}

// containsFold reports whether list holds s under case-insensitive comparison, the
// same case-folded identity the ROP delegate-list check uses.
func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// --- response types (the top element declares the messages namespace; children
// inherit it as the default; t:DelegateUser carries the types namespace, and its
// own children inherit that) ---

// getDelegateResponse is the GetDelegate response ([MS-OXWSDLGM] 2.2.4.4). The
// outer ResponseClass/ResponseCode report the operation result; each
// DelegateUserResponseMessageType reports one delegate's result and payload.
type getDelegateResponse struct {
	XMLName                xml.Name                      `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetDelegateResponse"`
	ResponseClass          string                        `xml:"ResponseClass,attr"`
	ResponseCode           string                        `xml:"ResponseCode"`
	Messages               []delegateUserResponseMessage `xml:"ResponseMessages>DelegateUserResponseMessageType"`
	DeliverMeetingRequests string                        `xml:"DeliverMeetingRequests"`
}

type delegateUserResponseMessage struct {
	ResponseClass string        `xml:"ResponseClass,attr"`
	ResponseCode  string        `xml:"ResponseCode"`
	DelegateUser  *delegateUser `xml:"http://schemas.microsoft.com/exchange/services/2006/types DelegateUser"`
}

// delegateUser is a DelegateUserType. ReceiveCopiesOfMeetingMessages and
// ViewPrivateItems are always emitted (a strict client expects them present); v1
// does not model meeting-message routing or private-item visibility, so both report
// their conservative default of false. DelegatePermissions is omitted when the
// request set IncludePermissions=false.
type delegateUser struct {
	UserId                         delegateUserId       `xml:"UserId"`
	DelegatePermissions            *delegatePermissions `xml:"DelegatePermissions,omitempty"`
	ReceiveCopiesOfMeetingMessages bool                 `xml:"ReceiveCopiesOfMeetingMessages"`
	ViewPrivateItems               bool                 `xml:"ViewPrivateItems"`
}

type delegateUserId struct {
	PrimarySmtpAddress string `xml:"PrimarySmtpAddress"`
}

// delegatePermissions is a DelegatePermissionsType: the six standard delegate
// folders, each a DelegateFolderPermissionLevelType (None/Reviewer/Author/Editor/Custom).
type delegatePermissions struct {
	CalendarFolderPermissionLevel string `xml:"CalendarFolderPermissionLevel"`
	TasksFolderPermissionLevel    string `xml:"TasksFolderPermissionLevel"`
	InboxFolderPermissionLevel    string `xml:"InboxFolderPermissionLevel"`
	ContactsFolderPermissionLevel string `xml:"ContactsFolderPermissionLevel"`
	NotesFolderPermissionLevel    string `xml:"NotesFolderPermissionLevel"`
	JournalFolderPermissionLevel  string `xml:"JournalFolderPermissionLevel"`
}

// frightsToDelegateLevel maps a folder's frights mask to a
// DelegateFolderPermissionLevelType ([MS-OXWSDLGM] 2.2.5.2). The reverse mapping is
// lossy, so only an EXACT match with a canonical role snaps to a named level; any
// other combination is reported as Custom. Reporting the nearest named role instead
// would silently widen a custom grant on a client's read-modify-write cycle.
//
// The free/busy and contact bits are stripped first: every mailbox seeds a free/busy
// default, so a role grant often carries those ambient bits on top of the role. They
// are orthogonal to the role classification, and clearing them lets a role plus
// free/busy still report as that role rather than collapsing to Custom.
func frightsToDelegateLevel(r uint32) string {
	r &^= mapi.FrightsContact | mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed
	switch r {
	case 0:
		return "None"
	case mapi.RightsReviewer:
		return "Reviewer"
	case mapi.RightsAuthor:
		return "Author"
	case mapi.RightsEditor:
		return "Editor"
	default:
		return "Custom"
	}
}

// delegateFolders are the six well-known folders a DelegatePermissions block covers.
var delegateFolders = []int64{
	mapi.PrivateFIDCalendar, mapi.PrivateFIDTasks, mapi.PrivateFIDInbox,
	mapi.PrivateFIDContacts, mapi.PrivateFIDNotes, mapi.PrivateFIDJournal,
}

// folderGrants maps each delegate folder id to that folder's explicit per-user
// grants (lowercased username -> frights). It deliberately excludes the inherited
// "default"/"anonymous" members: a delegate's reported level is their OWN grant,
// never the universal free/busy default that every mailbox seeds.
type folderGrants map[int64]map[string]uint32

// collectFolderGrants reads the explicit per-user grants for every delegate folder.
func collectFolderGrants(st *objectstore.Store) (folderGrants, error) {
	grants := make(folderGrants, len(delegateFolders))
	for _, fid := range delegateFolders {
		entries, err := st.ListPermissions(fid)
		if err != nil {
			return nil, err
		}
		m := make(map[string]uint32, len(entries))
		for _, e := range entries {
			if e.MemberID <= 0 {
				continue // skip default (0) and anonymous (-1); only real members carry a row id
			}
			m[strings.ToLower(e.Name)] = e.Rights
		}
		grants[fid] = m
	}
	return grants, nil
}

// levelsFor reports one delegate's permission level on each of the six folders. The
// lookup is case-folded (lowercased) so a delegate-list entry and its permission
// rows match even when stored in different case, the same case-insensitive identity
// the ROP delegate-list check uses.
func (g folderGrants) levelsFor(delegate string) delegatePermissions {
	key := strings.ToLower(delegate)
	level := func(fid int64) string { return frightsToDelegateLevel(g[fid][key]) }
	return delegatePermissions{
		CalendarFolderPermissionLevel: level(mapi.PrivateFIDCalendar),
		TasksFolderPermissionLevel:    level(mapi.PrivateFIDTasks),
		InboxFolderPermissionLevel:    level(mapi.PrivateFIDInbox),
		ContactsFolderPermissionLevel: level(mapi.PrivateFIDContacts),
		NotesFolderPermissionLevel:    level(mapi.PrivateFIDNotes),
		JournalFolderPermissionLevel:  level(mapi.PrivateFIDJournal),
	}
}

// isOwnMailbox reports whether email names the caller's own mailbox. An absent
// address defaults to self; a present one matches either the authenticated user
// directly or any alias that resolves to the same maildir (mirroring the
// availability owner check).
func (s *Server) isOwnMailbox(sess *session, email string) bool {
	if email == "" || strings.EqualFold(email, sess.user) {
		return true
	}
	path, ok := s.accounts.Resolve(email)
	return ok && path == sess.mailbox
}

// handleGetDelegate answers GetDelegate: it returns the mailbox's delegate list,
// each delegate's per-folder permission levels (when IncludePermissions is set), and
// the meeting-request delivery scope. v1 serves only the caller's own mailbox.
func (s *Server) handleGetDelegate(w http.ResponseWriter, inner []byte, sess *session) {
	var req getDelegateRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetDelegate: invalid request", err)
		return
	}
	if !s.isOwnMailbox(sess, req.Mailbox.EmailAddress) {
		writeSOAPFault(w, "ErrorAccessDenied", "GetDelegate: managing another mailbox's delegates is not supported")
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)

	delegates, err := st.GetDelegates()
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	ds := readDelegateSettingsSafe(st)

	var grants folderGrants
	if req.IncludePermissions {
		if grants, err = collectFolderGrants(st); err != nil {
			s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
			return
		}
	}

	msgs := delegateMessages(delegates, requestedDelegates(req), grants, req.IncludePermissions, ds.Flags)

	writeResponse(w, getDelegateResponse{
		ResponseClass:          "Success",
		ResponseCode:           "NoError",
		Messages:               msgs,
		DeliverMeetingRequests: ds.DeliverMeetingRequests,
	})
}

func readDelegateSettingsSafe(st *objectstore.Store) objectstore.DelegateSettings {
	ds, err := st.GetDelegateSettings()
	if err != nil {
		return objectstore.DelegateSettings{DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe, Flags: map[string]objectstore.DelegateFlags{}}
	}
	return ds
}

// requestedDelegates reads the optional UserIds filter that narrows the result to
// specific delegates; an empty list means every delegate is returned.
func requestedDelegates(req getDelegateRequest) []string {
	var requested []string
	for _, u := range req.UserIds {
		if u.PrimarySmtpAddress != "" {
			requested = append(requested, u.PrimarySmtpAddress)
		}
	}
	return requested
}

// delegateMessages renders one response message per delegate. A requested
// delegate that is not on the list is reported per id, mirroring the
// per-delegate result model.
func delegateMessages(delegates, requested []string, grants folderGrants, includePermissions bool, flagMap map[string]objectstore.DelegateFlags) []delegateUserResponseMessage {
	msgs := make([]delegateUserResponseMessage, 0, len(delegates))
	found := make([]string, 0, len(requested))
	for _, d := range delegates {
		if len(requested) > 0 && !containsFold(requested, d) {
			continue
		}
		fl := flagMap[strings.ToLower(strings.TrimSpace(d))]
		du := &delegateUser{
			UserId:                         delegateUserId{PrimarySmtpAddress: d},
			ReceiveCopiesOfMeetingMessages: fl.ReceiveCopiesOfMeetingMessages,
			ViewPrivateItems:               fl.ViewPrivateItems,
		}
		if includePermissions {
			lv := grants.levelsFor(d)
			du.DelegatePermissions = &lv
		}
		msgs = append(msgs, delegateUserResponseMessage{
			ResponseClass: "Success",
			ResponseCode:  "NoError",
			DelegateUser:  du,
		})
		found = append(found, d)
	}
	for _, r := range requested {
		if !containsFold(found, r) {
			msgs = append(msgs, delegateUserResponseMessage{
				ResponseClass: "Error",
				ResponseCode:  "ErrorDelegateNotFound",
				DelegateUser:  &delegateUser{UserId: delegateUserId{PrimarySmtpAddress: r}},
			})
		}
	}
	return msgs
}

// --- delegate mutation (Add/Remove/Update) ---

// addDelegateRequest and updateDelegateRequest carry the delegates to add or
// re-permission; removeDelegateRequest carries bare UserIds.
type addDelegateRequest struct {
	XMLName                xml.Name          `xml:"AddDelegate"`
	Mailbox                delegateMailbox   `xml:"Mailbox"`
	DelegateUsers          []reqDelegateUser `xml:"DelegateUsers>DelegateUser"`
	DeliverMeetingRequests string            `xml:"DeliverMeetingRequests"`
}

type updateDelegateRequest struct {
	XMLName                xml.Name          `xml:"UpdateDelegate"`
	Mailbox                delegateMailbox   `xml:"Mailbox"`
	DelegateUsers          []reqDelegateUser `xml:"DelegateUsers>DelegateUser"`
	DeliverMeetingRequests string            `xml:"DeliverMeetingRequests"`
}

type removeDelegateRequest struct {
	XMLName xml.Name            `xml:"RemoveDelegate"`
	Mailbox delegateMailbox     `xml:"Mailbox"`
	UserIds []delegateReqUserId `xml:"UserIds>UserId"`
}

// reqDelegateUser is a request DelegateUser: the delegate's SMTP plus the per-folder
// levels to set. A folder absent from DelegatePermissions is left unchanged; a
// present level (including None) is written. An entirely absent DelegatePermissions
// block (nil) touches no folder.
type reqDelegateUser struct {
	UserId                         delegateReqUserId    `xml:"UserId"`
	DelegatePermissions            *delegatePermissions `xml:"DelegatePermissions"`
	ReceiveCopiesOfMeetingMessages *bool                `xml:"ReceiveCopiesOfMeetingMessages"`
	ViewPrivateItems               *bool                `xml:"ViewPrivateItems"`
}

// --- mutation response (a per-delegate result list; no DeliverMeetingRequests) ---

type delegateWriteResponse struct {
	XMLName       xml.Name
	ResponseClass string                 `xml:"ResponseClass,attr"`
	ResponseCode  string                 `xml:"ResponseCode"`
	Messages      []delegateWriteMessage `xml:"ResponseMessages>DelegateUserResponseMessageType"`
}

type delegateWriteMessage struct {
	ResponseClass string             `xml:"ResponseClass,attr"`
	ResponseCode  string             `xml:"ResponseCode"`
	MessageText   string             `xml:"MessageText,omitempty"`
	DelegateUser  *writeDelegateUser `xml:"http://schemas.microsoft.com/exchange/services/2006/types DelegateUser,omitempty"`
}

type writeDelegateUser struct {
	UserId delegateUserId `xml:"UserId"`
}

func delegateOK(addr string) delegateWriteMessage {
	return delegateWriteMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		DelegateUser: &writeDelegateUser{UserId: delegateUserId{PrimarySmtpAddress: addr}},
	}
}

func delegateErr(code, text, addr string) delegateWriteMessage {
	m := delegateWriteMessage{ResponseClass: "Error", ResponseCode: code, MessageText: text}
	if addr != "" {
		m.DelegateUser = &writeDelegateUser{UserId: delegateUserId{PrimarySmtpAddress: addr}}
	}
	return m
}

// delegateWriteFailed is soapFault's per-item counterpart, for a failure that
// concerns one delegate inside an otherwise successful response: the raw error
// is recorded server-side and the client is told only that something failed.
//
// MessageText is serialized straight to the caller, so passing err.Error() there
// hands a mailbox owner the store internals behind the failure, and, because
// nothing else on this path logs, leaves the operator with no record of it at
// all. Every other error in this file already goes through soapFault, which
// cannot be used here: it writes an envelope-level fault, and the rest of the
// batch still has to be reported.
func (s *Server) delegateWriteFailed(addr string, err error) delegateWriteMessage {
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelError,
		Subsystem: logging.EWS,
		Name:      "operation.fail",
		Fields:    logging.Fields{"code": "ErrorInternalServerError", "delegate": addr},
		Err:       err.Error(),
	})
	return delegateErr("ErrorInternalServerError", "an internal error occurred", addr)
}

func writeDelegateMutationResponse(w http.ResponseWriter, element string, msgs []delegateWriteMessage) {
	writeResponse(w, delegateWriteResponse{
		XMLName:       xml.Name{Space: nsMessages, Local: element},
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		Messages:      msgs,
	})
}

// delegateLevelToFrights maps a DelegateFolderPermissionLevelType to its frights
// mask. Only the three settable roles map to rights; None, Custom, and any
// unrecognized level clear the grant, Custom is not a writable role through this
// enum. The role constants already carry their implied bits and free/busy is left to
// the mailbox's default grant, so the mask is stored as-is (the read mapping strips
// the ambient free/busy bits back off).
func delegateLevelToFrights(level string) uint32 {
	switch level {
	case "Editor":
		return mapi.RightsEditor
	case "Reviewer":
		return mapi.RightsReviewer
	case "Author":
		return mapi.RightsAuthor
	default: // None, Custom, or unrecognized
		return 0
	}
}

// writeDelegateGrants applies a delegate's per-folder levels to the mailbox's folder
// ACLs. A folder absent from the request (empty level) is left unchanged; a present
// level upserts the delegate's grant on that folder (None/Custom clear it to zero).
func writeDelegateGrants(st *objectstore.Store, username string, dp *delegatePermissions) error {
	if dp == nil {
		return nil
	}
	for _, fl := range []struct {
		fid   int64
		level string
	}{
		{mapi.PrivateFIDCalendar, dp.CalendarFolderPermissionLevel},
		{mapi.PrivateFIDTasks, dp.TasksFolderPermissionLevel},
		{mapi.PrivateFIDInbox, dp.InboxFolderPermissionLevel},
		{mapi.PrivateFIDContacts, dp.ContactsFolderPermissionLevel},
		{mapi.PrivateFIDNotes, dp.NotesFolderPermissionLevel},
		{mapi.PrivateFIDJournal, dp.JournalFolderPermissionLevel},
	} {
		if fl.level == "" {
			continue
		}
		if err := st.ModifyPermissions(fl.fid, false, []objectstore.PermissionChange{
			{Op: objectstore.PermAdd, Username: username, Rights: delegateLevelToFrights(fl.level)},
		}); err != nil {
			return err
		}
	}
	return nil
}

// indexFold returns the index of the first case-insensitive match of s in list, or -1.
func indexFold(list []string, s string) int {
	for i, v := range list {
		if strings.EqualFold(v, s) {
			return i
		}
	}
	return -1
}

// handleAddDelegate adds delegates to the mailbox's delegate list and writes their
// per-folder grants. A delegate already on the list reports ErrorDelegateAlreadyExists
// and an entry with no address ErrorDelegateNoUser. The delegate identity is stored
// verbatim in both the list and the folder ACLs (the case-folded list match and the
// NOCASE permission column keep the two in agreement with the ROP enforcement path).
// v1 manages only the caller's own mailbox.
func (s *Server) handleAddDelegate(w http.ResponseWriter, inner []byte, sess *session) {
	var req addDelegateRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "AddDelegate: invalid request", err)
		return
	}
	if !validOptionalDeliverScope(req.DeliverMeetingRequests) {
		s.soapFault(w, "ErrorInvalidRequest", "AddDelegate: invalid DeliverMeetingRequests", nil)
		return
	}
	if !s.isOwnMailbox(sess, req.Mailbox.EmailAddress) {
		writeSOAPFault(w, "ErrorAccessDenied", "AddDelegate: managing another mailbox's delegates is not supported")
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	list, err := st.GetDelegates()
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}

	msgs, added := s.grantNewDelegates(st, sess.user, list, req.DelegateUsers)
	// The list and send-on-behalf are updated inside one transaction from current
	// store state, matching NSPI ModLinkAtt semantics.
	err = st.UpdatePublicDelegates(func(cur []string) []string {
		for _, addr := range added {
			if !containsFold(cur, addr) {
				cur = append(cur, addr)
			}
		}
		return cur
	})
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	if err := saveDelegateFlagsAndScope(st, req.DeliverMeetingRequests, req.DelegateUsers, added); err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	writeDelegateMutationResponse(w, "AddDelegateResponse", msgs)
}

// delegateInScope reports whether addr is an account of the caller's own
// organization. A delegate gains send-on-behalf and the store-open right, which
// the mailbox surfaces keep inside the organization, so an address of another
// organization or of no account is never made a delegate. The caller themself
// is refused too, since a mailbox is no delegate of itself.
func (s *Server) delegateInScope(caller, addr string) bool {
	if strings.EqualFold(strings.TrimSpace(caller), strings.TrimSpace(addr)) {
		return false
	}
	reach, err := directory.MayReach(s.accounts, caller, addr)
	return err == nil && reach
}

// grantNewDelegates writes the folder grants of each requested delegate not yet on
// list and returns the per-user response messages and the addresses to add. The
// grants are written before the list entry, so a grant failure leaves no
// half-configured delegate on the list.
func (s *Server) grantNewDelegates(st *objectstore.Store, caller string, list []string, users []reqDelegateUser) ([]delegateWriteMessage, []string) {
	msgs := make([]delegateWriteMessage, 0, len(users))
	var added []string
	for _, du := range users {
		addr := du.UserId.PrimarySmtpAddress
		switch {
		case addr == "":
			msgs = append(msgs, delegateErr("ErrorDelegateNoUser", "No user specified", ""))
			continue
		case containsFold(list, addr) || containsFold(added, addr):
			msgs = append(msgs, delegateErr("ErrorDelegateAlreadyExists", "Delegate already exists", addr))
			continue
		case !s.delegateInScope(caller, addr):
			msgs = append(msgs, delegateErr("ErrorDelegateNoUser", "The delegate does not map to a user in this organization", addr))
			continue
		}
		if err := writeDelegateGrants(st, addr, du.DelegatePermissions); err != nil {
			msgs = append(msgs, s.delegateWriteFailed(addr, err))
			continue
		}
		added = append(added, addr)
		msgs = append(msgs, delegateOK(addr))
	}
	return msgs, added
}

// handleRemoveDelegate removes delegates from the mailbox's delegate list. A delegate
// not on the list reports ErrorDelegateNotFound. Removal revokes the send-on-behalf
// right and delegate-list store-open, but leaves any explicit folder grants in place
// (those are independent shares, not part of the delegate designation). v1 manages
// only the caller's own mailbox.
func (s *Server) handleRemoveDelegate(w http.ResponseWriter, inner []byte, sess *session) {
	var req removeDelegateRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "RemoveDelegate: invalid request", err)
		return
	}
	if !s.isOwnMailbox(sess, req.Mailbox.EmailAddress) {
		writeSOAPFault(w, "ErrorAccessDenied", "RemoveDelegate: managing another mailbox's delegates is not supported")
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	// Remove delegates and their paired send-on-behalf grants atomically; only
	// addresses removed from the delegate list are stripped from send-on-behalf.
	var msgs []delegateWriteMessage
	var removed []string
	pass := 0
	err = st.UpdatePublicDelegates(func(list []string) []string {
		pass++
		if pass == 1 {
			msgs, list, removed = removeDelegates(list, req.UserIds)
			return list
		}
		return stripAddressesFold(list, removed)
	})
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	if len(removed) > 0 {
		if dsErr := removeDelegateFlags(st, removed); dsErr != nil {
			s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", dsErr)
			return
		}
	}
	writeDelegateMutationResponse(w, "RemoveDelegateResponse", msgs)
}

// removeDelegates drops each named user from list and returns per-user messages,
// the remaining list, and the addresses actually removed.
func removeDelegates(list []string, users []delegateReqUserId) ([]delegateWriteMessage, []string, []string) {
	msgs := make([]delegateWriteMessage, 0, len(users))
	var removed []string
	for _, uid := range users {
		addr := uid.PrimarySmtpAddress
		if addr == "" {
			msgs = append(msgs, delegateErr("ErrorDelegateNoUser", "No user specified", ""))
			continue
		}
		idx := indexFold(list, addr)
		if idx < 0 {
			msgs = append(msgs, delegateErr("ErrorDelegateNotFound", "Delegate not found", addr))
			continue
		}
		removed = append(removed, list[idx])
		list = append(list[:idx], list[idx+1:]...)
		msgs = append(msgs, delegateOK(addr))
	}
	return msgs, list, removed
}

func stripAddressesFold(list, targets []string) []string {
	if len(targets) == 0 {
		return list
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		if !containsFold(targets, entry) {
			out = append(out, entry)
		}
	}
	return out
}

// handleUpdateDelegate rewrites the per-folder grants of delegates already on the
// list. A delegate not on the list reports ErrorDelegateNotFound. It changes only
// permissions, so the list membership is left untouched. v1 manages only the caller's
// own mailbox.
func (s *Server) handleUpdateDelegate(w http.ResponseWriter, inner []byte, sess *session) {
	var req updateDelegateRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateDelegate: invalid request", err)
		return
	}
	if !validOptionalDeliverScope(req.DeliverMeetingRequests) {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateDelegate: invalid DeliverMeetingRequests", nil)
		return
	}
	if !s.isOwnMailbox(sess, req.Mailbox.EmailAddress) {
		writeSOAPFault(w, "ErrorAccessDenied", "UpdateDelegate: managing another mailbox's delegates is not supported")
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	list, err := st.GetDelegates()
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}

	msgs, updatedAddrs := s.applyUpdateDelegateUsers(st, list, req.DelegateUsers)
	if err := saveDelegateFlagsAndScope(st, req.DeliverMeetingRequests, req.DelegateUsers, updatedAddrs); err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	writeDelegateMutationResponse(w, "UpdateDelegateResponse", msgs)
}

func (s *Server) applyUpdateDelegateUsers(st *objectstore.Store, list []string, users []reqDelegateUser) ([]delegateWriteMessage, []string) {
	msgs := make([]delegateWriteMessage, 0, len(users))
	var updatedAddrs []string
	for i := range users {
		du := users[i]
		addr := du.UserId.PrimarySmtpAddress
		switch {
		case addr == "":
			msgs = append(msgs, delegateErr("ErrorDelegateNoUser", "No user specified", ""))
			continue
		case !containsFold(list, addr):
			msgs = append(msgs, delegateErr("ErrorDelegateNotFound", "Delegate not found", addr))
			continue
		}
		if err := writeDelegateGrants(st, addr, du.DelegatePermissions); err != nil {
			msgs = append(msgs, s.delegateWriteFailed(addr, err))
			continue
		}
		updatedAddrs = append(updatedAddrs, addr)
		msgs = append(msgs, delegateOK(addr))
	}
	return msgs, updatedAddrs
}

func validOptionalDeliverScope(scope string) bool {
	trimmed := strings.TrimSpace(scope)
	return trimmed == "" || objectstore.ValidDeliverMeetingRequests(trimmed)
}

func saveDelegateFlagsAndScope(st *objectstore.Store, scope string, users []reqDelegateUser, allowedAddrs []string) error {
	trimmedScope := strings.TrimSpace(scope)
	if trimmedScope == "" && !hasDelegateFlagUpdate(users, allowedAddrs) {
		return nil
	}
	return st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
		if trimmedScope != "" {
			ds.DeliverMeetingRequests = trimmedScope
		}
		applyReqDelegateFlags(ds, users, allowedAddrs)
	})
}

func hasDelegateFlagUpdate(users []reqDelegateUser, allowedAddrs []string) bool {
	for i := range users {
		u := users[i]
		if !containsFold(allowedAddrs, u.UserId.PrimarySmtpAddress) {
			continue
		}
		if u.ReceiveCopiesOfMeetingMessages != nil || u.ViewPrivateItems != nil {
			return true
		}
	}
	return false
}

func applyReqDelegateFlags(ds *objectstore.DelegateSettings, users []reqDelegateUser, allowedAddrs []string) {
	for i := range users {
		u := users[i]
		addr := strings.TrimSpace(u.UserId.PrimarySmtpAddress)
		if !containsFold(allowedAddrs, addr) {
			continue
		}
		key := strings.ToLower(addr)
		cur := ds.Flags[key]
		if u.ReceiveCopiesOfMeetingMessages != nil {
			cur.ReceiveCopiesOfMeetingMessages = *u.ReceiveCopiesOfMeetingMessages
		}
		if u.ViewPrivateItems != nil {
			cur.ViewPrivateItems = *u.ViewPrivateItems
		}
		ds.Flags[key] = cur
	}
}

func removeDelegateFlags(st *objectstore.Store, removed []string) error {
	return st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
		for i := range removed {
			delete(ds.Flags, strings.ToLower(strings.TrimSpace(removed[i])))
		}
	})
}

func canViewPrivateInMailbox(st *objectstore.Store, user string, isOwn bool) bool {
	if isOwn || st == nil {
		return true
	}
	allowed, err := st.DelegateCanViewPrivate(user)
	return err == nil && allowed
}

func isPrivateMessage(st *objectstore.Store, msgID int64) bool {
	if msgID <= 0 || st == nil {
		return false
	}
	props, err := st.GetMessageProperties(msgID, mapi.PrSensitivity)
	return err == nil && longProp(props, mapi.PrSensitivity) >= 2
}

func checkPrivateItemAccess(st *objectstore.Store, mailbox, user string, msgID int64) string {
	if mailbox == publicMailboxToken || canViewPrivateInMailbox(st, user, false) {
		return ""
	}
	if isPrivateMessage(st, msgID) {
		return "ErrorAccessDenied"
	}
	return ""
}
