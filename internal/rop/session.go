// Package rop implements the EMSMDB ROP layer ([MS-OXCROPS]) over the MAPI
// object store. It owns the per-session object/handle table and the per-ROP
// dispatch that the MAPI/HTTP Execute request drives. v1 targets the
// online-mode mail read core: this increment implements Logon and Release;
// folder/table browse, message read, and stream/attachment read follow.
package rop

import (
	"slices"
	"strings"
	"sync"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
)

// objKind classifies the server object behind a handle. The message + stream/
// attachment increments add further kinds.
type objKind uint8

const (
	kindLogon         objKind = iota // an open mailbox store (the logon root)
	kindFolder                       // an opened folder
	kindTable                        // a contents, hierarchy, or attachment table
	kindMessage                      // an opened message
	kindStream                       // an open property stream
	kindAttachment                   // an opened attachment
	kindNewMessage                   // a message being composed in memory (pre-save)
	kindSync                         // an ICS/FastTransfer sync context
	kindUploadMessage                // an ICS-imported message awaiting its body + save
	kindFastUpload                   // a FastTransfer destination feeding an upload message
	kindAttachWrite                  // a created attachment being filled (CreateAttachment → SaveChangesAttachment)
	kindEmbedded                     // a message encapsulated in an attachment, opened via OpenEmbeddedMessage
	kindSubscription                 // a RopRegisterNotification interest in mailbox events
)

// attachWrite is an attachment created on an open message and accumulating its
// properties before SaveChangesAttachment persists them. CreateAttachment inserts
// the (empty) row up front so the attach number can be assigned and returned, then
// SetProperties buffers the payload/filename into pending and SaveChangesAttachment
// flushes it to the stored row. messageID is the parent so the parent can be
// marked touched (its change number advances on the message's own save, not here).
//
// inMem is non-nil when the parent message is still being composed (not yet
// persisted): there is no store row to attach to, so the attachment is staged in
// the parent's newMessageState and written together when SaveChangesMessage calls
// CreateMessage. In that mode messageID/attachmentID are unset and
// SaveChangesAttachment merges pending into inMem.props rather than the store.
type attachWrite struct {
	messageID      int64
	attachmentID   int64
	attachNum      uint32
	pending        mapi.PropertyValues
	pendingDeletes []mapi.PropTag
	inMem          *newAttachment
}

// embeddedMessage is a message encapsulated in an attachment (a message/rfc822
// part, PR_ATTACH_METHOD = afEmbeddedMessage). hermEX stores the embedded message
// as the raw RFC822 bytes in the parent attachment's PR_ATTACH_DATA_BIN rather
// than as a recursive store row; OpenEmbeddedMessage imports those bytes into msg
// to serve reads, and a compose/edit exports msg back into the parent attachment.
//
// writeback is the parent created-attachment a composed (MAPI_CREATE) embedded
// message exports itself into on SaveChangesMessage: the export bytes, method, and
// MIME tag are buffered into the attachment's pending bag, which the client's
// SaveChangesAttachment then persists through the ordinary attachment write path.
//
// parent is the opened attachment object an embedded message opened over a STORED
// attachment writes itself back into. SaveChangesMessage re-exports the message
// and writes the attachment row in place. It is set only when the open carried
// MAPI_MODIFY and the attachment has a store row, so an embedded message under
// another embedded message (which has no row of its own) stays read-only.
//
// With both nil the embedded message is read-only and SetProperties on it is
// refused, so a client is told the edit cannot be kept at the moment it writes.
type embeddedMessage struct {
	msg       *oxcmail.Message
	writeback *attachWrite
	parent    *object
}

// writable reports whether an embedded message has somewhere to be saved.
func (e *embeddedMessage) writable() bool {
	return e != nil && (e.writeback != nil || e.parent != nil)
}

// newAttachment is an attachment staged on a not-yet-persisted compose message.
// CreateAttachment assigns its attachNum (per-message MAX+1, mirroring the store)
// and stamps the opening properties; SaveChangesAttachment merges the client's
// filename/payload into props; SaveChangesMessage hands the whole set to
// CreateMessage, which writes the attachment rows.
type newAttachment struct {
	attachNum uint32
	props     mapi.PropertyValues
}

// object is a server-side MAPI object referenced by a uint32 handle. Fields are
// populated per kind: a logon holds the open mailbox store, a folder its
// objectstore id, a table its in-memory row snapshot and column set, a message
// its objectstore id, a stream its in-memory bytes and read cursor, an
// attachment its property bag.
type object struct {
	kind           objKind
	store          *objectstore.Store            // kindLogon, and inherited by every child object
	folderID       int64                         // kindFolder
	rights         rightsResolver                // kindFolder: the caller's rights, for PidTagRights and PidTagAccess
	readOverlay    func(*mapi.PropertyValues)    // kindMessage: optional per-user read-flag overlay on public stores
	logon          *logonIdentity                // kindLogon: who the store was opened as
	logonSlot      uint8                         // kindLogon: wire LogonId slot used at RopLogon
	table          *tableState                   // kindTable
	messageID      int64                         // kindMessage
	openedCN       uint64                        // kindMessage: change_number snapshot at RopOpenMessage
	pendingProps   mapi.PropertyValues           // kindMessage: in-place edits buffered until SaveChangesMessage
	pendingDeletes []mapi.PropTag                // kindMessage: property removals buffered until SaveChangesMessage
	touched        bool                          // kindMessage: an attachment add/delete dirtied the message (bump CN on save)
	attachW        *attachWrite                  // kindAttachWrite
	embedded       *embeddedMessage              // kindEmbedded
	stream         *streamState                  // kindStream
	attachProps    mapi.PropertyValues           // kindAttachment
	attachID       int64                         // kindAttachment: the stored attachment row, 0 when the parent is not a stored message
	attachPos      int                           // kindAttachment: the position among the message's attachments, which the record key is computed from
	attachParent   *object                       // kindAttachment: the opened parent message, for the write gate and the change-number bump
	newMsg         *newMessageState              // kindNewMessage
	fastSrc        fastTransferSource            // kindSync: what GetBuffer drains
	stateSink      stateStreamSink               // kindSync: what the state-stream ROPs populate
	upload         *objectstore.UploadCollector  // kindSync (upload): the import target
	uploadMsg      *objectstore.UploadMessage    // kindUploadMessage: the message being imported
	msgCollector   *objectstore.MessageCollector // kindFastUpload: the body parser
	sub            subscription                  // kindSubscription: the registered notification interest
	subSnapshot    folderSnapshot                // kindSubscription (folder/message scope): the subscribed folder's poll baseline
	subFolders     map[int64]folderSnapshot      // kindSubscription (whole-store): a per-folder message baseline, refreshed as folders come and go
	subFolderMeta  map[int64]folderMeta          // kindSubscription (whole-store): a per-folder (parent, total, unread) baseline for folder-hierarchy events
}

// newMessageState accumulates a message being composed over the ROP write
// sequence: CreateMessage opens it, SetProperties merges into props,
// ModifyRecipients replaces recipients, CreateAttachment stages attachments, and
// SaveChangesMessage persists it (with its attachments) via
// objectstore.CreateMessage. It is in memory until the first save; savedID then
// holds the persisted message EID so a re-save updates in place rather than
// inserting a duplicate.
type newMessageState struct {
	folderID    int64
	props       mapi.PropertyValues
	recipients  []mapi.PropertyValues
	attachments []*newAttachment // staged before the first save (compose-with-attachment)
	saved       bool
	savedID     int64
}

// Session is one MAPI/HTTP session's object/handle table, the analogue of a
// per-logon object graph. It is created on Connect and closed on Disconnect.
//
// Execute requests are serialized by the MAPI/HTTP sequence cookie, but a
// NotificationWait long-poll runs on a parallel connection without that cookie,
// concurrently with an Execute. mu therefore guards the object table, the snapshots,
// and the pending queue: Dispatch, PollForChange, and Close each take it at their
// boundary, while the internal alloc/get/release/poll helpers assume the caller
// already holds it.
//
// accounts and owner are the submit context: the recipient directory the MTA
// bridge resolves against and the session owner's SMTP address (the From of a
// submitted message). They are nil/empty for a read-only session (the read-core
// tests), in which case RopSubmitMessage reports MAPI_E_NO_SUPPORT.
type Session struct {
	mu       sync.Mutex
	mailbox  string
	accounts directory.Accounts
	owner    string
	spool    *relay.Spool // outbound relay queue for external recipients; nil sends local-only
	handles  map[uint32]*object
	next     uint32
	pending  []queuedNotify // notifications awaiting delivery in an Execute response (the notify drain)

	// delegateCallers registers the logons that opened a mailbox the caller does
	// not own. The key is the open store (objectstore.Open mints a fresh *Store per
	// logon, so two logons never collide); the value is the caller's normalized
	// (primary-SMTP) identity, against which the caller's folder permissions are
	// resolved. A store ABSENT from the map is an owner logon with unrestricted
	// access, the common case, so owner sessions carry no entry and the gate is a
	// map-miss (the regression-safe default). Populated at delegate logon, dropped
	// when the logon store closes (release/Close).
	delegateCallers map[*objectstore.Store]string

	// delegateOwners records, for each delegate logon, the SMTP address of the
	// mailbox owner (the Essdn target). It is the sent-representing identity a
	// send-on-behalf message goes out From, keyed by the same store as
	// delegateCallers and dropped alongside it. An owner logon carries no entry.
	delegateOwners map[*objectstore.Store]string

	// logger records the operations the transport's access log cannot show. One
	// HTTP POST carries an arbitrary batch of ROPs, so a per-request event says
	// nothing about which folder was re-permissioned or which caller was refused.
	// Nil is a no-op (Logger.Emit is nil-safe).
	logger *logging.Logger

	router          *cluster.Router
	wrongServerAt   map[string][]time.Time
	archiveResolver directory.ArchiveResolver
	archiveStores   map[*objectstore.Store]int64
	publicFolderSvc *publicfolder.Service
	publicStores    map[*objectstore.Store]string
	publicLogonIDs  map[uint8]bool
	hostname        string
	irmProvider     irm.Provider
	backoffPolicy   BackoffPolicy
	busyBackoff     *BackoffAdvice
	watchCh         chan struct{}

	// locale is the language and code page the client connected with.
	locale Locale

	// logonID is the LogonId of the ROP being dispatched, which a response that
	// carries one echoes.
	logonID uint8
}

// Locale is the code page and the two language ids a client connects with: the
// DefaultCodePage, LcidString and LcidSort of a MAPI/HTTP Connect request
// ([MS-OXCMAPIHTTP] 2.2.4.1.1) and the cpid, lcid_string and lcid_sort of
// EcDoConnectEx ([MS-OXCRPC] 3.1.4.1). A zero field is one the client did not
// give.
type Locale struct {
	CodePage, LCIDString, LCIDSort uint32
}

// SessionOption configures an optional Session dependency at construction.
type SessionOption func(*Session)

// WithLocale supplies the locale the client connected with, which a logon reports
// as its locale properties. Without it those properties are not served.
func WithLocale(l Locale) SessionOption {
	return func(s *Session) { s.locale = l }
}

// WithSpool supplies the outbound relay spool a submitted message's external
// recipients are queued into. Without it, external recipients are not relayed.
func WithSpool(sp *relay.Spool) SessionOption {
	return func(s *Session) { s.spool = sp }
}

// WithLogger supplies the central logger the session records permission changes and
// authorization denials through. Without it those operations are unrecorded.
func WithLogger(l *logging.Logger) SessionOption {
	return func(s *Session) { s.logger = l }
}

// WithClusterRouter supplies the cluster router used by RopLogon to emit
// ecWrongServer redirects for remote mailboxes.
func WithClusterRouter(r *cluster.Router) SessionOption {
	return func(s *Session) { s.router = r }
}

// WithArchiveResolver supplies the Online Archive resolver used by RopLogon
// to resolve secondary archive ESSDNs into store paths and quotas.
func WithArchiveResolver(r directory.ArchiveResolver) SessionOption {
	return func(s *Session) { s.archiveResolver = r }
}

// WithPublicFolders supplies the tenant-isolated public-folder service used by
// public RopLogon sessions.
func WithPublicFolders(svc *publicfolder.Service) SessionOption {
	return func(s *Session) { s.publicFolderSvc = svc }
}

// WithHostname configures the local server FQDN advertised in RopGetOwningServers
// and RopPublicFolderIsGhosted responses.
func WithHostname(hostname string) SessionOption {
	return func(s *Session) { s.hostname = strings.TrimSpace(hostname) }
}

// WithBackoffPolicy attaches a server-side RopBackoff policy to the session.
func WithBackoffPolicy(p BackoffPolicy) SessionOption {
	return func(s *Session) { s.backoffPolicy = p }
}

// SetRouter wires or replaces the cluster router on an active session.
func (s *Session) SetRouter(r *cluster.Router) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.router = r
	s.mu.Unlock()
}

// NewSession builds an empty session bound to a mailbox maildir path. accounts
// and owner supply the submit context (see Session); pass nil/"" for a read-only
// session. The store is not opened until RopLogon.
func NewSession(mailbox string, accounts directory.Accounts, owner string, opts ...SessionOption) *Session {
	s := &Session{
		mailbox: mailbox, accounts: accounts, owner: owner,
		handles:         make(map[uint32]*object),
		next:            1,
		delegateCallers: make(map[*objectstore.Store]string),
		delegateOwners:  make(map[*objectstore.Store]string),
		wrongServerAt:   make(map[string][]time.Time),
		archiveStores:   make(map[*objectstore.Store]int64),
		publicStores:    make(map[*objectstore.Store]string),
		publicLogonIDs:  make(map[uint8]bool),
		watchCh:         make(chan struct{}),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// MailboxDir reports the session's mailbox directory.
func (s *Session) MailboxDir() string { return s.mailbox }

// WatchedDirs returns all mailbox directories this session currently holds open
// (primary, delegate, archive, and public stores) in deterministic sorted order.
func (s *Session) WatchedDirs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]struct{})
	addDir := func(d string) {
		if d != "" {
			seen[d] = struct{}{}
		}
	}
	addDir(s.mailbox)
	for st := range s.delegateCallers {
		addDir(st.Dir())
	}
	for st := range s.archiveStores {
		addDir(st.Dir())
	}
	for st := range s.publicStores {
		addDir(st.Dir())
	}
	dirs := make([]string, 0, len(seen))
	for d := range seen {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	return dirs
}

// WatchChanged returns a channel closed whenever the session opens or closes a store,
// allowing long-polls to dynamically add/drop push registrations.
func (s *Session) WatchChanged() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watchCh
}

func (s *Session) notifyWatchChanged() {
	if s.watchCh != nil {
		close(s.watchCh)
	}
	s.watchCh = make(chan struct{})
}

// alloc registers an object under a fresh handle and returns the handle. Handles
// start at 1 so that 0 and the 0xFFFFFFFF null-handle sentinel are never minted.
func (s *Session) alloc(o *object) uint32 {
	h := s.next
	s.next++
	s.handles[h] = o
	return h
}

// get returns the object behind a handle, or nil when the handle is unknown
// (including the 0xFFFFFFFF null handle).
func (s *Session) get(h uint32) *object { return s.handles[h] }

// openFolder resolves a handle to a store-bound folder object, the check almost
// every folder ROP opens with. ok is false when the handle names something else,
// in which case the error response is written here rather than at each call
// site.
//
// errIndex is the handle index the error response carries, which is hindex for
// most ROPs but the output index for the ones that allocate a new handle.
func (s *Session) openFolder(out *ext.Push, ropID uint8, handles []uint32, hindex, errIndex uint8) (*object, bool) {
	folder := s.get(handleAt(handles, hindex))
	if folder == nil || folder.kind != kindFolder || folder.store == nil {
		writeErr(out, ropID, errIndex, ecError)
		return nil, false
	}
	return folder, true
}

// openLogon resolves a handle to a store-bound logon object, which is what every
// store-level ROP acts on.
func (s *Session) openLogon(out *ext.Push, ropID uint8, handles []uint32, hindex, errIndex uint8) (*object, bool) {
	logon := s.get(handleAt(handles, hindex))
	if logon == nil || logon.kind != kindLogon || logon.store == nil {
		writeErr(out, ropID, errIndex, ecError)
		return nil, false
	}
	return logon, true
}

// openMessage resolves a handle to a store-bound message object, the counterpart
// of openFolder for the ROPs that act on an opened (not composed) message.
func (s *Session) openMessage(out *ext.Push, ropID uint8, handles []uint32, hindex, errIndex uint8) (*object, bool) {
	msg := s.get(handleAt(handles, hindex))
	if msg == nil || msg.kind != kindMessage || msg.store == nil {
		writeErr(out, ropID, errIndex, ecError)
		return nil, false
	}
	return msg, true
}

// persistedMessageID returns the store message id behind a message object when it
// refers to a row that already exists, an opened message, or a compose message
// after its first save, so attachment writes can target the real message. It
// reports false for a compose message still in memory (no row yet) or a non-message
// object.
func persistedMessageID(o *object) (int64, bool) {
	switch o.kind {
	case kindMessage:
		return o.messageID, true
	case kindNewMessage:
		if o.newMsg != nil && o.newMsg.saved {
			return o.newMsg.savedID, true
		}
	}
	return 0, false
}

// release frees a handle, closing the mailbox store if it was a logon root and
// dropping any delegate authorization the logon carried.
func (s *Session) release(h uint32) {
	o := s.handles[h]
	if o == nil {
		return
	}
	if o.kind == kindLogon && o.store != nil {
		delete(s.delegateCallers, o.store)
		delete(s.delegateOwners, o.store)
		delete(s.archiveStores, o.store)
		delete(s.publicStores, o.store)
		delete(s.publicLogonIDs, o.logonSlot)
		s.closeStore(o.store)
		s.notifyWatchChanged()
	}
	delete(s.handles, h)
}

// storeClose closes a mailbox store; a package variable so a test can make the
// close fail, which a real store does only on a database or file-system error.
var storeClose = (*objectstore.Store).Close

// closeStore closes a mailbox store the session is done with. A failed close is
// recorded rather than returned: it happens on a release or after a refusal has
// already been decided, so it must not replace the answer the client gets.
func (s *Session) closeStore(st *objectstore.Store) {
	if err := storeClose(st); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.MAPI, Name: "store.close.fail",
			User: s.owner, Fields: logging.Fields{"mailbox": st.Dir()}, Err: err.Error(),
		})
	}
}

// authorize reports whether the logon that owns store may exercise the need rights
// on folderID. An owner logon (store not registered in delegateCallers) is
// unrestricted, it short-circuits to granted without consulting the permission
// table, because the owner holds no permission row of their own and routing them
// through ResolvePermission would fall to the (empty) default grant and lock them
// out of their own mailbox. A delegate logon resolves the caller's effective folder
// rights and checks that they include every requested bit. need is one or a union
// of mapi.Frights* bits.
func (s *Session) authorize(store *objectstore.Store, folderID int64, need uint32) (bool, error) {
	rights, unrestricted, err := s.effectiveRights(store, folderID)
	if err != nil {
		return false, err
	}
	if unrestricted {
		return true, nil
	}
	return rights&need == need, nil
}

func (s *Session) effectiveRights(store *objectstore.Store, folderID int64) (rights uint32, unrestricted bool, err error) {
	if dom, isPublic := s.publicStores[store]; isPublic && dom != "" {
		return s.publicFolderRights(store, folderID)
	}
	caller, delegate := s.delegateCallers[store]
	if !delegate {
		return mapi.RightsAll, true, nil
	}
	r, err := store.ResolvePermission(folderID, caller)
	return r, false, err
}

func (s *Session) publicFolderRights(store *objectstore.Store, folderID int64) (uint32, bool, error) {
	caller := strings.ToLower(strings.TrimSpace(s.owner))
	r, err := store.ResolvePermission(folderID, caller)
	if err != nil {
		return 0, false, err
	}
	if folderID < int64(mapi.PublicFIDUnassignedStart) {
		// Structural skeleton containers are browsable by authenticated domain users.
		r |= mapi.FrightsVisible
	}
	return r, false, nil
}

func (s *Session) authorizeMessageOp(store *objectstore.Store, folderID, msgID int64, needAny, needOwned uint32) (bool, error) {
	rights, unrestricted, err := s.effectiveRights(store, folderID)
	if err != nil {
		return false, err
	}
	if unrestricted || rights&needAny == needAny {
		return true, nil
	}
	if dom, isPublic := s.publicStores[store]; !isPublic || dom == "" || needOwned == 0 {
		return false, nil
	}
	meta, err := store.MessagePostMeta(msgID)
	if err != nil {
		return false, err
	}
	if needOwned == mapi.FrightsDeleteOwned {
		return objectstore.CanDeleteMessage(rights, meta.Creator, s.owner), nil
	}
	return objectstore.CanEditMessage(rights, meta.Creator, s.owner), nil
}

// denyMessageWrite gates a per-message mutation against folder Any/Owned rights.
func (s *Session) denyMessageWrite(out *ext.Push, ropID, hindex uint8, store *objectstore.Store, folderID, msgID int64, needAny, needOwned uint32) bool {
	ok, err := s.authorizeMessageOp(store, folderID, msgID, needAny, needOwned)
	if err != nil {
		writeErr(out, ropID, hindex, ecError)
		return true
	}
	if !ok {
		s.logAuthzDeny(ropID, store, folderID, needAny)
		writeErr(out, ropID, hindex, ecAccessDenied)
		return true
	}
	return false
}

// writeStoreErr handles a store error, emitting RopBackoff (0xF9) and stopping
// the batch on SQLITE_BUSY/database-locked instead of a generic ecError.
func (s *Session) writeStoreErr(out *ext.Push, ropID, hindex uint8, err error) {
	if isSQLiteBusy(err) {
		adv := BackoffAdvice{
			Duration: 5000,
			Rops:     []BackoffRop{{RopID: ropID, Duration: 5000}},
		}
		s.busyBackoff = &adv
		pushBackoff(out, s.logonID, adv)
		return
	}
	writeErr(out, ropID, hindex, ecError)
}

// delegatePrivateFilter returns a per-message predicate excluding private
// messages (PrSensitivity >= 2) when the caller is a delegate without
// ViewPrivateItems. Returns nil when no filtering applies.
func (s *Session) delegatePrivateFilter(store *objectstore.Store) func(int64) bool {
	caller, delegate := s.delegateCallers[store]
	if !delegate {
		return nil
	}
	allowPriv, err := store.DelegateCanViewPrivate(caller)
	if err != nil {
		return func(int64) bool { return false }
	}
	if allowPriv {
		return nil
	}
	return func(msgID int64) bool {
		priv, pErr := ropIsPrivateMessage(store, msgID)
		return pErr == nil && !priv
	}
}

// denyWrite writes an access-denied (or error) response and reports true when the
// caller may not exercise need on folderID, the per-operation write gate the
// mutating ROP handlers call after resolving their target folder. An owner logon
// short-circuits inside authorize, so this is a no-op for an owner session.
func (s *Session) denyWrite(out *ext.Push, ropID, hindex uint8, store *objectstore.Store, folderID int64, need uint32) bool {
	ok, err := s.authorize(store, folderID, need)
	if err != nil {
		writeErr(out, ropID, hindex, ecError)
		return true
	}
	if !ok {
		s.logAuthzDeny(ropID, store, folderID, need)
		writeErr(out, ropID, hindex, ecAccessDenied)
		return true
	}
	return false
}

// effectiveCaller names the identity a logon acts as: the delegate for a delegate
// logon, the mailbox owner otherwise.
func (s *Session) effectiveCaller(store *objectstore.Store) string {
	if caller, delegate := s.delegateCallers[store]; delegate {
		return caller
	}
	return s.owner
}

// logAuthzDeny records one refused ROP access attempt. An owner short-circuits
// inside authorize, so a refusal is always a delegate reaching past their grant.
// It is recorded at warn because it is the event an operator looks for when asking
// whether an access attempt was authorized; the transport's access log cannot show
// it, since one HTTP POST carries an arbitrary batch of ROPs.
//
// folderID and need are zero for a store-level refusal (opening a mailbox the
// caller has no grant on, or a store setting reserved to the owner), where no
// single folder or right describes what was wanted; those fields are then omitted
// rather than logged as a misleading zero.
//
// The mailbox is taken from the store, not from the session: a delegate reaches
// into someone else's mailbox, so the session's own path would name the wrong one
// in exactly the case worth recording.
func (s *Session) logAuthzDeny(ropID uint8, store *objectstore.Store, folderID int64, need uint32) {
	f := logging.Fields{"rop": ropID, "mailbox": store.Dir()}
	if folderID != 0 {
		f["folder"] = folderID
	}
	if need != 0 {
		f["required_rights"] = need
	}
	s.logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.MAPI, Name: "authz.deny",
		User: s.effectiveCaller(store), Fields: f,
	})
}

// denyDelegate writes an access-denied response and reports true when store is a
// delegate logon. It refuses, for a non-owner caller, the store-level configuration
// reserved to the mailbox owner, re-targeting a receive folder, which is not
// expressible as a per-folder right. An owner logon (store absent from
// delegateCallers) passes.
func (s *Session) denyDelegate(out *ext.Push, ropID, hindex uint8, store *objectstore.Store) bool {
	if _, isDelegate := s.delegateCallers[store]; isDelegate {
		s.logAuthzDeny(ropID, store, 0, 0)
		writeErr(out, ropID, hindex, ecAccessDenied)
		return true
	}
	return false
}

// onDelegateList reports whether caller is a designated delegate of the mailbox,
// the send-on-behalf grant (and one of the two store-open paths). The match is
// case-insensitive, like the logon-time delegate check.
func (s *Session) onDelegateList(store *objectstore.Store, caller string) (bool, error) {
	delegates, err := store.GetDelegates()
	if err != nil {
		return false, err
	}
	for _, d := range delegates {
		if strings.EqualFold(d, caller) {
			return true, nil
		}
	}
	return false, nil
}

// delegateSendIdentity resolves the sent-representing and sender identities for a
// submit/transport out of store, and whether the caller may send. An owner logon
// (store absent from delegateCallers) sends as itself: representing is the owner and
// sender is empty (no distinct Sender header), always permitted. A delegate may send
// only when designated on the mailbox's delegate list (send-on-behalf); then the
// message goes out From the mailbox owner with the delegate as its Sender. A delegate
// admitted by a folder grant alone, not on the list, is refused: folder permissions
// do not by themselves confer the right to send as the mailbox. hermEX models a single
// delegate list, mapped to send-on-behalf, so the sender always names the delegate
// (full send-as impersonation, where the message hides the delegate, is not offered).
func (s *Session) delegateSendIdentity(store *objectstore.Store) (representing, sender string, allowed bool, err error) {
	if _, isDelegate := s.delegateCallers[store]; !isDelegate {
		return s.owner, "", true, nil // owner sends as itself
	}
	onList, err := s.onDelegateList(store, s.owner)
	if err != nil {
		return "", "", false, err
	}
	if !onList {
		return "", "", false, nil
	}
	return s.delegateOwners[store], s.owner, true, nil
}

// Close releases every handle (Disconnect), closing any open store. It takes the
// lock because a parked NotificationWait may be reading the object table on a
// parallel connection when Disconnect lands.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.handles {
		s.release(h)
	}
}

// PollForChange runs one notification poll under the session lock and reports
// whether any notification is now queued for delivery. It is the wake signal a
// NotificationWait long-poll calls each iteration: a true result means the next
// Execute will drain RopNotify bytes, so the wait returns FLAG_NOTIFICATION_PENDING.
// The caller sleeps between calls outside the lock, so an Execute is never blocked
// for longer than one poll.
func (s *Session) PollForChange() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enqueueChanges()
	return len(s.pending) > 0
}
