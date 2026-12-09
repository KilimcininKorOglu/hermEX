package ews

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

// --- registry types ---

// ewsSubscription is one server-side notification subscription (MS-OXWSNTIF). It
// holds the baseline-at-registration snapshot the next GetEvents diffs against;
// mu guards that snapshot so two concurrent polls cannot double-drain or race the
// advance.
type ewsSubscription struct {
	mu         sync.Mutex
	user       string
	mailbox    string
	streaming  bool       // a streaming sub has no GetEvents consumer (served by 2b)
	allFolders bool       // whole-store (folder set re-enumerated each poll)
	folderIDs  []int64    // explicit subscribed folders (nil when allFolders)
	want       eventWants // the producible event types the client subscribed to
	created    time.Time
	timeout    time.Duration
	lastSeq    int64
	lastPrevWM string
	lastMore   bool
	lastLatest int64
	snap       map[int64]map[int64]uint64 // folderID → (messageID → change number)

	// lastAccess is when the subscription was last used, and the instant timeout is
	// measured from. The timeout is how long a subscription may stay IDLE, not how
	// long it may live: [MS-OXWSNTIF] resets the timer on a successful GetEvents, a
	// streaming client's activity is its GetStreamingEvents connection, and a push
	// subscription's is a delivered callback. Measuring from created instead drops a
	// subscription that a client is still using, and a client that reads that as
	// "this subscription is gone" without re-subscribing stops syncing.
	// accessMu guards it alone, so a refresh never waits on the poll lock (mu).
	accessMu   sync.Mutex
	lastAccess time.Time

	// Push-subscription fields (MS-OXWSNTIF PushSubscriptionRequest). A push sub
	// has no client poll: a background worker POSTs SendNotification to callbackURL
	// on a change (or every statusFreq as a heartbeat). done is closed when the
	// subscription is dropped, stopping the worker.
	push        bool
	callbackURL string
	statusFreq  time.Duration
	done        chan struct{}
}

// eventWants records which producible event types a subscription wants. The poll
// diff produces only Created/Deleted/Modified; Moved/Copied/NewMail/FreeBusy are
// accepted in the request but never produced, a poll cannot distinguish a move
// or copy from a create/delete, and new-mail is delivery-triggered, a documented
// gap shared with the ROP notification path.
type eventWants struct {
	created, deleted, modified, moved, copied, newMail, freeBusy bool
}

type subError string

func (e subError) Error() string { return string(e) }

const (
	errSubInvalid          subError = "ErrorInvalidSubscription"
	errSubAccess           subError = "ErrorAccessDenied"
	errInvalidWatermark    subError = "ErrorInvalidWatermark"
	ewsEventPollBatchLimit          = 100
)

// touch records that the subscription was just used, restarting its idle timeout.
func (sub *ewsSubscription) touch() {
	sub.accessMu.Lock()
	sub.lastAccess = time.Now()
	sub.accessMu.Unlock()
}

// idleSince reports how long the subscription has gone unused.
func (sub *ewsSubscription) idleSince(now time.Time) time.Duration {
	sub.accessMu.Lock()
	defer sub.accessMu.Unlock()
	return now.Sub(sub.lastAccess)
}

// expired reports whether the subscription has been idle longer than its timeout.
func (sub *ewsSubscription) expired(now time.Time) bool {
	return sub.idleSince(now) > sub.timeout
}

// maxSubscriptionTimeoutMin is the upper bound [MS-OXWSNTIF] 2.2.4.24 puts on a
// pull subscription's Timeout, in minutes (24 hours).
const maxSubscriptionTimeoutMin = 1440

// --- request types ---

type subscribeRequest struct {
	Pull      *subscriptionReq     `xml:"PullSubscriptionRequest"`
	Streaming *subscriptionReq     `xml:"StreamingSubscriptionRequest"`
	Push      *pushSubscriptionReq `xml:"PushSubscriptionRequest"`
}

type subscriptionReq struct {
	SubscribeToAllFolders bool       `xml:"SubscribeToAllFolders,attr"`
	FolderIDs             folderRefs `xml:"FolderIds"`
	EventTypes            struct {
		Types []string `xml:"EventType"`
	} `xml:"EventTypes"`
	Watermark string `xml:"Watermark"`
	Timeout   int    `xml:"Timeout"` // pull only, minutes
}

// pushSubscriptionReq is a PushSubscriptionRequest (MS-OXWSNTIF): the common
// subscription fields plus the client callback URL the server POSTs to and the
// heartbeat frequency (minutes).
type pushSubscriptionReq struct {
	SubscribeToAllFolders bool       `xml:"SubscribeToAllFolders,attr"`
	FolderIDs             folderRefs `xml:"FolderIds"`
	EventTypes            struct {
		Types []string `xml:"EventType"`
	} `xml:"EventTypes"`
	Watermark       string `xml:"Watermark"`
	StatusFrequency int    `xml:"StatusFrequency"` // minutes; heartbeat / fallback poll interval
	URL             string `xml:"URL"`             // client callback web service location
}

type unsubscribeRequest struct {
	SubscriptionID string `xml:"SubscriptionId"`
}

type getEventsRequest struct {
	SubscriptionID string `xml:"SubscriptionId"`
	Watermark      string `xml:"Watermark"`
}

// --- response types ---

type subscribeResponse struct {
	XMLName  xml.Name                   `xml:"http://schemas.microsoft.com/exchange/services/2006/messages SubscribeResponse"`
	Messages []subscribeResponseMessage `xml:"ResponseMessages>SubscribeResponseMessage"`
}

type subscribeResponseMessage struct {
	ResponseClass  string `xml:"ResponseClass,attr"`
	ResponseCode   string `xml:"ResponseCode"`
	SubscriptionID string `xml:"SubscriptionId,omitempty"`
	Watermark      string `xml:"Watermark,omitempty"`
}

type unsubscribeResponse struct {
	XMLName  xml.Name               `xml:"http://schemas.microsoft.com/exchange/services/2006/messages UnsubscribeResponse"`
	Messages []availResponseMessage `xml:"ResponseMessages>UnsubscribeResponseMessage"`
}

type getEventsResponse struct {
	XMLName  xml.Name                   `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetEventsResponse"`
	Messages []getEventsResponseMessage `xml:"ResponseMessages>GetEventsResponseMessage"`
}

type getEventsResponseMessage struct {
	ResponseClass string        `xml:"ResponseClass,attr"`
	ResponseCode  string        `xml:"ResponseCode"`
	Notification  *notification `xml:"Notification,omitempty"`
}

// notification is the <m:Notification> payload. Its leaves switch to the types
// namespace; each event element carries its own types-namespace name.
type notification struct {
	SubscriptionID    string `xml:"http://schemas.microsoft.com/exchange/services/2006/types SubscriptionId"`
	PreviousWatermark string `xml:"http://schemas.microsoft.com/exchange/services/2006/types PreviousWatermark,omitempty"`
	MoreEvents        *bool  `xml:"http://schemas.microsoft.com/exchange/services/2006/types MoreEvents,omitempty"`
	Events            []notifEvent
}

// notifEvent is one change event.
type notifEvent struct {
	XMLName     xml.Name
	Watermark   string `xml:"Watermark,omitempty"`
	TimeStamp   string `xml:"TimeStamp,omitempty"`
	FolderID    *refID `xml:"FolderId,omitempty"`
	ItemID      *refID `xml:"ItemId,omitempty"`
	Parent      *refID `xml:"ParentFolderId,omitempty"`
	OldFolderID *refID `xml:"OldFolderId,omitempty"`
	OldItemID   *refID `xml:"OldItemId,omitempty"`
	OldParent   *refID `xml:"OldParentFolderId,omitempty"`
	UnreadCount *int   `xml:"UnreadCount,omitempty"`
}

// --- handlers ---

// handleSubscribe answers Subscribe (MS-OXWSNTIF): it registers a pull or
// streaming subscription over the requested folders (or the whole mailbox),
// taking a baseline snapshot so the first GetEvents reports only changes since
// the subscription was created. A malformed request faults at the envelope level
// (ErrorInvalidSubscriptionRequest), matching the reference's no-local-catch path.
func (s *Server) handleSubscribe(w http.ResponseWriter, inner []byte, sess *session) {
	var req subscribeRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "Subscribe: invalid request", err)
		return
	}
	if req.Push != nil {
		s.handlePushSubscribe(w, req.Push, sess)
		return
	}
	sub, streaming := selectPullOrStreamSub(req)
	if sub == nil {
		writeSOAPFault(w, "ErrorInvalidSubscriptionRequest", "Subscribe: unsupported subscription type")
		return
	}
	folderIDs, reason := subscriptionFolders(sub)
	if reason != "" {
		writeSOAPFault(w, "ErrorInvalidSubscriptionRequest", reason)
		return
	}
	allFolders := sub.SubscribeToAllFolders || len(folderIDs) == 0
	startSeq, snap, ok := s.initSubscriptionState(w, sess.mailbox, sub.Watermark, allFolders, folderIDs)
	if !ok {
		return
	}
	timeoutMin := subscriptionTimeout(streaming, sub.Timeout)
	id := s.registerSubscription(sess, streaming, allFolders, folderIDs, parseEventWants(sub.EventTypes.Types), timeoutMin, startSeq, snap)

	writeResponse(w, subscribeResponse{Messages: []subscribeResponseMessage{{
		ResponseClass: "Success", ResponseCode: "NoError", SubscriptionID: id, Watermark: encodeWatermark(startSeq),
	}}})
}

func selectPullOrStreamSub(req subscribeRequest) (*subscriptionReq, bool) {
	if req.Pull != nil {
		return req.Pull, false
	}
	if req.Streaming != nil {
		return req.Streaming, true
	}
	return nil, false
}

func (s *Server) initSubscriptionState(w http.ResponseWriter, mailbox, rawWM string, allFolders bool, folderIDs []int64) (int64, map[int64]map[int64]uint64, bool) {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return 0, nil, false
	}
	defer closeStore(st)

	startSeq, wmCode, err := resolveInitialWatermarkSeq(st, rawWM)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return 0, nil, false
	}
	if wmCode != "" {
		writeResponse(w, subscribeResponse{Messages: []subscribeResponseMessage{{
			ResponseClass: "Error", ResponseCode: wmCode,
		}}})
		return 0, nil, false
	}
	snap, err := snapshotFolders(st, allFolders, folderIDs)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return 0, nil, false
	}
	return startSeq, snap, true
}

// subscriptionTimeout decides a new subscription's idle timeout, in minutes.
//
// A PULL client may name its own Timeout ([MS-OXWSNTIF] 2.2.4.24), and that answer
// wins, clamped to the spec ceiling: unbounded, it would outlive any session and
// overflow the 32-bit field the SubscriptionId carries, so a caller could pin
// server state indefinitely. Everything else takes the operator's value: a
// StreamingSubscriptionRequest carries no Timeout element at all, and a pull
// request that names none is asking for the server's default.
func subscriptionTimeout(streaming bool, requested int) int {
	if !streaming && requested > 0 {
		return min(requested, maxSubscriptionTimeoutMin)
	}
	return subscriptionTimeoutMin()
}

// subscriptionFolders resolves the folders a subscription watches. A non-empty
// reason refuses the request: naming folders alongside SubscribeToAllFolders is a
// contradiction, and a folder id that does not resolve cannot be watched.
func subscriptionFolders(sub *subscriptionReq) ([]int64, string) {
	targets := resolveTargets(sub.FolderIDs)
	if sub.SubscribeToAllFolders && len(targets) > 0 {
		return nil, "Subscribe: SubscribeToAllFolders with explicit FolderIds"
	}
	var folderIDs []int64
	for _, t := range targets {
		if !t.ok {
			return nil, "Subscribe: unresolvable folder id"
		}
		folderIDs = append(folderIDs, t.fid)
	}
	return folderIDs, ""
}

// handleUnsubscribe answers Unsubscribe: it drops the subscription, reporting
// ErrorSubscriptionNotFound (per-message, not a fault) when it does not exist or
// belongs to another user.
func (s *Server) handleUnsubscribe(w http.ResponseWriter, inner []byte, sess *session) {
	var req unsubscribeRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "Unsubscribe: invalid request", err)
		return
	}
	msg := availResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"}
	if !s.removeSubscription(req.SubscriptionID, sess.user) {
		msg = availResponseMessage{ResponseClass: "Error", ResponseCode: "ErrorSubscriptionNotFound"}
	}
	writeResponse(w, unsubscribeResponse{Messages: []availResponseMessage{msg}})
}

// handleGetEvents answers GetEvents (pull): it polls the subscribed folders,
// diffs against the subscription's snapshot, and returns the change events. A bad
// or expired subscription, or a cross-user access, is a per-message error
// (ErrorInvalidSubscription/ErrorAccessDenied); a store failure is a SOAP fault.
func (s *Server) handleGetEvents(w http.ResponseWriter, inner []byte, sess *session) {
	var req getEventsRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetEvents: invalid request", err)
		return
	}
	msg, err := s.getEvents(req.SubscriptionID, req.Watermark, sess.user)
	if err != nil {
		if se, ok := errors.AsType[subError](err); ok {
			writeResponse(w, getEventsResponse{Messages: []getEventsResponseMessage{{
				ResponseClass: "Error", ResponseCode: string(se),
			}}})
			return
		}
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	writeResponse(w, getEventsResponse{Messages: []getEventsResponseMessage{msg}})
}

// --- registry + poll-diff ---

// registerSubscription stores a new subscription and returns its SubscriptionId.
func (s *Server) registerSubscription(sess *session, streaming, allFolders bool, folderIDs []int64, want eventWants, timeoutMin int, startSeq int64, snap map[int64]map[int64]uint64) string {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	s.subSeq++
	// #nosec G115 -- the timeout is clamped to the spec ceiling before it reaches here
	id := encodeSubscriptionID(s.subSeq, uint32(timeoutMin))
	now := time.Now()
	s.subs[id] = &ewsSubscription{
		user:       sess.user,
		mailbox:    sess.mailbox,
		streaming:  streaming,
		allFolders: allFolders,
		folderIDs:  folderIDs,
		want:       want,
		created:    now,
		lastAccess: now,
		timeout:    time.Duration(timeoutMin) * time.Minute,
		lastSeq:    startSeq,
		snap:       snap,
	}
	return id
}

// removeSubscription drops a subscription, reporting false when it is absent or
// owned by another user (both surface as ErrorSubscriptionNotFound). A push
// subscription's done channel is closed so its worker stops; closing happens once,
// under the lock, only when the entry is actually removed.
func (s *Server) removeSubscription(id, user string) bool {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	sub, ok := s.subs[id]
	if !ok || sub.user != user {
		return false
	}
	delete(s.subs, id)
	if sub.done != nil {
		close(sub.done)
	}
	return true
}

// getEvents looks up a subscription, polls it, and builds the GetEvents response
// message. An expired subscription is evicted and reported as invalid.
func (s *Server) getEvents(id, watermark, user string) (getEventsResponseMessage, error) {
	s.subMu.Lock()
	sub, ok := s.subs[id]
	if ok && sub.expired(time.Now()) {
		delete(s.subs, id)
		ok = false
	}
	s.subMu.Unlock()
	if !ok {
		return getEventsResponseMessage{}, errSubInvalid
	}
	if sub.user != user {
		return getEventsResponseMessage{}, errSubAccess
	}
	sub.touch()

	sub.mu.Lock()
	defer sub.mu.Unlock()

	st, err := objectstore.OpenExisting(sub.mailbox)
	if err != nil {
		return getEventsResponseMessage{}, err
	}
	defer closeStore(st)

	if wmCode, wmErr := applyRequestedWatermark(st, sub, watermark); wmErr != nil {
		return getEventsResponseMessage{}, wmErr
	} else if wmCode != "" {
		return getEventsResponseMessage{}, subError(wmCode)
	}

	events, err := pollSubscription(st, sub)
	if err != nil {
		return getEventsResponseMessage{}, err
	}
	more := sub.lastMore
	notif := &notification{
		SubscriptionID:    id,
		PreviousWatermark: sub.lastPrevWM,
		MoreEvents:        &more,
		Events:            events,
	}
	if len(events) == 0 {
		notif.Events = []notifEvent{statusEventWithWatermark(encodeWatermark(sub.lastLatest))}
	}
	return getEventsResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Notification: notif}, nil
}

// snapshotFolders captures the message change-number map of every in-scope folder
// , the baseline a subsequent poll diffs against.
func snapshotFolders(st *objectstore.Store, allFolders bool, folderIDs []int64) (map[int64]map[int64]uint64, error) {
	folders, err := scopeFolders(st, allFolders, folderIDs)
	if err != nil {
		return nil, err
	}
	snap := make(map[int64]map[int64]uint64, len(folders))
	for _, fid := range folders {
		cns, err := st.FolderMessageChangeNumbers(fid)
		if err != nil {
			return nil, err
		}
		snap[fid] = cns
	}
	return snap, nil
}

// scopeFolders resolves the folder set to poll: the explicit list, or, for a
// whole-store subscription, the mailbox's current folders, re-enumerated each
// call so a folder created after the subscription is included.
func scopeFolders(st *objectstore.Store, allFolders bool, folderIDs []int64) ([]int64, error) {
	if !allFolders {
		return folderIDs, nil
	}
	all, err := st.ListFolders()
	if err != nil {
		return nil, err
	}
	out := make([]int64, 0, len(all))
	for _, f := range all {
		out = append(out, f.ID)
	}
	return out, nil
}

func pollSubscription(st *objectstore.Store, sub *ewsSubscription) ([]notifEvent, error) {
	prevSeq := sub.lastSeq
	sub.lastPrevWM = encodeWatermark(prevSeq)
	events, latestSeq, lastScannedSeq, more, err := pollPersistedEWSEvents(st, sub)
	if err != nil {
		return nil, err
	}
	sub.lastLatest = latestSeq
	sub.lastMore = more
	if lastScannedSeq > sub.lastSeq {
		sub.lastSeq = lastScannedSeq
	} else if !more && latestSeq > sub.lastSeq {
		sub.lastSeq = latestSeq
	}
	snapEvents, err := pollSnapshotFallback(st, sub)
	if err != nil {
		return nil, err
	}
	if len(events) > 0 {
		return events, nil
	}
	return snapEvents, nil
}

func pollSnapshotFallback(st *objectstore.Store, sub *ewsSubscription) ([]notifEvent, error) {
	folders, err := scopeFolders(st, sub.allFolders, sub.folderIDs)
	if err != nil {
		return nil, err
	}
	now := timeStampNow()
	var events []notifEvent
	present := make(map[int64]bool, len(folders))
	for i := range folders {
		fid := folders[i]
		present[fid] = true
		cur, err := st.FolderMessageChangeNumbers(fid)
		if err != nil {
			return nil, err
		}
		events = append(events, folderEvents(st, sub, fid, cur, now)...)
		sub.snap[fid] = cur
	}
	if sub.allFolders {
		for fid := range sub.snap {
			if !present[fid] {
				delete(sub.snap, fid)
			}
		}
	}
	return events, nil
}

func encodeWatermark(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("v1:%d", seq)))
}

func decodeWatermark(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, false
	}
	s := string(b)
	if !strings.HasPrefix(s, "v1:") {
		return 0, false
	}
	seq, err := strconv.ParseInt(strings.TrimPrefix(s, "v1:"), 10, 64)
	if err != nil || seq < 0 {
		return 0, false
	}
	return seq, true
}

func resolveInitialWatermarkSeq(st *objectstore.Store, rawWM string) (int64, string, error) {
	if strings.TrimSpace(rawWM) == "" {
		seq, err := st.LatestEWSEventSeq()
		return seq, "", err
	}
	seq, ok := decodeWatermark(rawWM)
	if !ok {
		return 0, string(errInvalidWatermark), nil
	}
	valid, err := st.ValidateEWSEventSeq(seq)
	if err != nil {
		return 0, "", err
	}
	if !valid {
		return 0, string(errInvalidWatermark), nil
	}
	return seq, "", nil
}

func applyRequestedWatermark(st *objectstore.Store, sub *ewsSubscription, rawWM string) (string, error) {
	if strings.TrimSpace(rawWM) == "" {
		return "", nil
	}
	seq, ok := decodeWatermark(rawWM)
	if !ok {
		return string(errInvalidWatermark), nil
	}
	valid, err := st.ValidateEWSEventSeq(seq)
	if err != nil {
		return "", err
	}
	if !valid {
		return string(errInvalidWatermark), nil
	}
	sub.lastSeq = seq
	return "", nil
}

func pollPersistedEWSEvents(st *objectstore.Store, sub *ewsSubscription) (out []notifEvent, latestSeq, lastScanned int64, more bool, err error) {
	cursor := sub.lastSeq
	for len(out) < ewsEventPollBatchLimit {
		batch, lSeq, listErr := st.ListEWSEventsSince(cursor, 500)
		if listErr != nil {
			return nil, 0, cursor, false, listErr
		}
		latestSeq = lSeq
		if len(batch) == 0 {
			return out, latestSeq, cursor, false, nil
		}
		more, cursor = collectMatchingBatchEvents(st, sub, batch, &out)
		if more {
			return out, latestSeq, cursor, true, nil
		}
		cursor = batch[len(batch)-1].Seq
	}
	return out, latestSeq, cursor, false, nil
}

func collectMatchingBatchEvents(st *objectstore.Store, sub *ewsSubscription, batch []objectstore.EWSEvent, out *[]notifEvent) (bool, int64) {
	for i := range batch {
		ev := batch[i]
		if !eventMatchesSubScope(sub, ev) || !eventWanted(sub.want, ev.EventType) {
			continue
		}
		if len(*out) >= ewsEventPollBatchLimit {
			return true, batch[i-1].Seq
		}
		*out = append(*out, buildPersistedNotifEvent(st, ev))
	}
	return false, batch[len(batch)-1].Seq
}

func eventMatchesSubScope(sub *ewsSubscription, ev objectstore.EWSEvent) bool {
	if sub.allFolders {
		return true
	}
	if slices.Contains(sub.folderIDs, ev.FolderID) {
		return true
	}
	if ev.OldFolderID != 0 && slices.Contains(sub.folderIDs, ev.OldFolderID) {
		return true
	}
	return false
}

func eventWanted(want eventWants, typ string) bool {
	switch typ {
	case objectstore.EWSEventCreated:
		return want.created
	case objectstore.EWSEventDeleted:
		return want.deleted
	case objectstore.EWSEventModified:
		return want.modified
	case objectstore.EWSEventMoved:
		return want.moved
	case objectstore.EWSEventCopied:
		return want.copied
	case objectstore.EWSEventNewMail:
		return want.newMail
	case objectstore.EWSEventFreeBusyChanged:
		return want.freeBusy
	}
	return false
}

func buildPersistedNotifEvent(st *objectstore.Store, ev objectstore.EWSEvent) notifEvent {
	ts := ev.OccurredAt.UTC().Format(time.RFC3339)
	if ev.OccurredAt.IsZero() {
		ts = timeStampNow()
	}
	ne := notifEvent{
		XMLName:   xml.Name{Space: nsTypes, Local: ev.EventType},
		Watermark: encodeWatermark(ev.Seq),
		TimeStamp: ts,
		Parent:    &refID{ID: oxews.EncodeFolderID(ev.FolderID)},
	}
	attachEventIDs(st, &ne, ev)
	attachModifiedUnread(st, &ne, ev)
	return ne
}

func attachEventIDs(st *objectstore.Store, ne *notifEvent, ev objectstore.EWSEvent) {
	if ev.IsFolder {
		ne.FolderID = &refID{ID: oxews.EncodeFolderID(ev.FolderID)}
		if ev.OldFolderID != 0 && (ev.EventType == objectstore.EWSEventMoved || ev.EventType == objectstore.EWSEventCopied) {
			ne.OldFolderID = &refID{ID: oxews.EncodeFolderID(ev.OldFolderID)}
		}
		if ev.EventType == objectstore.EWSEventCreated || ev.EventType == objectstore.EWSEventDeleted {
			ne.Parent = &refID{ID: oxews.EncodeFolderID(ev.OldFolderID)}
		}
		return
	}
	uid := lookupEventUID(st, ev.FolderID, ev.ItemID)
	itemID := oxews.EncodeItemID(oxews.ItemID{FolderID: ev.FolderID, MessageID: ev.ItemID, UID: uid})
	ne.ItemID = &refID{ID: itemID}
	if ev.EventType == objectstore.EWSEventMoved || ev.EventType == objectstore.EWSEventCopied {
		oldUID := lookupEventUID(st, ev.OldFolderID, ev.OldItemID)
		oldID := oxews.EncodeItemID(oxews.ItemID{FolderID: ev.OldFolderID, MessageID: ev.OldItemID, UID: oldUID})
		ne.OldItemID = &refID{ID: oldID}
		ne.OldParent = &refID{ID: oxews.EncodeFolderID(ev.OldFolderID)}
	}
}

func lookupEventUID(st *objectstore.Store, fid, mid int64) uint32 {
	if fid == 0 || mid == 0 {
		return 0
	}
	uid, found, err := st.MessageUIDByID(fid, mid)
	if err == nil && found {
		return uid
	}
	return 0
}

func attachModifiedUnread(st *objectstore.Store, ne *notifEvent, ev objectstore.EWSEvent) {
	if ev.EventType != objectstore.EWSEventModified || ev.IsFolder {
		return
	}
	total, unread, err := st.CountMessages(ev.FolderID)
	if err == nil && total >= 0 {
		u := unread
		ne.UnreadCount = &u
	}
}

func statusEventWithWatermark(wm string) notifEvent {
	ev := statusEvent()
	ev.Watermark = wm
	return ev
}

// folderEvents diffs one folder's current message change numbers against the
// subscription's snapshot and builds the events the subscription asked for. A
// folder new since the baseline has no snapshot, so all its messages are creates.
func folderEvents(st *objectstore.Store, sub *ewsSubscription, fid int64, cur map[int64]uint64, now string) []notifEvent {
	prev := sub.snap[fid]
	var events []notifEvent
	for mid, cn := range cur {
		pcn, existed := prev[mid]
		switch {
		case !existed && sub.want.created:
			events = append(events, messageEvent(st, "CreatedEvent", fid, mid, now))
		case existed && cn != pcn && sub.want.modified:
			events = append(events, messageEvent(st, "ModifiedEvent", fid, mid, now))
		}
	}
	if !sub.want.deleted {
		return events
	}
	for mid := range prev {
		if _, still := cur[mid]; !still {
			events = append(events, messageEvent(st, "DeletedEvent", fid, mid, now))
		}
	}
	return events
}

// messageEvent builds one message change event. The item id resolves the message
// to its (folder, uid) so a follow-up GetItem works; a non-indexed item (calendar/
// contact) has no uid, leaving a correlation-only id.
func messageEvent(st *objectstore.Store, kind string, folderID, messageID int64, timeStamp string) notifEvent {
	uid, _, err := st.MessageUIDByID(folderID, messageID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		st.LogSwallowedError("ews.message_uid", err)
	}
	itemID := oxews.EncodeItemID(oxews.ItemID{FolderID: folderID, MessageID: messageID, UID: uid})
	return notifEvent{
		XMLName:   xml.Name{Space: nsTypes, Local: kind},
		TimeStamp: timeStamp,
		ItemID:    &refID{ID: itemID},
		Parent:    &refID{ID: oxews.EncodeFolderID(folderID)},
	}
}

func parseEventWants(types []string) eventWants {
	var w eventWants
	for i := range types {
		switch types[i] {
		case objectstore.EWSEventCreated:
			w.created = true
		case objectstore.EWSEventDeleted:
			w.deleted = true
		case objectstore.EWSEventModified:
			w.modified = true
		case objectstore.EWSEventMoved:
			w.moved = true
		case objectstore.EWSEventCopied:
			w.copied = true
		case objectstore.EWSEventNewMail:
			w.newMail = true
		case objectstore.EWSEventFreeBusyChanged:
			w.freeBusy = true
		}
	}
	return w
}

// timeStampNow renders the current time as the event TimeStamp (UTC, like the
// reference, which stamps every event with the poll time).
func timeStampNow() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// encodeSubscriptionID encodes the registry key and timeout (minutes) as the
// reference's 12-char base64 of 8 little-endian bytes [key | timeout-minutes].
func encodeSubscriptionID(key, timeoutMin uint32) string {
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], key)
	binary.LittleEndian.PutUint32(b[4:8], timeoutMin)
	return base64.StdEncoding.EncodeToString(b[:])
}
