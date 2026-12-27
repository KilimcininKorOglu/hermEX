package activesync

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/wbxml"
)

// Window bounds for a Sync batch. WindowSize caps how many server changes a
// single response carries; the rest follow behind <MoreAvailable/>.
const (
	defaultWindowSize = 100
	maxWindowSize     = 512
)

// Sync collection status codes (MS-ASCMD): 1 success, 3 invalid sync key
// (forces a re-prime), 4 malformed request, 14 invalid wait/heartbeat value.
const (
	syncStatusOK         = 1
	syncStatusInvalidKey = 3
	syncStatusBadRequest = 4
	// syncStatusObjectNotFound answers a Change or Delete naming no item of the
	// collection (MS-ASCMD Status (Sync) 8, "Object not found").
	syncStatusObjectNotFound = 8
	// syncStatusCannotComplete refuses an Add into a mailbox past its receive
	// quota (MS-ASCMD Status (Sync) 9, "The Sync command cannot be completed",
	// whose stated cause is a user account out of disk space). It is item-scoped
	// in every protocol version, unlike the 14.0+ common status 113.
	syncStatusCannotComplete = 9
	syncStatusWaitInterval   = 14
)

// syncHoldCadence is the fallback poll interval during a hanging Sync when the push
// relay is absent or a wake is missed, the degradation floor matching the
// reference's 30s heartbeat poll.
const syncHoldCadence = 30 * time.Second

// Sync HeartbeatInterval bounds (MS-ASCMD): a value outside [60, 3540] seconds is
// Status 14. These are tighter than Ping's bounds (its minimum is 1s), so the Sync
// path validates separately.
const (
	syncMinHeartbeat = 60 * time.Second
	syncMaxHeartbeat = 3540 * time.Second
)

// parseSyncHeartbeat parses a Sync HeartbeatInterval (seconds). An absent value is
// a one-shot Sync, so it yields a zero duration and ok. ok is false when the value
// is present but unparseable or outside [60, 3540]; bound is then the nearest
// acceptable value for the Status-14 Limit element. The range is compared in whole
// seconds before a Duration is built, so a huge value cannot wrap into the range,
// and a positive value too large to parse is held to the longest bound.
func parseSyncHeartbeat(s string) (d, bound time.Duration, ok bool) {
	if s == "" {
		return 0, 0, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	switch {
	case errors.Is(err, strconv.ErrRange) && n > 0:
		return 0, syncMaxHeartbeat, false
	case err != nil || n < int64(syncMinHeartbeat/time.Second):
		return 0, syncMinHeartbeat, false
	case n > int64(syncMaxHeartbeat/time.Second):
		return 0, syncMaxHeartbeat, false
	}
	return time.Duration(n) * time.Second, 0, true
}

// handleSync answers the Sync command: per collection it applies the client's
// changes, then streams the server's own changes computed by diffing the live
// folder against the device's last-synced snapshot.
func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	collections := root.Child(wbxml.ASCollections)
	if collections == nil {
		http.Error(w, "Sync without collections", http.StatusBadRequest)
		return
	}

	// A hanging Sync carries a HeartbeatInterval (seconds): the client asks the
	// server to hold the response until a change lands. An out-of-range value is
	// Status 14 with the nearest acceptable bound in a Limit element.
	heartbeat, bound, ok := parseSyncHeartbeat(root.ChildText(wbxml.ASHeartbeatInt))
	if !ok {
		writeWBXML(w, syncWaitLimit(bound))
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.failRequest(w, r, "sync.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	defer s.closeStore(sess.user, st)

	state, err := loadState(st)
	if err != nil {
		s.failRequest(w, r, "sync.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	dev := state.device(sess.req.deviceID)
	before := collectionKeys(dev, collections)

	if !s.waitForSyncChanges(w, r, sess, st, dev, collections, heartbeat) {
		return
	}

	out, becameRead, err := s.syncCollections(r, sess, st, dev, collections)
	if err != nil {
		s.failRequest(w, r, "sync.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	if err := commitCollections(st, sess.req.deviceID, dev, before); err != nil {
		s.failRequest(w, r, "sync.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	// The receipts go out after the device state is saved, so a failed save never
	// leaves a receipt sent for a change the device will send again.
	s.sendReadReceipts(sess, st, becameRead)
	writeWBXML(w, wbxml.Elem(wbxml.ASSync, wbxml.Elem(wbxml.ASCollections, out...)))
}

// waitForSyncChanges serves the hanging half of a Sync: when a heartbeat is
// requested, the request carries no client commands, and there are no server
// changes yet, it holds until a change lands (push wake, or the fallback cadence)
// or the heartbeat expires. On expiry with nothing new it answers an empty body
// with Connection: close (MS-ASCMD), the client re-issues and the sync key does
// not advance. It reports whether the caller should go on to collect changes.
func (s *Server) waitForSyncChanges(w http.ResponseWriter, r *http.Request, sess *session,
	st *objectstore.Store, dev *deviceState, collections *wbxml.Node, heartbeat time.Duration) bool {
	if heartbeat <= 0 || syncHasCommands(collections) || syncHasChanges(st, dev, collections) {
		return true
	}
	if s.holdForSync(r.Context(), sess.mailbox, dev, collections, heartbeat) {
		// Woken with changes: the caller collects, which the open store observes
		// via a fresh read.
		return true
	}
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
	return false
}

// syncCollections runs every collection in the request through syncCollection and
// collects their responses in request order.
func (s *Server) syncCollections(r *http.Request, sess *session, st *objectstore.Store, dev *deviceState, collections *wbxml.Node) (out []*wbxml.Node, becameRead []int64, err error) {
	for _, c := range collections.Children {
		if c.Tag != wbxml.ASCollection {
			continue
		}
		resp, err := s.syncCollection(r, sess, st, dev, c, &becameRead)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, resp)
	}
	return out, becameRead, nil
}

// syncWaitLimit builds the Status-14 reply for an out-of-range HeartbeatInterval,
// naming the nearest acceptable bound (in seconds) in a Limit element so the device
// retries with an in-range value.
func syncWaitLimit(bound time.Duration) *wbxml.Node {
	return wbxml.Elem(wbxml.ASSync,
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusWaitInterval)),
		wbxml.Str(wbxml.ASLimit, strconv.Itoa(int(bound/time.Second))),
	)
}

// syncHasCommands reports whether any collection carries client commands. A hanging
// Sync only holds for a pure "tell me when something changes" request; a request
// that also sends commands is processed one-shot.
func syncHasCommands(collections *wbxml.Node) bool {
	for _, c := range collections.Children {
		if c.Tag == wbxml.ASCollection && c.Child(wbxml.ASCommands) != nil {
			return true
		}
	}
	return false
}

// syncHasChanges reports whether any watched collection has server changes the
// device has not yet synced. It is a pure read, it never advances a snapshot, so
// it is safe to call repeatedly during a hold.
func syncHasChanges(st *objectstore.Store, dev *deviceState, collections *wbxml.Node) bool {
	for _, c := range collections.Children {
		if c.Tag == wbxml.ASCollection && collectionHasChanges(st, dev, c) {
			return true
		}
	}
	return false
}

// collectionHasChanges diffs one collection's live state against the device's
// snapshot without mutating it. A priming (key 0), unparseable, or stale-key
// collection is not a hold candidate (the normal collect handles those).
func collectionHasChanges(st *objectstore.Store, dev *deviceState, c *wbxml.Node) bool {
	collID := c.ChildText(wbxml.ASCollectionID)
	clientKey := c.ChildText(wbxml.ASSyncKey)
	if clientKey == "0" || clientKey == "" {
		return false
	}
	folderID, err := strconv.ParseInt(collID, 10, 64)
	if err != nil {
		return false
	}
	cstate := dev.collection(collID)
	if clientKey != cstate.SyncKey {
		return false // stale key: let the normal path return Status 3
	}
	return folderDiffers(st, folderID, cstate)
}

// folderDiffers reports whether a folder's live items differ from the device's
// snapshot of it, reading an object folder (calendar, contacts, tasks, notes) by
// its objects and a mail folder by its index, the way Sync serves each. A folder
// that cannot be read reports no change.
func folderDiffers(st *objectstore.Store, folderID int64, cstate *collectionState) bool {
	cls, isObject, err := objectClassFor(st, folderID)
	if err != nil {
		return false
	}
	if isObject {
		className := classNameForObject(cls.base)
		objs, err := st.ListFolderObjects(folderID)
		if err != nil {
			return false
		}
		return len(pendingObjectChangesFiltered(st, className, cstate.FilterType, time.Now().UTC(), objs, cstate)) > 0
	}
	live, err := st.ListMessages(folderID)
	if err != nil {
		return false
	}
	cns, cnErr := st.FolderMessageChangeNumbers(folderID)
	if cnErr != nil {
		cns = nil
	}
	return len(diffMailSnapshotForClasses(st, cstate, live, cns, savedMailOptions(cstate), time.Now().UTC())) > 0
}

// holdForSync blocks a hanging Sync until a watched collection changes (a push wake,
// or the fallback cadence catching it) or the heartbeat expires. It returns true
// when changes were found (the caller collects and responds) and false on expiry or
// client disconnect (the caller replies empty). Each change check opens a fresh
// store so a delivery committed by another daemon is observed.
func (s *Server) holdForSync(ctx context.Context, mailbox string, dev *deviceState, collections *wbxml.Node, heartbeat time.Duration) bool {
	var wake <-chan struct{}
	if s.waker != nil {
		ch, cancel := s.waker.Register(mailbox)
		defer cancel()
		wake = ch
	}
	deadline := time.Now().Add(heartbeat)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-wake:
			if s.syncCheck(mailbox, dev, collections) {
				return true
			}
		case <-time.After(min(syncHoldCadence, remaining)):
			if s.syncCheck(mailbox, dev, collections) {
				return true
			}
		}
	}
}

// syncCheck opens a fresh store and reports whether any watched collection changed.
func (s *Server) syncCheck(mailbox string, dev *deviceState, collections *wbxml.Node) bool {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return false
	}
	// The check has only the mailbox path; the log names no user.
	defer s.closeStore("", st)
	return syncHasChanges(st, dev, collections)
}

// pendingChange is one server-to-client change awaiting windowing.
type pendingChange struct {
	kind       int // 0 add, 1 change, 2 delete, 3 soft-delete
	sid        string
	class      string
	m          objectstore.MessageInfo
	cn         uint64
	verChanged bool
}

const (
	changeAdd = iota
	changeChange
	changeDelete
)

// syncCollection processes one <Collection>: it primes on sync key 0, replays the
// cached previous response on SyncKey mismatch matching PrevSyncKey, rejects a
// stale key with Status 3, otherwise applies the client's commands and streams
// the snapshot-diff changes (capped at the window).
func (s *Server) syncCollection(r *http.Request, sess *session, st *objectstore.Store, dev *deviceState, c *wbxml.Node, becameRead *[]int64) (*wbxml.Node, error) {
	collID := c.ChildText(wbxml.ASCollectionID)
	clientKey := c.ChildText(wbxml.ASSyncKey)
	window := parseWindow(c.ChildText(wbxml.ASWindowSize))

	folderID, err := strconv.ParseInt(collID, 10, 64)
	if err != nil {
		return syncStatus(collID, "0", syncStatusBadRequest), nil
	}
	cstate := dev.collection(collID)
	if resp, done := syncKeyGate(collID, clientKey, cstate); done {
		return resp, nil
	}

	cls, isObject, err := objectClassFor(st, folderID)
	if err != nil {
		return nil, err
	}
	if isObject {
		return s.syncObjectClassCollection(sess, st, cls, collID, clientKey, c, window, cstate)
	}
	opt, validOpt := resolveMailClassOptions(c, cstate, folderID, sess.protocol, s.devicePolicy(sess))
	if !validOpt {
		return syncStatus(collID, "0", syncStatusBadRequest), nil
	}
	return s.syncMailCollection(r, sess, st, folderID, collID, clientKey, cstate, c, window, opt, becameRead)
}

func (s *Server) syncObjectClassCollection(sess *session, st *objectstore.Store, cls objectClass, collID, clientKey string, c *wbxml.Node, window int, cstate *collectionState) (*wbxml.Node, error) {
	for _, o := range childNodesByTag(c, wbxml.ASOptions) {
		if _, ok := validateOptionsClassHeader(o, true, cls.folderID, sess.protocol, s.devicePolicy(sess)); !ok {
			return syncStatus(collID, "0", syncStatusBadRequest), nil
		}
	}
	className := classNameForObject(cls.base)
	ft, pref, validFT := resolveCollectionOptions(c, cstate, className)
	if !validFT {
		return syncStatus(collID, "0", syncStatusBadRequest), nil
	}
	octx := objectSyncCtx{
		st:       st,
		cls:      cls,
		collID:   collID,
		protocol: sess.protocol,
		pref:     pref,
		policy:   s.devicePolicy(sess),
		cstate:   cstate,
		actor:    sess.user,
	}
	return syncObjectCollection(octx, className, clientKey, c, window, ft)
}

func syncObjectCollection(octx objectSyncCtx, className, clientKey string, c *wbxml.Node, window, ft int) (*wbxml.Node, error) {
	responses := applyObjectClientCommands(octx, c)
	cmds, more, err := objectChangesFiltered(octx.st, octx.cls.folderID, octx.cstate, window, octx.appDataFunc(), className, ft, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return finalizeSyncCollectionResp(octx.collID, clientKey, octx.cstate, cmds, responses, more), nil
}

func (s *Server) syncMailCollection(r *http.Request, sess *session, st *objectstore.Store, folderID int64, collID, clientKey string, cstate *collectionState, c *wbxml.Node, window int, opt mailSyncOptions, becameRead *[]int64) (*wbxml.Node, error) {
	dctx := draftContext{
		srv:      s,
		r:        r,
		sess:     sess,
		sessUser: sess.user,
		st:       st,
		folderID: folderID,
		collID:   collID,
		cstate:   cstate,
		protocol: sess.protocol,
	}
	read, responses := applyClientCommandsWithDrafts(dctx, c)
	*becameRead = append(*becameRead, read...)

	live, err := st.ListMessages(folderID)
	if err != nil {
		return nil, err
	}
	cns, cnErr := st.FolderMessageChangeNumbers(folderID)
	if cnErr != nil {
		cns = nil
	}
	pending := diffMailSnapshotForClasses(st, cstate, live, cns, opt, time.Now().UTC())

	more := false
	if len(pending) > window {
		pending = pending[:window]
		more = true
	}

	rc := mailRender{
		st:       st,
		pref:     opt.emailPref,
		smsPref:  opt.smsPref,
		protocol: sess.protocol,
		folderID: folderID,
		irm:      s.IRM,
		user:     sess.user,
	}
	cmds, err := mailChangeCommands(rc, folderID, collID, cstate, pending)
	if err != nil {
		return nil, err
	}
	return finalizeSyncCollectionResp(collID, clientKey, cstate, cmds, responses, more), nil
}

func finalizeSyncCollectionResp(collID, clientKey string, cstate *collectionState, cmds, responses []*wbxml.Node, more bool) *wbxml.Node {
	prevKey := cstate.SyncKey
	cstate.SyncKey = nextSyncKey(clientKey)
	resp := syncResponse(collID, cstate.SyncKey, cmds, responses, more)
	cstate.PrevSyncKey = prevKey
	cstate.ReplayCollection = wbxml.Marshal(resp)
	return resp
}

// mailChangeCommands renders a mail folder's pending changes as Sync commands and
// records each one in the device snapshot.
func mailChangeCommands(rc mailRender, folderID int64, collID string, cstate *collectionState,
	pending []pendingChange) ([]*wbxml.Node, error) {
	st := rc.st
	var cmds []*wbxml.Node
	for _, ch := range pending {
		cmd, err := renderMailPendingChange(rc, folderID, collID, cstate, ch, st)
		if err != nil {
			return nil, err
		}
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return cmds, nil
}

func renderMailPendingChange(rc mailRender, folderID int64, collID string, cstate *collectionState, ch pendingChange, st *objectstore.Store) (*wbxml.Node, error) {
	switch ch.kind {
	case changeAdd:
		return renderMailItemAdd(rc, folderID, collID, cstate, ch, st)
	case changeChange:
		return renderMailItemChange(rc, folderID, collID, cstate, ch, st)
	case changeDelete:
		return renderMailItemRemove(wbxml.ASDelete, rc.protocol, cstate, ch), nil
	case changeSoftDelete:
		return renderMailItemRemove(wbxml.ASSoftDelete, rc.protocol, cstate, ch), nil
	}
	return nil, nil
}

func renderMailItemAdd(rc mailRender, folderID int64, collID string, cstate *collectionState, ch pendingChange, st *objectstore.Store) (*wbxml.Node, error) {
	raw, err := st.GetMessageRaw(folderID, ch.m.UID)
	if err != nil {
		return nil, err
	}
	cstate.Items[ch.sid] = ch.m.Flags
	cstate.ItemVersions[ch.sid] = ch.cn
	if ch.class == syncClassSMS {
		recordItemClass(cstate, ch.sid, syncClassSMS)
		return wbxml.Elem(wbxml.ASAdd,
			wbxml.Str(wbxml.ASClass, syncClassSMS),
			wbxml.Str(wbxml.ASServerID, ch.sid),
			smsAppData(st, raw, ch.m, rc.smsPref)), nil
	}
	recordItemClass(cstate, ch.sid, syncClassEmail)
	return wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASServerID, ch.sid), emailAppData(rc, raw, ch.m, collID, ch.sid)), nil
}

func renderMailItemRemove(tag wbxml.Tag, protocol string, cstate *collectionState, ch pendingChange) *wbxml.Node {
	delete(cstate.Items, ch.sid)
	delete(cstate.ItemVersions, ch.sid)
	delete(cstate.ItemClasses, ch.sid)
	if ch.class == syncClassSMS && protocol != "14.0" {
		return wbxml.Elem(tag,
			wbxml.Str(wbxml.ASClass, syncClassSMS),
			wbxml.Str(wbxml.ASServerID, ch.sid))
	}
	return wbxml.Elem(tag, wbxml.Str(wbxml.ASServerID, ch.sid))
}

func renderMailItemChange(rc mailRender, folderID int64, collID string, cstate *collectionState, ch pendingChange, st *objectstore.Store) (*wbxml.Node, error) {
	cstate.Items[ch.sid] = ch.m.Flags
	cstate.ItemVersions[ch.sid] = ch.cn
	if ch.class == syncClassSMS {
		raw, err := st.GetMessageRaw(folderID, ch.m.UID)
		if err != nil {
			return nil, err
		}
		recordItemClass(cstate, ch.sid, syncClassSMS)
		return wbxml.Elem(wbxml.ASChange,
			wbxml.Str(wbxml.ASClass, syncClassSMS),
			wbxml.Str(wbxml.ASServerID, ch.sid),
			smsAppData(st, raw, ch.m, rc.smsPref)), nil
	}
	recordItemClass(cstate, ch.sid, syncClassEmail)
	if folderID == int64(mapi.PrivateFIDDraft) || ch.m.Flags&objectstore.FlagDraft != 0 {
		raw, err := st.GetMessageRaw(folderID, ch.m.UID)
		if err != nil {
			return nil, err
		}
		return wbxml.Elem(wbxml.ASChange,
			wbxml.Str(wbxml.ASServerID, ch.sid), emailAppData(rc, raw, ch.m, collID, ch.sid)), nil
	}
	return wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, ch.sid), buildDeltaEmailChange(st, ch.m, ch.verChanged)), nil
}

func replayedCollectionNode(cstate *collectionState, clientKey string) (*wbxml.Node, bool) {
	if clientKey == "" || clientKey != cstate.PrevSyncKey || len(cstate.ReplayCollection) == 0 {
		return nil, false
	}
	replayed, err := wbxml.Unmarshal(cstate.ReplayCollection)
	return replayed, err == nil
}

func resetCollectionForPriming(collID string, cstate *collectionState) *wbxml.Node {
	cstate.SyncKey = nextSyncKey("0")
	cstate.Items = map[string]int64{}
	cstate.ItemVersions = map[string]uint64{}
	cstate.ItemClasses = map[string]string{}
	cstate.HasClassConfig = false
	cstate.SyncEmail = false
	cstate.SyncSMS = false
	cstate.SMSFilterType = 0
	cstate.SMSBodyPref = nil
	cstate.PrevSyncKey = ""
	cstate.ReplayCollection = nil
	return syncResponse(collID, cstate.SyncKey, nil, nil, false)
}

// syncKeyGate handles the sync-key cases before collecting changes: priming (0),
// replay recovery matching PrevSyncKey per MS-ASCMD 3.1.5.9, or invalid key (Status 3).
func syncKeyGate(collID, clientKey string, cstate *collectionState) (*wbxml.Node, bool) {
	if clientKey == "0" {
		return resetCollectionForPriming(collID, cstate), true
	}
	if replayed, ok := replayedCollectionNode(cstate, clientKey); ok {
		return replayed, true
	}
	if clientKey == "" || clientKey != cstate.SyncKey {
		return syncStatus(collID, "0", syncStatusInvalidKey), true
	}
	ensureSnapshotMaps(cstate)
	return nil, false
}

func ensureSnapshotMaps(cstate *collectionState) {
	if cstate.Items == nil {
		cstate.Items = map[string]int64{}
	}
	if cstate.ItemVersions == nil {
		cstate.ItemVersions = map[string]uint64{}
	}
}

func diffSyncedMessage(cstate *collectionState, sid string, m objectstore.MessageInfo, curCN uint64, prevFlags int64) (pendingChange, bool) {
	prevCN, hasVer := cstate.ItemVersions[sid]
	if !hasVer && curCN > 0 {
		cstate.ItemVersions[sid] = curCN
		prevCN = curCN
	}
	verChanged := hasVer && curCN > 0 && prevCN != curCN
	if prevFlags != m.Flags || verChanged {
		return pendingChange{kind: changeChange, sid: sid, m: m, cn: curCN, verChanged: verChanged}, true
	}
	return pendingChange{}, false
}

func appendSnapshotDeletes(out []pendingChange, snapshot map[string]int64, liveSeen map[string]bool) []pendingChange {
	var deletes []string
	for sid := range snapshot {
		if !liveSeen[sid] {
			deletes = append(deletes, sid)
		}
	}
	sort.Slice(deletes, func(i, j int) bool { return lessSID(deletes[i], deletes[j]) })
	for _, sid := range deletes {
		out = append(out, pendingChange{kind: changeDelete, sid: sid})
	}
	return out
}

// applyClientCommandsWithDrafts applies Mail Add/Change/Delete commands including
// EAS 16.0/16.1 Drafts Add/Change/Send and Flag/Categories/Importance edits.
func applyClientCommandsWithDrafts(ctx draftContext, c *wbxml.Node) (becameRead []int64, responses []*wbxml.Node) {
	cmds := c.Child(wbxml.ASCommands)
	if cmds == nil {
		return nil, nil
	}
	for _, cmd := range cmds.Children {
		switch cmd.Tag {
		case wbxml.ASAdd:
			responses = append(responses, applyMailAddCommand(ctx, cmd))
		case wbxml.ASChange:
			resp, id := applyMailChangeCommand(ctx, cmd)
			if resp != nil {
				responses = append(responses, resp)
			}
			if id != 0 {
				becameRead = append(becameRead, id)
			}
		case wbxml.ASDelete:
			if resp := applyMailDeleteCommand(ctx, cmd); resp != nil {
				responses = append(responses, resp)
			}
		}
	}
	return becameRead, responses
}

func applyMailDeleteCommand(ctx draftContext, cmd *wbxml.Node) *wbxml.Node {
	sid := cmd.ChildText(wbxml.ASServerID)
	uid64, err := strconv.ParseUint(sid, 10, 32)
	if err != nil {
		return draftErrorResp(wbxml.ASDelete, wbxml.ASServerID, sid, syncStatusObjectNotFound)
	}
	if ctx.st.SoftDeleteMessage(ctx.folderID, uint32(uid64)) != nil {
		return draftErrorResp(wbxml.ASDelete, wbxml.ASServerID, sid, syncStatusObjectNotFound)
	}
	delete(ctx.cstate.Items, sid)
	delete(ctx.cstate.ItemVersions, sid)
	delete(ctx.cstate.ItemClasses, sid)
	return nil
}

func applyMailChangeCommand(ctx draftContext, cmd *wbxml.Node) (resp *wbxml.Node, becameRead int64) {
	sid := cmd.ChildText(wbxml.ASServerID)
	uid64, err := strconv.ParseUint(sid, 10, 32)
	if err != nil {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusObjectNotFound), 0
	}
	uid := uint32(uid64)
	if ctx.folderID == int64(mapi.PrivateFIDDraft) && ctx.protocol >= "16.0" {
		r, id, changed := applyMailDraftChange(ctx, sid, uid, cmd)
		if !changed {
			return r, 0
		}
		return r, id
	}
	m, err := ctx.st.MessageByUID(ctx.folderID, uid)
	if err != nil {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusObjectNotFound), 0
	}
	if isSMSMessage(ctx.st, m.ID) {
		return applySMSChangeCommand(ctx, sid, m, cmd), 0
	}
	return applyNonDraftMailChange(ctx, sid, uid, m, cmd)
}

func applyNonDraftMailChange(ctx draftContext, sid string, uid uint32, m objectstore.MessageInfo, cmd *wbxml.Node) (*wbxml.Node, int64) {
	data := cmd.Child(wbxml.ASData)
	if data == nil {
		return nil, 0
	}
	valid, merr := applyMailMetadataEdit(ctx.st, m.ID, data, ctx.srv.IRM, ctx.sessUser)
	if !valid {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusProtocolError), 0
	}
	if merr != nil {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusCannotComplete), 0
	}
	readID := applyNonDraftReadBit(ctx.st, ctx.folderID, uid, sid, ctx.cstate, m, data)
	if refreshed, rerr := ctx.st.MessageByUID(ctx.folderID, uid); rerr == nil {
		recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, refreshed.ID, refreshed.Flags)
	} else {
		recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, m.ID, m.Flags)
	}
	return nil, readID
}

func applyNonDraftReadBit(st *objectstore.Store, folderID int64, uid uint32, sid string, cstate *collectionState, m objectstore.MessageInfo, data *wbxml.Node) int64 {
	rawRead := data.ChildText(wbxml.EMRead)
	if rawRead != "0" && rawRead != "1" {
		return 0
	}
	cur := applyReadBit(m.Flags, rawRead)
	if cur == m.Flags {
		return 0
	}
	if st.SetMessageFlags(folderID, uid, cur) != nil {
		return 0
	}
	cstate.Items[sid] = cur
	if m.Flags&objectstore.FlagSeen == 0 && cur&objectstore.FlagSeen != 0 {
		return m.ID
	}
	return 0
}

type bodyPref struct {
	typ                     int
	truncation              int
	allOrNone               bool
	preview                 int
	mimeSupport             int
	rightsManagementSupport bool
}

// EAS AirSyncBase body types (MS-ASAIRS §2.2.2.22.4).
const (
	bodyTypePlain = 1
	bodyTypeHTML  = 2
	bodyTypeMIME  = 4
)

func parseBodyPref(c *wbxml.Node) bodyPref {
	return parseBodyPrefFromOptions(c.Child(wbxml.ASOptions))
}

func parseBodyPrefFromOptions(opts *wbxml.Node) bodyPref {
	if opts == nil {
		return bodyPref{}
	}
	var pref bodyPref
	prefs := map[int]bodyPref{}
	for _, ch := range opts.Children {
		switch ch.Tag {
		case wbxml.ABBodyPreference:
			if t, err := strconv.Atoi(ch.ChildText(wbxml.ABType)); err == nil {
				prefs[t] = bodyPref{
					typ:        t,
					truncation: optionalCount(ch.ChildText(wbxml.ABTruncationSize)),
					allOrNone:  ch.ChildText(wbxml.ABAllOrNone) == "1",
					preview:    optionalCount(ch.ChildText(wbxml.ABPreview)),
				}
			}
		case wbxml.ASMIMESupport:
			pref.mimeSupport = optionalCount(ch.Text)
		case wbxml.RMRightsManagementSupport:
			pref.rightsManagementSupport = ch.Text == "1"
		}
	}
	for _, t := range []int{bodyTypeHTML, bodyTypeMIME, bodyTypePlain} {
		if chosen, ok := prefs[t]; ok {
			pref.typ = chosen.typ
			pref.truncation = chosen.truncation
			pref.allOrNone = chosen.allOrNone
			pref.preview = chosen.preview
			break
		}
	}
	return pref
}

type mailRender struct {
	st       *objectstore.Store
	pref     bodyPref
	smsPref  bodyPref
	protocol string
	folderID int64
	irm      IRMProvider
	user     string
}

// emailAppData builds the ApplicationData for an Email-class item: the listing
// properties from the index, the message body in the requested representation, and,
// when the message carries attachments, an AirSyncBase Attachments listing whose
// FileReferences the device fetches through ItemOperations. A delivered invitation
// also carries the MS-ASEMAIL MeetingRequest block, which is what makes the device
// offer Accept / Tentative / Decline.
func emailAppData(rc mailRender, raw []byte, m objectstore.MessageInfo, collID, serverID string) *wbxml.Node {
	pref := rc.pref
	// The stored class names a meeting request, a response, a cancellation or an
	// S/MIME message. A message still stored under the generic IPM.Note class has its
	// S/MIME class recovered here so the device hands it to its crypto handler.
	class := messageClassFor(storedMessageClass(rc.st, m.ID), raw)
	// The cryptographic envelope survives only if the device receives the verbatim
	// MIME, but a client must have advertised it accepts a MIME body (MIMESupport
	// >= 1, MS-ASCMD 2.2.3.100) before one is forced on it. A client that did not
	// still learns the class and receives the best-effort extracted body.
	forceMIME := class != messageClassNote && pref.mimeSupport >= mimeSupportSMIME
	data := wbxml.Elem(wbxml.ASData,
		wbxml.Str(wbxml.EMSubject, m.Subject),
		wbxml.Str(wbxml.EMFrom, m.Sender),
		wbxml.Str(wbxml.EMDateReceived, m.InternalDate.UTC().Format("2006-01-02T15:04:05.000Z")),
		wbxml.Str(wbxml.EMMessageClass, class),
		wbxml.Str(wbxml.EMRead, readFlag(m.Flags)),
		emailBody(raw, pref, forceMIME),
	)
	// ConversationId/ConversationIndex (MS-ASEMAIL, Since 14.0) group the thread by
	// the same stored id MAPI and EWS name it by.
	convID, convIdx := messageConversation(rc.st, m.ID, raw, m.InternalDate)
	data.Children = append(data.Children,
		wbxml.Opaque(wbxml.EM2ConversationId, convID),
		wbxml.Opaque(wbxml.EM2ConversationIndex, convIdx))
	// A forced full-MIME body already carries every part; the device parses them
	// from the MIME itself. Listing them again would surface the S/MIME signature
	// part as a bogus attachment, so the Attachments listing is omitted for it.
	if !forceMIME {
		if atts := attachmentsNode(collID, serverID, messageAttachments(raw)); atts != nil {
			data.Children = append(data.Children, atts)
		}
	}
	appendEmailExtendedFields(rc, data, raw, m, rc.folderID)
	if class == meetingRequestClass {
		if mr := meetingRequestNode(rc.st, m.ID, rc.protocol); mr != nil {
			data.Children = append(data.Children, mr)
		}
	}
	return data
}

// storedMessageClass reads one message's stored class. A nil store (a test that
// renders a message it never filed) reads as no class, so the caller falls back to
// deriving one from the MIME.
func storedMessageClass(st *objectstore.Store, messageID int64) string {
	if st == nil {
		return ""
	}
	pv, err := st.GetMessageProperties(messageID, mapi.PrMessageClass)
	if err != nil {
		return ""
	}
	return stringProp(pv, mapi.PrMessageClass)
}

// emailBody renders the AirSyncBase Body in the device's requested representation
// (MS-ASAIRS §2.2.2.22). Type 0/4 serve the full MIME message; types 1 and 2 extract
// the plain-text or HTML body through the proven MIME→MAPI converter, applying the
// truncation size and marking the body Truncated. An unavailable representation (no
// HTML part, or a conversion failure) falls back to the full MIME. forceMIME serves
// the verbatim MIME regardless of the requested type, so an S/MIME message's
// cryptographic envelope is never destroyed by body extraction.
func rawMIMEBody(raw []byte) *wbxml.Node {
	return wbxml.Elem(wbxml.ABBody,
		wbxml.Str(wbxml.ABType, strconv.Itoa(bodyTypeMIME)),
		wbxml.Str(wbxml.ABEstimatedDataSize, strconv.Itoa(len(raw))),
		wbxml.Opaque(wbxml.ABData, raw))
}

func buildExtractedBody(msg *oxcmail.Message, content []byte, typ int, pref bodyPref) *wbxml.Node {
	full := len(content)
	fields := []*wbxml.Node{
		wbxml.Str(wbxml.ABType, strconv.Itoa(typ)),
		wbxml.Str(wbxml.ABEstimatedDataSize, strconv.Itoa(full)),
	}
	omitData := false
	if pref.truncation > 0 && full > pref.truncation {
		fields = append(fields, wbxml.Str(wbxml.ABTruncated, "1"))
		if pref.allOrNone {
			omitData = true
		} else {
			content = content[:pref.truncation]
		}
	}
	if pref.preview > 0 {
		fields = appendPreviewField(fields, msg, pref.preview)
	}
	if !omitData {
		fields = append(fields, wbxml.Opaque(wbxml.ABData, content))
	}
	return wbxml.Elem(wbxml.ABBody, fields...)
}

func emailBody(raw []byte, pref bodyPref, forceMIME bool) *wbxml.Node {
	if forceMIME || pref.typ == 0 || pref.typ == bodyTypeMIME {
		return rawMIMEBody(raw)
	}
	msg, err := oxcmail.Import(raw, oxcmail.Options{})
	if err != nil {
		return rawMIMEBody(raw)
	}
	content, typ := extractedBody(msg, pref.typ)
	if content == nil {
		return rawMIMEBody(raw)
	}
	return buildExtractedBody(msg, content, typ, pref)
}

func appendPreviewField(fields []*wbxml.Node, msg *oxcmail.Message, limit int) []*wbxml.Node {
	plain := plainBody(msg)
	if len(plain) == 0 {
		return fields
	}
	r := []rune(string(plain))
	if len(r) > limit {
		r = r[:limit]
	}
	if len(r) == 0 {
		return fields
	}
	return append(fields, wbxml.Str(wbxml.ABPreview, string(r)))
}

// extractedBody returns the message body in the requested representation and the
// type actually served, which downgrades to plain when HTML was asked for and the
// message carries none. A nil body means nothing could be extracted.
func extractedBody(msg *oxcmail.Message, want int) ([]byte, int) {
	if want == bodyTypeHTML {
		if content := htmlBody(msg); len(content) > 0 {
			return content, bodyTypeHTML
		}
		return plainBody(msg), bodyTypePlain
	}
	return plainBody(msg), want
}

// htmlBody returns the message's HTML part, or nil when it carries none.
func htmlBody(msg *oxcmail.Message) []byte {
	if v, ok := msg.Props.Get(mapi.PrHTML); ok {
		if b, ok := v.([]byte); ok {
			return b
		}
	}
	return nil
}

// plainBody returns the message's plain-text part, or nil when it carries none.
func plainBody(msg *oxcmail.Message) []byte {
	if v, ok := msg.Props.Get(mapi.PrBody); ok {
		if s, ok := v.(string); ok {
			return []byte(s)
		}
	}
	return nil
}

func readFlag(flags int64) string {
	if flags&objectstore.FlagSeen != 0 {
		return "1"
	}
	return "0"
}

// syncResponse builds a Status-1 Collection reply with the new key and commands.
func syncResponse(collID, key string, cmds, responses []*wbxml.Node, more bool) *wbxml.Node {
	children := []*wbxml.Node{
		wbxml.Str(wbxml.ASSyncKey, key),
		wbxml.Str(wbxml.ASCollectionID, collID),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
	}
	// Responses (the outcome of the device's own commands, e.g. an Add's assigned
	// server id) precede the server-to-client Commands (MS-ASCMD 2.2.2.20).
	if len(responses) > 0 {
		children = append(children, wbxml.Elem(wbxml.ASResponses, responses...))
	}
	if len(cmds) > 0 {
		children = append(children, wbxml.Elem(wbxml.ASCommands, cmds...))
	}
	if more {
		children = append(children, wbxml.Empty(wbxml.ASMoreAvailable))
	}
	return wbxml.Elem(wbxml.ASCollection, children...)
}

// syncStatus builds a Collection reply carrying only a status (and the key to
// report), e.g. Status 3 with key 0 to force a re-prime.
func syncStatus(collID, key string, status int) *wbxml.Node {
	return wbxml.Elem(wbxml.ASCollection,
		wbxml.Str(wbxml.ASSyncKey, key),
		wbxml.Str(wbxml.ASCollectionID, collID),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(status)),
	)
}

func parseWindow(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return defaultWindowSize
	}
	if n > maxWindowSize {
		return maxWindowSize
	}
	return n
}

// optionalCount reads an optional unsignedInt option such as TruncationSize or
// MIMESupport. An absent value and one that is not a non-negative integer both
// read as 0, the value [MS-ASAIRS] gives an absent option: untruncated, and no
// S/MIME as verbatim MIME.
func optionalCount(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// lessSID orders two numeric server ids numerically. An id that is not a number
// (none is issued, but the snapshot is read back from storage) orders by its text
// after every numeric id, so the order stays total.
func lessSID(a, b string) bool {
	ai, aerr := strconv.ParseUint(a, 10, 64)
	bi, berr := strconv.ParseUint(b, 10, 64)
	switch {
	case aerr == nil && berr == nil:
		return ai < bi
	case aerr == nil:
		return true
	case berr == nil:
		return false
	}
	return a < b
}
