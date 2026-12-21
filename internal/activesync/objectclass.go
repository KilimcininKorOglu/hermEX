package activesync

import (
	"strconv"

	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/wbxml"
)

// The four object folders a device may write (calendar, contacts, tasks, notes)
// hold their items in the object store rather than the IMAP index, so they all
// take the same Add/Change/Delete path: an Add creates the item and answers with
// the server id it was assigned, a Change rewrites its properties without
// bumping the change number (so the change is not echoed back to the device that
// made it), and a Delete soft-deletes it. Only the folder, the ApplicationData
// renderer and the ApplicationData parser differ per class, so each class
// contributes those three and shares everything else.

// objectClass is one object folder's data class.
type objectClass struct {
	folderID int64
	appData  func(*objectstore.Store, int64) (*wbxml.Node, error)
	parse    func(*objectstore.Store, *wbxml.Node) (mapi.PropertyValues, error)
	// base is the built-in folder of the class, which names the class itself:
	// two folders hold the same kind of item exactly when their bases match.
	base int64
}

// objectClasses is the single dispatch source for the object folders.
var objectClasses = map[int64]objectClass{
	int64(mapi.PrivateFIDCalendar): {int64(mapi.PrivateFIDCalendar), calendarAppData, parseCalendarProps, int64(mapi.PrivateFIDCalendar)},
	int64(mapi.PrivateFIDContacts): {int64(mapi.PrivateFIDContacts), contactAppData, parseContactProps, int64(mapi.PrivateFIDContacts)},
	int64(mapi.PrivateFIDTasks):    {int64(mapi.PrivateFIDTasks), taskAppData, parseTaskProps, int64(mapi.PrivateFIDTasks)},
	int64(mapi.PrivateFIDNotes):    {int64(mapi.PrivateFIDNotes), noteAppData, parseNoteItem, int64(mapi.PrivateFIDNotes)},
}

// classByContainer gives a user-created object folder the data class of the
// built-in folder of its container class.
var classByContainer = map[string]int64{
	mapi.ContainerClassAppointment: int64(mapi.PrivateFIDCalendar),
	mapi.ContainerClassContact:     int64(mapi.PrivateFIDContacts),
	mapi.ContainerClassTask:        int64(mapi.PrivateFIDTasks),
	mapi.ContainerClassStickyNote:  int64(mapi.PrivateFIDNotes),
}

// objectClassFor reports whether a folder's items live in the object store and
// are versioned by change number (calendar, contacts, tasks, notes) rather than
// the IMAP index, and returns its data class bound to that folder. A built-in
// folder is known by its id, a user-created one by its container class.
func objectClassFor(st *objectstore.Store, folderID int64) (objectClass, bool, error) {
	if cls, ok := objectClasses[folderID]; ok {
		return cls, true, nil
	}
	if _, builtin := wellKnownFolderTypes[folderID]; builtin {
		return objectClass{}, false, nil
	}
	class, err := folderClass(st, folderID)
	if err != nil {
		return objectClass{}, false, err
	}
	base, ok := classByContainer[class]
	if !ok {
		return objectClass{}, false, nil
	}
	cls := objectClasses[base]
	cls.folderID = folderID
	return cls, true, nil
}

// objectSyncCtx carries collection-level context for object folder client writes.
type objectSyncCtx struct {
	st       *objectstore.Store
	cls      objectClass
	collID   string
	protocol string
	pref     bodyPref
	policy   easpolicy.Policy
	cstate   *collectionState
	actor    string
}

func (c objectSyncCtx) isCalendar() bool {
	return c.cls.base == int64(mapi.PrivateFIDCalendar)
}

func (c objectSyncCtx) appDataFunc() func(*objectstore.Store, int64) (*wbxml.Node, error) {
	if c.isCalendar() {
		return func(st *objectstore.Store, id int64) (*wbxml.Node, error) {
			return calendarAppDataWithOpts(st, id, c.collID, c.pref)
		}
	}
	if c.cls.base == int64(mapi.PrivateFIDNotes) {
		return func(st *objectstore.Store, id int64) (*wbxml.Node, error) {
			return noteAppDataWithPref(st, id, c.pref)
		}
	}
	return c.cls.appData
}

// applyObjectClientCommands applies a device's Add/Change/Delete commands to an
// object folder and returns the command responses carrying assigned server ids or errors.
func applyObjectClientCommands(octx objectSyncCtx, c *wbxml.Node) []*wbxml.Node {
	folderID := octx.cls.folderID
	cmds := c.Child(wbxml.ASCommands)
	if cmds == nil {
		return nil
	}
	var responses []*wbxml.Node
	written := map[string]bool{}
	for _, cmd := range cmds.Children {
		if refusal := refuseOutsideCollection(octx.st, folderID, cmd); refusal != nil {
			responses = append(responses, refusal)
			continue
		}
		resp, sid := applyOneObjectCmd(octx, cmd)
		if sid != "" {
			written[sid] = true
		}
		if resp != nil {
			responses = append(responses, resp)
		}
	}
	foldClientWritesIntoSnapshot(octx.st, octx.cls.folderID, octx.cstate, written)
	return responses
}

func applyOneObjectCmd(octx objectSyncCtx, cmd *wbxml.Node) (*wbxml.Node, string) {
	switch cmd.Tag {
	case wbxml.ASAdd:
		if refusal := refuseAddWhenFull(octx.st, cmd); refusal != nil {
			return refusal, ""
		}
		return octx.addObject(cmd)
	case wbxml.ASChange:
		return octx.changeObject(cmd)
	case wbxml.ASDelete:
		deleteObject(octx.st, octx.cstate, cmd)
	}
	return nil, ""
}

// refuseOutsideCollection answers a Change or Delete whose ServerId names no item
// of the collection with Sync Status 8, MS-ASCMD's "Object not found", and returns
// nil for every command it lets through. The ServerId comes from the device, so a
// store-wide message id is checked against the folder the collection names before
// anything is written: without it a Delete sent for the Calendar could remove a
// task or a mail message.
func refuseOutsideCollection(st *objectstore.Store, folderID int64, cmd *wbxml.Node) *wbxml.Node {
	if cmd.Tag != wbxml.ASChange && cmd.Tag != wbxml.ASDelete {
		return nil
	}
	sid := cmd.ChildText(wbxml.ASServerID)
	if id, err := strconv.ParseInt(sid, 10, 64); err == nil {
		if fid, err := st.MessageFolder(id); err == nil && fid == folderID {
			return nil
		}
	}
	return wbxml.Elem(cmd.Tag,
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusObjectNotFound)))
}

// refuseAddWhenFull answers an Add with Sync Status 9 when the mailbox is past its
// receive quota, the limit past which nothing new may enter it, and returns nil
// when the Add may proceed. A store that cannot report its usage refuses the Add
// the same way rather than writing past a limit it could not check.
func refuseAddWhenFull(st *objectstore.Store, cmd *wbxml.Node) *wbxml.Node {
	if over, err := st.OverReceiveQuota(); err == nil && !over {
		return nil
	}
	return wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, cmd.ChildText(wbxml.ASClientID)),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusCannotComplete)))
}

// addObject creates one item from a device's Add command and builds the response
// mapping the client id to the server id.
func (octx objectSyncCtx) addObject(cmd *wbxml.Node) (*wbxml.Node, string) {
	clientID := cmd.ChildText(wbxml.ASClientID)
	data := cmd.Child(wbxml.ASData)
	if clientID == "" || data == nil {
		return nil, ""
	}
	plan, status := octx.planObjectAttachments(data, 0, false)
	if status != syncStatusOK {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, status), ""
	}
	props, err := octx.cls.parse(octx.st, data)
	if err != nil {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError), ""
	}
	id, err := octx.st.CreateMessage(octx.cls.folderID, &oxcmail.Message{Props: props})
	if err != nil {
		return nil, ""
	}
	attResp, attStatus := executeCalendarAttachPlan(octx.st, id, octx.collID, plan)
	if attStatus != syncStatusOK {
		octx.rollbackSoftDelete(id)
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, attStatus), ""
	}
	sid := strconv.FormatInt(id, 10)
	return buildObjectAddResp(clientID, sid, attResp), sid
}

func (octx objectSyncCtx) planObjectAttachments(data *wbxml.Node, objectID int64, allowDelete bool) (calAttachPlan, int) {
	if octx.isCalendar() {
		return planCalendarAttachments(data, octx.collID, objectID, octx.protocol, octx.policy, allowDelete)
	}
	if hasCalendarAttachmentOps(data) {
		return calAttachPlan{}, syncStatusProtocolError
	}
	return calAttachPlan{}, syncStatusOK
}

func (octx objectSyncCtx) rollbackSoftDelete(id int64) {
	if err := octx.st.SoftDeleteObject(id); err != nil {
		octx.st.LogSwallowedError("activesync.cal-add-rollback", err)
	}
}

func buildObjectAddResp(clientID, sid string, attResp *wbxml.Node) *wbxml.Node {
	children := []*wbxml.Node{
		wbxml.Str(wbxml.ASClientID, clientID),
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
	}
	if attResp != nil {
		children = append(children, attResp)
	}
	return wbxml.Elem(wbxml.ASAdd, children...)
}

// changeObject rewrites one item's properties (and, for Calendar 16.0+, managed
// attachment operations) from a device's Change command.
func (octx objectSyncCtx) changeObject(cmd *wbxml.Node) (*wbxml.Node, string) {
	sid := cmd.ChildText(wbxml.ASServerID)
	id, data, ok := parseObjectChangeTarget(sid, cmd)
	if !ok {
		return nil, ""
	}
	plan, props, hasAttOps, errResp := octx.prepareObjectChange(sid, id, data)
	if errResp != nil {
		return errResp, ""
	}
	if len(props) == 0 && !hasAttOps {
		return nil, ""
	}
	if len(props) > 0 {
		meta := objectstore.RevisionMeta{Actor: octx.actor, Source: "eas"}
		if _, err := octx.st.ModifyMessagePropertiesIfMatchWithRevision(id, 0, false, meta, props); err != nil {
			return nil, ""
		}
	}
	return octx.finishObjectChange(sid, id, plan, hasAttOps)
}

func parseObjectChangeTarget(sid string, cmd *wbxml.Node) (int64, *wbxml.Node, bool) {
	id, err := strconv.ParseInt(sid, 10, 64)
	if err != nil {
		return 0, nil, false
	}
	data := cmd.Child(wbxml.ASData)
	if data == nil {
		return 0, nil, false
	}
	return id, data, true
}

func (octx objectSyncCtx) prepareObjectChange(sid string, id int64, data *wbxml.Node) (calAttachPlan, mapi.PropertyValues, bool, *wbxml.Node) {
	hasAttOps := hasCalendarAttachmentOps(data)
	plan, status := octx.planObjectAttachments(data, id, true)
	if status != syncStatusOK {
		return calAttachPlan{}, nil, hasAttOps, draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, status)
	}
	props, err := octx.cls.parse(octx.st, data)
	if err != nil {
		return calAttachPlan{}, nil, hasAttOps, draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusProtocolError)
	}
	if hasAttOps {
		if delStatus := verifyDeleteTargetsExist(octx.st, id, plan.deletes); delStatus != syncStatusOK {
			return calAttachPlan{}, nil, hasAttOps, draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, delStatus)
		}
	}
	return plan, props, hasAttOps, nil
}

func (octx objectSyncCtx) finishObjectChange(sid string, id int64, plan calAttachPlan, hasAttOps bool) (*wbxml.Node, string) {
	if !hasAttOps {
		return nil, sid
	}
	attResp, attStatus := executeCalendarAttachPlan(octx.st, id, octx.collID, plan)
	if attStatus != syncStatusOK {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, attStatus), ""
	}
	if attResp == nil {
		return nil, sid
	}
	return wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
		attResp), sid
}

// deleteObject soft-deletes one item and drops it from the device snapshot.
func deleteObject(st *objectstore.Store, cstate *collectionState, cmd *wbxml.Node) {
	sid := cmd.ChildText(wbxml.ASServerID)
	id, err := strconv.ParseInt(sid, 10, 64)
	if err != nil {
		return
	}
	if st.SoftDeleteObject(id) == nil {
		delete(cstate.Items, sid)
	}
}

// foldClientWritesIntoSnapshot records the items the device just added or changed
// at their current change number, so objectChanges does not echo them back to the
// device that wrote them. A Change has to be folded for the same reason an Add
// does: the write advances the item's change number, and without this the device
// receives its own edit back on the next Sync.
func foldClientWritesIntoSnapshot(st *objectstore.Store, folderID int64, cstate *collectionState, written map[string]bool) {
	if len(written) == 0 {
		return
	}
	objs, err := st.ListFolderObjects(folderID)
	if err != nil {
		return
	}
	for _, o := range objs {
		if sid := strconv.FormatInt(o.ID, 10); written[sid] {
			// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
			cstate.Items[sid] = int64(o.ChangeNumber)
		}
	}
}
