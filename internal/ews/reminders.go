package ews

import (
	"encoding/xml"
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
	"hermex/internal/oxtask"
)

const maxRemindersLimit = 200

type getRemindersRequest struct {
	BeginTime    string `xml:"BeginTime"`
	EndTime      string `xml:"EndTime"`
	MaxItems     int    `xml:"MaxItems"`
	ReminderType string `xml:"ReminderType"`
}

type getRemindersResponse struct {
	XMLName       xml.Name          `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetRemindersResponse"`
	ResponseClass string            `xml:"ResponseClass,attr"`
	ResponseCode  string            `xml:"ResponseCode"`
	Reminders     *reminderListWrap `xml:"Reminders,omitempty"`
}

type reminderListWrap struct {
	Items []reminderXML `xml:"http://schemas.microsoft.com/exchange/services/2006/types Reminder"`
}

type reminderXML struct {
	Subject               string            `xml:"Subject"`
	Location              string            `xml:"Location,omitempty"`
	ReminderTime          string            `xml:"ReminderTime"`
	StartDate             string            `xml:"StartDate"`
	EndDate               string            `xml:"EndDate"`
	ItemID                oxews.ItemIDElem  `xml:"ItemId"`
	RecurringMasterItemID *oxews.ItemIDElem `xml:"RecurringMasterItemId,omitempty"`
	ReminderGroup         string            `xml:"ReminderGroup,omitempty"`
	UID                   string            `xml:"UID"`
}

type performReminderActionRequest struct {
	ReminderItemActions struct {
		Actions []reminderItemActionXML `xml:"ReminderItemAction"`
	} `xml:"ReminderItemActions"`
}

type reminderItemActionXML struct {
	ActionType      string `xml:"ActionType"`
	ItemID          refID  `xml:"ItemId"`
	NewReminderTime string `xml:"NewReminderTime"`
}

type performReminderActionResponse struct {
	XMLName        xml.Name            `xml:"http://schemas.microsoft.com/exchange/services/2006/messages PerformReminderActionResponse"`
	ResponseClass  string              `xml:"ResponseClass,attr"`
	ResponseCode   string              `xml:"ResponseCode"`
	UpdatedItemIDs *updatedItemIDsWrap `xml:"UpdatedItemIds,omitempty"`
}

type updatedItemIDsWrap struct {
	ItemIDs []oxews.ItemIDElem `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemId"`
}

func (s *Server) handleGetReminders(w http.ResponseWriter, inner []byte, sess *session) {
	var req getRemindersRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetReminders: invalid request", err)
		return
	}
	begin, end, limit, rtype, code := parseGetRemindersArgs(req)
	if code != "" {
		writeResponse(w, getRemindersResponse{ResponseClass: "Error", ResponseCode: code})
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		writeResponse(w, getRemindersResponse{ResponseClass: "Error", ResponseCode: "ErrorInternalServerError"})
		return
	}
	defer closeStore(st)
	items := collectMailboxReminders(st, begin, end, rtype, time.Now().UTC())
	if len(items) > limit {
		items = items[:limit]
	}
	writeResponse(w, getRemindersResponse{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		Reminders:     &reminderListWrap{Items: items},
	})
}

func parseGetRemindersArgs(req getRemindersRequest) (begin, end time.Time, limit int, rtype, code string) {
	limit, code = parseReminderLimit(req.MaxItems)
	if code != "" {
		return time.Time{}, time.Time{}, 0, "", code
	}
	rtype, code = parseReminderType(req.ReminderType)
	if code != "" {
		return time.Time{}, time.Time{}, 0, "", code
	}
	begin, code = parseOptionalReminderTime(req.BeginTime)
	if code != "" {
		return time.Time{}, time.Time{}, 0, "", code
	}
	end, code = parseOptionalReminderTime(req.EndTime)
	if code != "" {
		return time.Time{}, time.Time{}, 0, "", code
	}
	return begin, end, limit, rtype, ""
}

func parseReminderLimit(maxItems int) (int, string) {
	if maxItems < 0 || maxItems > maxRemindersLimit {
		return 0, "ErrorInvalidArgument"
	}
	if maxItems == 0 {
		return maxRemindersLimit, ""
	}
	return maxItems, ""
}

func parseReminderType(raw string) (string, string) {
	rtype := strings.TrimSpace(raw)
	if rtype == "" {
		return "All", ""
	}
	if rtype != "All" && rtype != "Current" && rtype != "Old" {
		return "", "ErrorInvalidArgument"
	}
	return rtype, ""
}

func parseOptionalReminderTime(raw string) (time.Time, string) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, ""
	}
	t, ok := parseEWSTime(raw, time.UTC)
	if !ok {
		return time.Time{}, "ErrorInvalidArgument"
	}
	return t, ""
}

type remTagSet struct {
	set, remTime, signalTime, loc, startWhole, endWhole, recur mapi.PropTag
}

func resolveRemTags(st *objectstore.Store) remTagSet {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{
		mapi.NameReminderSet,
		mapi.NameReminderTime,
		mapi.NameReminderSignalTime,
		mapi.NameAppointmentLocation,
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameRecurring,
	})
	if err != nil || len(ids) != 7 {
		return remTagSet{}
	}
	return remTagSet{
		set:        namedTag(ids[0], mapi.PtBoolean),
		remTime:    namedTag(ids[1], mapi.PtSysTime),
		signalTime: namedTag(ids[2], mapi.PtSysTime),
		loc:        namedTag(ids[3], mapi.PtUnicode),
		startWhole: namedTag(ids[4], mapi.PtSysTime),
		endWhole:   namedTag(ids[5], mapi.PtSysTime),
		recur:      namedTag(ids[6], mapi.PtBoolean),
	}
}

func collectMailboxReminders(st *objectstore.Store, begin, end time.Time, rtype string, now time.Time) []reminderXML {
	tags := resolveRemTags(st)
	var out []reminderXML
	out = appendFolderReminders(st, tags, int64(mapi.PrivateFIDCalendar), "Calendar", begin, end, rtype, now, out)
	out = appendFolderReminders(st, tags, int64(mapi.PrivateFIDTasks), "Task", begin, end, rtype, now, out)
	out = appendMailReminders(st, tags, begin, end, rtype, now, out)
	slices.SortStableFunc(out, func(a, b reminderXML) int {
		return strings.Compare(a.ReminderTime, b.ReminderTime)
	})
	return out
}

func appendFolderReminders(st *objectstore.Store, tags remTagSet, fid int64, group string, begin, end time.Time, rtype string, now time.Time, out []reminderXML) []reminderXML {
	if tags.set == 0 {
		return out
	}
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		return out
	}
	for i := range objs {
		obj := objs[i]
		msg, err := st.OpenMessage(obj.ID)
		if err != nil || !boolVal(msg.Props, tags.set) {
			continue
		}
		rTime, start, endDt := extractObjectReminderTimes(st, tags, msg.Props, group)
		if rTime.IsZero() || !matchesReminderWindow(rTime, begin, end, rtype, now) {
			continue
		}
		tok := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: obj.ID})
		item := reminderXML{
			Subject:       strProp(msg.Props, mapi.PrSubject),
			Location:      strVal(msg.Props, tags.loc),
			ReminderTime:  rTime.UTC().Format(time.RFC3339),
			StartDate:     start.UTC().Format(time.RFC3339),
			EndDate:       endDt.UTC().Format(time.RFC3339),
			ItemID:        oxews.ItemIDElem{ID: tok, ChangeKey: changeKey(st, obj.ID)},
			ReminderGroup: group,
			UID:           tok,
		}
		out = append(out, item)
	}
	return out
}

func appendMailReminders(st *objectstore.Store, tags remTagSet, begin, end time.Time, rtype string, now time.Time, out []reminderXML) []reminderXML {
	fids := reminderMailFolderIDs(st)
	for i := range fids {
		out = appendMailFolderReminders(st, tags, fids[i], begin, end, rtype, now, out)
	}
	return out
}

func reminderMailFolderIDs(st *objectstore.Store) []int64 {
	folders, err := st.ListFolders()
	if err != nil {
		return []int64{int64(mapi.PrivateFIDInbox)}
	}
	var fids []int64
	for i := range folders {
		f := folders[i]
		if !isReminderEligibleMailFolder(f) {
			continue
		}
		fids = append(fids, f.ID)
	}
	if len(fids) == 0 {
		return []int64{int64(mapi.PrivateFIDInbox)}
	}
	return fids
}

func isReminderEligibleMailFolder(f objectstore.FolderInfo) bool {
	switch f.ID {
	case int64(mapi.PrivateFIDDeletedItems),
		int64(mapi.PrivateFIDJunk),
		int64(mapi.PrivateFIDOutbox),
		int64(mapi.PrivateFIDCalendar),
		int64(mapi.PrivateFIDTasks),
		int64(mapi.PrivateFIDContacts),
		int64(mapi.PrivateFIDNotes),
		int64(mapi.PrivateFIDJournal),
		int64(mapi.PrivateFIDQuickContacts),
		int64(mapi.PrivateFIDIMContactList),
		int64(mapi.PrivateFIDGALContacts),
		int64(mapi.PrivateFIDConversationActionSettings),
		int64(mapi.PrivateFIDSyncIssues),
		int64(mapi.PrivateFIDConflicts),
		int64(mapi.PrivateFIDLocalFailures),
		int64(mapi.PrivateFIDServerFailures),
		int64(mapi.PrivateFIDRecipientCache):
		return false
	}
	return f.ID >= int64(mapi.PrivateFIDInbox)
}

func appendMailFolderReminders(st *objectstore.Store, tags remTagSet, fid int64, begin, end time.Time, rtype string, now time.Time, out []reminderXML) []reminderXML {
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return out
	}
	for i := range msgs {
		mi := msgs[i]
		rTime, subj, ok := readMailReminder(st, tags, mi.ID)
		if !ok || !matchesReminderWindow(rTime, begin, end, rtype, now) {
			continue
		}
		tok := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: mi.ID, UID: mi.UID})
		ts := rTime.UTC().Format(time.RFC3339)
		out = append(out, reminderXML{
			Subject:       subj,
			ReminderTime:  ts,
			StartDate:     ts,
			EndDate:       ts,
			ItemID:        oxews.ItemIDElem{ID: tok, ChangeKey: changeKey(st, mi.ID)},
			ReminderGroup: "Task",
			UID:           tok,
		})
	}
	return out
}

func readMailReminder(st *objectstore.Store, tags remTagSet, msgID int64) (time.Time, string, bool) {
	props, err := st.GetMessageProperties(msgID, mapi.PrSubject, mapi.PrFlagStatus, tags.set, tags.remTime, tags.signalTime)
	if err != nil {
		return time.Time{}, "", false
	}
	rawSet, hasSet := props.Get(tags.set)
	remSet, isBool := rawSet.(bool)
	hasRem := isBool && remSet
	if hasSet && isBool && !remSet {
		// Dismiss sets NameReminderSet=false; keep dismissed flagged messages suppressed.
		return time.Time{}, "", false
	}
	flagged := longProp(props, mapi.PrFlagStatus) == objectstore.FlagStatusFlagged
	if !hasRem && !flagged {
		return time.Time{}, "", false
	}
	rTime := firstNonZeroTime(ntTime(props, tags.signalTime), ntTime(props, tags.remTime))
	if rTime.IsZero() {
		return time.Time{}, "", false
	}
	return rTime, strProp(props, mapi.PrSubject), true
}

func extractObjectReminderTimes(st *objectstore.Store, tags remTagSet, props mapi.PropertyValues, group string) (remTime, start, end time.Time) {
	if group == "Task" {
		tk, err := oxtask.FromProps(props, st.GetNamedPropIDs)
		if err == nil {
			remTime = firstNonZeroTime(ntTime(props, tags.signalTime), tk.ReminderTime, tk.Due, tk.Start)
			start = firstNonZeroTime(tk.Start, remTime)
			end = firstNonZeroTime(tk.Due, remTime)
			return remTime, start, end
		}
	}
	start = ntTime(props, tags.startWhole)
	end = firstNonZeroTime(ntTime(props, tags.endWhole), start)
	remTime = firstNonZeroTime(ntTime(props, tags.signalTime), ntTime(props, tags.remTime), start)
	return remTime, firstNonZeroTime(start, remTime), firstNonZeroTime(end, remTime)
}

func firstNonZeroTime(times ...time.Time) time.Time {
	for i := range times {
		if !times[i].IsZero() {
			return times[i]
		}
	}
	return time.Time{}
}

func matchesReminderWindow(rTime, begin, end time.Time, rtype string, now time.Time) bool {
	if !begin.IsZero() && rTime.Before(begin) {
		return false
	}
	if !end.IsZero() && rTime.After(end) {
		return false
	}
	switch rtype {
	case "Current":
		return !rTime.After(now)
	case "Old":
		return rTime.Before(now)
	}
	return true
}

func (s *Server) handlePerformReminderAction(w http.ResponseWriter, inner []byte, sess *session) {
	var req performReminderActionRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "PerformReminderAction: invalid request", err)
		return
	}
	actions := req.ReminderItemActions.Actions
	if len(actions) == 0 {
		writeResponse(w, performReminderActionResponse{ResponseClass: "Error", ResponseCode: "ErrorInvalidArgument"})
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	updated := make([]oxews.ItemIDElem, 0, len(actions))
	for i := range actions {
		elem, code := applyOneReminderAction(cache, sess, actions[i])
		if code != "" {
			writeResponse(w, performReminderActionResponse{ResponseClass: "Error", ResponseCode: code})
			return
		}
		updated = append(updated, elem)
	}
	writeResponse(w, performReminderActionResponse{
		ResponseClass:  "Success",
		ResponseCode:   "NoError",
		UpdatedItemIDs: &updatedItemIDsWrap{ItemIDs: updated},
	})
}

func applyOneReminderAction(cache *storeCache, sess *session, act reminderItemActionXML) (oxews.ItemIDElem, string) {
	snoozeUntil, code := parseReminderActionInput(act)
	if code != "" {
		return oxews.ItemIDElem{}, code
	}
	id, err := oxews.DecodeItemID(act.ItemID.ID)
	if err != nil {
		return oxews.ItemIDElem{}, "ErrorInvalidId"
	}
	st, openCode := cache.openForItem(sess, id, mapi.FrightsEditAny)
	if openCode != "" {
		return oxews.ItemIDElem{}, openCode
	}
	if ckCode := verifyReminderChangeKey(st, id.MessageID, act.ItemID.ChangeKey); ckCode != "" {
		return oxews.ItemIDElem{}, ckCode
	}
	if saveCode := writeReminderActionState(st, id.MessageID, act.ActionType, snoozeUntil); saveCode != "" {
		return oxews.ItemIDElem{}, saveCode
	}
	return oxews.ItemIDElem{ID: act.ItemID.ID, ChangeKey: changeKey(st, id.MessageID)}, ""
}

func parseReminderActionInput(act reminderItemActionXML) (time.Time, string) {
	switch act.ActionType {
	case "Dismiss":
		return time.Time{}, ""
	case "Snooze":
		t, ok := parseEWSTime(act.NewReminderTime, time.UTC)
		if !ok || t.IsZero() {
			return time.Time{}, "ErrorInvalidArgument"
		}
		return t, ""
	default:
		return time.Time{}, "ErrorInvalidArgument"
	}
}

func verifyReminderChangeKey(st *objectstore.Store, msgID int64, reqKey string) string {
	if reqKey == "" {
		return ""
	}
	return checkChangeKey(st, msgID, reqKey, conflictNeverOverwrite)
}

func writeReminderActionState(st *objectstore.Store, msgID int64, actionType string, snoozeUntil time.Time) string {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderSignalTime})
	if err != nil || len(ids) != 2 {
		return "ErrorInternalServerError"
	}
	set := mapi.PropertyValues{{Tag: mapi.MakeTag(ids[0], mapi.PtBoolean), Value: actionType == "Snooze"}}
	if actionType == "Snooze" {
		set.Set(mapi.MakeTag(ids[1], mapi.PtSysTime), mapi.UnixToNTTime(snoozeUntil))
	}
	if err := st.ModifyMessageProperties(msgID, set); err != nil {
		return "ErrorItemSave"
	}
	return ""
}
