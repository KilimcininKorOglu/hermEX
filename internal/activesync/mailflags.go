package activesync

import (
	"bytes"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

const easISO8601 = "2006-01-02T15:04:05.000Z"

// nameIRMTemplateID holds the UUID string of an applied IRM template on a
// stored message property row.
var nameIRMTemplateID = mapi.PropertyName{
	Kind: mapi.MnidString,
	GUID: mapi.PsPublicStrings,
	Name: "HermexIRMTemplateID",
}

func formatEASISO(t time.Time) string {
	return t.UTC().Format(easISO8601)
}

func parseEASISO(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{easISO8601, time.RFC3339Nano, time.RFC3339, easContactDate} {
		if tm, err := time.Parse(layout, s); err == nil {
			return tm.UTC(), true
		}
	}
	return time.Time{}, false
}

// buildEmailFlagNode encodes an objectstore.FollowupFlag as an MS-ASEMAIL Flag
// element, including Tasks namespace sub-elements when present. Returns nil when
// the message has no active or completed flag.
func buildEmailFlagNode(f objectstore.FollowupFlag) *wbxml.Node {
	if f.Status == objectstore.FlagStatusNone {
		return nil
	}
	children := []*wbxml.Node{
		wbxml.Str(wbxml.EMFlagStatus, strconv.FormatInt(int64(f.Status), 10)),
	}
	if f.Request != "" {
		children = append(children, wbxml.Str(wbxml.EMFlagType, f.Request))
	}
	if f.Subject != "" {
		children = append(children, wbxml.Str(wbxml.TKSubject, f.Subject))
	}
	if f.Status == objectstore.FlagStatusComplete {
		done := f.Complete
		if !f.DateCompleted.IsZero() {
			done = f.DateCompleted
		}
		if !done.IsZero() {
			iso := formatEASISO(done)
			children = append(children, wbxml.Str(wbxml.EMCompleteTime, iso), wbxml.Str(wbxml.TKDateCompleted, iso))
		}
	}
	children = appendEmailFlagTaskDates(children, f)
	return wbxml.Elem(wbxml.EMFlag, children...)
}

func appendEmailFlagTaskDates(children []*wbxml.Node, f objectstore.FollowupFlag) []*wbxml.Node {
	if !f.Start.IsZero() {
		iso := formatEASISO(f.Start)
		children = append(children, wbxml.Str(wbxml.TKStartDate, iso), wbxml.Str(wbxml.TKUtcStartDate, iso))
	}
	if !f.DueBy.IsZero() {
		iso := formatEASISO(f.DueBy)
		children = append(children, wbxml.Str(wbxml.TKDueDate, iso), wbxml.Str(wbxml.TKUtcDueDate, iso))
	}
	if f.ReminderSet {
		children = append(children, wbxml.Str(wbxml.TKReminderSet, "1"))
		if !f.ReminderTime.IsZero() {
			children = append(children, wbxml.Str(wbxml.TKReminderTime, formatEASISO(f.ReminderTime)))
		}
	}
	return children
}

// parseAndValidateEmailFlag parses an incoming <email:Flag> element according to
// MS-ASEMAIL 2.2.2.27 validation rules. Empty <Flag/> or Status 0 clears the flag.
func parseAndValidateEmailFlag(flagNode *wbxml.Node) (f objectstore.FollowupFlag, clear bool, valid bool) {
	if len(flagNode.Children) == 0 {
		return objectstore.FollowupFlag{}, true, true
	}
	status, isClear, ok := parseFlagStatus(flagNode.ChildText(wbxml.EMFlagStatus))
	if !ok {
		return objectstore.FollowupFlag{}, false, false
	}
	if isClear {
		return objectstore.FollowupFlag{}, true, true
	}
	f = objectstore.FollowupFlag{
		Status:  status,
		Color:   objectstore.FlagColorRed,
		Request: strings.TrimSpace(flagNode.ChildText(wbxml.EMFlagType)),
		Subject: strings.TrimSpace(flagNode.ChildText(wbxml.TKSubject)),
	}
	if f.Request == "" && status == objectstore.FlagStatusFlagged {
		f.Request = "Follow up"
	}
	if !parseFlagStartDueDates(flagNode, &f) {
		return objectstore.FollowupFlag{}, false, false
	}
	if !parseFlagCompletionAndReminder(flagNode, &f) {
		return objectstore.FollowupFlag{}, false, false
	}
	return f, false, true
}

func parseFlagStatus(raw string) (status int32, clear bool, ok bool) {
	switch strings.TrimSpace(raw) {
	case "", "2":
		return objectstore.FlagStatusFlagged, false, true
	case "0":
		return objectstore.FlagStatusNone, true, true
	case "1":
		return objectstore.FlagStatusComplete, false, true
	default:
		return 0, false, false
	}
}

func parseFlagStartDueDates(n *wbxml.Node, f *objectstore.FollowupFlag) bool {
	tags := []wbxml.Tag{wbxml.TKStartDate, wbxml.TKUtcStartDate, wbxml.TKDueDate, wbxml.TKUtcDueDate}
	vals := make([]time.Time, len(tags))
	presentCount := 0
	for i, tag := range tags {
		raw := n.ChildText(tag)
		if raw == "" {
			continue
		}
		tm, ok := parseEASISO(raw)
		if !ok {
			return false
		}
		vals[i] = tm
		presentCount++
	}
	if presentCount == 0 {
		return true
	}
	if presentCount != 4 {
		return false
	}
	if vals[1].After(vals[3]) {
		return false
	}
	f.Start = vals[1]
	f.DueBy = vals[3]
	return true
}

func parseFlagCompletionAndReminder(n *wbxml.Node, f *objectstore.FollowupFlag) bool {
	if f.Status == objectstore.FlagStatusComplete {
		done, ok := firstValidTime(n.ChildText(wbxml.EMCompleteTime), n.ChildText(wbxml.TKDateCompleted))
		if !ok {
			return false
		}
		f.Complete = done
		f.DateCompleted = done
		f.Color = objectstore.FlagColorClear
	}
	if remRaw := strings.TrimSpace(n.ChildText(wbxml.TKReminderSet)); remRaw != "" {
		if remRaw != "0" && remRaw != "1" {
			return false
		}
		f.ReminderSet = remRaw == "1"
	}
	if remTimeRaw := strings.TrimSpace(n.ChildText(wbxml.TKReminderTime)); remTimeRaw != "" {
		tm, ok := parseEASISO(remTimeRaw)
		if !ok {
			return false
		}
		f.ReminderTime = tm
	}
	return true
}

func firstValidTime(candidates ...string) (time.Time, bool) {
	for _, c := range candidates {
		if tm, ok := parseEASISO(c); ok {
			return tm, true
		}
	}
	return time.Time{}, false
}

func buildEmailCategoriesNode(cats []string) *wbxml.Node {
	if len(cats) == 0 {
		return nil
	}
	children := make([]*wbxml.Node, 0, len(cats))
	for _, c := range cats {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			children = append(children, wbxml.Str(wbxml.EMCategory, trimmed))
		}
	}
	if len(children) == 0 {
		return nil
	}
	return wbxml.Elem(wbxml.EMCategories, children...)
}

func parseEmailCategories(data *wbxml.Node) (cats []string, present bool) {
	node := data.Child(wbxml.EMCategories)
	if node == nil {
		return nil, false
	}
	for _, ch := range node.Children {
		if ch.Tag == wbxml.EMCategory && strings.TrimSpace(ch.Text) != "" {
			cats = append(cats, strings.TrimSpace(ch.Text))
		}
	}
	return cats, true
}

func parseEmailImportance(data *wbxml.Node) (val int32, present bool, valid bool) {
	node := data.Child(wbxml.EMImportance)
	if node == nil {
		return 1, false, true
	}
	n, err := strconv.ParseInt(strings.TrimSpace(node.Text), 10, 32)
	if err != nil || n < 0 || n > 2 {
		return 0, true, false
	}
	return int32(n), true, true
}

func applyImportanceEdit(st *objectstore.Store, msgID int64, data *wbxml.Node) (bool, error) {
	imp, hasImp, ok := parseEmailImportance(data)
	if !ok {
		return false, nil
	}
	if hasImp {
		if err := st.ModifyMessageProperties(msgID, mapi.PropertyValues{{Tag: mapi.PrImportance, Value: imp}}); err != nil {
			return false, err
		}
	}
	return true, nil
}

func applyFlagEdit(st *objectstore.Store, msgID int64, data *wbxml.Node) (bool, error) {
	flagNode := data.Child(wbxml.EMFlag)
	if flagNode == nil {
		return true, nil
	}
	f, clearFlag, ok := parseAndValidateEmailFlag(flagNode)
	if !ok {
		return false, nil
	}
	if err := writeMailFollowup(st, msgID, f, clearFlag); err != nil {
		return false, err
	}
	return true, nil
}

// applyMailMetadataEdit applies Flag, Categories, Importance, and
// RemoveRightsManagementProtection mutations from an Email Change ApplicationData.
// Returns valid=false when any field fails protocol validation (Status 6).
func applyMailMetadataEdit(st *objectstore.Store, msgID int64, data *wbxml.Node) (valid bool, err error) {
	if valid, err = applyImportanceEdit(st, msgID, data); !valid || err != nil {
		return valid, err
	}
	if valid, err = applyFlagEdit(st, msgID, data); !valid || err != nil {
		return valid, err
	}
	if cats, hasCats := parseEmailCategories(data); hasCats {
		if err := st.SetCategories(msgID, cats); err != nil {
			return false, err
		}
	}
	if data.Child(wbxml.RMRemoveRightsManagementProtection) != nil {
		if err := clearMessageIRMTemplate(st, msgID); err != nil {
			return false, err
		}
	}
	return true, nil
}

func writeMailFollowup(st *objectstore.Store, msgID int64, f objectstore.FollowupFlag, clear bool) error {
	if clear {
		return st.ClearFollowupFlag(msgID)
	}
	return st.SetFollowupFlag(msgID, f)
}

func clearMessageIRMTemplate(st *objectstore.Store, msgID int64) error {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{nameIRMTemplateID})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return err
	}
	tag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	return st.ModifyMessageProperties(msgID, nil, tag)
}

func setMessageIRMTemplate(st *objectstore.Store, msgID int64, templateUUID string) error {
	if strings.TrimSpace(templateUUID) == "" {
		return nil
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{nameIRMTemplateID})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return err
	}
	tag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	return st.ModifyMessageProperties(msgID, mapi.PropertyValues{{Tag: tag, Value: strings.TrimSpace(templateUUID)}})
}

func messageIRMTemplateID(st *objectstore.Store, msgID int64) string {
	if st == nil || msgID == 0 {
		return ""
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{nameIRMTemplateID})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return ""
	}
	tag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	pv, err := st.GetMessageProperties(msgID, tag)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(stringProp(pv, tag))
}

// appendEmailExtendedFields enriches Email ApplicationData with Importance,
// Flag, Categories, To/Cc/Bcc/ReplyTo/DisplayTo, Draft/LastVerb Email2 tags,
// and optional RightsManagementLicense.
func appendEmailExtendedFields(rc mailRender, data *wbxml.Node, raw []byte, m objectstore.MessageInfo, folderID int64) {
	appendEmailHeaderFields(data, raw, m, folderID, rc.protocol)
	if rc.st == nil {
		return
	}
	appendEmailStoreFields(rc, data, m.ID)
}

func appendEmailHeaderFields(data *wbxml.Node, raw []byte, m objectstore.MessageInfo, folderID int64, protocol string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err == nil {
		addOptionalText(data, wbxml.EMTo, strings.TrimSpace(msg.Header.Get("To")))
		addOptionalText(data, wbxml.EMCc, strings.TrimSpace(msg.Header.Get("Cc")))
		addOptionalText(data, wbxml.EMReplyTo, strings.TrimSpace(msg.Header.Get("Reply-To")))
		if displayTo := formatDisplayTo(msg.Header); displayTo != "" {
			data.Children = append(data.Children, wbxml.Str(wbxml.EMDisplayTo, displayTo))
		}
		if bcc := strings.TrimSpace(msg.Header.Get("Bcc")); bcc != "" && protocol >= "16.0" {
			data.Children = append(data.Children, wbxml.Str(wbxml.EM2Bcc, bcc))
		}
		if sender := strings.TrimSpace(msg.Header.Get("Sender")); sender != "" {
			data.Children = append(data.Children, wbxml.Str(wbxml.EM2Sender, sender))
		}
	}
	if protocol >= "16.0" {
		isDraft := "0"
		if folderID == int64(mapi.PrivateFIDDraft) || m.Flags&objectstore.FlagDraft != 0 {
			isDraft = "1"
		}
		data.Children = append(data.Children, wbxml.Str(wbxml.EM2IsDraft, isDraft))
	}
}

func formatDisplayTo(h mail.Header) string {
	list, err := h.AddressList("To")
	if err != nil || len(list) == 0 {
		return strings.TrimSpace(h.Get("To"))
	}
	names := make([]string, 0, len(list))
	for _, a := range list {
		if a.Name != "" {
			names = append(names, a.Name)
		} else {
			names = append(names, a.Address)
		}
	}
	return strings.Join(names, "; ")
}

func readImportanceValue(pv mapi.PropertyValues) int32 {
	v, ok := pv.Get(mapi.PrImportance)
	if !ok {
		return 1
	}
	if n, ok := v.(int32); ok && n >= 0 && n <= 2 {
		return n
	}
	return 1
}

func appendEmailStoreFields(rc mailRender, data *wbxml.Node, msgID int64) {
	if pv, err := rc.st.GetMessageProperties(msgID, mapi.PrImportance, mapi.PrLastVerbExecuted, mapi.PrLastVerbExecutionTime); err == nil {
		imp := readImportanceValue(pv)
		data.Children = append(data.Children, wbxml.Str(wbxml.EMImportance, strconv.FormatInt(int64(imp), 10)))
		appendLastVerbFields(data, pv)
	}
	appendFlagAndCategoryNodes(rc.st, data, msgID)
	if rc.pref.rightsManagementSupport && rc.irm != nil {
		appendMessageRMLicense(rc, data, msgID)
	}
}

func appendFlagAndCategoryNodes(st *objectstore.Store, data *wbxml.Node, msgID int64) {
	if flg, err := st.GetFollowupFlag(msgID); err == nil && flg.Status != objectstore.FlagStatusNone {
		if fn := buildEmailFlagNode(flg); fn != nil {
			data.Children = append(data.Children, fn)
		}
	}
	if cats, err := st.GetCategories(msgID); err == nil && len(cats) > 0 {
		if cn := buildEmailCategoriesNode(cats); cn != nil {
			data.Children = append(data.Children, cn)
		}
	}
}

func appendLastVerbFields(data *wbxml.Node, pv mapi.PropertyValues) {
	if v, ok := pv.Get(mapi.PrLastVerbExecuted); ok {
		if n, ok := v.(int32); ok && n > 0 {
			data.Children = append(data.Children, wbxml.Str(wbxml.EM2LastVerbExecuted, strconv.FormatInt(int64(n), 10)))
		}
	}
	if tm, ok := ntTimeProp(pv, mapi.PrLastVerbExecutionTime); ok {
		data.Children = append(data.Children, wbxml.Str(wbxml.EM2LastVerbExecutionTime, formatEASISO(tm)))
	}
}

func addOptionalText(parent *wbxml.Node, tag wbxml.Tag, val string) {
	if val != "" {
		parent.Children = append(parent.Children, wbxml.Str(tag, val))
	}
}

// buildDeltaEmailChange builds a minimal ApplicationData payload for non-draft
// mail changes per MS-ASEMAIL 3.2.5.4.1 (carrying Read, Flag, Categories).
func buildDeltaEmailChange(st *objectstore.Store, m objectstore.MessageInfo, verChanged bool) *wbxml.Node {
	data := wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMRead, readFlag(m.Flags)))
	if st == nil || !verChanged {
		return data
	}
	if flg, err := st.GetFollowupFlag(m.ID); err == nil {
		if fn := buildEmailFlagNode(flg); fn != nil {
			data.Children = append(data.Children, fn)
		} else {
			data.Children = append(data.Children, wbxml.Empty(wbxml.EMFlag))
		}
	}
	if cats, err := st.GetCategories(m.ID); err == nil {
		if cn := buildEmailCategoriesNode(cats); cn != nil {
			data.Children = append(data.Children, cn)
		} else {
			data.Children = append(data.Children, wbxml.Empty(wbxml.EMCategories))
		}
	}
	return data
}
