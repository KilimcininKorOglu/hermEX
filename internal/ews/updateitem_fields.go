package ews

import (
	"errors"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

const (
	fieldCategories           = "item:Categories"
	fieldImportance           = "item:Importance"
	fieldSensitivity          = "item:Sensitivity"
	fieldFlag                 = "item:Flag"
	fieldReminderDueBy        = "item:ReminderDueBy"
	fieldReminderNextTime     = "item:ReminderNextTime"
	fieldIsReadReceipt        = "message:IsReadReceiptRequested"
	fieldIsDeliveryReceipt    = "message:IsDeliveryReceiptRequested"
	fieldCalRequiredAttendees = "calendar:RequiredAttendees"
	fieldCalOptionalAttendees = "calendar:OptionalAttendees"
)

type updateFlag struct {
	FlagStatus   string `xml:"FlagStatus"`
	StartDate    string `xml:"StartDate"`
	DueDate      string `xml:"DueDate"`
	CompleteDate string `xml:"CompleteDate"`
}

func appendBodyProps(curProps mapi.PropertyValues, bodyType, content string, set *mapi.PropertyValues, removed *[]mapi.PropTag) {
	if strings.EqualFold(bodyType, "HTML") {
		cur := strProp(curProps, mapi.PrBody)
		if rawHTML, ok := curProps.Get(mapi.PrHTML); ok {
			if b, bytesOK := rawHTML.([]byte); bytesOK {
				cur = string(b)
			}
		}
		set.Set(mapi.PrHTML, []byte(cur+oxews.ToCRLF(content)))
		*removed = append(*removed, mapi.PrBody)
		return
	}
	cur := strProp(curProps, mapi.PrBody)
	set.Set(mapi.PrBody, cur+oxews.ToCRLF(content))
	*removed = append(*removed, mapi.PrHTML)
}

func appendUniqueStrings(existing, extra []string) []string {
	seen := make(map[string]bool, len(existing)+len(extra))
	var out []string
	lists := [][]string{existing, extra}
	for i := range lists {
		list := lists[i]
		for j := range list {
			trimmed := strings.TrimSpace(list[j])
			key := strings.ToLower(trimmed)
			if trimmed == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func appendCategoriesToStore(st *objectstore.Store, msgID int64, extra []string) string {
	cur, err := st.GetCategories(msgID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		return "ErrorInternalServerError"
	}
	if err := st.SetCategories(msgID, appendUniqueStrings(cur, extra)); err != nil {
		return "ErrorItemSave"
	}
	return ""
}

func appendRecipients(msg *oxcmail.Message, rcptType int32, list mailboxList) {
	seen := make(map[string]bool, len(msg.Recipients))
	for i := range msg.Recipients {
		bag := msg.Recipients[i]
		if rt, ok := bag.Get(mapi.PrRecipientType); !ok || rt != rcptType {
			continue
		}
		addr := strings.ToLower(strings.TrimSpace(strProp(bag, mapi.PrSmtpAddress)))
		if addr != "" {
			seen[addr] = true
		}
	}
	var add []oxews.Mailbox
	for i := range list.Mailbox {
		m := list.Mailbox[i]
		addr := strings.ToLower(strings.TrimSpace(m.EmailAddress))
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		add = append(add, oxews.Mailbox{Name: m.Name, EmailAddress: m.EmailAddress})
	}
	if len(add) > 0 {
		msg.Recipients = append(msg.Recipients, oxews.RecipientBags(add, rcptType)...)
	}
}

func deleteRecipients(msg *oxcmail.Message, rcptType int32) {
	kept := make([]mapi.PropertyValues, 0, len(msg.Recipients))
	for i := range msg.Recipients {
		if rt, hasRT := msg.Recipients[i].Get(mapi.PrRecipientType); !hasRT || rt != rcptType {
			kept = append(kept, msg.Recipients[i])
		}
	}
	msg.Recipients = kept
}

var messageScalarFields = map[string]bool{
	fieldSubject:           true,
	fieldBody:              true,
	fieldMime:              true,
	fieldTo:                true,
	fieldCc:                true,
	fieldBcc:               true,
	fieldIsRead:            true,
	fieldPolicyTag:         true,
	fieldArchiveTag:        true,
	fieldCategories:        true,
	fieldImportance:        true,
	fieldSensitivity:       true,
	fieldFlag:              true,
	fieldReminderSet:       true,
	fieldReminderDueBy:     true,
	fieldReminderNextTime:  true,
	fieldReminderMinutes:   true,
	fieldIsReadReceipt:     true,
	fieldIsDeliveryReceipt: true,
}

var messageAppendFields = map[string]bool{
	fieldBody:       true,
	fieldTo:         true,
	fieldCc:         true,
	fieldBcc:        true,
	fieldCategories: true,
}

var messageDeleteFields = map[string]bool{
	fieldBody:              true,
	fieldTo:                true,
	fieldCc:                true,
	fieldBcc:               true,
	fieldPolicyTag:         true,
	fieldArchiveTag:        true,
	fieldCategories:        true,
	fieldImportance:        true,
	fieldSensitivity:       true,
	fieldFlag:              true,
	fieldReminderDueBy:     true,
	fieldReminderNextTime:  true,
	fieldReminderMinutes:   true,
	fieldIsReadReceipt:     true,
	fieldIsDeliveryReceipt: true,
}

func isMessageContentDelete(fields []deleteItemField) bool {
	for i := range fields {
		if fields[i].Extended != nil {
			continue
		}
		switch fields[i].FieldURI.URI {
		case fieldBody, fieldTo, fieldCc, fieldBcc:
			return true
		}
	}
	return false
}

func isMessageContentAppend(fields []setItemField) bool {
	for i := range fields {
		switch fields[i].FieldURI.URI {
		case fieldBody, fieldTo, fieldCc, fieldBcc:
			return true
		}
	}
	return false
}

func validateMessageChange(ch itemChangeReq) string {
	for i := range ch.Updates.SetFields {
		sf := ch.Updates.SetFields[i]
		if sf.Extended != nil {
			continue
		}
		if code := validateMessageSetField(sf); code != "" {
			return code
		}
	}
	for i := range ch.Updates.AppendFields {
		if !messageAppendFields[ch.Updates.AppendFields[i].FieldURI.URI] {
			return "ErrorInvalidPropertyAppend"
		}
	}
	for i := range ch.Updates.DeleteFields {
		df := ch.Updates.DeleteFields[i]
		if df.Extended == nil && !messageDeleteFields[df.FieldURI.URI] {
			return "ErrorInvalidPropertyDelete"
		}
	}
	return ""
}

func validateMessageSetField(sf setItemField) string {
	uri := sf.FieldURI.URI
	if !messageScalarFields[uri] {
		return "ErrorInvalidPropertySet"
	}
	switch uri {
	case fieldImportance, fieldSensitivity, fieldReminderSet, fieldIsReadReceipt, fieldIsDeliveryReceipt, fieldIsRead:
		return validateMessageEnumOrBool(sf)
	case fieldFlag:
		if flg, code := parseValidatedFlag(sf.Message.Flag); code != "" || flg.Status < 0 {
			return code
		}
	case fieldReminderDueBy, fieldReminderNextTime, fieldReminderMinutes:
		return validateReminderField(sf)
	}
	return ""
}

func validateMessageEnumOrBool(sf setItemField) string {
	switch sf.FieldURI.URI {
	case fieldImportance:
		if val, hasImp := importanceValues[sf.Message.Importance]; !hasImp || val < 0 {
			return "ErrorInvalidPropertySet"
		}
	case fieldSensitivity:
		if val, hasSens := sensitivityValues[sf.Message.Sensitivity]; !hasSens || val < 0 {
			return "ErrorInvalidPropertySet"
		}
	default:
		if !isValidBoolField(sf) {
			return "ErrorInvalidPropertySet"
		}
	}
	return ""
}

func isValidBoolField(sf setItemField) bool {
	var raw string
	switch sf.FieldURI.URI {
	case fieldReminderSet:
		raw = sf.Message.ReminderIsSet
	case fieldIsReadReceipt:
		raw = sf.Message.IsReadReceiptRequested
	case fieldIsDeliveryReceipt:
		raw = sf.Message.IsDeliveryReceiptRequested
	case fieldIsRead:
		raw = sf.Message.IsRead
	}
	val, ok := parseStrictBool(raw)
	return ok && (val || !val)
}

func parseStrictBool(raw string) (bool, bool) {
	v := strings.TrimSpace(raw)
	if strings.EqualFold(v, "true") || v == "1" {
		return true, true
	}
	if strings.EqualFold(v, "false") || v == "0" {
		return false, true
	}
	return false, false
}

func validateReminderField(sf setItemField) string {
	switch sf.FieldURI.URI {
	case fieldReminderDueBy:
		parsed, ok := parseEWSTime(sf.Message.ReminderDueBy, time.UTC)
		if !ok || parsed.IsZero() {
			return "ErrorInvalidPropertySet"
		}
	case fieldReminderNextTime:
		parsed, ok := parseEWSTime(sf.Message.ReminderNextTime, time.UTC)
		if !ok || parsed.IsZero() {
			return "ErrorInvalidPropertySet"
		}
	case fieldReminderMinutes:
		if sf.Message.ReminderMinutes == nil || *sf.Message.ReminderMinutes < 0 {
			return "ErrorInvalidPropertySet"
		}
	}
	return ""
}

// parseValidatedFlag validates <t:Flag> per [MS-OXWSCORE] 2.2.4.23 / [MS-OXOFLAG].
func parseValidatedFlag(f *updateFlag) (objectstore.FollowupFlag, string) {
	if f == nil {
		return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
	}
	switch f.FlagStatus {
	case "Flagged":
		return parseFlaggedDates(f)
	case "Complete":
		return parseCompletedFlagDates(f)
	case "NotFlagged":
		if f.StartDate != "" || f.DueDate != "" || f.CompleteDate != "" {
			return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
		}
		return objectstore.FollowupFlag{Status: objectstore.FlagStatusNone, Color: objectstore.FlagColorClear}, ""
	default:
		return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
	}
}

func parseFlaggedDates(f *updateFlag) (objectstore.FollowupFlag, string) {
	if f.CompleteDate != "" {
		return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
	}
	if (f.StartDate == "") != (f.DueDate == "") {
		return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
	}
	out := objectstore.FollowupFlag{Status: objectstore.FlagStatusFlagged, Color: objectstore.FlagColorRed}
	if f.StartDate != "" {
		st, ok1 := parseEWSTime(f.StartDate, time.UTC)
		du, ok2 := parseEWSTime(f.DueDate, time.UTC)
		if !ok1 || !ok2 || du.Before(st) {
			return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
		}
		out.Start = st
		out.DueBy = du
	}
	return out, ""
}

func parseCompletedFlagDates(f *updateFlag) (objectstore.FollowupFlag, string) {
	if f.StartDate != "" || f.DueDate != "" {
		return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
	}
	out := objectstore.FollowupFlag{Status: objectstore.FlagStatusComplete}
	if f.CompleteDate != "" {
		ct, ok := parseEWSTime(f.CompleteDate, time.UTC)
		if !ok {
			return objectstore.FollowupFlag{}, "ErrorInvalidArgument"
		}
		out.Complete = ct
	}
	return out, ""
}

func applyMessageMetadata(st *objectstore.Store, msgID int64, ch itemChangeReq) string {
	var set mapi.PropertyValues
	var removed []mapi.PropTag
	if code := applyMessageMetaSetsAndAppends(st, msgID, ch, &set, &removed); code != "" {
		return code
	}
	for i := range ch.Updates.DeleteFields {
		df := ch.Updates.DeleteFields[i]
		if df.Extended != nil {
			continue
		}
		if code := collectMessageMetaDelete(st, msgID, df.FieldURI.URI, &removed); code != "" {
			return code
		}
	}
	if len(set) > 0 || len(removed) > 0 {
		if err := st.ModifyMessageProperties(msgID, set, removed...); err != nil {
			return "ErrorItemSave"
		}
	}
	return ""
}

func applyMessageMetaSetsAndAppends(st *objectstore.Store, msgID int64, ch itemChangeReq, set *mapi.PropertyValues, removed *[]mapi.PropTag) string {
	for i := range ch.Updates.SetFields {
		sf := ch.Updates.SetFields[i]
		if sf.Extended != nil {
			continue
		}
		if code := collectMessageMetaSet(st, msgID, sf, set, removed); code != "" {
			return code
		}
	}
	for i := range ch.Updates.AppendFields {
		af := ch.Updates.AppendFields[i]
		if af.FieldURI.URI == fieldCategories {
			if code := appendCategoriesToStore(st, msgID, af.Message.Categories.String); code != "" {
				return code
			}
		}
	}
	return ""
}

func collectMessageMetaSet(st *objectstore.Store, msgID int64, sf setItemField, set *mapi.PropertyValues, removed *[]mapi.PropTag) string {
	switch sf.FieldURI.URI {
	case fieldCategories:
		if err := st.SetCategories(msgID, sf.Message.Categories.String); err != nil {
			return "ErrorItemSave"
		}
	case fieldFlag:
		flg, code := parseValidatedFlag(sf.Message.Flag)
		if code != "" {
			return code
		}
		if err := st.SetFollowupFlag(msgID, flg); err != nil {
			return "ErrorItemSave"
		}
	case fieldImportance, fieldSensitivity, fieldIsReadReceipt, fieldIsDeliveryReceipt:
		collectMessageEnumOrReceiptSet(sf, set)
	case fieldReminderSet, fieldReminderDueBy, fieldReminderNextTime, fieldReminderMinutes:
		return setReminderNamedProp(st, sf.FieldURI.URI, sf.Message.ReminderIsSet, sf.Message.ReminderDueBy, sf.Message.ReminderNextTime, sf.Message.ReminderMinutes, set)
	}
	return ""
}

func collectMessageEnumOrReceiptSet(sf setItemField, set *mapi.PropertyValues) {
	switch sf.FieldURI.URI {
	case fieldImportance:
		set.Set(mapi.PrImportance, importanceValues[sf.Message.Importance])
	case fieldSensitivity:
		set.Set(mapi.PrSensitivity, sensitivityValues[sf.Message.Sensitivity])
	case fieldIsReadReceipt:
		if v, ok := parseStrictBool(sf.Message.IsReadReceiptRequested); ok {
			set.Set(mapi.PrReadReceiptRequested, v)
		}
	case fieldIsDeliveryReceipt:
		if v, ok := parseStrictBool(sf.Message.IsDeliveryReceiptRequested); ok {
			set.Set(mapi.PrOriginatorDeliveryReportRequested, v)
		}
	}
}

var reminderFieldPropMap = map[string]mapi.PropertyName{
	fieldReminderSet:      mapi.NameReminderSet,
	fieldReminderDueBy:    mapi.NameReminderTime,
	fieldReminderNextTime: mapi.NameReminderSignalTime,
	fieldReminderMinutes:  mapi.NameReminderDelta,
}

func setReminderNamedProp(st *objectstore.Store, uri, remSetStr, remDueStr, remNextStr string, remMin *int, set *mapi.PropertyValues) string {
	propName, ok := reminderFieldPropMap[uri]
	if !ok {
		return ""
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{propName})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return "ErrorInternalServerError"
	}
	writeReminderNamedProp(ids[0], uri, remSetStr, remDueStr, remNextStr, remMin, set)
	return ""
}

func writeReminderNamedProp(id uint16, uri, remSetStr, remDueStr, remNextStr string, remMin *int, set *mapi.PropertyValues) {
	switch uri {
	case fieldReminderSet:
		if v, ok := parseStrictBool(remSetStr); ok {
			set.Set(mapi.MakeTag(id, mapi.PtBoolean), v)
		}
	case fieldReminderDueBy:
		if t, ok := parseEWSTime(remDueStr, time.UTC); ok {
			set.Set(mapi.MakeTag(id, mapi.PtSysTime), mapi.UnixToNTTime(t))
		}
	case fieldReminderNextTime:
		if t, ok := parseEWSTime(remNextStr, time.UTC); ok {
			set.Set(mapi.MakeTag(id, mapi.PtSysTime), mapi.UnixToNTTime(t))
		}
	case fieldReminderMinutes:
		if remMin != nil {
			// #nosec G115 -- EWS ReminderMinutesBeforeStart fits MAPI int32
			set.Set(mapi.MakeTag(id, mapi.PtLong), int32(*remMin))
		}
	}
}

func collectMessageMetaDelete(st *objectstore.Store, msgID int64, uri string, removed *[]mapi.PropTag) string {
	switch uri {
	case fieldCategories:
		if err := st.SetCategories(msgID, nil); err != nil {
			return "ErrorItemSave"
		}
	case fieldFlag:
		if err := st.ClearFollowupFlag(msgID); err != nil {
			return "ErrorItemSave"
		}
		*removed = append(*removed, mapi.PrFlagStatus, mapi.PrFollowupIcon)
	case fieldImportance:
		*removed = append(*removed, mapi.PrImportance)
	case fieldSensitivity:
		*removed = append(*removed, mapi.PrSensitivity)
	case fieldIsReadReceipt:
		*removed = append(*removed, mapi.PrReadReceiptRequested)
	case fieldIsDeliveryReceipt:
		*removed = append(*removed, mapi.PrOriginatorDeliveryReportRequested)
	case fieldReminderDueBy, fieldReminderNextTime, fieldReminderMinutes:
		return queueReminderDeleteTag(st, uri, removed)
	}
	return ""
}

func queueReminderDeleteTag(st *objectstore.Store, uri string, removed *[]mapi.PropTag) string {
	var spec mapi.PropertyName
	var typ mapi.PropType
	switch uri {
	case fieldReminderDueBy:
		spec, typ = mapi.NameReminderTime, mapi.PtSysTime
	case fieldReminderNextTime:
		spec, typ = mapi.NameReminderSignalTime, mapi.PtSysTime
	case fieldReminderMinutes:
		spec, typ = mapi.NameReminderDelta, mapi.PtLong
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{spec})
	if err == nil && len(ids) == 1 && ids[0] != 0 {
		*removed = append(*removed, mapi.MakeTag(ids[0], typ))
	}
	return ""
}

func populateMailItemMeta(st *objectstore.Store, id oxews.ItemID, msg *oxcmail.Message, meta *oxews.ItemMeta) {
	if cats, err := st.GetCategories(id.MessageID); err == nil && len(cats) > 0 {
		meta.Categories = cats
	}
	meta.Flag = readMessageFlag(st, id.MessageID, msg.Props)
	populateMessageReminders(st, msg.Props, meta)
	if msg.Props.Has(mapi.PrReadReceiptRequested) {
		v := boolProp(msg.Props, mapi.PrReadReceiptRequested)
		meta.IsReadReceiptRequested = &v
	}
	if msg.Props.Has(mapi.PrOriginatorDeliveryReportRequested) {
		v := boolProp(msg.Props, mapi.PrOriginatorDeliveryReportRequested)
		meta.IsDeliveryReceiptRequested = &v
	}
}

func readMessageFlag(st *objectstore.Store, msgID int64, props mapi.PropertyValues) *oxews.Flag {
	flg, err := st.GetFollowupFlag(msgID)
	if err != nil {
		return nil
	}
	switch flg.Status {
	case objectstore.FlagStatusFlagged:
		out := &oxews.Flag{FlagStatus: "Flagged"}
		if !flg.Start.IsZero() {
			out.StartDate = flg.Start.UTC().Format(time.RFC3339)
		}
		if !flg.DueBy.IsZero() {
			out.DueDate = flg.DueBy.UTC().Format(time.RFC3339)
		}
		return out
	case objectstore.FlagStatusComplete:
		out := &oxews.Flag{FlagStatus: "Complete"}
		if !flg.Complete.IsZero() {
			out.CompleteDate = flg.Complete.UTC().Format(time.RFC3339)
		}
		return out
	case objectstore.FlagStatusNone:
		if props.Has(mapi.PrFlagStatus) {
			return &oxews.Flag{FlagStatus: "NotFlagged"}
		}
	}
	return nil
}

func populateMessageReminders(st *objectstore.Store, props mapi.PropertyValues, meta *oxews.ItemMeta) {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{
		mapi.NameReminderSet,
		mapi.NameReminderTime,
		mapi.NameReminderSignalTime,
		mapi.NameReminderDelta,
	})
	if err != nil || len(ids) != 4 {
		return
	}
	if ids[0] != 0 {
		tag := mapi.MakeTag(ids[0], mapi.PtBoolean)
		if props.Has(tag) {
			v := boolProp(props, tag)
			meta.ReminderIsSet = &v
		}
	}
	if ids[1] != 0 {
		if t, ok := timePropVal(props, mapi.MakeTag(ids[1], mapi.PtSysTime)); ok {
			meta.ReminderDueBy = t
		}
	}
	if ids[2] != 0 {
		if t, ok := timePropVal(props, mapi.MakeTag(ids[2], mapi.PtSysTime)); ok {
			meta.ReminderNextTime = t
		}
	}
	if ids[3] != 0 {
		meta.ReminderMinutesBeforeStart = optionalLong(props, mapi.MakeTag(ids[3], mapi.PtLong))
	}
}

func timePropVal(props mapi.PropertyValues, tag mapi.PropTag) (time.Time, bool) {
	raw, ok := props.Get(tag)
	if !ok {
		return time.Time{}, false
	}
	switch v := raw.(type) {
	case time.Time:
		if v.IsZero() {
			return time.Time{}, false
		}
		return v, true
	case uint64:
		if v == 0 {
			return time.Time{}, false
		}
		return mapi.NTTimeToUnix(v), true
	case int64:
		if v <= 0 {
			return time.Time{}, false
		}
		// #nosec G115 -- SQLite positive NT FILETIME converted to uint64
		return mapi.NTTimeToUnix(uint64(v)), true
	}
	return time.Time{}, false
}
