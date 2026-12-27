package jmap

import (
	"maps"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
)

func folderNameOr(st *objectstore.Store, fid int64, fallback string) string {
	if info, found, err := st.FolderInfoByID(fid); err == nil && found && info.DisplayName != "" {
		return info.DisplayName
	}
	return fallback
}

func oxTaskToJMAP(fid, msgID int64, t oxtask.Task, meta map[string]any) map[string]any {
	id := formatCollectionObjID("tk", fid, msgID)
	out := map[string]any{
		"@type":            "Task",
		"id":               id,
		"taskListIds":      map[string]bool{TaskListID(fid): true},
		"title":            t.Subject,
		"description":      t.Body,
		"priority":         importanceToJSCalPriority(t.Importance),
		"privacy":          sensitivityToJSCalPrivacy(t.Sensitivity),
		"progress":         oxStatusToProgress(t.Status, t.Complete),
		"percentComplete":  oxPercentToJSCal(t.PercentComplete, t.Complete),
		"sortOrder":        asInt(meta["sortOrder"], 0),
		"useDefaultAlerts": boolOrDefault(meta["useDefaultAlerts"], false),
		"version":          "2.0",
	}
	applyOxTaskDates(out, t)
	applyOxTaskMetaAndExtras(out, id, t, meta)
	return out
}

func applyOxTaskDates(out map[string]any, t oxtask.Task) {
	if !t.Start.IsZero() {
		out["start"] = t.Start.UTC().Format("2006-01-02T15:04:05")
	}
	if !t.Due.IsZero() {
		out["due"] = t.Due.UTC().Format("2006-01-02T15:04:05")
	}
	if t.RecurrenceRule != "" {
		if rule := parseRRuleToJSCalendar(t.RecurrenceRule); len(rule) > 0 {
			out["recurrenceRules"] = []map[string]any{rule}
		}
	}
	applyOxTaskKeywordsAndAlerts(out, t)
}

func applyOxTaskKeywordsAndAlerts(out map[string]any, t oxtask.Task) {
	if len(t.Categories) > 0 {
		kw := make(map[string]bool, len(t.Categories))
		for _, c := range t.Categories {
			if s := strings.TrimSpace(c); s != "" {
				kw[s] = true
			}
		}
		if len(kw) > 0 {
			out["keywords"] = kw
		}
	}
	if t.ReminderSet && !t.ReminderTime.IsZero() {
		out["alerts"] = map[string]any{
			"rem1": map[string]any{
				"@type":   "Alert",
				"trigger": map[string]any{"@type": "AbsoluteTrigger", "when": t.ReminderTime.UTC().Format(time.RFC3339)},
			},
		}
	}
}

func applyOxTaskMetaAndExtras(out map[string]any, id string, t oxtask.Task, meta map[string]any) {
	uid := asString(meta["uid"])
	if uid == "" {
		uid = id
	}
	out["uid"] = uid
	for _, key := range []string{
		"timeZone", "showWithoutTime", "estimatedDuration", "progressUpdated",
		"color", "descriptionContentType", "locations", "links",
		"recurrenceOverrides", "created", "updated", "alerts", "keywords", "recurrenceRules",
	} {
		if v, exists := meta[key]; exists && v != nil {
			out[key] = v
		}
	}
	if asString(out["progressUpdated"]) == "" && !t.DateCompleted.IsZero() {
		out["progressUpdated"] = t.DateCompleted.UTC().Format(time.RFC3339)
	}
	if asString(out["created"]) == "" {
		out["created"] = time.Now().UTC().Format(time.RFC3339)
	}
	if asString(out["updated"]) == "" {
		out["updated"] = out["created"]
	}
}

func jmapTaskToOxTask(obj map[string]any) oxtask.Task {
	t := oxtask.New()
	t.Subject = asString(obj["title"])
	t.Body = asString(obj["description"])
	if startT, ok := parseJSCalStartTime(asString(obj["start"])); ok {
		t.Start = startT
	}
	if dueT, ok := parseJSCalStartTime(asString(obj["due"])); ok {
		t.Due = dueT
	}
	t.Importance = jscalPriorityToImportance(asInt(obj["priority"], 0))
	t.Sensitivity = jscalPrivacyToSensitivity(asString(obj["privacy"]))
	applyJMAPProgressToOxTask(&t, obj)
	applyJMAPExtrasToOxTask(&t, obj)
	return t
}

func applyJMAPProgressToOxTask(t *oxtask.Task, obj map[string]any) {
	applyJMAPProgressStatus(t, asString(obj["progress"]))
	applyJMAPPercentComplete(t, obj)
	if pu, ok := parseJSCalStartTime(asString(obj["progressUpdated"])); ok && t.Complete {
		t.DateCompleted = pu
	}
}

func applyJMAPProgressStatus(t *oxtask.Task, raw string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "completed":
		t.Complete = true
		t.Status = 2
		t.PercentComplete = 1.0
		t.DateCompleted = time.Now().UTC()
	case "in-process":
		t.Status = 1
	case "failed", "cancelled":
		t.Status = 4
	case "needs-action":
		t.Status = 0
	}
}

func applyJMAPPercentComplete(t *oxtask.Task, obj map[string]any) {
	rawPct, hasPct := obj["percentComplete"]
	if !hasPct || rawPct == nil {
		return
	}
	pct := max(0, min(100, asInt(rawPct, 0)))
	t.PercentComplete = float64(pct) / 100.0
	if pct == 100 {
		t.Complete = true
		if t.Status < 0 {
			t.Status = 2
		}
	}
}

func applyJMAPExtrasToOxTask(t *oxtask.Task, obj map[string]any) {
	if kw, ok := obj["keywords"].(map[string]any); ok {
		for k, v := range kw {
			if boolVal(v) {
				t.Categories = append(t.Categories, k)
			}
		}
	}
	if rules, ok := obj["recurrenceRules"].([]any); ok && len(rules) > 0 {
		if r, ok2 := rules[0].(map[string]any); ok2 {
			t.RecurrenceRule = formatJSCalRRule(r)
		}
	}
	if alerts, ok := obj["alerts"].(map[string]any); ok {
		for _, raw := range alerts {
			if when, ok2 := extractAlertAbsoluteWhen(raw); ok2 {
				t.ReminderSet = true
				t.ReminderTime = when
				break
			}
		}
	}
}

func extractAlertAbsoluteWhen(raw any) (time.Time, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return time.Time{}, false
	}
	trig, ok := m["trigger"].(map[string]any)
	if !ok {
		return time.Time{}, false
	}
	return parseJSCalStartTime(asString(trig["when"]))
}

func extractTaskMeta(obj map[string]any, uid string, nowStr string, isCreate bool) map[string]any {
	meta := map[string]any{
		"uid":              uid,
		"sortOrder":        asInt(obj["sortOrder"], 0),
		"useDefaultAlerts": boolOrDefault(obj["useDefaultAlerts"], false),
		"updated":          nowStr,
	}
	if isCreate {
		created := nowStr
		if cStr := asString(obj["created"]); cStr != "" {
			if ct, ok := parseJSCalStartTime(cStr); ok {
				if nt, ok2 := parseJSCalStartTime(nowStr); ok2 && !ct.After(nt) {
					created = cStr
				}
			}
		}
		meta["created"] = created
	} else if cStr := asString(obj["created"]); cStr != "" {
		meta["created"] = cStr
	}
	for _, key := range []string{
		"timeZone", "showWithoutTime", "estimatedDuration", "progressUpdated",
		"color", "descriptionContentType", "locations", "links",
		"recurrenceOverrides", "alerts", "keywords", "recurrenceRules",
	} {
		if v, exists := obj[key]; exists && v != nil {
			meta[key] = v
		}
	}
	return meta
}

func importanceToJSCalPriority(imp int) int {
	switch imp {
	case 2:
		return 1 // high
	case 1:
		return 5 // normal
	case 0:
		return 9 // low
	default:
		return 0
	}
}

func jscalPriorityToImportance(prio int) int {
	switch {
	case prio >= 1 && prio <= 4:
		return 2
	case prio == 5:
		return 1
	case prio >= 6 && prio <= 9:
		return 0
	default:
		return -1
	}
}

func sensitivityToJSCalPrivacy(sens int) string {
	switch sens {
	case 2:
		return "private"
	case 3:
		return "secret"
	default:
		return "public"
	}
}

func jscalPrivacyToSensitivity(priv string) int {
	switch strings.ToLower(strings.TrimSpace(priv)) {
	case "private":
		return 2
	case "secret":
		return 3
	default:
		return 0
	}
}

func oxStatusToProgress(status int, complete bool) string {
	if complete || status == 2 {
		return "completed"
	}
	switch status {
	case 1:
		return "in-process"
	case 3, 4:
		return "cancelled"
	default:
		return "needs-action"
	}
}

func oxPercentToJSCal(pct float64, complete bool) int {
	if complete {
		return 100
	}
	if pct >= 0 && pct <= 1 {
		return int(pct*100 + 0.5)
	}
	return 0
}

func boolOrDefault(v any, def bool) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func taskToVTodoICal(t oxtask.Task, uid string) []byte {
	b := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//JMAP//EN\r\nBEGIN:VTODO\r\n")
	b = append(b, "UID:"...)
	b = append(b, escapeVCard(uid)...)
	b = append(b, "\r\n"...)
	if !t.Start.IsZero() {
		b = append(b, "DTSTART:"...)
		b = append(b, t.Start.UTC().Format("20060102T150405Z")...)
		b = append(b, "\r\n"...)
	}
	if !t.Due.IsZero() {
		b = append(b, "DUE:"...)
		b = append(b, t.Due.UTC().Format("20060102T150405Z")...)
		b = append(b, "\r\n"...)
	}
	if t.Subject != "" {
		b = append(b, "SUMMARY:"...)
		b = append(b, escapeVCard(t.Subject)...)
		b = append(b, "\r\n"...)
	}
	if t.RecurrenceRule != "" {
		b = append(b, "RRULE:"...)
		b = append(b, t.RecurrenceRule...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "END:VTODO\r\nEND:VCALENDAR\r\n"...)
	return b
}

func parseVTodoBlocks(raw string) []map[string]any {
	lines := unfoldVCardLines(raw)
	var method string
	var blocks [][]string
	var cur []string
	inTodo := false
	for _, line := range lines {
		u := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(u, "METHOD:") {
			method = strings.ToLower(strings.TrimSpace(line[len("METHOD:"):]))
			continue
		}
		if u == "BEGIN:VTODO" {
			inTodo = true
			cur = nil
			continue
		}
		if u == "END:VTODO" {
			if inTodo {
				blocks = append(blocks, cur)
				inTodo = false
			}
			continue
		}
		if inTodo {
			cur = append(cur, line)
		}
	}
	if len(blocks) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(blocks))
	for _, blk := range blocks {
		out = append(out, vtodoBlockToJSCalendar(blk, method))
	}
	return out
}

func vtodoBlockToJSCalendar(lines []string, method string) map[string]any {
	task := map[string]any{
		"@type":            "Task",
		"id":               nil,
		"baseTaskId":       nil,
		"taskListIds":      nil,
		"progress":         "needs-action",
		"privacy":          "public",
		"percentComplete":  0,
		"useDefaultAlerts": false,
		"version":          "2.0",
	}
	if method != "" {
		task["method"] = method
	}
	for _, line := range lines {
		applyVTodoLine(task, line)
	}
	return task
}

func applyVTodoLine(task map[string]any, line string) {
	left, val, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	name, params := parseICalPropLine(left)
	val = unescapeVCard(val)
	if applyVTodoTextOrDate(task, name, val, params) {
		return
	}
	applyVTodoStatusOrRule(task, name, val)
}

func applyVTodoTextOrDate(task map[string]any, name, val string, params map[string]string) bool {
	switch name {
	case "UID":
		task["uid"] = val
	case "SUMMARY":
		task["title"] = val
	case "DESCRIPTION":
		task["description"] = val
	case "DTSTART", "DUE":
		applyVTodoDateField(task, name, val, params["TZID"])
	default:
		return false
	}
	return true
}

func applyVTodoDateField(task map[string]any, name, val, tzid string) {
	s, tz, allDay := parseICalDateTime(val, tzid)
	if name == "DTSTART" {
		task["start"] = s
	} else {
		task["due"] = s
	}
	if tz != "" && (name == "DTSTART" || task["timeZone"] == nil) {
		task["timeZone"] = tz
	}
	if allDay {
		task["showWithoutTime"] = true
	}
}

func applyVTodoStatusOrRule(task map[string]any, name, val string) {
	switch name {
	case "STATUS":
		applyVTodoStatusValue(task, val)
	case "PERCENT-COMPLETE":
		applyVTodoBoundedInt(task, "percentComplete", val, 100)
	case "PRIORITY":
		applyVTodoBoundedInt(task, "priority", val, 9)
	case "RRULE":
		if rule := parseRRuleToJSCalendar(val); len(rule) > 0 {
			task["recurrenceRules"] = []map[string]any{rule}
		}
	}
}

func applyVTodoStatusValue(task map[string]any, val string) {
	switch strings.ToUpper(strings.TrimSpace(val)) {
	case "COMPLETED":
		task["progress"] = "completed"
		task["percentComplete"] = 100
	case "IN-PROCESS":
		task["progress"] = "in-process"
	case "CANCELLED":
		task["progress"] = "cancelled"
	default:
		task["progress"] = "needs-action"
	}
}

func applyVTodoBoundedInt(task map[string]any, key, val string, maxVal int) {
	if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 && n <= maxVal {
		task[key] = n
	}
}

func redactPrivateTask(task map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{
		"@type", "id", "baseTaskId", "taskListIds", "uid", "start", "due",
		"timeZone", "showWithoutTime", "estimatedDuration", "privacy",
		"progress", "percentComplete", "keywords", "color", "useDefaultAlerts", "alerts",
		"created", "updated", "sortOrder", "version",
	} {
		if v, ok := task[key]; ok {
			out[key] = v
		}
	}
	return out
}

func saveOxTask(st *objectstore.Store, fid, existingID int64, t oxtask.Task, actor string) (int64, error) {
	props, err := oxtask.ToProps(t, st.GetNamedPropIDs)
	if err != nil {
		return 0, err
	}
	if existingID == 0 {
		return st.CreateMessage(fid, propsToOXCMail(props))
	}
	managed, err := oxtask.ManagedTags(st.GetNamedPropIDs)
	if err != nil {
		return 0, err
	}
	var absent []mapi.PropTag
	for _, tag := range managed {
		if !props.Has(tag) {
			absent = append(absent, tag)
		}
	}
	if _, err := st.ModifyMessagePropertiesIfMatchWithRevision(existingID, 0, false, objectstore.RevisionMeta{Actor: actor, Source: "jmap"}, props, absent...); err != nil {
		return 0, err
	}
	return existingID, nil
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	maps.Copy(dst, src)
	return dst
}
