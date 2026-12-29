package jmap

import (
	"strconv"
	"strings"

	"hermex/internal/objectstore"
)

func (s *Server) sessionStateFor(c caller) string {
	st, err := objectstore.OpenExisting(c.mailbox)
	if err != nil {
		return "0"
	}
	defer closeStoreLogged(s, st)
	return stateToken(st, "Session")
}

func stateToken(st *objectstore.Store, entityType string) string {
	seq, err := st.JMAPTypeState(entityType)
	if err != nil {
		seq = 0
	}
	if entityType == "SieveScript" {
		if svSeq, serr := st.SieveState(); serr == nil {
			seq += svSeq
		}
	}
	return formatStateToken(seq, modSeqSumForType(st, entityType))
}

func formatStateToken(seq, modSum int64) string {
	return strconv.FormatInt(seq, 10) + ":" + strconv.FormatInt(modSum, 10)
}

func parseStateToken(raw string) (int64, int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0, false
	}
	left, right, hasColon := strings.Cut(raw, ":")
	seq, err := strconv.ParseInt(left, 10, 64)
	if err != nil || seq < 0 {
		return 0, 0, false
	}
	if !hasColon {
		return seq, -1, true
	}
	modSum, err := strconv.ParseInt(right, 10, 64)
	if err != nil || modSum < 0 {
		return 0, 0, false
	}
	return seq, modSum, true
}

func modSeqSumForType(st *objectstore.Store, entityType string) int64 {
	switch entityType {
	case "Mailbox", "Email", "Thread":
		return sumMailFolderModSeq(st)
	case "AddressBook", "ContactCard":
		return sumCollectionChangeNum(st, isContactFolder)
	case "Calendar", "CalendarEvent":
		return sumCollectionChangeNum(st, isCalendarFolder)
	case "TaskList", "Task":
		return sumCollectionChangeNum(st, isTaskFolder)
	case "Session":
		return sumMailFolderModSeq(st) +
			sumCollectionChangeNum(st, isContactFolder) +
			sumCollectionChangeNum(st, isCalendarFolder) +
			sumCollectionChangeNum(st, isTaskFolder)
	default:
		return 0
	}
}

func sumMailFolderModSeq(st *objectstore.Store) int64 {
	paths, err := st.FolderPaths()
	if err != nil {
		return 0
	}
	var sum int64
	for i := range paths {
		isMail, merr := st.IsMailFolder(paths[i].ID)
		if merr == nil && !isMail {
			continue
		}
		if hm, herr := st.FolderHighestModSeq(paths[i].ID); herr == nil {
			// #nosec G115 -- modular state checksum accumulator
			sum += int64(hm)
		}
	}
	return sum
}

func sumCollectionChangeNum(st *objectstore.Store, match func(*objectstore.Store, int64) bool) int64 {
	paths, err := st.FolderPaths()
	if err != nil {
		return 0
	}
	var sum int64
	for i := range paths {
		if !match(st, paths[i].ID) {
			continue
		}
		objs, oerr := st.ListFolderObjects(paths[i].ID)
		if oerr != nil {
			continue
		}
		for j := range objs {
			// #nosec G115 -- modular state checksum accumulator
			sum += int64(objs[j].ChangeNumber)
		}
	}
	return sum
}

func recordChange(st *objectstore.Store, entityType, entityID, op string) {
	if _, err := st.RecordJMAPChange(entityType, entityID, op); err != nil {
		return
	}
}

func externalChangeDetected(more bool, created, updated, destroyed []string, sinceModSum, curModSum int64) bool {
	if more || sinceModSum < 0 || curModSum == sinceModSum {
		return false
	}
	return len(created) == 0 && len(updated) == 0 && len(destroyed) == 0
}

func handleChangesBase(ctx *methodCtx, args map[string]any, entityType string) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := asString(args["sinceState"])
	sinceSeq, sinceModSum, ok := parseStateToken(oldState)
	if !ok {
		return "", nil, &SetError{Type: "cannotCalculateChanges", Description: "invalid sinceState"}
	}
	maxChanges := asInt(args["maxChanges"], 500)
	rawSeq, created, updated, destroyed, more, cerr := st.JMAPChangesSince(entityType, sinceSeq, maxChanges)
	if cerr != nil {
		return "", nil, &SetError{Type: "cannotCalculateChanges"}
	}
	curModSum := modSeqSumForType(st, entityType)
	if externalChangeDetected(more, created, updated, destroyed, sinceModSum, curModSum) {
		return "", nil, &SetError{
			Type:        "cannotCalculateChanges",
			Description: "mailbox changed outside JMAP state log; refresh with /get",
		}
	}
	newState := stateToken(st, entityType)
	if more {
		newState = formatStateToken(rawSeq, curModSum)
	}
	return entityType + "/changes", map[string]any{
		"accountId":      resolvedAccountID(ctx.caller, reqAcct),
		"oldState":       oldState,
		"newState":       newState,
		"hasMoreChanges": more,
		"created":        nonNilStrings(created),
		"updated":        nonNilStrings(updated),
		"destroyed":      nonNilStrings(destroyed),
	}, nil
}

func stringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(arr))
	for i := range arr {
		if s, ok := arr[i].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func asInt(v any, def int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}
