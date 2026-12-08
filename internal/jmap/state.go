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
	return strconv.FormatInt(seq+modSeqSumForType(st, entityType), 10)
}

func modSeqSumForType(st *objectstore.Store, entityType string) int64 {
	if entityType != "Mailbox" && entityType != "Email" && entityType != "Thread" && entityType != "Session" {
		return 0
	}
	paths, err := st.FolderPaths()
	if err != nil {
		return 0
	}
	var sum int64
	for i := range paths {
		if hm, herr := st.FolderHighestModSeq(paths[i].ID); herr == nil {
			sum += int64(hm)
		}
	}
	return sum
}

func recordChange(st *objectstore.Store, entityType, entityID, op string) {
	if _, err := st.RecordJMAPChange(entityType, entityID, op); err != nil {
		return
	}
}

func handleChangesBase(ctx *methodCtx, args map[string]any, entityType string) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := asString(args["sinceState"])
	sinceSeq, err := strconv.ParseInt(oldState, 10, 64)
	if err != nil || sinceSeq < 0 {
		return "", nil, &SetError{Type: "cannotCalculateChanges", Description: "invalid sinceState"}
	}
	maxChanges := asInt(args["maxChanges"], 500)
	rawSeq, created, updated, destroyed, more, cerr := st.JMAPChangesSince(entityType, sinceSeq, maxChanges)
	if cerr != nil {
		return "", nil, &SetError{Type: "cannotCalculateChanges"}
	}
	newState := stateToken(st, entityType)
	if rawSeq == 0 && newState == "" {
		newState = "0"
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
