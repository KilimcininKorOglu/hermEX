package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"hermex/internal/objectstore"
)

func threadKeyForSubject(subj, msgID, inReplyTo string) string {
	norm := strings.ToLower(strings.TrimSpace(subj))
	for {
		trimmed := trimSubjectPrefix(norm)
		if trimmed == norm {
			break
		}
		norm = trimmed
	}
	if norm == "" {
		norm = strings.TrimSpace(inReplyTo)
	}
	if norm == "" {
		norm = strings.TrimSpace(msgID)
	}
	sum := sha256.Sum256([]byte("th:" + norm))
	return "th" + hex.EncodeToString(sum[:8])
}

func trimSubjectPrefix(s string) string {
	for _, p := range []string{"re:", "fwd:", "fw:", "yan:", "ilt:"} {
		if strings.HasPrefix(s, p) {
			return strings.TrimSpace(s[len(p):])
		}
	}
	return s
}

func buildThreads(st *objectstore.Store) (map[string][]string, error) {
	emails, err := loadAllEmailSummaries(st)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string)
	for i := range emails {
		th := emails[i].threadID
		out[th] = append(out[th], emails[i].id)
	}
	return out, nil
}

func handleThreadGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	threads, err := buildThreads(st)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	list := make([]map[string]any, 0, len(reqIDs))
	var notFound []string
	if len(reqIDs) == 0 {
		for thID, eids := range threads {
			list = append(list, map[string]any{"id": thID, "emailIds": eids})
		}
	} else {
		for i := range reqIDs {
			eids, ok := threads[reqIDs[i]]
			if !ok {
				notFound = append(notFound, reqIDs[i])
				continue
			}
			list = append(list, map[string]any{"id": reqIDs[i], "emailIds": eids})
		}
	}
	return "Thread/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Thread"),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func handleThreadChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Thread")
}
