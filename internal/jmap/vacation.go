package jmap

import (
	"slices"
	"time"

	"hermex/internal/objectstore"
)

func handleVacationGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oof, err := st.GetOOFSettings()
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	reqIDs := stringSlice(args["ids"])
	var list []map[string]any
	var nf []string
	if len(reqIDs) == 0 || containsString(reqIDs, "singleton") {
		list = append(list, serializeVacation(oof))
	}
	for i := range reqIDs {
		if reqIDs[i] != "singleton" {
			nf = append(nf, reqIDs[i])
		}
	}
	if list == nil {
		list = []map[string]any{}
	}
	return "VacationResponse/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "VacationResponse"),
		"list":      list,
		"notFound":  nonNilStrings(nf),
	}, nil
}

func serializeVacation(oof objectstore.OOFSettings) map[string]any {
	var fromDate, toDate any
	if oof.Start > 0 {
		fromDate = time.Unix(oof.Start, 0).UTC().Format(time.RFC3339)
	}
	if oof.End > 0 {
		toDate = time.Unix(oof.End, 0).UTC().Format(time.RFC3339)
	}
	body := oof.InternalReply
	if body == "" {
		body = oof.ExternalReply
	}
	return map[string]any{
		"id":        "singleton",
		"isEnabled": oof.Enabled,
		"fromDate":  fromDate,
		"toDate":    toDate,
		"subject":   oof.InternalSubject,
		"textBody":  body,
		"htmlBody":  nil,
	}
}

func handleVacationSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	oldState := stateToken(st, "VacationResponse")
	updated := map[string]any{}
	notUpdated := map[string]SetError{}
	if reqs, ok := args["update"].(map[string]any); ok {
		for id, rawPatch := range reqs {
			if id != "singleton" {
				notUpdated[id] = SetError{Type: "notFound"}
				continue
			}
			patch, ok := rawPatch.(map[string]any)
			if !ok {
				notUpdated[id] = SetError{Type: "invalidArguments"}
				continue
			}
			if serr := applyVacationPatch(st, patch); serr != nil {
				notUpdated[id] = *serr
				continue
			}
			recordChange(st, "VacationResponse", "singleton", "update")
			updated[id] = nil
		}
	}
	return "VacationResponse/set", map[string]any{
		"accountId":    resolvedAccountID(ctx.caller, reqAcct),
		"oldState":     oldState,
		"newState":     stateToken(st, "VacationResponse"),
		"created":      map[string]any{},
		"notCreated":   map[string]SetError{},
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    []string{},
		"notDestroyed": map[string]SetError{},
	}, nil
}

func applyVacationPatch(st *objectstore.Store, patch map[string]any) *SetError {
	err := st.UpdateOOFSettings(func(cfg *objectstore.OOFSettings) error {
		if b, ok := patch["isEnabled"].(bool); ok {
			cfg.Enabled = b
		}
		if s, ok := patch["subject"].(string); ok {
			cfg.InternalSubject = s
			cfg.ExternalSubject = s
		}
		if b, ok := patch["textBody"].(string); ok {
			cfg.InternalReply = b
			cfg.ExternalReply = b
			cfg.ExternalEnabled = b != ""
		}
		cfg.Start = applyOptionalDateBound(patch, "fromDate", cfg.Start)
		cfg.End = applyOptionalDateBound(patch, "toDate", cfg.End)
		return nil
	})
	if err != nil {
		return &SetError{Type: "invalidProperties", Description: err.Error()}
	}
	return nil
}

func applyOptionalDateBound(patch map[string]any, key string, cur int64) int64 {
	raw, exists := patch[key]
	if !exists {
		return cur
	}
	if raw == nil {
		return 0
	}
	if s, ok := raw.(string); ok && s != "" {
		if ts, err := time.Parse(time.RFC3339, s); err == nil {
			return ts.Unix()
		}
	}
	return cur
}

func containsString(list []string, target string) bool {
	return slices.Contains(list, target)
}
