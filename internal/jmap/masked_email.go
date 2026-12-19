package jmap

import (
	"errors"
	"time"

	"hermex/internal/directory"
)

type maskedEmailStore interface {
	GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error)
	ListMaskedEmailsForUser(username string, includeDeleted bool) ([]directory.MaskedEmail, error)
	CreateMaskedEmail(username string, req directory.MaskedEmailCreateRequest) (directory.MaskedEmail, error)
	UpdateMaskedEmail(username, publicID string, patch directory.MaskedEmailPatch) (directory.MaskedEmail, error)
	DeleteMaskedEmail(username, publicID string) (directory.MaskedEmail, error)
}

func (s *Server) maskedStore() (maskedEmailStore, bool) {
	if s.dir != nil {
		if st, ok := s.dir.(maskedEmailStore); ok {
			return st, true
		}
	}
	if s.accounts != nil {
		if st, ok := s.accounts.(maskedEmailStore); ok {
			return st, true
		}
	}
	return nil, false
}

func (s *Server) maskedEmailsEnabled() bool {
	st, ok := s.maskedStore()
	if !ok {
		return false
	}
	cfg, found, err := st.GetMaskedEmailSettings()
	if err != nil {
		return false
	}
	if !found {
		return directory.DefaultMaskedEmailSettings().Enabled
	}
	return cfg.Enabled
}

func formatMaskedTime(unix int64) any {
	if unix <= 0 {
		return nil
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

func maskedEmailToJMAP(m directory.MaskedEmail) map[string]any {
	var urlVal any
	if m.URL != "" {
		urlVal = m.URL
	}
	return map[string]any{
		"id":            m.ID,
		"email":         m.Email,
		"state":         m.State,
		"forDomain":     m.ForDomain,
		"description":   m.Description,
		"url":           urlVal,
		"createdBy":     m.CreatedBy,
		"createdAt":     formatMaskedTime(m.CreatedAt),
		"lastMessageAt": formatMaskedTime(m.LastMessageAt),
	}
}

func requirePrimaryMaskedAccount(c caller, reqAcct string) (string, *SetError) {
	if serr := requireWritableAccount(c, reqAcct); serr != nil {
		return "", serr
	}
	acctID := resolvedAccountID(c, reqAcct)
	if acctID != c.accountID {
		return "", &SetError{Type: "accountNotSupportedByMethod", Description: "masked emails belong only to the primary account"}
	}
	return acctID, nil
}

func handleMaskedEmailGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	acctID, serr := requirePrimaryMaskedAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	store, ok := ctx.srv.maskedStore()
	if !ok || !ctx.srv.maskedEmailsEnabled() {
		return "", nil, &SetError{Type: "unknownMethod", Description: "masked emails are disabled"}
	}
	items, err := store.ListMaskedEmailsForUser(ctx.caller.email, true)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail", Description: "could not list masked emails"}
	}
	list, notFound := filterMaskedEmails(items, stringSlice(args["ids"]))
	return "MaskedEmail/get", map[string]any{
		"accountId": acctID,
		"state":     "masked-v1",
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func filterMaskedEmails(items []directory.MaskedEmail, reqIDs []string) ([]map[string]any, []string) {
	if len(reqIDs) == 0 {
		out := make([]map[string]any, 0, len(items))
		for i := range items {
			out = append(out, maskedEmailToJMAP(items[i]))
		}
		return out, nil
	}
	byID := make(map[string]directory.MaskedEmail, len(items))
	for i := range items {
		byID[items[i].ID] = items[i]
	}
	list := []map[string]any{}
	notFound := []string{}
	for i := range reqIDs {
		if m, ok := byID[reqIDs[i]]; ok {
			list = append(list, maskedEmailToJMAP(m))
			continue
		}
		notFound = append(notFound, reqIDs[i])
	}
	return list, notFound
}

func handleMaskedEmailSet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	acctID, serr := requirePrimaryMaskedAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	store, ok := ctx.srv.maskedStore()
	if !ok || !ctx.srv.maskedEmailsEnabled() {
		return "", nil, &SetError{Type: "unknownMethod", Description: "masked emails are disabled"}
	}
	created, notCreated := applyMaskedCreates(store, ctx.caller.email, args["create"])
	updated, notUpdated := applyMaskedUpdates(store, ctx.caller.email, args["update"])
	destroyed, notDestroyed := applyMaskedDestroys(store, ctx.caller.email, args["destroy"])
	return "MaskedEmail/set", map[string]any{
		"accountId":    acctID,
		"oldState":     "masked-v1",
		"newState":     "masked-v1",
		"created":      created,
		"notCreated":   notCreated,
		"updated":      updated,
		"notUpdated":   notUpdated,
		"destroyed":    destroyed,
		"notDestroyed": notDestroyed,
	}, nil
}

func applyMaskedCreates(store maskedEmailStore, owner string, raw any) (map[string]any, map[string]SetError) {
	created := map[string]any{}
	notCreated := map[string]SetError{}
	reqs, ok := raw.(map[string]any)
	if !ok {
		return created, notCreated
	}
	for cid, entry := range reqs {
		obj, ok := entry.(map[string]any)
		if !ok {
			notCreated[cid] = SetError{Type: "invalidArguments"}
			continue
		}
		req := directory.MaskedEmailCreateRequest{
			Domain:      asString(obj["domain"]),
			Prefix:      asString(obj["emailPrefix"]),
			State:       asString(obj["state"]),
			ForDomain:   asString(obj["forDomain"]),
			Description: asString(obj["description"]),
			URL:         asString(obj["url"]),
			CreatedBy:   asString(obj["createdBy"]),
		}
		if req.CreatedBy == "" {
			req.CreatedBy = "jmap"
		}
		me, err := store.CreateMaskedEmail(owner, req)
		if err != nil {
			notCreated[cid] = mapMaskedSetError(err)
			continue
		}
		created[cid] = maskedEmailToJMAP(me)
	}
	return created, notCreated
}

func applyMaskedUpdates(store maskedEmailStore, owner string, raw any) (map[string]any, map[string]SetError) {
	updated := map[string]any{}
	notUpdated := map[string]SetError{}
	reqs, ok := raw.(map[string]any)
	if !ok {
		return updated, notUpdated
	}
	for id, entry := range reqs {
		patchMap, ok := entry.(map[string]any)
		if !ok {
			notUpdated[id] = SetError{Type: "invalidArguments"}
			continue
		}
		patch := buildMaskedPatch(patchMap)
		if _, err := store.UpdateMaskedEmail(owner, id, patch); err != nil {
			notUpdated[id] = mapMaskedSetError(err)
			continue
		}
		updated[id] = nil
	}
	return updated, notUpdated
}

func buildMaskedPatch(patchMap map[string]any) directory.MaskedEmailPatch {
	var patch directory.MaskedEmailPatch
	if v, ok := patchMap["state"]; ok {
		s := asString(v)
		patch.State = &s
	}
	if v, ok := patchMap["forDomain"]; ok {
		s := asString(v)
		patch.ForDomain = &s
	}
	if v, ok := patchMap["description"]; ok {
		s := asString(v)
		patch.Description = &s
	}
	if v, ok := patchMap["url"]; ok {
		s := asString(v)
		patch.URL = &s
	}
	return patch
}

func applyMaskedDestroys(store maskedEmailStore, owner string, raw any) ([]string, map[string]SetError) {
	destroyed := []string{}
	notDestroyed := map[string]SetError{}
	ids := stringSlice(raw)
	for i := range ids {
		if _, err := store.DeleteMaskedEmail(owner, ids[i]); err != nil {
			notDestroyed[ids[i]] = mapMaskedSetError(err)
			continue
		}
		destroyed = append(destroyed, ids[i])
	}
	return destroyed, notDestroyed
}

func mapMaskedSetError(err error) SetError {
	switch {
	case errors.Is(err, directory.ErrMaskedEmailNotFound):
		return SetError{Type: "notFound"}
	case errors.Is(err, directory.ErrMaskedEmailQuotaExceeded):
		return SetError{Type: "overQuota"}
	case errors.Is(err, directory.ErrMaskedEmailDisabled), errors.Is(err, directory.ErrMaskedEmailDeleted):
		return SetError{Type: "forbidden"}
	default:
		return SetError{Type: "invalidProperties"}
	}
}
