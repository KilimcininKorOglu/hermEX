package jmap

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode"

	"hermex/internal/objectstore"
)

func handleEmailQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	all, err := loadCandidateEmailSummaries(st, args["filter"])
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	filtered := filterEmailSummaries(all, args["filter"])
	sortEmails(filtered, args["sort"])

	ids := make([]string, len(filtered))
	for i := range filtered {
		ids[i] = filtered[i].id
	}
	pos := max(asInt(args["position"], 0), 0)
	limit := asInt(args["limit"], len(ids))
	return "Email/query", map[string]any{
		"accountId":           ctx.caller.accountID,
		"queryState":          stateToken(st, "Email"),
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func handleEmailQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	return "Email/queryChanges", map[string]any{
		"accountId":     ctx.caller.accountID,
		"oldQueryState": asString(args["sinceQueryState"]),
		"newQueryState": stateToken(st, "Email"),
		"removed":       []string{},
		"added":         []any{},
		"total":         0,
	}, nil
}

func handleSearchSnippetGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, asString(args["accountId"]))
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	term := extractSnippetTerm(args["filter"])
	emailIDs := stringSlice(args["emailIds"])
	emails, notFound, err := collectEmailsByID(st, emailIDs, ctx.jcfg)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	list := make([]map[string]any, 0, len(emails))
	for i := range emails {
		list = append(list, map[string]any{
			"emailId": emails[i].id,
			"subject": highlightSnippet(emails[i].parsed.subject, term),
			"preview": highlightSnippet(emails[i].parsed.preview, term),
		})
	}
	return "SearchSnippet/get", map[string]any{
		"accountId": ctx.caller.accountID,
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func filterEmailSummaries(all []emailSummary, rawFlt any) []emailSummary {
	flt, ok := rawFlt.(map[string]any)
	if !ok || len(flt) == 0 {
		return append([]emailSummary(nil), all...)
	}
	var out []emailSummary
	for i := range all {
		if evalEmailFilter(all[i], flt) {
			out = append(out, all[i])
		}
	}
	return out
}

func evalEmailFilter(em emailSummary, flt map[string]any) bool {
	if op := asString(flt["operator"]); op != "" {
		return evalFilterOp(em, strings.ToUpper(op), flt["conditions"])
	}
	return evalFilterFields(em, flt)
}

func evalFilterOp(em emailSummary, op string, rawConds any) bool {
	arr, ok := rawConds.([]any)
	if !ok {
		return true
	}
	switch op {
	case "AND":
		return evalAllConds(em, arr)
	case "OR":
		return evalAnyConds(em, arr)
	case "NOT":
		return !evalAnyConds(em, arr)
	default:
		return true
	}
}

func evalAllConds(em emailSummary, arr []any) bool {
	for i := range arr {
		m, ok := arr[i].(map[string]any)
		if ok && !evalEmailFilter(em, m) {
			return false
		}
	}
	return true
}

func evalAnyConds(em emailSummary, arr []any) bool {
	for i := range arr {
		m, ok := arr[i].(map[string]any)
		if ok && evalEmailFilter(em, m) {
			return true
		}
	}
	return false
}

func evalFilterFields(em emailSummary, flt map[string]any) bool {
	if !matchFilterFoldersAndFlags(em, flt) || !matchFilterDatesAndSize(em, flt) {
		return false
	}
	return matchFilterTextFields(em, flt)
}

func matchFilterFoldersAndFlags(em emailSummary, flt map[string]any) bool {
	mbID := MailboxID(em.folderID)
	if want := asString(flt["inMailbox"]); want != "" && mbID != want {
		return false
	}
	if slicesContains(stringSlice(flt["inMailboxOtherThan"]), mbID) {
		return false
	}
	return matchFilterKeywordsAndAtt(em, flt)
}

func slicesContains(list []string, target string) bool {
	for i := range list {
		if list[i] == target {
			return true
		}
	}
	return false
}

func matchFilterKeywordsAndAtt(em emailSummary, flt map[string]any) bool {
	if kw := asString(flt["hasKeyword"]); kw != "" && !em.keywords[kw] {
		return false
	}
	if kw := asString(flt["notKeyword"]); kw != "" && em.keywords[kw] {
		return false
	}
	if hasAtt, ok := flt["hasAttachment"].(bool); ok {
		return hasAtt == (len(em.parsed.attachments) > 0)
	}
	return true
}

func matchFilterDatesAndSize(em emailSummary, flt map[string]any) bool {
	if minSz := asInt(flt["minSize"], -1); minSz >= 0 && em.size < int64(minSz) {
		return false
	}
	if maxSz := asInt(flt["maxSize"], -1); maxSz >= 0 && em.size > int64(maxSz) {
		return false
	}
	return matchTimeBound(em.received, flt["after"], true) && matchTimeBound(em.received, flt["before"], false)
}

func matchTimeBound(received time.Time, raw any, wantAfter bool) bool {
	s := asString(raw)
	if s == "" {
		return true
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return true
	}
	if wantAfter {
		return !received.Before(ts)
	}
	return received.Before(ts)
}

func matchFilterTextFields(em emailSummary, flt map[string]any) bool {
	if !matchAddrFilter(em.parsed.from, flt["from"]) ||
		!matchAddrFilter(em.parsed.to, flt["to"]) ||
		!matchAddrFilter(em.parsed.cc, flt["cc"]) {
		return false
	}
	if s := asString(flt["subject"]); s != "" && !strings.Contains(strings.ToLower(em.parsed.subject), strings.ToLower(s)) {
		return false
	}
	if s := asString(flt["body"]); s != "" && !matchEmailBodyText(em, s) {
		return false
	}
	if s := asString(flt["text"]); s != "" && !matchAnyEmailText(em, s) {
		return false
	}
	return true
}

func matchEmailBodyText(em emailSummary, needle string) bool {
	low := strings.ToLower(needle)
	if strings.Contains(strings.ToLower(em.parsed.preview), low) {
		return true
	}
	for i := range em.parsed.textParts {
		if strings.Contains(strings.ToLower(em.parsed.textParts[i].textContent), low) {
			return true
		}
	}
	return false
}

func loadCandidateEmailSummaries(st *objectstore.Store, rawFlt any) ([]emailSummary, error) {
	sq, ok := buildJMAPSearchQuery(rawFlt)
	if !ok {
		return loadAllEmailSummaries(st)
	}
	res, err := st.SearchMessages(context.Background(), sq)
	if err != nil {
		return nil, err
	}
	out := make([]emailSummary, 0, len(res.Hits))
	for _, h := range res.Hits {
		em, found, lerr := loadOneEmailSummary(st, h.FolderID, h.Message.UID)
		if lerr != nil {
			return nil, lerr
		}
		if found {
			out = append(out, em)
		}
	}
	return out, nil
}

func buildJMAPSearchQuery(rawFlt any) (objectstore.SearchQuery, bool) {
	var sq objectstore.SearchQuery
	hasConstraint := false
	if !collectJMAPFilter(rawFlt, &sq, &hasConstraint) || !hasConstraint {
		return objectstore.SearchQuery{}, false
	}
	return sq, true
}

func collectJMAPFilter(rawFlt any, sq *objectstore.SearchQuery, hasConstraint *bool) bool {
	flt, ok := rawFlt.(map[string]any)
	if !ok || len(flt) == 0 {
		return false
	}
	if op := asString(flt["operator"]); op != "" {
		return collectJMAPOp(strings.ToUpper(op), flt["conditions"], sq, hasConstraint)
	}
	applyJMAPFoldersAndFlags(flt, sq, hasConstraint)
	applyJMAPDatesAndText(flt, sq, hasConstraint)
	return true
}

func collectJMAPOp(op string, rawConds any, sq *objectstore.SearchQuery, hasConstraint *bool) bool {
	if op != "AND" {
		return false
	}
	arr, ok := rawConds.([]any)
	if !ok {
		return true
	}
	for _, item := range arr {
		if !collectJMAPFilter(item, sq, hasConstraint) {
			return false
		}
	}
	return true
}

func applyJMAPFoldersAndFlags(flt map[string]any, sq *objectstore.SearchQuery, hasConstraint *bool) {
	if want := asString(flt["inMailbox"]); want != "" {
		fid, ok := parseMailboxID(want)
		if !ok {
			fid = -1
		}
		sq.FolderIDs = []int64{fid}
		*hasConstraint = true
	}
	for _, idStr := range stringSlice(flt["inMailboxOtherThan"]) {
		if fid, ok := parseMailboxID(idStr); ok {
			sq.ExcludeFolderIDs = append(sq.ExcludeFolderIDs, fid)
			*hasConstraint = true
		}
	}
	if hasAtt, ok := flt["hasAttachment"].(bool); ok {
		sq.HasAttachment = &hasAtt
		*hasConstraint = true
	}
	applyJMAPKeywordFlag(asString(flt["hasKeyword"]), true, sq, hasConstraint)
	applyJMAPKeywordFlag(asString(flt["notKeyword"]), false, sq, hasConstraint)
}

func applyJMAPKeywordFlag(kw string, want bool, sq *objectstore.SearchQuery, hasConstraint *bool) {
	switch kw {
	case "$seen":
		sq.Read = &want
		*hasConstraint = true
	case "$flagged":
		sq.Flagged = &want
		*hasConstraint = true
	}
}

func applyJMAPDatesAndText(flt map[string]any, sq *objectstore.SearchQuery, hasConstraint *bool) {
	if ts, ok := parseJMAPTime(flt["after"]); ok {
		sq.After = &ts
		*hasConstraint = true
	}
	if ts, ok := parseJMAPTime(flt["before"]); ok {
		sq.Before = &ts
		*hasConstraint = true
	}
	fields := []struct {
		key string
		dst *[]string
	}{
		{"from", &sq.From},
		{"to", &sq.ToOnly},
		{"cc", &sq.Cc},
		{"subject", &sq.Subject},
		{"body", &sq.Body},
		{"text", &sq.General},
	}
	for _, f := range fields {
		if s := asString(flt[f.key]); isJMAPFTSTermSafe(s) {
			*f.dst = append(*f.dst, s)
			*hasConstraint = true
		}
	}
}

func parseJMAPTime(raw any) (time.Time, bool) {
	s := asString(raw)
	if s == "" {
		return time.Time{}, false
	}
	ts, err := time.Parse(time.RFC3339, s)
	return ts, err == nil
}

func isJMAPFTSTermSafe(s string) bool {
	words := 0
	curLen := 0
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			curLen++
			continue
		}
		if curLen > 0 {
			if curLen < 3 {
				return false
			}
			words++
			curLen = 0
		}
	}
	if curLen > 0 {
		if curLen < 3 {
			return false
		}
		words++
	}
	return words > 0
}

func matchAddrFilter(addrs []emailAddress, raw any) bool {
	s := asString(raw)
	if s == "" {
		return true
	}
	return emailAddressesContain(addrs, s)
}

func matchAnyEmailText(em emailSummary, needle string) bool {
	low := strings.ToLower(needle)
	if strings.Contains(strings.ToLower(em.parsed.subject), low) {
		return true
	}
	if strings.Contains(strings.ToLower(em.parsed.preview), low) {
		return true
	}
	for i := range em.parsed.textParts {
		if strings.Contains(strings.ToLower(em.parsed.textParts[i].textContent), low) {
			return true
		}
	}
	return emailAddressesContain(em.parsed.from, needle) || emailAddressesContain(em.parsed.to, needle)
}

func sortEmails(list []emailSummary, rawSort any) {
	prop, asc := "receivedAt", false
	if arr, ok := rawSort.([]any); ok && len(arr) > 0 {
		if first, ok2 := arr[0].(map[string]any); ok2 {
			if p := asString(first["property"]); p != "" {
				prop = p
			}
			if a, ok3 := first["isAscending"].(bool); ok3 {
				asc = a
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		less := compareEmailProp(list[i], list[j], prop)
		if asc {
			return less
		}
		return !less
	})
}

func compareEmailProp(a, b emailSummary, prop string) bool {
	switch prop {
	case "size":
		return a.size < b.size
	case "subject":
		return a.parsed.subject < b.parsed.subject
	default:
		return a.received.Before(b.received)
	}
}

func extractSnippetTerm(rawFlt any) string {
	flt, ok := rawFlt.(map[string]any)
	if !ok {
		return ""
	}
	for _, k := range []string{"text", "body", "subject"} {
		if v := asString(flt[k]); v != "" {
			return v
		}
	}
	return ""
}

func highlightSnippet(text, term string) any {
	if text == "" {
		return nil
	}
	if term == "" {
		return text
	}
	idx := strings.Index(strings.ToLower(text), strings.ToLower(term))
	if idx < 0 {
		return text
	}
	return text[:idx] + "<mark>" + text[idx:idx+len(term)] + "</mark>" + text[idx+len(term):]
}
