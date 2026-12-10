package jmap

import (
	"context"
	"net/textproto"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

var htmlTagStripRE = regexp.MustCompile(`<[^>]+>`)

func queryEmailIDs(ctx *methodCtx, st *objectstore.Store, reqAcct string, args map[string]any) ([]string, error) {
	all, err := loadCandidateEmailSummaries(st, ctx.caller, reqAcct, args["filter"])
	if err != nil {
		return nil, err
	}
	filtered := filterEmailSummaries(all, args["filter"])
	sortEmails(filtered, args["sort"])
	if collapse, _ := asBool(args["collapseThreads"]); collapse {
		filtered = collapseByThread(filtered)
	}
	ids := make([]string, len(filtered))
	for i := range filtered {
		ids[i] = filtered[i].id
	}
	return ids, nil
}

func collapseByThread(list []emailSummary) []emailSummary {
	seen := make(map[string]bool, len(list))
	out := make([]emailSummary, 0, len(list))
	for i := range list {
		if list[i].threadID != "" && seen[list[i].threadID] {
			continue
		}
		seen[list[i].threadID] = true
		out = append(out, list[i])
	}
	return out
}

func handleEmailQuery(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryEmailIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	pos, perr := resolveQueryPosition(ids, args)
	if perr != nil {
		return "", nil, perr
	}
	qState := stateToken(st, "Email")
	saveQuerySnapshot(st, "Email", args, qState, ids)
	limit := asInt(args["limit"], len(ids))
	return "Email/query", map[string]any{
		"accountId":           resolvedAccountID(ctx.caller, reqAcct),
		"queryState":          qState,
		"canCalculateChanges": true,
		"position":            pos,
		"ids":                 slicePage(ids, pos, limit),
		"total":               len(ids),
	}, nil
}

func resolveQueryPosition(ids []string, args map[string]any) (int, *SetError) {
	anchor := asString(args["anchor"])
	if anchor == "" {
		return max(asInt(args["position"], 0), 0), nil
	}
	idx := slices.Index(ids, anchor)
	if idx < 0 {
		return 0, &SetError{Type: "anchorNotFound", Description: "anchor id not in query results"}
	}
	return max(idx+asInt(args["anchorOffset"], 0), 0), nil
}

func handleEmailQueryChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids, err := queryEmailIDs(ctx, st, reqAcct, args)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	return runQueryChanges(ctx, st, reqAcct, "Email", args, ids)
}

func handleSearchSnippetGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	term := extractSnippetTerm(args["filter"])
	emailIDs := stringSlice(args["emailIds"])
	emails, notFound, err := collectEmailsByID(st, ctx.caller, reqAcct, emailIDs, ctx.jcfg)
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
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func filterEmailSummaries(all []emailSummary, rawFlt any) []emailSummary {
	flt, ok := rawFlt.(map[string]any)
	if !ok || len(flt) == 0 {
		return append([]emailSummary(nil), all...)
	}
	thKW := buildThreadKeywordIndex(all)
	var out []emailSummary
	for i := range all {
		if evalEmailFilterWithThreads(all[i], flt, thKW) {
			out = append(out, all[i])
		}
	}
	return out
}

type threadKWStats struct {
	count  int
	kwHits map[string]int
}

func buildThreadKeywordIndex(all []emailSummary) map[string]*threadKWStats {
	idx := make(map[string]*threadKWStats, len(all))
	for i := range all {
		th := all[i].threadID
		st := idx[th]
		if st == nil {
			st = &threadKWStats{kwHits: map[string]int{}}
			idx[th] = st
		}
		st.count++
		for kw, on := range all[i].keywords {
			if on {
				st.kwHits[kw]++
			}
		}
	}
	return idx
}

func evalEmailFilterWithThreads(em emailSummary, flt map[string]any, thKW map[string]*threadKWStats) bool {
	if op := asString(flt["operator"]); op != "" {
		return evalFilterOpThreads(em, strings.ToUpper(op), flt["conditions"], thKW)
	}
	return evalFilterFields(em, flt, thKW)
}

func evalFilterOpThreads(em emailSummary, op string, rawConds any, thKW map[string]*threadKWStats) bool {
	arr, ok := rawConds.([]any)
	if !ok {
		return true
	}
	switch op {
	case "AND":
		return evalAllConds(em, arr, thKW)
	case "OR":
		return evalAnyConds(em, arr, thKW)
	case "NOT":
		return !evalAnyConds(em, arr, thKW)
	default:
		return true
	}
}

func evalAllConds(em emailSummary, arr []any, thKW map[string]*threadKWStats) bool {
	for i := range arr {
		m, ok := arr[i].(map[string]any)
		if ok && !evalEmailFilterWithThreads(em, m, thKW) {
			return false
		}
	}
	return true
}

func evalAnyConds(em emailSummary, arr []any, thKW map[string]*threadKWStats) bool {
	for i := range arr {
		m, ok := arr[i].(map[string]any)
		if ok && evalEmailFilterWithThreads(em, m, thKW) {
			return true
		}
	}
	return false
}

func evalFilterFields(em emailSummary, flt map[string]any, thKW map[string]*threadKWStats) bool {
	if !matchFilterFoldersAndFlags(em, flt, thKW) || !matchFilterDatesAndSize(em, flt) {
		return false
	}
	return matchFilterTextFields(em, flt)
}

func matchFilterFoldersAndFlags(em emailSummary, flt map[string]any, thKW map[string]*threadKWStats) bool {
	mbID := MailboxID(em.folderID)
	if want := asString(flt["inMailbox"]); want != "" && mbID != want {
		return false
	}
	if slices.Contains(stringSlice(flt["inMailboxOtherThan"]), mbID) {
		return false
	}
	if !matchThreadKeywords(em.threadID, flt, thKW) {
		return false
	}
	return matchFilterKeywordsAndAtt(em, flt)
}

func matchThreadKeywords(thID string, flt map[string]any, thKW map[string]*threadKWStats) bool {
	stats := thKW[thID]
	if kw := asString(flt["allInThreadHaveKeyword"]); kw != "" && !allThreadHave(stats, kw) {
		return false
	}
	if kw := asString(flt["someInThreadHaveKeyword"]); kw != "" && (stats == nil || stats.kwHits[kw] == 0) {
		return false
	}
	if kw := asString(flt["noneInThreadHaveKeyword"]); kw != "" && stats != nil && stats.kwHits[kw] > 0 {
		return false
	}
	return true
}

func allThreadHave(stats *threadKWStats, kw string) bool {
	return stats != nil && stats.count > 0 && stats.kwHits[kw] == stats.count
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
	if !matchAllEmailAddrFilters(em.parsed, flt) || !matchHeaderFilter(em.parsed, flt["header"]) {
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

func matchAllEmailAddrFilters(pm parsedMessage, flt map[string]any) bool {
	return matchAddrFilter(pm.from, flt["from"]) &&
		matchAddrFilter(pm.to, flt["to"]) &&
		matchAddrFilter(pm.cc, flt["cc"]) &&
		matchAddrFilter(pm.bcc, flt["bcc"])
}

func matchHeaderFilter(pm parsedMessage, raw any) bool {
	if raw == nil {
		return true
	}
	arr := stringSlice(raw)
	if len(arr) == 0 {
		return true
	}
	vals := pm.headers[textproto.CanonicalMIMEHeaderKey(arr[0])]
	if len(vals) == 0 {
		return false
	}
	if len(arr) == 1 || arr[1] == "" {
		return true
	}
	needle := strings.ToLower(arr[1])
	for i := range vals {
		if strings.Contains(strings.ToLower(vals[i]), needle) {
			return true
		}
	}
	return false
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
	return matchHTMLParts(em.parsed.htmlParts, low)
}

func matchHTMLParts(parts []parsedPart, lowNeedle string) bool {
	for i := range parts {
		raw := parts[i].textContent
		if strings.Contains(strings.ToLower(raw), lowNeedle) {
			return true
		}
		plain := strings.Join(strings.Fields(htmlTagStripRE.ReplaceAllString(raw, " ")), " ")
		if strings.Contains(strings.ToLower(plain), lowNeedle) {
			return true
		}
	}
	return false
}

func loadCandidateEmailSummaries(st *objectstore.Store, c caller, reqAcct string, rawFlt any) ([]emailSummary, error) {
	sq, ok := buildJMAPSearchQuery(rawFlt)
	if !ok {
		return loadVisibleEmailSummaries(st, c, reqAcct)
	}
	res, err := st.SearchMessages(context.Background(), sq)
	if err != nil {
		return nil, err
	}
	out := make([]emailSummary, 0, len(res.Hits))
	for _, h := range res.Hits {
		if c.email != "" && !requireFolderRight(st, c, reqAcct, h.FolderID, mapi.FrightsReadAny) {
			continue
		}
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
		{"bcc", &sq.Bcc},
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
	if matchHTMLParts(em.parsed.htmlParts, low) {
		return true
	}
	return emailAddressesContain(em.parsed.from, needle) || emailAddressesContain(em.parsed.to, needle)
}

type emailSortSpec struct {
	prop string
	kw   string
	asc  bool
}

func parseEmailSorts(rawSort any) []emailSortSpec {
	arr, ok := rawSort.([]any)
	if !ok || len(arr) == 0 {
		return []emailSortSpec{{prop: "receivedAt", asc: false}}
	}
	out := make([]emailSortSpec, 0, len(arr))
	for i := range arr {
		m, ok2 := arr[i].(map[string]any)
		if !ok2 {
			continue
		}
		p := asString(m["property"])
		if p == "" {
			p = "receivedAt"
		}
		asc := true
		if a, ok3 := m["isAscending"].(bool); ok3 {
			asc = a
		}
		out = append(out, emailSortSpec{prop: p, kw: asString(m["keyword"]), asc: asc})
	}
	if len(out) == 0 {
		return []emailSortSpec{{prop: "receivedAt", asc: false}}
	}
	return out
}

func sortEmails(list []emailSummary, rawSort any) {
	specs := parseEmailSorts(rawSort)
	sort.SliceStable(list, func(i, j int) bool {
		for k := range specs {
			d := compareEmailProp3Way(list[i], list[j], specs[k])
			if d == 0 {
				continue
			}
			if specs[k].asc {
				return d < 0
			}
			return d > 0
		}
		return list[i].id < list[j].id
	})
}

func compareEmailProp3Way(a, b emailSummary, spec emailSortSpec) int {
	switch spec.prop {
	case "size":
		return cmpInt64(a.size, b.size)
	case "subject":
		return strings.Compare(strings.ToLower(a.parsed.subject), strings.ToLower(b.parsed.subject))
	case "from":
		return strings.Compare(firstAddrSortKey(a.parsed.from), firstAddrSortKey(b.parsed.from))
	case "to":
		return strings.Compare(firstAddrSortKey(a.parsed.to), firstAddrSortKey(b.parsed.to))
	case "sentAt":
		return strings.Compare(a.parsed.sentAt, b.parsed.sentAt)
	case "hasKeyword":
		return cmpBool(a.keywords[spec.kw], b.keywords[spec.kw])
	default:
		return a.received.Compare(b.received)
	}
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpBool(a, b bool) int {
	if a == b {
		return 0
	}
	if !a && b {
		return -1
	}
	return 1
}

func firstAddrSortKey(addrs []emailAddress) string {
	if len(addrs) == 0 {
		return ""
	}
	if addrs[0].Name != nil && *addrs[0].Name != "" {
		return strings.ToLower(*addrs[0].Name) + " " + strings.ToLower(addrs[0].Email)
	}
	return strings.ToLower(addrs[0].Email)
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
