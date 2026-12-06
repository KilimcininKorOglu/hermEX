package objectstore

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
	"unicode"
)

// SearchQuery defines structured full-text, metadata, folder, date, and size
// filters executed against the mailbox SQLite FTS5 index.
type SearchQuery struct {
	FolderIDs        []int64
	ExcludeFolderIDs []int64

	From        []string
	To          []string // matches To, Cc, and Bcc recipients (KQL to:/recipient:)
	ToOnly      []string // matches To recipients only (JMAP/exact header filtering)
	Cc          []string
	Bcc         []string
	Subject     []string
	Body        []string
	Categories  []string
	Attachments []string
	General     []string

	NotFrom        []string
	NotTo          []string
	NotCc          []string
	NotBcc         []string
	NotSubject     []string
	NotBody        []string
	NotCategories  []string
	NotAttachments []string
	NotGeneral     []string

	HasAttachment *bool
	Read          *bool
	Flagged       *bool

	After   *time.Time
	Before  *time.Time
	MinSize *int64
	MaxSize *int64

	Limit       int
	Offset      int
	Sort        string // "", "date", "size", "relevance"
	WantSnippet bool
}

// SearchHit represents one matched indexed message with its folder, labels, and snippet.
type SearchHit struct {
	FolderID       int64
	Message        MessageInfo
	Labels         []string
	Snippet        string
	HighlightTerms []string
}

// SearchResultPage wraps a bounded search page and truncation metadata.
type SearchResultPage struct {
	Hits      []SearchHit
	Truncated bool
}

// SearchMessages executes q against the mailbox's SQLite FTS5 index and returns
// newest-first (or sorted) matching messages. Cancelled contexts stop immediately
// and mark the result truncated.
func (s *Store) SearchMessages(ctx context.Context, q SearchQuery) (SearchResultPage, error) {
	if err := ctx.Err(); err != nil {
		return SearchResultPage{Truncated: true}, nil
	}
	if err := s.EnsureSearchIndex(ctx); err != nil {
		if ctx.Err() != nil {
			return SearchResultPage{Truncated: true}, nil
		}
		return SearchResultPage{}, err
	}
	if q.FolderIDs != nil && len(q.FolderIDs) == 0 {
		return SearchResultPage{}, nil
	}
	plan := buildSearchPlan(q)
	return s.runSearchQuery(ctx, q, plan)
}

type searchPlan struct {
	sqlText   string
	args      []any
	hasMatch  bool
	wantSnip  bool
	needGoDoc bool
	hlTerms   []string
}

func (s *Store) runSearchQuery(ctx context.Context, q SearchQuery, plan searchPlan) (_ SearchResultPage, err error) {
	rows, err := s.idxdb.QueryContext(ctx, plan.sqlText, plan.args...)
	if err != nil {
		if ctx.Err() != nil {
			return SearchResultPage{Truncated: true}, nil
		}
		return SearchResultPage{}, err
	}
	defer closeRows(rows, &err)
	return s.collectSearchHits(ctx, q, plan, rows)
}

func (s *Store) collectSearchHits(ctx context.Context, q SearchQuery, plan searchPlan, rows *sql.Rows) (SearchResultPage, error) {
	var hits []SearchHit
	matched := 0
	for rows.Next() {
		hit, ok, err := nextMatchingHit(q, plan, rows)
		if err != nil {
			return SearchResultPage{}, err
		}
		if !ok {
			continue
		}
		matched++
		if q.Offset > 0 && plan.needGoDoc && matched <= q.Offset {
			continue
		}
		if q.Limit > 0 && len(hits) >= q.Limit {
			return s.finishSearchHits(hits, true), nil
		}
		hit.HighlightTerms = plan.hlTerms
		hits = append(hits, hit)
	}
	if err := rows.Err(); err != nil {
		return SearchResultPage{}, err
	}
	return s.finishSearchHits(hits, ctx.Err() != nil), nil
}

func nextMatchingHit(q SearchQuery, plan searchPlan, rows *sql.Rows) (SearchHit, bool, error) {
	hit, doc, err := scanSearchRow(rows, plan)
	if err != nil {
		return SearchHit{}, false, err
	}
	if plan.needGoDoc && !matchesExactDoc(q, doc) {
		return SearchHit{}, false, nil
	}
	return hit, true, nil
}

func (s *Store) finishSearchHits(hits []SearchHit, truncated bool) SearchResultPage {
	s.populateHitLabels(hits)
	return SearchResultPage{Hits: hits, Truncated: truncated}
}

func scanSearchRow(rows *sql.Rows, plan searchPlan) (SearchHit, ftsDoc, error) {
	var (
		folderID                                int64
		m                                       MessageInfo
		uid, received                           int64
		read, replied, flagged, deleted, unsent int
		hasAttach                               int
		rawSnip                                 string
		doc                                     ftsDoc
	)
	dest := []any{
		&folderID, &m.ID, &uid, &received, &m.Size,
		&read, &replied, &flagged, &deleted, &unsent,
		&m.Subject, &m.Sender, &m.Preview, &hasAttach,
	}
	if plan.wantSnip {
		dest = append(dest, &rawSnip)
	}
	if plan.needGoDoc {
		dest = append(dest, &doc.Subject, &doc.Sender, &doc.RcptTo, &doc.RcptCc, &doc.RcptBcc,
			&doc.Body, &doc.Categories, &doc.AttNames, &doc.AttText)
	}
	if err := rows.Scan(dest...); err != nil {
		return SearchHit{}, ftsDoc{}, err
	}
	m.HasAttachments = hasAttach != 0
	// #nosec G115 -- an IMAP UID is a 32-bit counter kept in SQLite's signed 64-bit column
	m.UID = uint32(uid)
	m.InternalDate = time.Unix(received, 0).UTC()
	m.Flags = composeFlags(read, replied, flagged, deleted, unsent)
	return SearchHit{FolderID: folderID, Message: m, Snippet: cleanSnippet(rawSnip)}, doc, nil
}

func cleanSnippet(s string) string {
	s = strings.ReplaceAll(s, "\x01", "")
	s = strings.ReplaceAll(s, "\x02", "")
	return strings.TrimSpace(s)
}

func (s *Store) populateHitLabels(hits []SearchHit) {
	if len(hits) == 0 {
		return
	}
	ids := make([]int64, len(hits))
	for i := range hits {
		ids[i] = hits[i].Message.ID
	}
	cats, err := s.CategoriesOf(ids)
	if err != nil {
		s.logStoreError("fts.labels", err)
		return
	}
	for i := range hits {
		hits[i].Labels = cats[hits[i].Message.ID]
	}
}

// SearchFolderCandidateIDs returns object-store message IDs in folderID matching
// positive FTS5 criteria. Returns (nil, false, nil) when no FTS5 tokens exist.
func (s *Store) SearchFolderCandidateIDs(ctx context.Context, folderID int64, q SearchQuery) (map[int64]bool, bool, error) {
	q.FolderIDs = []int64{folderID}
	q.ExcludeFolderIDs = nil
	matchExpr, _, _ := buildFTSSpec(q)
	if matchExpr == "" {
		return nil, false, nil
	}
	q.Limit = 0
	q.Offset = 0
	q.WantSnippet = false
	res, err := s.SearchMessages(ctx, q)
	if err != nil {
		return nil, false, err
	}
	out := make(map[int64]bool, len(res.Hits))
	for _, h := range res.Hits {
		out[h.Message.ID] = true
	}
	return out, true, nil
}

func buildSearchPlan(q SearchQuery) searchPlan {
	matchExpr, needExact, hlTerms := buildFTSSpec(q)
	needGoDoc := needExact || hasNegativeFilters(q)
	needJoin := matchExpr != "" || needGoDoc || strings.EqualFold(q.Sort, "relevance")
	wantSnip := matchExpr != "" && q.WantSnippet

	parts := []string{"SELECT " + searchSelectCols(q, wantSnip, needGoDoc) + " FROM messages m"}
	if needJoin {
		parts = append(parts, "JOIN message_fts f ON f.rowid = m.message_id")
	}
	where, args := buildWhereAndArgs(q, matchExpr)
	if len(where) > 0 {
		parts = append(parts, "WHERE "+strings.Join(where, " AND "))
	}
	parts = append(parts, "ORDER BY "+searchOrderBy(q.Sort, matchExpr != ""))
	if q.Limit > 0 && !needGoDoc {
		parts = append(parts, "LIMIT ? OFFSET ?")
		args = append(args, q.Limit+1, max(q.Offset, 0))
	}
	return searchPlan{
		sqlText:   strings.Join(parts, " "),
		args:      args,
		hasMatch:  matchExpr != "",
		wantSnip:  wantSnip,
		needGoDoc: needGoDoc,
		hlTerms:   hlTerms,
	}
}

func searchSelectCols(q SearchQuery, wantSnip, needGoDoc bool) string {
	cols := `m.folder_id, m.message_id, m.uid, m.received, m.size, m.read, m.replied, m.flagged, m.deleted, m.unsent, m.subject, m.sender, m.preview, m.has_attach`
	if wantSnip {
		snipCol := "5"
		if len(q.Attachments) > 0 && len(q.Body) == 0 && len(q.General) == 0 {
			snipCol = "8"
		}
		cols += `, snippet(message_fts, ` + snipCol + `, '', '', '...', 24)`
	}
	if needGoDoc {
		cols += `, f.subject, f.sender, f.rcpt_to, f.rcpt_cc, f.rcpt_bcc, f.body, f.categories, f.att_names, f.att_text`
	}
	return cols
}

func buildWhereAndArgs(q SearchQuery, matchExpr string) ([]string, []any) {
	var where []string
	var args []any
	if matchExpr != "" {
		where = append(where, "message_fts MATCH ?")
		args = append(args, matchExpr)
	}
	return appendMetaWhere(where, args, q)
}

func buildFTSSpec(q SearchQuery) (string, bool, []string) {
	var posParts []string
	var hlTerms []string
	needExact := false

	specs := []struct {
		terms []string
		col   string
	}{
		{q.From, "sender"},
		{q.To, "{rcpt_to rcpt_cc rcpt_bcc}"},
		{q.ToOnly, "rcpt_to"},
		{q.Cc, "rcpt_cc"},
		{q.Bcc, "rcpt_bcc"},
		{q.Subject, "subject"},
		{q.Body, "body"},
		{q.Categories, "categories"},
		{q.Attachments, "{att_names att_text}"},
		{q.General, ""},
	}
	for _, sp := range specs {
		if len(sp.terms) == 0 {
			continue
		}
		exprs, exact := compileFTSGroup(sp.terms, sp.col, &hlTerms)
		posParts = append(posParts, exprs...)
		if exact {
			needExact = true
		}
	}
	return strings.Join(posParts, " AND "), needExact, dedupeLower(hlTerms)
}

func compileFTSGroup(terms []string, ftsCol string, hlTerms *[]string) ([]string, bool) {
	var exprs []string
	needExact := false
	for _, raw := range terms {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		*hlTerms = append(*hlTerms, t)
		if expr := buildFTSTermExpr(ftsCol, t); expr != "" {
			exprs = append(exprs, expr)
		} else {
			needExact = true
		}
		if needsGoExactCheck(ftsCol, t) {
			needExact = true
		}
	}
	return exprs, needExact
}

func needsGoExactCheck(ftsCol, term string) bool {
	if ftsCol == "categories" || ftsCol == "sender" || strings.Contains(ftsCol, "rcpt_") {
		return true
	}
	if strings.ContainsAny(term, "@._%\\/'\"<>+-:()[]{}") {
		return true
	}
	return len([]rune(term)) <= 2 || hasNonASCIIUpperOrTurkishI(term)
}

func hasNonASCIIUpperOrTurkishI(s string) bool {
	return strings.ContainsAny(s, "ıİ")
}

func hasNegativeFilters(q SearchQuery) bool {
	return len(q.NotFrom) > 0 || len(q.NotTo) > 0 || len(q.NotCc) > 0 || len(q.NotBcc) > 0 ||
		len(q.NotSubject) > 0 || len(q.NotBody) > 0 || len(q.NotCategories) > 0 ||
		len(q.NotAttachments) > 0 || len(q.NotGeneral) > 0
}

func matchesExactDoc(q SearchQuery, doc ftsDoc) bool {
	if !matchesPositiveDoc(q, doc) {
		return false
	}
	return !matchesNegativeDoc(q, doc)
}

func matchesPositiveDoc(q SearchQuery, doc ftsDoc) bool {
	checks := []struct {
		hay     string
		needles []string
		exact   bool
	}{
		{doc.Sender, q.From, true},
		{doc.RcptTo + " " + doc.RcptCc + " " + doc.RcptBcc, q.To, true},
		{doc.RcptTo, q.ToOnly, true},
		{doc.RcptCc, q.Cc, true},
		{doc.RcptBcc, q.Bcc, true},
		{doc.Subject, q.Subject, false},
		{doc.Body, q.Body, false},
		{doc.Categories, q.Categories, true},
		{doc.AttNames + "\n" + doc.AttText, q.Attachments, false},
		{combinedDocText(doc), q.General, false},
	}
	for _, c := range checks {
		if len(c.needles) == 0 {
			continue
		}
		if !allTermsMatch(c.hay, c.needles, c.exact) {
			return false
		}
	}
	return true
}

func matchesNegativeDoc(q SearchQuery, doc ftsDoc) bool {
	checks := []struct {
		hay     string
		needles []string
	}{
		{doc.Sender, q.NotFrom},
		{doc.RcptTo + " " + doc.RcptCc + " " + doc.RcptBcc, q.NotTo},
		{doc.RcptCc, q.NotCc},
		{doc.RcptBcc, q.NotBcc},
		{doc.Subject, q.NotSubject},
		{doc.Body, q.NotBody},
		{doc.Categories, q.NotCategories},
		{doc.AttNames + "\n" + doc.AttText, q.NotAttachments},
		{combinedDocText(doc), q.NotGeneral},
	}
	for _, c := range checks {
		if anyTermMatches(c.hay, c.needles) {
			return true
		}
	}
	return false
}

func combinedDocText(doc ftsDoc) string {
	return strings.Join([]string{
		doc.Subject, doc.Sender, doc.RcptTo, doc.RcptCc, doc.RcptBcc,
		doc.Body, doc.Categories, doc.AttNames, doc.AttText,
	}, "\n")
}

func allTermsMatch(hay string, needles []string, strict bool) bool {
	lowHay := foldSearchLower(hay)
	for _, n := range needles {
		t := strings.TrimSpace(n)
		if t == "" {
			continue
		}
		if !termMatchesField(lowHay, t, strict) {
			return false
		}
	}
	return true
}

func anyTermMatches(hay string, needles []string) bool {
	if len(needles) == 0 {
		return false
	}
	lowHay := foldSearchLower(hay)
	for _, n := range needles {
		t := strings.TrimSpace(n)
		if t != "" && termMatchesField(lowHay, t, true) {
			return true
		}
	}
	return false
}

func termMatchesField(lowHay, raw string, strict bool) bool {
	low := foldSearchLower(raw)
	if strings.Contains(lowHay, low) {
		return true
	}
	// When FTS5 already matched the token words via diacritic folding, only enforce
	// strict substring when punctuation/exactness requires it.
	if !strict && len(tokenizeFTSWords(raw)) > 0 && !strings.ContainsAny(raw, "@._%\\/'\"<>+-:()[]{}") && len([]rune(raw)) > 2 && !hasNonASCIIUpperOrTurkishI(raw) {
		return true
	}
	return false
}

func foldSearchLower(s string) string {
	return strings.ToLower(s)
}

func buildFTSTermExpr(col, term string) string {
	words := tokenizeFTSWords(term)
	if len(words) == 0 {
		return ""
	}
	var expr string
	if len(words) == 1 {
		expr = `"` + strings.ReplaceAll(words[0], `"`, `""`) + `"*`
	} else {
		quoted := make([]string, len(words))
		for i, w := range words {
			quoted[i] = `"` + strings.ReplaceAll(w, `"`, `""`) + `"*`
		}
		expr = `(` + strings.Join(quoted, " ") + `)`
	}
	if col == "" {
		return expr
	}
	return col + ` : ` + expr
}

func tokenizeFTSWords(s string) []string {
	var words []string
	var cur []rune
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	if len(cur) > 0 {
		words = append(words, string(cur))
	}
	return words
}

func appendMetaWhere(where []string, args []any, q SearchQuery) ([]string, []any) {
	if len(q.FolderIDs) > 0 {
		where = append(where, "m.folder_id IN ("+placeholders(len(q.FolderIDs))+")")
		for _, id := range q.FolderIDs {
			args = append(args, id)
		}
	}
	if len(q.ExcludeFolderIDs) > 0 {
		where = append(where, "m.folder_id NOT IN ("+placeholders(len(q.ExcludeFolderIDs))+")")
		for _, id := range q.ExcludeFolderIDs {
			args = append(args, id)
		}
	}
	where, args = appendBoolFlag(where, args, "m.has_attach", q.HasAttachment)
	where, args = appendBoolFlag(where, args, "m.read", q.Read)
	where, args = appendBoolFlag(where, args, "m.flagged", q.Flagged)
	return appendRangeWhere(where, args, q)
}

func appendBoolFlag(where []string, args []any, col string, val *bool) ([]string, []any) {
	if val == nil {
		return where, args
	}
	where = append(where, col+"=?")
	args = append(args, boolToInt(*val))
	return where, args
}

func appendRangeWhere(where []string, args []any, q SearchQuery) ([]string, []any) {
	if q.After != nil {
		where = append(where, "m.received>=?")
		args = append(args, q.After.Unix())
	}
	if q.Before != nil {
		where = append(where, "m.received<?")
		args = append(args, q.Before.Unix())
	}
	if q.MinSize != nil {
		where = append(where, "m.size>=?")
		args = append(args, *q.MinSize)
	}
	if q.MaxSize != nil {
		where = append(where, "m.size<=?")
		args = append(args, *q.MaxSize)
	}
	return where, args
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func searchOrderBy(sortKey string, hasMatch bool) string {
	switch strings.ToLower(strings.TrimSpace(sortKey)) {
	case "size":
		return `m.size DESC, m.received DESC, m.uid DESC`
	case "relevance":
		if hasMatch {
			return `bm25(message_fts) ASC, m.received DESC, m.uid DESC`
		}
	}
	return `m.received DESC, m.uid DESC`
}

func dedupeLower(terms []string) []string {
	var out []string
	for _, t := range terms {
		low := foldSearchLower(t)
		if !slices.Contains(out, low) {
			out = append(out, low)
		}
	}
	return out
}
