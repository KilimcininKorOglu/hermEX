package webmailapi

import (
	"strconv"
	"strings"
	"time"
)

// kqlQuery holds the parsed field filters, negations, ranges, and general terms
// of a KQL-style search query. Nil slices mean absent; pointers distinguish
// "unset" from a zero value.
type kqlQuery struct {
	From       []string
	To         []string
	Cc         []string
	Bcc        []string
	Subject    []string
	Body       []string
	Category   []string
	Attachment []string
	In         []string
	General    []string

	NotFrom       []string
	NotTo         []string
	NotCc         []string
	NotBcc        []string
	NotSubject    []string
	NotBody       []string
	NotCategory   []string
	NotAttachment []string
	ExcludeIn     []string
	NotGeneral    []string

	HasAtt  *bool
	Read    *bool
	Starred *bool

	After   *time.Time
	Before  *time.Time
	MinSize *int64
	MaxSize *int64

	IncludeAll bool
}

// parseKQL splits a query into field filters and general terms relative to the
// current UTC clock.
func parseKQL(q string) kqlQuery {
	return parseKQLAt(q, time.Now(), time.UTC)
}

// parseKQLAt splits a query into field filters and general terms relative to now
// in the caller's timezone loc.
func parseKQLAt(q string, now time.Time, loc *time.Location) kqlQuery {
	if loc == nil {
		loc = time.UTC
	}
	var out kqlQuery
	for _, tok := range tokenizeKQL(q) {
		parseKQLToken(&out, tok, now.In(loc), loc)
	}
	return out
}

func parseKQLToken(out *kqlQuery, tok string, now time.Time, loc *time.Location) {
	neg := false
	raw := tok
	if rest, hasDash := strings.CutPrefix(tok, "-"); hasDash && rest != "" {
		neg = true
		tok = rest
	}
	if applyComparisonFilter(out, tok, neg, now, loc) {
		return
	}
	key, val, found := strings.Cut(tok, ":")
	if !found || val == "" {
		appendGeneral(out, raw, tok, neg)
		return
	}
	if apply, known := kqlFields[strings.ToLower(key)]; known {
		apply(out, val, neg, now, loc)
		return
	}
	appendGeneral(out, raw, tok, neg)
}

func appendGeneral(out *kqlQuery, raw, stripped string, neg bool) {
	if neg {
		out.NotGeneral = append(out.NotGeneral, strings.ToLower(stripped))
		return
	}
	out.General = append(out.General, strings.ToLower(raw))
}

func applyComparisonFilter(out *kqlQuery, tok string, neg bool, now time.Time, loc *time.Location) bool {
	if neg {
		return false
	}
	for _, prefix := range []string{"received>=", "received<=", "received>", "received<", "sent>=", "sent<=", "sent>", "sent<"} {
		if val, ok := strings.CutPrefix(strings.ToLower(tok), prefix); ok && val != "" {
			op := strings.TrimPrefix(strings.TrimPrefix(prefix, "received"), "sent")
			applyDateRangeToken(out, op+val, now, loc)
			return true
		}
	}
	for _, prefix := range []string{"size>=", "size<=", "size>", "size<"} {
		if val, ok := strings.CutPrefix(strings.ToLower(tok), prefix); ok && val != "" {
			op := strings.TrimPrefix(prefix, "size")
			applySizeFilter(out, op+val)
			return true
		}
	}
	return false
}

type kqlFieldFn func(*kqlQuery, string, bool, time.Time, *time.Location)

var kqlFields = map[string]kqlFieldFn{
	"from":          appendTextField(func(q *kqlQuery) *[]string { return &q.From }, func(q *kqlQuery) *[]string { return &q.NotFrom }),
	"sender":        appendTextField(func(q *kqlQuery) *[]string { return &q.From }, func(q *kqlQuery) *[]string { return &q.NotFrom }),
	"to":            appendTextField(func(q *kqlQuery) *[]string { return &q.To }, func(q *kqlQuery) *[]string { return &q.NotTo }),
	"recipient":     appendTextField(func(q *kqlQuery) *[]string { return &q.To }, func(q *kqlQuery) *[]string { return &q.NotTo }),
	"cc":            appendTextField(func(q *kqlQuery) *[]string { return &q.Cc }, func(q *kqlQuery) *[]string { return &q.NotCc }),
	"bcc":           appendTextField(func(q *kqlQuery) *[]string { return &q.Bcc }, func(q *kqlQuery) *[]string { return &q.NotBcc }),
	"subject":       appendTextField(func(q *kqlQuery) *[]string { return &q.Subject }, func(q *kqlQuery) *[]string { return &q.NotSubject }),
	"body":          appendTextField(func(q *kqlQuery) *[]string { return &q.Body }, func(q *kqlQuery) *[]string { return &q.NotBody }),
	"content":       appendTextField(func(q *kqlQuery) *[]string { return &q.Body }, func(q *kqlQuery) *[]string { return &q.NotBody }),
	"category":      appendTextField(func(q *kqlQuery) *[]string { return &q.Category }, func(q *kqlQuery) *[]string { return &q.NotCategory }),
	"categories":    appendTextField(func(q *kqlQuery) *[]string { return &q.Category }, func(q *kqlQuery) *[]string { return &q.NotCategory }),
	"label":         appendTextField(func(q *kqlQuery) *[]string { return &q.Category }, func(q *kqlQuery) *[]string { return &q.NotCategory }),
	"attachment":    appendTextField(func(q *kqlQuery) *[]string { return &q.Attachment }, func(q *kqlQuery) *[]string { return &q.NotAttachment }),
	"filename":      appendTextField(func(q *kqlQuery) *[]string { return &q.Attachment }, func(q *kqlQuery) *[]string { return &q.NotAttachment }),
	"att":           appendTextField(func(q *kqlQuery) *[]string { return &q.Attachment }, func(q *kqlQuery) *[]string { return &q.NotAttachment }),
	"has":           applyHasFilter,
	"hasattachment": applyHasAttachmentBool,
	"is":            applyIsFilter,
	"in":            applyInFilter,
	"folder":        applyInFilter,
	"after": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyAfterFilter(q, v, neg, now, loc)
	},
	"since": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyAfterFilter(q, v, neg, now, loc)
	},
	"before": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyBeforeFilter(q, v, neg, now, loc)
	},
	"until": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyBeforeFilter(q, v, neg, now, loc)
	},
	"received": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyDateRangeToken(q, v, now, loc)
	},
	"sent": func(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
		applyDateRangeToken(q, v, now, loc)
	},
	"size":    func(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) { applySizeFilter(q, v) },
	"larger":  func(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) { applyLargerSmaller(q, v, true) },
	"smaller": func(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) { applyLargerSmaller(q, v, false) },
}

func appendTextField(pos, negFn func(*kqlQuery) *[]string) kqlFieldFn {
	return func(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) {
		val := strings.ToLower(v)
		if neg {
			dst := negFn(q)
			*dst = append(*dst, val)
			return
		}
		dst := pos(q)
		*dst = append(*dst, val)
	}
}

func applyHasFilter(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) {
	if !strings.EqualFold(v, "attachment") && !strings.EqualFold(v, "attachments") {
		return
	}
	b := !neg
	q.HasAtt = &b
}

func applyHasAttachmentBool(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) {
	b, ok := parseKQLBoolStrict(v)
	if !ok {
		return
	}
	if neg {
		b = !b
	}
	q.HasAtt = &b
}

func applyIsFilter(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) {
	switch strings.ToLower(v) {
	case "read":
		b := !neg
		q.Read = &b
	case "unread":
		b := neg
		q.Read = &b
	case "starred", "flagged":
		b := !neg
		q.Starred = &b
	case "unstarred", "unflagged":
		b := neg
		q.Starred = &b
	}
}

func applyInFilter(q *kqlQuery, v string, neg bool, _ time.Time, _ *time.Location) {
	low := strings.ToLower(strings.TrimSpace(v))
	if low == "" {
		return
	}
	if neg {
		q.ExcludeIn = append(q.ExcludeIn, low)
		return
	}
	if low == "all" || low == "anywhere" {
		q.IncludeAll = true
		return
	}
	q.In = append(q.In, low)
}

func applyAfterFilter(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
	if neg {
		return
	}
	start, _, ok := parseDateWindow(v, now, loc)
	if ok {
		q.After = &start
	}
}

func applyBeforeFilter(q *kqlQuery, v string, neg bool, now time.Time, loc *time.Location) {
	if neg {
		return
	}
	start, _, ok := parseDateWindow(v, now, loc)
	if ok {
		q.Before = &start
	}
}

func applyDateRangeToken(q *kqlQuery, v string, now time.Time, loc *time.Location) {
	if lo, hi, found := strings.Cut(v, ".."); found {
		if s, _, ok := parseDateWindow(lo, now, loc); ok {
			q.After = &s
		}
		if _, e, ok := parseDateWindow(hi, now, loc); ok {
			q.Before = &e
		}
		return
	}
	op, expr := splitCompOp(v)
	start, end, ok := parseDateWindow(expr, now, loc)
	if !ok {
		return
	}
	setDateComp(q, op, start, end)
}

func setDateComp(q *kqlQuery, op string, start, end time.Time) {
	switch op {
	case ">=":
		q.After = &start
	case ">":
		q.After = &end
	case "<":
		q.Before = &start
	case "<=":
		q.Before = &end
	default:
		q.After = &start
		q.Before = &end
	}
}

func splitCompOp(s string) (string, string) {
	for _, op := range []string{">=", "<=", ">", "<"} {
		if rest, ok := strings.CutPrefix(s, op); ok {
			return op, rest
		}
	}
	return "", s
}

func parseDateWindow(raw string, now time.Time, loc *time.Location) (time.Time, time.Time, bool) {
	low := strings.ToLower(strings.TrimSpace(raw))
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	if s, e, ok := parseRelativeDateWindow(low, today, now); ok {
		return s, e, true
	}
	return parseAbsoluteDateWindow(low, loc)
}

func parseRelativeDateWindow(low string, today, now time.Time) (time.Time, time.Time, bool) {
	switch low {
	case "today":
		return today, today.AddDate(0, 0, 1), true
	case "yesterday":
		y := today.AddDate(0, 0, -1)
		return y, today, true
	case "thisweek":
		offset := (int(today.Weekday()) + 6) % 7
		start := today.AddDate(0, 0, -offset)
		return start, start.AddDate(0, 0, 7), true
	case "thismonth":
		start := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location())
		return start, start.AddDate(0, 1, 0), true
	}
	if daysStr, ok := strings.CutSuffix(low, "d"); ok {
		if days, err := strconv.Atoi(daysStr); err == nil && days > 0 && days <= 3650 {
			return now.AddDate(0, 0, -days), now, true
		}
	}
	return time.Time{}, time.Time{}, false
}

func parseAbsoluteDateWindow(low string, loc *time.Location) (time.Time, time.Time, bool) {
	norm := strings.ReplaceAll(low, "/", "-")
	if t, err := time.ParseInLocation(time.DateOnly, norm, loc); err == nil {
		return t, t.AddDate(0, 0, 1), true
	}
	if t, err := time.Parse(time.RFC3339, rawUpperT(norm)); err == nil {
		return t, t.Add(time.Second), true
	}
	return time.Time{}, time.Time{}, false
}

func rawUpperT(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "t", "T"), "z", "Z")
}

func applySizeFilter(q *kqlQuery, v string) {
	if lo, hi, found := strings.Cut(v, ".."); found {
		if n, ok := parseByteSize(lo); ok {
			q.MinSize = &n
		}
		if n, ok := parseByteSize(hi); ok {
			q.MaxSize = &n
		}
		return
	}
	op, expr := splitCompOp(v)
	n, ok := parseByteSize(expr)
	if !ok {
		return
	}
	switch op {
	case ">=":
		q.MinSize = &n
	case ">":
		m := n + 1
		q.MinSize = &m
	case "<=":
		q.MaxSize = &n
	case "<":
		m := max(0, n-1)
		q.MaxSize = &m
	default:
		q.MinSize = &n
		q.MaxSize = &n
	}
}

func applyLargerSmaller(q *kqlQuery, v string, larger bool) {
	n, ok := parseByteSize(v)
	if !ok {
		return
	}
	if larger {
		m := n + 1
		q.MinSize = &m
		return
	}
	m := max(0, n-1)
	q.MaxSize = &m
}

func parseByteSize(raw string) (int64, bool) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return 0, false
	}
	low, mult := trimSizeSuffix(low)
	if strings.Contains(low, ".") {
		f, err := strconv.ParseFloat(low, 64)
		if err != nil || f < 0 {
			return 0, false
		}
		return int64(f * float64(mult)), true
	}
	n, err := strconv.ParseInt(low, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n * mult, true
}

func trimSizeSuffix(low string) (string, int64) {
	for _, s := range []struct {
		suf  string
		mult int64
	}{
		{"gb", 1024 * 1024 * 1024},
		{"mb", 1024 * 1024},
		{"kb", 1024},
		{"g", 1024 * 1024 * 1024},
		{"m", 1024 * 1024},
		{"k", 1024},
		{"b", 1},
	} {
		if trimmed, ok := strings.CutSuffix(low, s.suf); ok {
			return trimmed, s.mult
		}
	}
	return low, 1
}

func parseKQLBoolStrict(v string) (bool, bool) {
	switch strings.ToLower(v) {
	case "true", "yes", "1", "attachment", "attachments", "read", "unread", "starred", "flagged":
		return true, true
	case "false", "no", "0":
		return false, true
	}
	return false, false
}

// tokenizeKQL splits on whitespace, honoring double-quoted phrases. Quotes are
// stripped from the returned tokens.
func tokenizeKQL(q string) []string {
	var tokens []string
	var cur []rune
	inQuote := false
	for _, r := range q {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if len(cur) > 0 {
				tokens = append(tokens, string(cur))
				cur = cur[:0]
			}
		default:
			cur = append(cur, r)
		}
	}
	if len(cur) > 0 {
		tokens = append(tokens, string(cur))
	}
	return tokens
}

// containsAny reports whether haystack contains any of the needles.
func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return len(needles) == 0
}
