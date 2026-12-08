package kql

import (
	"strconv"
	"strings"
	"time"
)

type sizeUnit struct {
	suffix string
	mult   int64
}

var sizeUnits = []sizeUnit{
	{"gb", 1024 * 1024 * 1024},
	{"g", 1024 * 1024 * 1024},
	{"mb", 1024 * 1024},
	{"m", 1024 * 1024},
	{"kb", 1024},
	{"k", 1024},
	{"b", 1},
}

func parseByteSize(raw string) (int64, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	for _, u := range sizeUnits {
		if stripped, ok := strings.CutSuffix(s, u.suffix); ok {
			numStr := strings.TrimSpace(stripped)
			f, err := strconv.ParseFloat(numStr, 64)
			if err != nil || f < 0 {
				return 0, false
			}
			return int64(f * float64(u.mult)), true
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func evalSizeExpr(pe PropertyExpr, docSize int64) bool {
	if pe.RangeEnd != "" {
		lo, ok1 := parseByteSize(pe.Value)
		hi, ok2 := parseByteSize(pe.RangeEnd)
		if !ok1 || !ok2 {
			return false
		}
		return docSize >= lo && docSize <= hi
	}
	v, ok := parseByteSize(pe.Value)
	if !ok {
		return false
	}
	if pe.Field == "larger" {
		return docSize > v
	}
	if pe.Field == "smaller" {
		return docSize < v
	}
	return compareInt64(pe.Op, docSize, v)
}

func compareInt64(op string, a, b int64) bool {
	switch op {
	case ":", "=":
		return a == b
	case "<>":
		return a != b
	case ">":
		return a > b
	case ">=":
		return a >= b
	case "<":
		return a < b
	case "<=":
		return a <= b
	default:
		return false
	}
}

func evalDateExpr(pe PropertyExpr, target time.Time, refNow time.Time, loc *time.Location) bool {
	if target.IsZero() {
		return false
	}
	if loc == nil {
		loc = time.UTC
	}
	if pe.RangeEnd != "" {
		return evalDateRange(pe.Value, pe.RangeEnd, target, refNow, loc)
	}
	start, end, ok := resolveDateInterval(pe.Value, refNow, loc)
	if !ok {
		return false
	}
	if pe.Field == "after" {
		return !target.Before(start)
	}
	if pe.Field == "before" {
		return target.Before(start)
	}
	return compareDateInterval(pe.Op, target, start, end)
}

func evalDateRange(rawA, rawB string, target, refNow time.Time, loc *time.Location) bool {
	startA, _, okA := resolveDateInterval(rawA, refNow, loc)
	_, endB, okB := resolveDateInterval(rawB, refNow, loc)
	if !okA || !okB {
		return false
	}
	return !target.Before(startA) && target.Before(endB)
}

func compareDateInterval(op string, target, start, end time.Time) bool {
	switch op {
	case ":", "=":
		return !target.Before(start) && target.Before(end)
	case "<>":
		return target.Before(start) || !target.Before(end)
	case ">":
		return !target.Before(end)
	case ">=":
		return !target.Before(start)
	case "<":
		return target.Before(start)
	case "<=":
		return target.Before(end)
	default:
		return false
	}
}

// resolveDateInterval resolves relative named intervals ([MS-KQL] 2.3.5) or
// explicit dates into an [inclusive start, exclusive end) window in loc.
func resolveDateInterval(raw string, refNow time.Time, loc *time.Location) (time.Time, time.Time, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	nowLoc := refNow.In(loc)
	today := time.Date(nowLoc.Year(), nowLoc.Month(), nowLoc.Day(), 0, 0, 0, 0, loc)
	if s, e, ok := namedDateWindow(norm, today, loc); ok {
		return s, e, true
	}
	return parseExplicitDateWindow(raw, loc)
}

func namedDateWindow(norm string, today time.Time, loc *time.Location) (time.Time, time.Time, bool) {
	switch norm {
	case "today":
		return today, today.AddDate(0, 0, 1), true
	case "yesterday":
		return today.AddDate(0, 0, -1), today, true
	case "this week":
		wd := int(today.Weekday())
		s := today.AddDate(0, 0, -wd)
		return s, s.AddDate(0, 0, 7), true
	case "this month":
		s := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, loc)
		return s, s.AddDate(0, 1, 0), true
	case "last month":
		s := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, -1, 0)
		return s, s.AddDate(0, 1, 0), true
	case "this year":
		s := time.Date(today.Year(), time.January, 1, 0, 0, 0, 0, loc)
		return s, s.AddDate(1, 0, 0), true
	case "last year":
		s := time.Date(today.Year()-1, time.January, 1, 0, 0, 0, 0, loc)
		return s, s.AddDate(1, 0, 0), true
	default:
		return time.Time{}, time.Time{}, false
	}
}

func parseExplicitDateWindow(raw string, loc *time.Location) (time.Time, time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 10 {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.ParseInLocation(layout, trimmed, loc); err == nil {
				day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
				return day, day.AddDate(0, 0, 1), true
			}
		}
	}
	for _, layout := range []string{"2006-01-02", "01/02/2006", "2006/01/02"} {
		if t, err := time.ParseInLocation(layout, trimmed, loc); err == nil {
			day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
			return day, day.AddDate(0, 0, 1), true
		}
	}
	return time.Time{}, time.Time{}, false
}
