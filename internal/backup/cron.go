package backup

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Preset schedule expressions matching standard POSIX 5-field cron syntax.
const (
	PresetHourly = "hourly"
	PresetDaily  = "daily"
	PresetWeekly = "weekly"
	PresetCustom = "custom"
)

// CronSchedule represents a compiled POSIX 5-field cron expression in a fixed IANA timezone.
type CronSchedule struct {
	minutes  [60]bool
	hours    [24]bool
	dom      [32]bool
	months   [13]bool
	dow      [7]bool
	domWild  bool
	dowWild  bool
	loc      *time.Location
	expr     string
	timezone string
}

// ResolveCronExpr returns the effective 5-field cron expression for a schedule preset and custom expression.
func ResolveCronExpr(preset, customExpr string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case PresetHourly:
		return "0 * * * *", nil
	case PresetDaily, "":
		return "0 2 * * *", nil
	case PresetWeekly:
		return "0 3 * * 0", nil
	case PresetCustom:
		trimmed := strings.TrimSpace(customExpr)
		if trimmed == "" {
			return "", fmt.Errorf("backup: custom cron expression is required")
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("backup: unsupported schedule preset %q", preset)
	}
}

// ParseCron parses a POSIX 5-field cron expression (minute hour dom month dow)
// bound to an IANA timezone name (defaults to UTC if empty).
func ParseCron(expr, timezone string) (*CronSchedule, error) {
	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("backup: invalid timezone %q: %w", tz, err)
	}
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, fmt.Errorf("backup: cron expression %q must have 5 fields", expr)
	}
	cs := &CronSchedule{loc: loc, expr: strings.Join(fields, " "), timezone: tz}
	if err := parseField(fields[0], 0, 59, false, cs.minutes[:]); err != nil {
		return nil, fmt.Errorf("backup: minute field: %w", err)
	}
	if err := parseField(fields[1], 0, 23, false, cs.hours[:]); err != nil {
		return nil, fmt.Errorf("backup: hour field: %w", err)
	}
	cs.domWild = fields[2] == "*"
	if err := parseField(fields[2], 1, 31, false, cs.dom[:]); err != nil {
		return nil, fmt.Errorf("backup: day-of-month field: %w", err)
	}
	if err := parseField(fields[3], 1, 12, false, cs.months[:]); err != nil {
		return nil, fmt.Errorf("backup: month field: %w", err)
	}
	cs.dowWild = fields[4] == "*"
	if err := parseField(fields[4], 0, 7, true, cs.dow[:]); err != nil {
		return nil, fmt.Errorf("backup: day-of-week field: %w", err)
	}
	return cs, nil
}

func parseField(field string, minVal, maxVal int, wrapSunday bool, dst []bool) error {
	for _, part := range strings.Split(field, ",") {
		if err := parsePart(strings.TrimSpace(part), minVal, maxVal, wrapSunday, dst); err != nil {
			return err
		}
	}
	return nil
}

func parsePart(part string, minVal, maxVal int, wrapSunday bool, dst []bool) error {
	if part == "" {
		return fmt.Errorf("empty token")
	}
	rangeStr, step, err := splitStep(part)
	if err != nil {
		return err
	}
	lo, hi, err := parseRangeBounds(rangeStr, minVal, maxVal)
	if err != nil {
		return err
	}
	for v := lo; v <= hi; v += step {
		idx := v
		if wrapSunday && v == 7 {
			idx = 0
		}
		dst[idx] = true
	}
	return nil
}

func splitStep(part string) (string, int, error) {
	slash := strings.IndexByte(part, '/')
	if slash < 0 {
		return part, 1, nil
	}
	stepStr := part[slash+1:]
	step, err := strconv.Atoi(stepStr)
	if err != nil || step <= 0 {
		return "", 0, fmt.Errorf("invalid step %q", stepStr)
	}
	return part[:slash], step, nil
}

func parseRangeBounds(rangeStr string, minVal, maxVal int) (int, int, error) {
	if rangeStr == "*" {
		return minVal, maxVal, nil
	}
	dash := strings.IndexByte(rangeStr, '-')
	if dash < 0 {
		v, err := parseBoundedInt(rangeStr, minVal, maxVal)
		return v, v, err
	}
	lo, err := parseBoundedInt(rangeStr[:dash], minVal, maxVal)
	if err != nil {
		return 0, 0, err
	}
	hi, err := parseBoundedInt(rangeStr[dash+1:], minVal, maxVal)
	if err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("range start %d exceeds end %d", lo, hi)
	}
	return lo, hi, nil
}

func parseBoundedInt(s string, minVal, maxVal int) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %q out of range [%d..%d]", s, minVal, maxVal)
	}
	return v, nil
}

// Next returns the first timestamp strictly after `after` matching the cron
// schedule, evaluated in the schedule's timezone (POSIX DOM/DOW semantics).
// Returns zero time if no match is found within 5 years (e.g. Feb 31).
func (c *CronSchedule) Next(after time.Time) time.Time {
	t := after.In(c.loc).Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if !c.months[t.Month()] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, c.loc)
			continue
		}
		if !c.matchesDay(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, c.loc)
			continue
		}
		if !c.hours[t.Hour()] {
			t = t.Add(time.Duration(60-t.Minute()) * time.Minute)
			continue
		}
		if !c.minutes[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t.UTC()
	}
	return time.Time{}
}

func (c *CronSchedule) matchesDay(t time.Time) bool {
	domOK := c.dom[t.Day()]
	dowOK := c.dow[t.Weekday()]
	if !c.domWild && !c.dowWild {
		return domOK || dowOK
	}
	return domOK && dowOK
}
