// Package recurring evaluates POSIX 5-field cron schedules in IANA timezones
// and renders safe date-based placeholders for recurring scheduled emails.
package recurring

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Supported schedule kind identifiers for recurring scheduled emails.
const (
	KindDaily    = "daily"
	KindWeekdays = "weekdays"
	KindWeekly   = "weekly"
	KindMonthly  = "monthly"
	KindYearly   = "yearly"
	KindCron     = "cron"
)

const maxSearchYears = 5

// Schedule holds a compiled POSIX 5-field cron expression bound to an IANA location.
type Schedule struct {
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

// PresetInput carries calendar parameters for non-raw schedule kinds.
type PresetInput struct {
	Kind     string
	Hour     int
	Minute   int
	Weekday  int
	MonthDay int
	Month    int
	CronExpr string
}

// BuildPresetCron converts a calendar preset into a canonical 5-field cron
// expression, or validates a raw expression when Kind is "cron".
func BuildPresetCron(in PresetInput) (string, error) {
	if in.Kind == KindCron {
		expr := strings.TrimSpace(in.CronExpr)
		if expr == "" {
			return "", fmt.Errorf("recurring: custom cron expression is required")
		}
		return expr, nil
	}
	if err := checkRange("hour", in.Hour, 0, 23); err != nil {
		return "", err
	}
	if err := checkRange("minute", in.Minute, 0, 59); err != nil {
		return "", err
	}
	return formatPresetCron(in)
}

func formatPresetCron(in PresetInput) (string, error) {
	switch strings.ToLower(strings.TrimSpace(in.Kind)) {
	case KindDaily:
		return fmt.Sprintf("%d %d * * *", in.Minute, in.Hour), nil
	case KindWeekdays:
		return fmt.Sprintf("%d %d * * 1-5", in.Minute, in.Hour), nil
	case KindWeekly:
		if err := checkRange("weekday", in.Weekday, 0, 6); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d * * %d", in.Minute, in.Hour, in.Weekday), nil
	case KindMonthly:
		if err := checkRange("month_day", in.MonthDay, 1, 31); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d %d * *", in.Minute, in.Hour, in.MonthDay), nil
	case KindYearly:
		if err := checkRange("month", in.Month, 1, 12); err != nil {
			return "", err
		}
		if err := checkRange("month_day", in.MonthDay, 1, 31); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d %d %d *", in.Minute, in.Hour, in.MonthDay, in.Month), nil
	default:
		return "", fmt.Errorf("recurring: unsupported schedule kind %q", in.Kind)
	}
}

func checkRange(label string, val, minVal, maxVal int) error {
	if val < minVal || val > maxVal {
		return fmt.Errorf("recurring: %s must be between %d and %d", label, minVal, maxVal)
	}
	return nil
}

// ParseCron parses a POSIX 5-field cron expression bound to an IANA timezone.
func ParseCron(expr, timezone string) (*Schedule, error) {
	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("recurring: invalid timezone %q: %w", tz, err)
	}
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, fmt.Errorf("recurring: cron expression %q must have 5 fields", expr)
	}
	cs := &Schedule{loc: loc, expr: strings.Join(fields, " "), timezone: tz}
	if err := compileCronFields(cs, fields); err != nil {
		return nil, err
	}
	return cs, nil
}

func compileCronFields(cs *Schedule, fields []string) error {
	specs := []struct {
		name string
		raw  string
		min  int
		max  int
		wrap bool
		dst  []bool
	}{
		{"minute", fields[0], 0, 59, false, cs.minutes[:]},
		{"hour", fields[1], 0, 23, false, cs.hours[:]},
		{"day-of-month", fields[2], 1, 31, false, cs.dom[:]},
		{"month", fields[3], 1, 12, false, cs.months[:]},
		{"day-of-week", fields[4], 0, 7, true, cs.dow[:]},
	}
	cs.domWild = fields[2] == "*"
	cs.dowWild = fields[4] == "*"
	for i := range specs {
		if err := parseCronField(specs[i].raw, specs[i].min, specs[i].max, specs[i].wrap, specs[i].dst); err != nil {
			return fmt.Errorf("recurring: %s field: %w", specs[i].name, err)
		}
	}
	return nil
}

func parseCronField(field string, minVal, maxVal int, wrapSunday bool, dst []bool) error {
	for _, part := range strings.Split(field, ",") {
		if err := parseCronPart(strings.TrimSpace(part), minVal, maxVal, wrapSunday, dst); err != nil {
			return err
		}
	}
	return nil
}

func parseCronPart(part string, minVal, maxVal int, wrapSunday bool, dst []bool) error {
	if part == "" {
		return fmt.Errorf("empty token")
	}
	base, step, err := splitCronStep(part)
	if err != nil {
		return err
	}
	lo, hi, err := parseCronRange(base, minVal, maxVal)
	if err != nil {
		return err
	}
	for v := lo; v <= hi; v += step {
		if wrapSunday && v == 7 {
			dst[0] = true
			continue
		}
		dst[v] = true
	}
	return nil
}

func splitCronStep(part string) (string, int, error) {
	idx := strings.IndexByte(part, '/')
	if idx < 0 {
		return part, 1, nil
	}
	base := strings.TrimSpace(part[:idx])
	rawStep := strings.TrimSpace(part[idx+1:])
	step, err := strconv.Atoi(rawStep)
	if err != nil || step <= 0 {
		return "", 0, fmt.Errorf("invalid step %q", rawStep)
	}
	return base, step, nil
}

func parseCronRange(base string, minVal, maxVal int) (int, int, error) {
	if base == "*" {
		return minVal, maxVal, nil
	}
	dash := strings.IndexByte(base, '-')
	if dash < 0 {
		v, err := parseCronBound(base, minVal, maxVal)
		if err != nil {
			return 0, 0, fmt.Errorf("value %q out of range %d..%d", base, minVal, maxVal)
		}
		return v, v, nil
	}
	lo, errLo := parseCronBound(base[:dash], minVal, maxVal)
	hi, errHi := parseCronBound(base[dash+1:], minVal, maxVal)
	if errLo != nil || errHi != nil || lo > hi {
		return 0, 0, fmt.Errorf("range %q out of bounds %d..%d", base, minVal, maxVal)
	}
	return lo, hi, nil
}

func parseCronBound(raw string, minVal, maxVal int) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %q out of range %d..%d", raw, minVal, maxVal)
	}
	return v, nil
}

// Next returns the first matching instant strictly after after, or zero if none exists within 5 years.
func (c *Schedule) Next(after time.Time) time.Time {
	t := after.In(c.loc).Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(maxSearchYears, 0, 0)
	for !t.After(limit) {
		if !c.months[int(t.Month())] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, c.loc)
			continue
		}
		if !c.matchesDay(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, c.loc)
			continue
		}
		if !c.hours[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, c.loc)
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

func (c *Schedule) matchesDay(t time.Time) bool {
	domMatch := c.dom[t.Day()]
	dowMatch := c.dow[int(t.Weekday())]
	if c.domWild && c.dowWild {
		return true
	}
	if c.domWild {
		return dowMatch
	}
	if c.dowWild {
		return domMatch
	}
	return domMatch || dowMatch
}

// NextOccurrences computes up to count upcoming run times honoring startsAt and endsAt Unix bounds.
func NextOccurrences(cronExpr, tz string, after time.Time, startsAt, endsAt int64, count int) ([]time.Time, error) {
	if count <= 0 {
		return nil, nil
	}
	sched, err := ParseCron(cronExpr, tz)
	if err != nil {
		return nil, err
	}
	cursor := after.UTC()
	if startsAt > 0 {
		startT := time.Unix(startsAt, 0).UTC().Add(-time.Minute)
		if startT.After(cursor) {
			cursor = startT
		}
	}
	out := make([]time.Time, 0, count)
	for len(out) < count {
		next := sched.Next(cursor)
		if next.IsZero() {
			break
		}
		if endsAt > 0 && next.Unix() > endsAt {
			break
		}
		out = append(out, next)
		cursor = next
	}
	return out, nil
}

// ComputeTriggerAt subtracts approval lead minutes when draft approval is enabled.
func ComputeTriggerAt(nextRunAt int64, requireApproval bool, leadMinutes int) int64 {
	if nextRunAt <= 0 {
		return 0
	}
	if !requireApproval || leadMinutes <= 0 {
		return nextRunAt
	}
	return nextRunAt - int64(leadMinutes)*60
}

// MinGapMinutes measures the smallest interval in minutes across the next 12 firings.
func MinGapMinutes(cronExpr, tz string, from time.Time) (int, error) {
	times, err := NextOccurrences(cronExpr, tz, from, 0, 0, 12)
	if err != nil {
		return 0, err
	}
	if len(times) < 2 {
		return 24 * 60, nil
	}
	minGap := int(times[1].Sub(times[0]).Minutes())
	for i := 2; i < len(times); i++ {
		gap := int(times[i].Sub(times[i-1]).Minutes())
		if gap < minGap {
			minGap = gap
		}
	}
	return minGap, nil
}
