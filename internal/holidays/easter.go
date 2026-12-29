package holidays

import (
	"math"
	"time"
)

// easterSunday returns Gregorian Easter Sunday using the Anonymous Gregorian algorithm.
func easterSunday(year int) time.Time {
	a := year % 19
	b := year / 100
	c := year % 100
	d := b / 4
	e := b % 4
	f := (b + 8) / 25
	g := (b - f + 1) / 3
	h := (19*a + b - d - g + 15) % 30
	i := c / 4
	k := c % 4
	l := (32 + 2*e + 2*i - h - k) % 7
	m := (a + 11*h + 22*l) / 451
	month := (h + l - 7*m + 114) / 31
	day := ((h + l - 7*m + 114) % 31) + 1
	return time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
}

func addDaysYMD(base time.Time, days int) string {
	return base.AddDate(0, 0, days).Format("2006-01-02")
}

// nthWeekday returns the n-th (1-indexed) occurrence of wd in month/year.
func nthWeekday(year int, month time.Month, wd time.Weekday, n int) time.Time {
	first := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	offset := (int(wd) - int(first.Weekday()) + 7) % 7
	return first.AddDate(0, 0, offset+7*(n-1))
}

// lastWeekday returns the last occurrence of wd in month/year.
func lastWeekday(year int, month time.Month, wd time.Weekday) time.Time {
	last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC)
	offset := (int(last.Weekday()) - int(wd) + 7) % 7
	return last.AddDate(0, 0, -offset)
}

// saturdayBetween returns the Saturday within [startDay, endDay] of month/year.
func weekdayInRange(year int, month time.Month, wd time.Weekday, startDay, endDay int) time.Time {
	for d := startDay; d <= endDay; d++ {
		t := time.Date(year, month, d, 0, 0, 0, 0, time.UTC)
		if t.Weekday() == wd {
			return t
		}
	}
	return time.Date(year, month, startDay, 0, 0, 0, 0, time.UTC)
}

// observeMonday shifts Saturday/Sunday holidays forward to Monday (UK/AU style).
func observeMonday(t time.Time) time.Time {
	switch t.Weekday() {
	case time.Saturday:
		return t.AddDate(0, 0, 2)
	case time.Sunday:
		return t.AddDate(0, 0, 1)
	default:
		return t
	}
}

// observeNearestWeekday shifts Saturday to Friday and Sunday to Monday (US federal style).
func observeNearestWeekday(t time.Time) time.Time {
	switch t.Weekday() {
	case time.Saturday:
		return t.AddDate(0, 0, -1)
	case time.Sunday:
		return t.AddDate(0, 0, 1)
	default:
		return t
	}
}

// jpVernalEquinoxDay approximates Japan's Vernal Equinox Day for 1980-2099.
func jpVernalEquinoxDay(year int) int {
	return int(math.Floor(20.8431 + 0.242194*float64(year-1980) - math.Floor(float64(year-1980)/4.0)))
}

// jpAutumnalEquinoxDay approximates Japan's Autumnal Equinox Day for 1980-2099.
func jpAutumnalEquinoxDay(year int) int {
	return int(math.Floor(23.2488 + 0.242194*float64(year-1980) - math.Floor(float64(year-1980)/4.0)))
}
