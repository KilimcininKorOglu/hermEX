package sieve

import (
	"fmt"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

func parseZoneOffset(z string) (*time.Location, bool) {
	if len(z) != 5 || (z[0] != '+' && z[0] != '-') {
		return nil, false
	}
	hh, err1 := strconv.Atoi(z[1:3])
	mm, err2 := strconv.Atoi(z[3:5])
	if err1 != nil || err2 != nil || hh > 23 || mm > 59 {
		return nil, false
	}
	sec := (hh*60 + mm) * 60
	if z[0] == '-' {
		sec = -sec
	}
	return time.FixedZone(z, sec), true
}

func extractHeaderDate(val string) (time.Time, bool) {
	v := strings.TrimSpace(val)
	if semi := strings.LastIndexByte(v, ';'); semi >= 0 {
		candidate := strings.TrimSpace(v[semi+1:])
		if tm, err := mail.ParseDate(candidate); err == nil {
			return tm, true
		}
	}
	tm, err := mail.ParseDate(v)
	return tm, err == nil
}

var datePartFormatters = map[string]func(time.Time) string{
	"year":    func(tm time.Time) string { return fmt.Sprintf("%04d", tm.Year()) },
	"month":   func(tm time.Time) string { return fmt.Sprintf("%02d", int(tm.Month())) },
	"day":     func(tm time.Time) string { return fmt.Sprintf("%02d", tm.Day()) },
	"date":    func(tm time.Time) string { return tm.Format("2006-01-02") },
	"hour":    func(tm time.Time) string { return fmt.Sprintf("%02d", tm.Hour()) },
	"minute":  func(tm time.Time) string { return fmt.Sprintf("%02d", tm.Minute()) },
	"second":  func(tm time.Time) string { return fmt.Sprintf("%02d", tm.Second()) },
	"time":    func(tm time.Time) string { return tm.Format("15:04:05") },
	"weekday": func(tm time.Time) string { return strconv.Itoa(int(tm.Weekday())) },
	"julian":  func(tm time.Time) string { return strconv.FormatInt(modifiedJulianDay(tm), 10) },
	"iso8601": formatRestrictedISO8601,
	"std11":   func(tm time.Time) string { return tm.Format(time.RFC1123Z) },
	"zone":    func(tm time.Time) string { return tm.Format("-0700") },
}

func formatDatePart(tm time.Time, part string) (string, bool) {
	fn, ok := datePartFormatters[strings.ToLower(part)]
	if !ok {
		return "", false
	}
	return fn(tm), true
}

func modifiedJulianDay(tm time.Time) int64 {
	utcDay := time.Date(tm.Year(), tm.Month(), tm.Day(), 0, 0, 0, 0, time.UTC)
	epoch := time.Date(1858, 11, 17, 0, 0, 0, 0, time.UTC)
	return int64(utcDay.Sub(epoch) / (24 * time.Hour))
}

func formatRestrictedISO8601(tm time.Time) string {
	_, offset := tm.Zone()
	if offset == 0 {
		return tm.UTC().Format("2006-01-02T15:04:05Z")
	}
	return tm.Format("2006-01-02T15:04:05-07:00")
}
