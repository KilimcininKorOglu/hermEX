package jmap

import (
	"strings"
	"testing"
)

func TestJSCalendarRScaleAndSkipRoundTrip(t *testing.T) {
	// Source: RFC 8984 §4.3.3 RecurrenceRule rscale/skip/byMonth and RFC 7529 §4.
	rule := parseRRuleToJSCalendar("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD")
	if rule["rscale"] != "hebrew" || rule["skip"] != "forward" || rule["frequency"] != "yearly" {
		t.Fatalf("parsed JSCalendar rule mismatch: %+v", rule)
	}
	formatted := formatJSCalRRule(map[string]any{
		"frequency":  "yearly",
		"rscale":     "hebrew",
		"skip":       "forward",
		"byMonth":    []any{"5L"},
		"byMonthDay": []any{8},
	})
	for _, want := range []string{"RSCALE=HEBREW", "FREQ=YEARLY", "BYMONTH=5L", "BYMONTHDAY=8", "SKIP=FORWARD"} {
		if !strings.Contains(formatted, want) {
			t.Fatalf("formatted RRULE %q missing %q", formatted, want)
		}
	}
	noScale := formatJSCalRRule(map[string]any{"frequency": "yearly", "skip": "forward"})
	if strings.Contains(noScale, "SKIP=") {
		t.Fatalf("formatJSCalRRule emitted SKIP without RSCALE: %q", noScale)
	}
}
