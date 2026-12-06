package backup

import (
	"testing"
	"time"
)

func TestParseCronAndNextEvaluation(t *testing.T) {
	tests := []struct {
		name    string
		expr    string
		tz      string
		after   time.Time
		wantUTC string
	}{
		{
			name:    "daily_utc",
			expr:    "0 2 * * *",
			tz:      "UTC",
			after:   time.Date(2026, 12, 6, 1, 59, 59, 0, time.UTC),
			wantUTC: "2026-12-06T02:00:00Z",
		},
		{
			name:    "daily_istanbul_offset",
			expr:    "30 2 * * *",
			tz:      "Europe/Istanbul",
			after:   time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC),
			wantUTC: "2026-12-05T23:30:00Z",
		},
		{
			name:    "step_and_sunday_7",
			expr:    "*/15 4 * * 7",
			tz:      "UTC",
			after:   time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
			wantUTC: "2026-12-06T04:00:00Z",
		},
		{
			name:    "posix_or_dom_dow",
			expr:    "0 0 15 * 1",
			tz:      "UTC",
			after:   time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
			wantUTC: "2026-12-07T00:00:00Z",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sched, err := ParseCron(tc.expr, tc.tz)
			if err != nil {
				t.Fatalf("ParseCron(%q, %q): %v", tc.expr, tc.tz, err)
			}
			got := sched.Next(tc.after)
			if got.Format(time.RFC3339) != tc.wantUTC {
				t.Fatalf("Next = %s, want %s", got.Format(time.RFC3339), tc.wantUTC)
			}
		})
	}
}

func TestParseCronRejectsHostileAndInvalidInputs(t *testing.T) {
	badExprs := []struct {
		expr string
		tz   string
	}{
		{"", "UTC"},
		{"* * *", "UTC"},
		{"60 * * * *", "UTC"},
		{"0 25 * * *", "UTC"},
		{"0 0 32 * *", "UTC"},
		{"0 0 * 13 *", "UTC"},
		{"0 0 * * 8", "UTC"},
		{"0/0 * * * *", "UTC"},
		{"10-5 * * * *", "UTC"},
		{"0 2 * * *", "Invalid/Mars_City"},
	}
	for _, tc := range badExprs {
		if _, err := ParseCron(tc.expr, tc.tz); err == nil {
			t.Errorf("ParseCron(%q, %q) succeeded, want error", tc.expr, tc.tz)
		}
	}

	if _, err := ResolveCronExpr("custom", ""); err == nil {
		t.Error("ResolveCronExpr(custom, empty) succeeded, want error")
	}
	if _, err := ResolveCronExpr("every-microsecond", ""); err == nil {
		t.Error("ResolveCronExpr(unknown) succeeded, want error")
	}
}
