package recurring

import (
	"strings"
	"testing"
	"time"
)

func TestBuildPresetCronAndNextOccurrences(t *testing.T) {
	assertPresetCases(t)
	base := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	times, err := NextOccurrences("0 9 * * 1-5", "Europe/Istanbul", base, 0, 0, 3)
	if err != nil {
		t.Fatalf("NextOccurrences: %v", err)
	}
	if len(times) != 3 {
		t.Fatalf("len(times) = %d, want 3", len(times))
	}
	// 09:00 Europe/Istanbul (UTC+3) is 06:00 UTC.
	if times[0].UTC().Hour() != 6 || times[0].Weekday() != time.Monday {
		t.Fatalf("first weekday fire = %s, want Monday 06:00Z", times[0].UTC())
	}
	assertEndsAtAndGapBounds(t, base)
}

func assertPresetCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		in   PresetInput
		want string
	}{
		{PresetInput{Kind: KindDaily, Hour: 8, Minute: 30}, "30 8 * * *"},
		{PresetInput{Kind: KindWeekdays, Hour: 9, Minute: 0}, "0 9 * * 1-5"},
		{PresetInput{Kind: KindWeekly, Hour: 10, Minute: 15, Weekday: 1}, "15 10 * * 1"},
		{PresetInput{Kind: KindMonthly, Hour: 7, Minute: 5, MonthDay: 1}, "5 7 1 * *"},
		{PresetInput{Kind: KindYearly, Hour: 12, Minute: 0, Month: 1, MonthDay: 15}, "0 12 15 1 *"},
		{PresetInput{Kind: KindCron, CronExpr: "*/30 * * * *"}, "*/30 * * * *"},
	}
	for _, tc := range cases {
		got, err := BuildPresetCron(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("BuildPresetCron(%+v) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
}

func assertEndsAtAndGapBounds(t *testing.T, base time.Time) {
	t.Helper()
	ends := base.Add(48 * time.Hour).Unix()
	bounded, err := NextOccurrences("0 9 * * *", "UTC", base, 0, ends, 5)
	if err != nil || len(bounded) != 2 {
		t.Fatalf("bounded occurrences = (%v, %v), want 2", bounded, err)
	}
	gap, err := MinGapMinutes("*/1 * * * *", "UTC", base)
	if err != nil || gap != 1 {
		t.Fatalf("MinGapMinutes(every minute) = (%d, %v), want 1", gap, err)
	}
	if _, err := ParseCron("bad cron", "UTC"); err == nil {
		t.Fatal("expected invalid cron rejected")
	}
	if _, err := ParseCron("0 9 * * *", "Mars/Olympus"); err == nil {
		t.Fatal("expected invalid timezone rejected")
	}
}

func TestRenderTemplateAndTriggerLead(t *testing.T) {
	fire := time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC)
	subj, body := RenderTemplate("Weekly {week}\r\nInjected", "<p>{date} {month} {year} #{run_number}</p>", true, fire, "Europe/Istanbul", 7)
	if strings.ContainsAny(subj, "\r\n") || !strings.Contains(subj, "2026-W52") {
		t.Fatalf("unexpected rendered subject: %q", subj)
	}
	if !strings.Contains(body, "2026-12-21 2026-12 2026 #7") {
		t.Fatalf("unexpected rendered body: %q", body)
	}
	trig := ComputeTriggerAt(10000, true, 60)
	if trig != 6400 {
		t.Fatalf("ComputeTriggerAt = %d, want 6400", trig)
	}
	if ComputeTriggerAt(10000, false, 60) != 10000 {
		t.Fatal("expected lead ignored when requireApproval=false")
	}
}
