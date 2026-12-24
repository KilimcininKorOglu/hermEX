package oxcical

import (
	"slices"
	"testing"
	"time"
)

func formatDates(ts []time.Time) []string {
	out := make([]string, len(ts))
	for i := range ts {
		out[i] = ts[i].UTC().Format("20060102")
	}
	return out
}

func assertDatesEqual(t *testing.T, label string, got []time.Time, want []string) {
	t.Helper()
	gotStr := formatDates(got)
	if !slices.Equal(gotStr, want) {
		t.Fatalf("%s dates = %v, want %v", label, gotStr, want)
	}
}

func TestRScaleRoundTripAllCalendarSystems(t *testing.T) {
	// Source: RFC 7529 §5 and Dershowitz & Reingold calendar arithmetic invariants.
	startRD := gregDateToRD(calDate{year: 2000, month: 1, day: 1})
	endRD := gregDateToRD(calDate{year: 2035, month: 1, day: 1})
	for _, name := range SupportedRScales() {
		sys := rscaleSystems[name]
		for rd := startRD; rd < endRD; rd += 17 {
			d := sys.fromRD(rd)
			if got := sys.toRD(d); got != rd {
				t.Fatalf("%s round-trip failed for rd=%d date=%+v got=%d", name, rd, d, got)
			}
		}
	}
}

func TestRScaleRFC7529Examples(t *testing.T) {
	// Source: RFC 7529 §4.3.2 (Ethiopic), §4.3.3 (Hebrew 5L), §4.3.4 (Gregorian SKIP).
	winStart := time.Date(2012, 1, 1, 0, 0, 0, 0, time.UTC)
	winEnd := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)

	ethRule, ok := ParseRRule("RSCALE=ETHIOPIC;FREQ=MONTHLY;BYMONTH=13")
	if !ok {
		t.Fatal("failed to parse Ethiopic rule")
	}
	ethStart := time.Date(2013, 9, 6, 0, 0, 0, 0, time.UTC)
	assertDatesEqual(t, "Ethiopic 13th month", ethRule.Occurrences(ethStart, winStart, winEnd, 4096),
		[]string{"20130906", "20140906", "20150906", "20160906", "20170906", "20180906"})

	hebRule, ok := ParseRRule("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD")
	if !ok {
		t.Fatal("failed to parse Hebrew rule")
	}
	hebStart := time.Date(2014, 2, 8, 0, 0, 0, 0, time.UTC)
	assertDatesEqual(t, "Hebrew 5L SKIP=FORWARD", hebRule.Occurrences(hebStart, winStart, winEnd, 4096),
		[]string{"20140208", "20150227", "20160217", "20170306", "20180223"})

	gregFwd, ok := ParseRRule("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=FORWARD")
	if !ok {
		t.Fatal("failed to parse Gregorian SKIP=FORWARD rule")
	}
	leapStart := time.Date(2012, 2, 29, 0, 0, 0, 0, time.UTC)
	assertDatesEqual(t, "Gregorian SKIP=FORWARD", gregFwd.Occurrences(leapStart, winStart, time.Date(2018, 1, 1, 0, 0, 0, 0, time.UTC), 4096),
		[]string{"20120229", "20130301", "20140301", "20150301", "20160229", "20170301"})

	gregBack, ok := ParseRRule("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=BACKWARD")
	if !ok {
		t.Fatal("failed to parse Gregorian SKIP=BACKWARD rule")
	}
	assertDatesEqual(t, "Gregorian SKIP=BACKWARD", gregBack.Occurrences(leapStart, winStart, time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC), 4096),
		[]string{"20120229", "20130228", "20140228", "20150228", "20160229"})

	gregOmit, ok := ParseRRule("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=OMIT")
	if !ok {
		t.Fatal("failed to parse Gregorian SKIP=OMIT rule")
	}
	assertDatesEqual(t, "Gregorian SKIP=OMIT", gregOmit.Occurrences(leapStart, winStart, time.Date(2018, 1, 1, 0, 0, 0, 0, time.UTC), 4096),
		[]string{"20120229", "20160229"})
}

func TestRScaleIslamicCopticPersianAndAliases(t *testing.T) {
	// Source: RFC 7529 §5 deprecated alias "islamicc" -> "ISLAMIC-CIVIL" and exact epochs.
	canon, ok := CanonicalRScale("islamicc")
	if !ok || canon != "ISLAMIC-CIVIL" {
		t.Fatalf("CanonicalRScale(islamicc) = (%q, %t), want (ISLAMIC-CIVIL, true)", canon, ok)
	}
	if _, ok := CanonicalRScale("chinese"); ok {
		t.Fatal("expected unsupported RSCALE chinese to return false")
	}
	// Muharram 1, 1446 AH: ISLAMIC-CIVIL (epoch RD 227015) = 2024-07-08; ISLAMIC-TBLA (epoch RD 227014) = 2024-07-07.
	ic := rdToGregDate(islamicCivilToRD(calDate{year: 1446, month: 1, day: 1}))
	if ic != (calDate{year: 2024, month: 7, day: 8}) {
		t.Fatalf("ISLAMIC-CIVIL 1446-01-01 = %+v, want 2024-07-08", ic)
	}
	it := rdToGregDate(islamicTBLAToRD(calDate{year: 1446, month: 1, day: 1}))
	if it != (calDate{year: 2024, month: 7, day: 7}) {
		t.Fatalf("ISLAMIC-TBLA 1446-01-01 = %+v, want 2024-07-07", it)
	}
	// Nowruz 1403 SH (PERSIAN) = 2024-03-20.
	pe := rdToGregDate(persianToRD(calDate{year: 1403, month: 1, day: 1}))
	if pe != (calDate{year: 2024, month: 3, day: 20}) {
		t.Fatalf("PERSIAN 1403-01-01 = %+v, want 2024-03-20", pe)
	}
	// Coptic Neyrouz 1741 AM = 2024-09-11.
	co := rdToGregDate(copticToRD(calDate{year: 1741, month: 1, day: 1}))
	if co != (calDate{year: 2024, month: 9, day: 11}) {
		t.Fatalf("COPTIC 1741-01-01 = %+v, want 2024-09-11", co)
	}
}

func TestRScaleRejectsHostileAndInvalidRules(t *testing.T) {
	// Source: RFC 7529 §4 (SKIP and L suffix require RSCALE) and §10 (unsupported RSCALE).
	invalid := []string{
		"FREQ=YEARLY;SKIP=FORWARD",
		"RSCALE=HEBREW;FREQ=YEARLY;SKIP=MAYBE",
		"FREQ=YEARLY;BYMONTH=5L",
		"FREQ=MONTHLY;BYMONTH=13",
		"RSCALE=BAD_SCALE;FREQ=YEARLY",
	}
	for _, raw := range invalid {
		if _, ok := ParseRRule(raw); ok {
			t.Errorf("ParseRRule(%q) accepted invalid rule", raw)
		}
	}
	badICal := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20240101\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	unsupported, valid := CheckRScales(badICal)
	if valid || unsupported != "CHINESE" {
		t.Fatalf("CheckRScales(CHINESE) = (%q, %t), want (CHINESE, false)", unsupported, valid)
	}
	malformedICal := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20240101\r\nRRULE:FREQ=YEARLY;SKIP=FORWARD\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	unsupported, valid = CheckRScales(malformedICal)
	if valid || unsupported != "" {
		t.Fatalf("CheckRScales(SKIP without RSCALE) = (%q, %t), want (\"\", false)", unsupported, valid)
	}
}
