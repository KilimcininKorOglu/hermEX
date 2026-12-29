package holidays

import (
	"bytes"
	"strings"
	"testing"
)

func TestNormalizeCodeAndCollection(t *testing.T) {
	valid := []struct{ in, want string }{
		{"tr", "TR"},
		{" de-by ", "DE-BY"},
		{"us-ca1", "US-CA1"},
	}
	for _, tc := range valid {
		got, err := NormalizeCode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeCode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "a", "../tr", "tr/us", "TR--1", "-TR", "TR-", "way-too-long-code-name"} {
		if _, err := NormalizeCode(bad); err == nil {
			t.Fatalf("NormalizeCode(%q) succeeded, want error", bad)
		}
	}
	if code, ok := ParseCollection("holidays-de-by"); !ok || code != "DE-BY" {
		t.Fatalf("ParseCollection = (%q, %v), want (DE-BY, true)", code, ok)
	}
	if _, ok := ParseCollection("calendar"); ok {
		t.Fatalf("ParseCollection(calendar) = true, want false")
	}
}

func TestBuiltinPacksAndTR2033DoubleRamazan(t *testing.T) {
	packs := BuiltinPacks()
	if len(packs) != 20 {
		t.Fatalf("len(BuiltinPacks) = %d, want 20", len(packs))
	}
	tr, ok := BuiltinEvents("TR", 2024, 2035)
	if !ok || len(tr) == 0 {
		t.Fatalf("TR events missing")
	}
	ramazan2033 := 0
	for _, ev := range tr {
		if ev.Summary == "Ramazan Bayramı" && strings.HasPrefix(ev.StartDate, "2033-") {
			ramazan2033++
		}
	}
	if ramazan2033 != 2 {
		t.Fatalf("2033 Ramazan Bayramı count = %d, want 2", ramazan2033)
	}
	gb, ok := BuiltinEvents("GB", 2027, 2027)
	if !ok {
		t.Fatalf("GB 2027 missing")
	}
	assertHasDate(t, gb, "2027-12-27", "Christmas Day")
	assertHasDate(t, gb, "2027-12-28", "Boxing Day")
}

func assertHasDate(t *testing.T, evs []Event, date, summary string) {
	t.Helper()
	for _, ev := range evs {
		if ev.StartDate == date && ev.Summary == summary {
			return
		}
	}
	t.Fatalf("missing %s on %s", summary, date)
}

func TestFormatICSAndParseICS(t *testing.T) {
	pack := Pack{Code: "TR", Name: "Türkiye Resmi Tatilleri", Timezone: "Europe/Istanbul", UpdatedAt: 1700000000}
	ev := Event{
		PackCode: "TR", UID: "tr-1@hermex", Summary: "Cumhuriyet Bayramı, Özel; Gün",
		Description: "Line 1\nLine 2 with a very long Turkish description to verify RFC 5545 UTF-8 line folding works safely",
		StartDate:   "2026-10-29", EndDate: "2026-10-30", HolidayType: TypeNational,
	}
	raw := FormatICS(pack, []Event{ev})
	text := string(raw)
	for _, want := range []string{"BEGIN:VCALENDAR", "TRANSP:TRANSPARENT", "CLASS:PUBLIC", "DTSTART;VALUE=DATE:20261029", "DTEND;VALUE=DATE:20261030"} {
		if !strings.Contains(text, want) {
			t.Fatalf("FormatICS missing %q:\n%s", want, text)
		}
	}
	parsed, err := ParseICS("XX", raw)
	if err != nil || len(parsed) != 1 || parsed[0].StartDate != "2026-10-29" {
		t.Fatalf("ParseICS roundtrip = (%+v, %v)", parsed, err)
	}
	if _, err := ParseICS("XX", []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n")); err == nil {
		t.Fatalf("ParseICS empty calendar succeeded, want error")
	}
	oversized := bytes.Repeat([]byte("A"), MaxImportBytes+1)
	if _, err := ParseICS("XX", oversized); err == nil {
		t.Fatalf("ParseICS oversized succeeded, want error")
	}
}
