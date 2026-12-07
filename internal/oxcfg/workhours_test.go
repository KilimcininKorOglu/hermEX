package oxcfg

import (
	"strings"
	"testing"
	"time"
)

func TestDecodeAndEncodeWorkHoursSpecXML(t *testing.T) {
	const specXML = `<?xml version="1.0"?>
<Root xmlns="WorkingHours.xsd">
  <WorkHoursVersion1>
    <TimeZone>
      <Bias>480</Bias>
      <Standard>
        <Bias>0</Bias>
        <ChangeDate>
          <Time>02:00:00</Time>
          <Date>0000/11/01</Date>
          <DayOfWeek>0</DayOfWeek>
        </ChangeDate>
      </Standard>
      <DaylightSavings>
        <Bias>-60</Bias>
        <ChangeDate>
          <Time>02:00:00</Time>
          <Date>0000/03/02</Date>
          <DayOfWeek>0</DayOfWeek>
        </ChangeDate>
      </DaylightSavings>
      <Name>Pacific Standard Time</Name>
    </TimeZone>
    <TimeSlot>
      <Start>08:30:00</Start>
      <End>17:30:00</End>
    </TimeSlot>
    <WorkDays>Monday Tuesday Wednesday Thursday</WorkDays>
    <OutlookExtra><KeepMe>42</KeepMe></OutlookExtra>
  </WorkHoursVersion1>
</Root>`

	wh, err := DecodeWorkHours([]byte(specXML))
	if err != nil {
		t.Fatalf("DecodeWorkHours: %v", err)
	}
	assertDecodedSpecWorkHours(t, wh)

	encoded, err := wh.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	assertEncodedWorkHoursContains(t, string(encoded))

	roundTrip, err := DecodeWorkHours(encoded)
	if err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if roundTrip.StartMinute != wh.StartMinute || roundTrip.EndMinute != wh.EndMinute {
		t.Fatalf("round-trip slot mismatch: %+v vs %+v", roundTrip, wh)
	}
}

func assertDecodedSpecWorkHours(t *testing.T, wh WorkHours) {
	t.Helper()
	if wh.StartMinute != 8*60+30 {
		t.Fatalf("unexpected start minute %d", wh.StartMinute)
	}
	if wh.EndMinute != 17*60+30 {
		t.Fatalf("unexpected end minute %d", wh.EndMinute)
	}
	if !wh.TimeZone.HasBias || wh.TimeZone.BiasMinutes != 480 {
		t.Fatalf("unexpected bias %+v", wh.TimeZone)
	}
	if wh.TimeZone.Name != "Pacific Standard Time" {
		t.Fatalf("unexpected tz name %q", wh.TimeZone.Name)
	}
	if wh.TimeZone.Daylight == nil || wh.TimeZone.Daylight.Bias != -60 {
		t.Fatalf("expected daylight -60, got %+v", wh.TimeZone.Daylight)
	}
	if FormatWorkDays(wh.WorkDays) != "Monday Tuesday Wednesday Thursday" {
		t.Fatalf("unexpected work days %+v", wh.WorkDays)
	}
}

func assertEncodedWorkHoursContains(t *testing.T, text string) {
	t.Helper()
	checks := []string{
		`xmlns="WorkingHours.xsd"`,
		`<Bias>480</Bias>`,
		`<Name>Pacific Standard Time</Name>`,
		`<Start>08:30:00</Start>`,
		`<End>17:30:00</End>`,
		`<WorkDays>Monday Tuesday Wednesday Thursday</WorkDays>`,
		`<OutlookExtra><KeepMe>42</KeepMe></OutlookExtra>`,
	}
	for i := range checks {
		if !strings.Contains(text, checks[i]) {
			t.Fatalf("encoded XML missing %q:\n%s", checks[i], text)
		}
	}
}

func TestWorkHoursValidation(t *testing.T) {
	bad := WorkHours{StartMinute: 18 * 60, EndMinute: 9 * 60, WorkDays: []time.Weekday{time.Monday}}
	if enc, err := bad.Encode(); err == nil || len(enc) != 0 {
		t.Fatal("expected error for inverted window")
	}
	if days, err := ParseWorkDays("Funday"); err == nil || len(days) != 0 {
		t.Fatal("expected error for invalid weekday")
	}
}

func TestWorkHoursDSTDerivation(t *testing.T) {
	istLoc, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Fatalf("load Europe/Istanbul: %v", err)
	}
	istTZ := BuildWorkHoursTimeZone(istLoc, "Turkey Standard Time", 2026)
	if istTZ.BiasMinutes != -180 || istTZ.Daylight != nil {
		t.Fatalf("Istanbul expected Bias=-180 without DST, got %+v", istTZ)
	}

	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("load America/New_York: %v", err)
	}
	nyTZ := BuildWorkHoursTimeZone(nyLoc, "Eastern Standard Time", 2026)
	if nyTZ.BiasMinutes != 300 || nyTZ.Daylight == nil || nyTZ.Standard == nil {
		t.Fatalf("New York expected Bias=300 with DST, got %+v", nyTZ)
	}
	if nyTZ.Daylight.Bias != -60 {
		t.Fatalf("New York expected DST bias -60, got %d", nyTZ.Daylight.Bias)
	}
}
