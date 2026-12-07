package oxcfg

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// WorkHoursClass is the FAI configuration message class holding working hours ([MS-OXOCFG] 2.2.5.2).
const WorkHoursClass = "IPM.Configuration.WorkHours"

const workHoursXMLNS = "WorkingHours.xsd"

// DSTDate represents a relative or fixed transition date inside a TimeZone rule.
type DSTDate struct {
	Time      string
	Date      string
	DayOfWeek int
}

// DSTTransition captures <Standard> or <DaylightSavings> rule details.
type DSTTransition struct {
	Bias       int
	ChangeDate DSTDate
}

// WorkHoursTimeZone captures the <TimeZone> subtree of WorkHoursVersion1.
type WorkHoursTimeZone struct {
	BiasMinutes int
	HasBias     bool
	Name        string
	Standard    *DSTTransition
	Daylight    *DSTTransition
}

// RawXMLElement preserves unrecognized child elements across client edits.
type RawXMLElement struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Body    []byte     `xml:",innerxml"`
}

// WorkHours represents the mailbox working hours configuration ([MS-OXOCFG] 2.2.5.2).
type WorkHours struct {
	StartMinute  int
	EndMinute    int
	WorkDays     []time.Weekday
	TimeZone     WorkHoursTimeZone
	UnknownInner []RawXMLElement
	UnknownRoot  []RawXMLElement
}

type xmlWorkHoursRoot struct {
	XMLName xml.Name        `xml:"Root"`
	XMLNS   string          `xml:"xmlns,attr,omitempty"`
	V1      *xmlWorkHoursV1 `xml:"WorkHoursVersion1"`
	Unknown []RawXMLElement `xml:",any"`
}

type xmlWorkHoursV1 struct {
	TimeZone *xmlWHTimeZone  `xml:"TimeZone"`
	TimeSlot *xmlWHTimeSlot  `xml:"TimeSlot"`
	WorkDays *string         `xml:"WorkDays"`
	Unknown  []RawXMLElement `xml:",any"`
}

type xmlWHTimeZone struct {
	Bias     *int            `xml:"Bias"`
	Standard *xmlWHDST       `xml:"Standard"`
	Daylight *xmlWHDST       `xml:"DaylightSavings"`
	Name     string          `xml:"Name,omitempty"`
	Unknown  []RawXMLElement `xml:",any"`
}

type xmlWHDST struct {
	Bias       int             `xml:"Bias"`
	ChangeDate xmlWHChangeDate `xml:"ChangeDate"`
}

type xmlWHChangeDate struct {
	Time      string `xml:"Time"`
	Date      string `xml:"Date"`
	DayOfWeek int    `xml:"DayOfWeek"`
}

type xmlWHTimeSlot struct {
	Start string `xml:"Start"`
	End   string `xml:"End"`
}

var weekdayNames = [7]string{
	"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
}

// DefaultWorkHours returns Monday..Friday, 09:00..18:00 local time.
func DefaultWorkHours() WorkHours {
	return WorkHours{
		StartMinute: 9 * 60,
		EndMinute:   18 * 60,
		WorkDays: []time.Weekday{
			time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday,
		},
	}
}

// DecodeWorkHours parses [MS-OXOCFG] 2.2.5.2 WorkingHours XML bytes.
func DecodeWorkHours(raw []byte) (WorkHours, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return WorkHours{}, fmt.Errorf("oxcfg: work hours: empty XML")
	}
	var root xmlWorkHoursRoot
	if err := xml.Unmarshal(trimmed, &root); err != nil {
		return WorkHours{}, fmt.Errorf("oxcfg: work hours: %w", err)
	}
	if root.V1 == nil {
		return WorkHours{}, fmt.Errorf("oxcfg: work hours: missing WorkHoursVersion1")
	}
	out := DefaultWorkHours()
	out.UnknownRoot = root.Unknown
	out.UnknownInner = root.V1.Unknown
	if err := applyXMLTimeSlot(&out, root.V1.TimeSlot); err != nil {
		return WorkHours{}, err
	}
	if root.V1.WorkDays != nil {
		days, err := ParseWorkDays(*root.V1.WorkDays)
		if err != nil {
			return WorkHours{}, err
		}
		out.WorkDays = days
	}
	if root.V1.TimeZone != nil {
		out.TimeZone = decodeXMLTimeZone(root.V1.TimeZone)
	}
	return out, nil
}

// Encode serializes WorkHours into [MS-OXOCFG] 2.2.5.2 XML bytes.
func (w WorkHours) Encode() ([]byte, error) {
	clean, err := w.normalized()
	if err != nil {
		return nil, err
	}
	root := xmlWorkHoursRoot{
		XMLNS:   workHoursXMLNS,
		Unknown: stripDefaultNS(clean.UnknownRoot),
		V1: &xmlWorkHoursV1{
			TimeSlot: &xmlWHTimeSlot{
				Start: FormatMinutesHHMMSS(clean.StartMinute),
				End:   FormatMinutesHHMMSS(clean.EndMinute),
			},
			WorkDays: new(FormatWorkDays(clean.WorkDays)),
			Unknown:  stripDefaultNS(clean.UnknownInner),
		},
	}
	if tz := encodeXMLTimeZone(clean.TimeZone); tz != nil {
		root.V1.TimeZone = tz
	}
	body, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("oxcfg: work hours: %w", err)
	}
	return append([]byte(xml.Header), body...), nil
}

func (w WorkHours) normalized() (WorkHours, error) {
	if w.StartMinute < 0 || w.StartMinute >= 1440 {
		return WorkHours{}, fmt.Errorf("oxcfg: work hours: start minute %d out of range", w.StartMinute)
	}
	if w.EndMinute <= w.StartMinute || w.EndMinute > 1440 {
		return WorkHours{}, fmt.Errorf("oxcfg: work hours: invalid window %d..%d", w.StartMinute, w.EndMinute)
	}
	if len(w.WorkDays) == 0 {
		return w, nil
	}
	seen := [7]bool{}
	dedup := make([]time.Weekday, 0, len(w.WorkDays))
	for i := range w.WorkDays {
		d := w.WorkDays[i]
		if d < time.Sunday || d > time.Saturday {
			return WorkHours{}, fmt.Errorf("oxcfg: work hours: invalid weekday %d", d)
		}
		if !seen[d] {
			seen[d] = true
			dedup = append(dedup, d)
		}
	}
	slices.Sort(dedup)
	w.WorkDays = dedup
	return w, nil
}

func applyXMLTimeSlot(out *WorkHours, slot *xmlWHTimeSlot) error {
	if slot == nil {
		return nil
	}
	if strings.TrimSpace(slot.Start) != "" {
		m, err := ParseClockMinutes(slot.Start, false)
		if err != nil {
			return err
		}
		out.StartMinute = m
	}
	if strings.TrimSpace(slot.End) != "" {
		m, err := ParseClockMinutes(slot.End, true)
		if err != nil {
			return err
		}
		out.EndMinute = m
	}
	return nil
}

func decodeXMLTimeZone(tz *xmlWHTimeZone) WorkHoursTimeZone {
	var out WorkHoursTimeZone
	out.Name = strings.TrimSpace(tz.Name)
	if tz.Bias != nil {
		out.BiasMinutes = *tz.Bias
		out.HasBias = true
	}
	if tz.Standard != nil {
		out.Standard = &DSTTransition{
			Bias: tz.Standard.Bias,
			ChangeDate: DSTDate{
				Time:      strings.TrimSpace(tz.Standard.ChangeDate.Time),
				Date:      strings.TrimSpace(tz.Standard.ChangeDate.Date),
				DayOfWeek: tz.Standard.ChangeDate.DayOfWeek,
			},
		}
	}
	if tz.Daylight != nil {
		out.Daylight = &DSTTransition{
			Bias: tz.Daylight.Bias,
			ChangeDate: DSTDate{
				Time:      strings.TrimSpace(tz.Daylight.ChangeDate.Time),
				Date:      strings.TrimSpace(tz.Daylight.ChangeDate.Date),
				DayOfWeek: tz.Daylight.ChangeDate.DayOfWeek,
			},
		}
	}
	return out
}

func encodeXMLTimeZone(tz WorkHoursTimeZone) *xmlWHTimeZone {
	if !tz.HasBias && tz.Name == "" && tz.Standard == nil && tz.Daylight == nil {
		return nil
	}
	out := &xmlWHTimeZone{Name: tz.Name}
	if tz.HasBias {
		b := tz.BiasMinutes
		out.Bias = &b
	}
	if tz.Standard != nil {
		out.Standard = encodeXMLDST(tz.Standard)
	}
	if tz.Daylight != nil {
		out.Daylight = encodeXMLDST(tz.Daylight)
	}
	return out
}

func encodeXMLDST(d *DSTTransition) *xmlWHDST {
	return &xmlWHDST{
		Bias: d.Bias,
		ChangeDate: xmlWHChangeDate{
			Time:      d.ChangeDate.Time,
			Date:      d.ChangeDate.Date,
			DayOfWeek: d.ChangeDate.DayOfWeek,
		},
	}
}

// ParseClockMinutes parses HH:MM or HH:MM:SS into minutes since midnight (0..1440).
func ParseClockMinutes(raw string, allow24 bool) (int, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, fmt.Errorf("oxcfg: work hours: invalid clock %q", raw)
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, fmt.Errorf("oxcfg: work hours: invalid hour in %q", raw)
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("oxcfg: work hours: invalid minute in %q", raw)
	}
	total := h*60 + m
	maxMin := 1439
	if allow24 {
		maxMin = 1440
	}
	if !clockBoundsOK(h, m, total, maxMin) {
		return 0, fmt.Errorf("oxcfg: work hours: clock %q out of range", raw)
	}
	return total, nil
}

func clockBoundsOK(h, m, total, maxMin int) bool {
	return h >= 0 && m >= 0 && m <= 59 && total >= 0 && total <= maxMin
}

// FormatMinutesHHMMSS formats 0..1440 minutes into HH:MM:SS (or 24:00:00).
func FormatMinutesHHMMSS(minutes int) string {
	return fmt.Sprintf("%02d:%02d:00", minutes/60, minutes%60)
}

// FormatMinutesHHMM formats 0..1440 minutes into HH:MM.
func FormatMinutesHHMM(minutes int) string {
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

// ParseWorkDays parses space- or comma-separated English weekday names into sorted weekdays.
func ParseWorkDays(raw string) ([]time.Weekday, error) {
	clean := strings.ReplaceAll(raw, ",", " ")
	fields := strings.Fields(clean)
	out := make([]time.Weekday, 0, len(fields))
	seen := [7]bool{}
	for i := range fields {
		wd, ok := parseWeekdayToken(fields[i])
		if !ok {
			return nil, fmt.Errorf("oxcfg: work hours: invalid weekday %q", fields[i])
		}
		if !seen[wd] {
			seen[wd] = true
			out = append(out, wd)
		}
	}
	return out, nil
}

func parseWeekdayToken(tok string) (time.Weekday, bool) {
	low := strings.ToLower(strings.TrimSpace(tok))
	for i := range weekdayNames {
		full := strings.ToLower(weekdayNames[i])
		if low == full || low == full[:3] {
			return time.Weekday(i), true
		}
	}
	return time.Sunday, false
}

// FormatWorkDays renders weekdays as space-separated [MS-OXOCFG] names.
func FormatWorkDays(days []time.Weekday) string {
	parts := make([]string, 0, len(days))
	for i := range days {
		d := days[i]
		if d >= time.Sunday && d <= time.Saturday {
			parts = append(parts, weekdayNames[d])
		}
	}
	return strings.Join(parts, " ")
}

// BuildWorkHoursTimeZone derives Windows-bias TimeZone metadata for loc and tzName.
func BuildWorkHoursTimeZone(loc *time.Location, tzName string, refYear int) WorkHoursTimeZone {
	if loc == nil {
		loc = time.UTC
	}
	if tzName == "" {
		tzName = loc.String()
	}
	stdOff, dstInfo := inspectLocationTransitions(loc, refYear)
	tz := WorkHoursTimeZone{
		BiasMinutes: -stdOff / 60,
		HasBias:     true,
		Name:        tzName,
	}
	if dstInfo != nil {
		tz.Standard = &dstInfo.standard
		tz.Daylight = &dstInfo.daylight
	}
	return tz
}

type yearDSTInfo struct {
	standard DSTTransition
	daylight DSTTransition
}

func inspectLocationTransitions(loc *time.Location, year int) (stdOffsetSec int, dst *yearDSTInfo) {
	jan := time.Date(year, time.January, 15, 12, 0, 0, 0, loc)
	jul := time.Date(year, time.July, 15, 12, 0, 0, 0, loc)
	janOff := zoneOffsetSec(jan)
	julOff := zoneOffsetSec(jul)
	stdOffsetSec = janOff
	if jan.IsDST() && !jul.IsDST() {
		stdOffsetSec = julOff
	}
	springStart, autumnStart, ok := findYearlyDSTDays(loc, year)
	if !ok {
		return stdOffsetSec, nil
	}
	springOff := zoneOffsetSec(springStart.Add(24 * time.Hour))
	dstDeltaMin := (stdOffsetSec - springOff) / 60
	return stdOffsetSec, &yearDSTInfo{
		standard: makeRelativeDST(autumnStart, 0),
		daylight: makeRelativeDST(springStart, dstDeltaMin),
	}
}

func zoneOffsetSec(t time.Time) int {
	zoneName, offset := t.Zone()
	if zoneName == "" {
		return offset
	}
	return offset
}

func findYearlyDSTDays(loc *time.Location, year int) (spring, autumn time.Time, hasDST bool) {
	start := time.Date(year, time.January, 1, 12, 0, 0, 0, loc)
	prevDST := start.IsDST()
	var gotSpring, gotAutumn bool
	for d := 1; d <= 366; d++ {
		cur := start.AddDate(0, 0, d)
		if cur.Year() != year {
			break
		}
		curDST := cur.IsDST()
		if curDST == prevDST {
			continue
		}
		if curDST {
			spring, gotSpring = cur, true
		} else {
			autumn, gotAutumn = cur, true
		}
		prevDST = curDST
	}
	return spring, autumn, gotSpring && gotAutumn
}

func makeRelativeDST(day time.Time, bias int) DSTTransition {
	occ := (day.Day()-1)/7 + 1
	return DSTTransition{
		Bias: bias,
		ChangeDate: DSTDate{
			Time:      "02:00:00",
			Date:      fmt.Sprintf("0000/%02d/%02d", int(day.Month()), occ),
			DayOfWeek: int(day.Weekday()),
		},
	}
}

func stripDefaultNS(elems []RawXMLElement) []RawXMLElement {
	if len(elems) == 0 {
		return nil
	}
	out := make([]RawXMLElement, len(elems))
	for i := range elems {
		out[i] = elems[i]
		if out[i].XMLName.Space == workHoursXMLNS {
			out[i].XMLName.Space = ""
		}
	}
	return out
}
