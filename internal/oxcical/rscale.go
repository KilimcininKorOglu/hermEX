package oxcical

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// SupportedRScales returns the canonical CLDR calendar system identifiers
// advertised in CALDAV:supported-rscale-set (RFC 7529 §5 and §10.1).
func SupportedRScales() []string {
	return []string{
		"GREGORIAN",
		"ISLAMIC-CIVIL",
		"ISLAMIC-TBLA",
		"HEBREW",
		"ETHIOPIC",
		"COPTIC",
		"PERSIAN",
	}
}

// CanonicalRScale resolves a raw RSCALE token to its canonical uppercase CLDR
// identifier, honoring deprecated CLDR aliases (RFC 7529 §5: "islamicc" maps
// to "ISLAMIC-CIVIL"). ok is false for unsupported calendar systems.
func CanonicalRScale(raw string) (canon string, ok bool) {
	u := strings.ToUpper(strings.TrimSpace(raw))
	if u == "ISLAMICC" {
		return "ISLAMIC-CIVIL", true
	}
	if slices.Contains(SupportedRScales(), u) {
		return u, true
	}
	return "", false
}

func isRScaleTokenChar(c byte) bool {
	if c >= 'A' && c <= 'Z' {
		return true
	}
	if c >= 'a' && c <= 'z' {
		return true
	}
	return (c >= '0' && c <= '9') || c == '-'
}

// ValidRScaleToken reports whether raw is a syntactically valid RFC 7529 §4
// rscale value (CLDR iana-token or x-name, without underscores or delimiters).
func ValidRScaleToken(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		if !isRScaleTokenChar(s[i]) {
			return false
		}
	}
	return true
}

// ValidSkip reports whether raw is a valid RFC 7529 §4.1 SKIP directive.
func ValidSkip(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "OMIT", "BACKWARD", "FORWARD":
		return true
	default:
		return false
	}
}

// calDate represents a calendar date in an RFC 7529 §4.2 calendar system.
// For Hebrew leap years, Adar I is represented as month=5, leapMonth=true ("5L")
// and Adar II as month=6, leapMonth=false.
type calDate struct {
	year      int
	month     int
	leapMonth bool
	day       int
}

// rscaleSpec identifies a month slot inside one calendar year.
type monthSpec struct {
	num  int
	leap bool
}

// calSys adapts one calendar system's exact integer arithmetic.
type calSys struct {
	toRD         func(calDate) int
	fromRD       func(int) calDate
	monthsInYear func(year int) []monthSpec
	daysInMonth  func(year, month int, leap bool) int
}

var rscaleSystems = map[string]calSys{
	"GREGORIAN":     {toRD: gregDateToRD, fromRD: rdToGregDate, monthsInYear: gregMonths, daysInMonth: gregDaysInMonth},
	"ISLAMIC-CIVIL": {toRD: islamicCivilToRD, fromRD: rdToIslamicCivil, monthsInYear: twelveMonths, daysInMonth: islamicDaysInMonth},
	"ISLAMIC-TBLA":  {toRD: islamicTBLAToRD, fromRD: rdToIslamicTBLA, monthsInYear: twelveMonths, daysInMonth: islamicDaysInMonth},
	"HEBREW":        {toRD: hebrewToRD, fromRD: rdToHebrew, monthsInYear: hebrewMonths, daysInMonth: hebrewDaysInMonth},
	"ETHIOPIC":      {toRD: ethiopicToRD, fromRD: rdToEthiopic, monthsInYear: thirteenMonths, daysInMonth: ethiopicDaysInMonth},
	"COPTIC":        {toRD: copticToRD, fromRD: rdToCoptic, monthsInYear: thirteenMonths, daysInMonth: copticDaysInMonth},
	"PERSIAN":       {toRD: persianToRD, fromRD: rdToPersian, monthsInYear: twelveMonths, daysInMonth: persianDaysInMonth},
}

func twelveMonths(int) []monthSpec {
	return []monthSpec{{1, false}, {2, false}, {3, false}, {4, false}, {5, false}, {6, false}, {7, false}, {8, false}, {9, false}, {10, false}, {11, false}, {12, false}}
}

func thirteenMonths(int) []monthSpec {
	return append(twelveMonths(0), monthSpec{13, false})
}

func gregMonths(int) []monthSpec { return twelveMonths(0) }

// floorDiv computes mathematical floor division for arbitrary signed integers.
func floorDiv(a, b int) int {
	q := a / b
	r := a % b
	if r != 0 && (r < 0) != (b < 0) {
		q--
	}
	return q
}

func floorMod(a, b int) int {
	return a - b*floorDiv(a, b)
}

// --- Gregorian (proleptic, RD 1 = 0001-01-01) ---

func gregLeapYear(y int) bool {
	return floorMod(y, 4) == 0 && (floorMod(y, 100) != 0 || floorMod(y, 400) == 0)
}

func gregDaysInMonth(y, m int, _ bool) int {
	switch m {
	case 2:
		if gregLeapYear(y) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	default:
		return 31
	}
}

func gregDateToRD(d calDate) int {
	y := d.year - 1
	adj := -2
	if d.month <= 2 {
		adj = 0
	} else if gregLeapYear(d.year) {
		adj = -1
	}
	return 365*y + floorDiv(y, 4) - floorDiv(y, 100) + floorDiv(y, 400) + floorDiv(367*d.month-362, 12) + adj + d.day
}

func rdToGregDate(rd int) calDate {
	d0 := rd - 1
	n400 := floorDiv(d0, 146097)
	d1 := floorMod(d0, 146097)
	n100 := floorDiv(d1, 36524)
	d2 := floorMod(d1, 36524)
	n4 := floorDiv(d2, 1461)
	d3 := floorMod(d2, 1461)
	n1 := floorDiv(d3, 365)
	year := 400*n400 + 100*n100 + 4*n4 + n1
	if n100 != 4 && n1 != 4 {
		year++
	}
	jan1 := gregDateToRD(calDate{year: year, month: 1, day: 1})
	mar1 := gregDateToRD(calDate{year: year, month: 3, day: 1})
	priorDays := rd - jan1
	correction := 0
	if rd >= mar1 {
		if gregLeapYear(year) {
			correction = 1
		} else {
			correction = 2
		}
	}
	month := floorDiv(12*(priorDays+correction)+373, 367)
	day := rd - gregDateToRD(calDate{year: year, month: month, day: 1}) + 1
	return calDate{year: year, month: month, day: day}
}

// --- Tabular Islamic (ISLAMIC-CIVIL epoch 227015, ISLAMIC-TBLA epoch 227014) ---

const (
	islamicCivilEpoch = 227015
	islamicTBLAEpoch  = 227014
)

func islamicLeapYear(y int) bool {
	return floorMod(14+11*y, 30) < 11
}

func islamicDaysInMonth(y, m int, _ bool) int {
	if m == 12 && islamicLeapYear(y) {
		return 30
	}
	if m%2 == 1 {
		return 30
	}
	return 29
}

func islamicToRDWithEpoch(d calDate, epoch int) int {
	return d.day + 29*(d.month-1) + floorDiv(6*d.month-1, 11) + (d.year-1)*354 + floorDiv(3+11*d.year, 30) + epoch - 1
}

func rdToIslamicWithEpoch(rd, epoch int) calDate {
	year := floorDiv(30*(rd-epoch)+10646, 10631)
	priorDays := rd - islamicToRDWithEpoch(calDate{year: year, month: 1, day: 1}, epoch)
	month := floorDiv(11*priorDays+330, 325)
	day := rd - islamicToRDWithEpoch(calDate{year: year, month: month, day: 1}, epoch) + 1
	return calDate{year: year, month: month, day: day}
}

func islamicCivilToRD(d calDate) int  { return islamicToRDWithEpoch(d, islamicCivilEpoch) }
func rdToIslamicCivil(rd int) calDate { return rdToIslamicWithEpoch(rd, islamicCivilEpoch) }
func islamicTBLAToRD(d calDate) int   { return islamicToRDWithEpoch(d, islamicTBLAEpoch) }
func rdToIslamicTBLA(rd int) calDate  { return rdToIslamicWithEpoch(rd, islamicTBLAEpoch) }

// --- Ethiopic & Coptic (12x30 + 13th month of 5/6 days) ---

const (
	ethiopicEpoch = 2796
	copticEpoch   = 103605
)

func ecLeapYear(y int) bool { return floorMod(y, 4) == 3 }

func ecDaysInMonth(y, m int) int {
	if m == 13 {
		if ecLeapYear(y) {
			return 6
		}
		return 5
	}
	return 30
}

func ecToRD(d calDate, epoch int) int {
	return epoch - 1 + 365*(d.year-1) + floorDiv(d.year, 4) + 30*(d.month-1) + d.day
}

func rdToEC(rd, epoch int) calDate {
	year := floorDiv(4*(rd-epoch)+1463, 1461)
	month := 1 + floorDiv(rd-ecToRD(calDate{year: year, month: 1, day: 1}, epoch), 30)
	day := rd + 1 - ecToRD(calDate{year: year, month: month, day: 1}, epoch)
	return calDate{year: year, month: month, day: day}
}

func ethiopicToRD(d calDate) int               { return ecToRD(d, ethiopicEpoch) }
func rdToEthiopic(rd int) calDate              { return rdToEC(rd, ethiopicEpoch) }
func ethiopicDaysInMonth(y, m int, _ bool) int { return ecDaysInMonth(y, m) }
func copticToRD(d calDate) int                 { return ecToRD(d, copticEpoch) }
func rdToCoptic(rd int) calDate                { return rdToEC(rd, copticEpoch) }
func copticDaysInMonth(y, m int, _ bool) int   { return ecDaysInMonth(y, m) }

// --- Hebrew (Dershowitz & Reingold Ch. 8; RFC 7529 §4.2 month numbering) ---

const hebrewEpoch = -1373427

func hebrewLeapYear(y int) bool {
	return floorMod(7*y+1, 19) < 7
}

func hebrewMonths(y int) []monthSpec {
	out := []monthSpec{{1, false}, {2, false}, {3, false}, {4, false}, {5, false}}
	if hebrewLeapYear(y) {
		out = append(out, monthSpec{5, true})
	}
	return append(out, monthSpec{6, false}, monthSpec{7, false}, monthSpec{8, false}, monthSpec{9, false}, monthSpec{10, false}, monthSpec{11, false}, monthSpec{12, false})
}

func hebrewElapsedDays(y int) int {
	months := floorDiv(235*y-234, 19)
	parts := 12084 + 13753*months
	day := 29*months + floorDiv(parts, 25920)
	if floorMod(3*(day+1), 7) < 3 {
		return day + 1
	}
	return day
}

func hebrewYearLengthCorrection(y int) int {
	ny0 := hebrewElapsedDays(y - 1)
	ny1 := hebrewElapsedDays(y)
	ny2 := hebrewElapsedDays(y + 1)
	if ny2-ny1 == 356 {
		return 2
	}
	if ny1-ny0 == 382 {
		return 1
	}
	return 0
}

func hebrewNewYear(y int) int {
	return hebrewEpoch + hebrewElapsedDays(y) + hebrewYearLengthCorrection(y)
}

func hebrewDaysInYear(y int) int {
	return hebrewNewYear(y+1) - hebrewNewYear(y)
}

// rfcToHebrewInternal maps RFC 7529 §4.2 month (1=Tishrei .. 5=Shevat, 5L=Adar I,
// 6=Adar/Adar II .. 12=Elul) to Dershowitz & Reingold numbering (7=Tishrei .. 12=Adar I, 13=Adar II, 1=Nisan .. 6=Elul).
func rfcToHebrewInternal(year, month int, leap bool) int {
	if leap && month == 5 && hebrewLeapYear(year) {
		return 12
	}
	if month >= 1 && month <= 5 {
		return month + 6
	}
	if month == 6 {
		if hebrewLeapYear(year) {
			return 13
		}
		return 12
	}
	return month - 6
}

func hebrewInternalToRFC(year, drMonth int) (month int, leap bool) {
	if drMonth >= 7 && drMonth <= 11 {
		return drMonth - 6, false
	}
	if drMonth == 12 {
		if hebrewLeapYear(year) {
			return 5, true
		}
		return 6, false
	}
	if drMonth == 13 {
		return 6, false
	}
	return drMonth + 6, false
}

func hebrewInternalDaysInMonth(y, drMonth int) int {
	switch drMonth {
	case 2, 4, 6, 10, 13:
		return 29
	case 12:
		if hebrewLeapYear(y) {
			return 30
		}
		return 29
	case 8:
		if floorMod(hebrewDaysInYear(y), 10) != 5 {
			return 29
		}
		return 30
	case 9:
		if floorMod(hebrewDaysInYear(y), 10) == 3 {
			return 29
		}
		return 30
	default:
		return 30
	}
}

func hebrewDaysInMonth(y, month int, leap bool) int {
	return hebrewInternalDaysInMonth(y, rfcToHebrewInternal(y, month, leap))
}

func hebrewToRD(d calDate) int {
	drMonth := rfcToHebrewInternal(d.year, d.month, d.leapMonth)
	days := hebrewNewYear(d.year) + d.day - 1
	order := []int{7, 8, 9, 10, 11, 12, 13, 1, 2, 3, 4, 5, 6}
	if !hebrewLeapYear(d.year) {
		order = []int{7, 8, 9, 10, 11, 12, 1, 2, 3, 4, 5, 6}
	}
	for _, m := range order {
		if m == drMonth {
			break
		}
		days += hebrewInternalDaysInMonth(d.year, m)
	}
	return days
}

func rdToHebrew(rd int) calDate {
	approx := floorDiv(98496*(rd-hebrewEpoch), 35975351) + 1
	year := approx - 1
	for hebrewNewYear(year+1) <= rd {
		year++
	}
	order := []int{7, 8, 9, 10, 11, 12, 13, 1, 2, 3, 4, 5, 6}
	if !hebrewLeapYear(year) {
		order = []int{7, 8, 9, 10, 11, 12, 1, 2, 3, 4, 5, 6}
	}
	rem := rd - hebrewNewYear(year)
	for _, m := range order {
		dim := hebrewInternalDaysInMonth(year, m)
		if rem < dim {
			rm, leap := hebrewInternalToRFC(year, m)
			return calDate{year: year, month: rm, leapMonth: leap, day: rem + 1}
		}
		rem -= dim
	}
	return calDate{year: year, month: 12, day: 29}
}

// --- Persian / Solar Hijri (Birashk 2820-year arithmetic cycle) ---

const persianEpoch = 226896

func persianLeapYear(y int) bool {
	year := y - 474
	if y <= 0 {
		year = y - 473
	}
	cy := floorMod(year, 2820) + 474
	return floorMod((cy+38)*682, 2816) < 682
}

func persianDaysInMonth(y, m int, _ bool) int {
	if m <= 6 {
		return 31
	}
	if m <= 11 || persianLeapYear(y) {
		return 30
	}
	return 29
}

func persianToRD(d calDate) int {
	y := d.year - 474
	if d.year <= 0 {
		y = d.year - 473
	}
	year := 474 + floorMod(y, 2820)
	monthDays := (d.month - 1) * 31
	if d.month > 7 {
		monthDays = (d.month-1)*30 + 6
	}
	return d.day + monthDays + floorDiv(year*682-110, 2816) + (year-1)*365 + floorDiv(y, 2820)*1029983 + (persianEpoch - 1)
}

func rdToPersian(rd int) calDate {
	d0 := rd - persianToRD(calDate{year: 475, month: 1, day: 1})
	n2820 := floorDiv(d0, 1029983)
	d1 := floorMod(d0, 1029983)
	y2820 := 2820
	if d1 != 1029982 {
		y2820 = floorDiv(2816*d1+1031337, 1028522)
	}
	year := 474 + 2820*n2820 + y2820
	if year <= 0 {
		year--
	}
	daysInYr := rd - persianToRD(calDate{year: year, month: 1, day: 1}) + 1
	month := floorDiv(daysInYr-1, 31) + 1
	if daysInYr > 186 {
		month = floorDiv(daysInYr-187, 30) + 7
	}
	day := rd - persianToRD(calDate{year: year, month: month, day: 1}) + 1
	return calDate{year: year, month: month, day: day}
}

// --- RFC 7529 §4.1 recurrence expansion for RSCALE rules ---

func parseRRuleMonth(v string) (month int, leap bool, ok bool) {
	s := strings.ToUpper(strings.TrimSpace(v))
	if strings.HasSuffix(s, "L") {
		leap = true
		s = strings.TrimSuffix(s, "L")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 13 {
		return 0, false, false
	}
	return n, leap, true
}

func (r Recurrence) occurrencesRScale(seriesStart, windowStart, windowEnd time.Time, limit int) []time.Time {
	canon, ok := CanonicalRScale(r.RScale)
	if !ok {
		return nil
	}
	sys := rscaleSystems[canon]
	sink := &occurrenceSink{count: r.Count, until: r.Until, windowStart: windowStart, windowEnd: windowEnd}
	interval := max(r.Interval, 1)
	freq := strings.ToUpper(strings.TrimSpace(r.Freq))
	if freq == "DAILY" {
		r.everyDays(sink, seriesStart, windowStart, windowEnd, interval, limit)
		return sink.out
	}
	if freq == "WEEKLY" {
		if len(r.Weekdays) > 0 {
			r.weeklyByDay(sink, seriesStart, windowStart, windowEnd, interval, limit)
			return sink.out
		}
		r.everyDays(sink, seriesStart, windowStart, windowEnd, 7*interval, limit)
		return sink.out
	}
	seed := sys.fromRD(gregDateToRD(calDate{year: seriesStart.Year(), month: int(seriesStart.Month()), day: seriesStart.Day()}))
	r.expandRScaleCalendar(sink, sys, seed, freq, interval, seriesStart, windowEnd, limit)
	return sink.out
}

func (r Recurrence) expandRScaleCalendar(sink *occurrenceSink, sys calSys, seed calDate, freq string, interval int, seriesStart, windowEnd time.Time, limit int) {
	if freq == "YEARLY" {
		r.expandRScaleYearly(sink, sys, seed, interval, seriesStart, windowEnd, limit)
		return
	}
	if freq == "MONTHLY" {
		r.expandRScaleMonthly(sink, sys, seed, interval, seriesStart, windowEnd, limit)
	}
}

func (r Recurrence) expandRScaleYearly(sink *occurrenceSink, sys calSys, seed calDate, interval int, seriesStart, windowEnd time.Time, limit int) {
	targetM := monthSpec{num: seed.month, leap: seed.leapMonth}
	if r.Month > 0 {
		targetM = monthSpec{num: r.Month, leap: r.MonthLeap}
	}
	targetDay := seed.day
	if r.MonthDay > 0 {
		targetDay = r.MonthDay
	}
	skip := r.effectiveSkip()
	for step := range limit {
		yr := seed.year + step*interval
		inst, ok := resolveRScaleDate(sys, yr, targetM, targetDay, skip, seriesStart)
		if !ok {
			if yearStartTime(sys, yr, seriesStart).After(windowEnd) {
				return
			}
			continue
		}
		if inst.Before(seriesStart) {
			continue
		}
		if !sink.add(inst) || inst.After(windowEnd) {
			return
		}
	}
}

func (r Recurrence) emitMonthlyRScale(sink *occurrenceSink, sys calSys, yr int, m monthSpec, targetDay int, skip string, seriesStart, windowEnd time.Time) (stop bool) {
	if r.Month != 0 && (m.num != r.Month || m.leap != r.MonthLeap) {
		return false
	}
	inst, ok := resolveRScaleDate(sys, yr, m, targetDay, skip, seriesStart)
	if !ok || inst.Before(seriesStart) {
		return false
	}
	return !sink.add(inst) || inst.After(windowEnd)
}

func (r Recurrence) expandRScaleMonthly(sink *occurrenceSink, sys calSys, seed calDate, interval int, seriesStart, windowEnd time.Time, limit int) {
	targetDay := seed.day
	if r.MonthDay > 0 {
		targetDay = r.MonthDay
	}
	skip := r.effectiveSkip()
	yr := seed.year
	months := sys.monthsInYear(yr)
	idx := findMonthIndex(months, monthSpec{num: seed.month, leap: seed.leapMonth})
	if idx < 0 {
		idx = 0
	}
	for range limit {
		if r.emitMonthlyRScale(sink, sys, yr, months[idx], targetDay, skip, seriesStart, windowEnd) {
			return
		}
		if yearStartTime(sys, yr, seriesStart).After(windowEnd) {
			return
		}
		yr, months, idx = advanceCalendarMonths(sys, yr, months, idx, interval)
	}
}

func (r Recurrence) effectiveSkip() string {
	s := strings.ToUpper(strings.TrimSpace(r.Skip))
	if s == "" {
		return "OMIT"
	}
	return s
}

func advanceCalendarMonths(sys calSys, yr int, months []monthSpec, idx, step int) (int, []monthSpec, int) {
	idx += step
	for idx >= len(months) {
		idx -= len(months)
		yr++
		months = sys.monthsInYear(yr)
	}
	return yr, months, idx
}

func findMonthIndex(months []monthSpec, want monthSpec) int {
	for i := range months {
		if months[i] == want {
			return i
		}
	}
	return -1
}

// resolveRScaleDate applies RFC 7529 §4.1 month SKIP then day SKIP processing.
func resolveRScaleDate(sys calSys, yr int, want monthSpec, day int, skip string, seriesStart time.Time) (time.Time, bool) {
	yr, m, ok := resolveRScaleMonth(sys, yr, want, skip)
	if !ok {
		return time.Time{}, false
	}
	yr, m, d, ok := resolveRScaleDay(sys, yr, m, day, skip)
	if !ok {
		return time.Time{}, false
	}
	g := rdToGregDate(sys.toRD(calDate{year: yr, month: m.num, leapMonth: m.leap, day: d}))
	return time.Date(g.year, time.Month(g.month), g.day, seriesStart.Hour(), seriesStart.Minute(), seriesStart.Second(), 0, seriesStart.Location()), true
}

func resolveRScaleMonth(sys calSys, yr int, want monthSpec, skip string) (int, monthSpec, bool) {
	months := sys.monthsInYear(yr)
	if findMonthIndex(months, want) >= 0 {
		return yr, want, true
	}
	if skip == "OMIT" {
		return yr, monthSpec{}, false
	}
	if skip == "BACKWARD" {
		return yr, closestMonthBackward(months, want.num), true
	}
	return closestMonthForward(sys, yr, months, want.num)
}

func closestMonthBackward(months []monthSpec, wantNum int) monthSpec {
	best := months[0]
	for _, m := range months {
		if m.num <= wantNum {
			best = m
		}
	}
	return best
}

func closestMonthForward(sys calSys, yr int, months []monthSpec, wantNum int) (int, monthSpec, bool) {
	for _, m := range months {
		if m.num > wantNum {
			return yr, m, true
		}
	}
	next := sys.monthsInYear(yr + 1)
	return yr + 1, next[0], true
}

func resolveRScaleDay(sys calSys, yr int, m monthSpec, day int, skip string) (int, monthSpec, int, bool) {
	dim := sys.daysInMonth(yr, m.num, m.leap)
	if day >= 1 && day <= dim {
		return yr, m, day, true
	}
	if day < 0 {
		resolved := dim + day + 1
		if resolved >= 1 && resolved <= dim {
			return yr, m, resolved, true
		}
		return yr, m, 0, false
	}
	if skip == "OMIT" {
		return yr, m, 0, false
	}
	if skip == "BACKWARD" {
		return yr, m, dim, true
	}
	months := sys.monthsInYear(yr)
	idx := findMonthIndex(months, m)
	nextYr, nextMonths, nextIdx := advanceCalendarMonths(sys, yr, months, idx, 1)
	return nextYr, nextMonths[nextIdx], 1, true
}

func yearStartTime(sys calSys, yr int, seriesStart time.Time) time.Time {
	first := sys.monthsInYear(yr)[0]
	g := rdToGregDate(sys.toRD(calDate{year: yr, month: first.num, leapMonth: first.leap, day: 1}))
	return time.Date(g.year, time.Month(g.month), g.day, 0, 0, 0, 0, seriesStart.Location())
}

// CheckRScales validates every VEVENT RRULE in ical against RFC 7529 §4 and §10.
// It returns unsupported != "" when a syntactically valid RSCALE names a
// calendar system not in SupportedRScales, or valid=false for malformed rules
// (such as SKIP without RSCALE or leap-month "L" suffix without RSCALE).
func CheckRScales(ical []byte) (unsupported string, valid bool) {
	cal, err := parseICal(ical)
	if err != nil {
		return "", true
	}
	for _, c := range cal.comps {
		if c.name != "VEVENT" {
			continue
		}
		for _, l := range c.propLines("RRULE") {
			rec, ok := parseRRule(l.value)
			if !ok {
				return "", false
			}
			if rec.RScale != "" {
				if _, supported := CanonicalRScale(rec.RScale); !supported {
					return rec.RScale, false
				}
			}
		}
	}
	return "", true
}
