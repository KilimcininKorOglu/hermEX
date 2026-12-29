package holidays

import "time"

func buildUS(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		out = append(out,
			makeEvent("US", dateYMD(y, 1, 1), "", "New Year's Day", "Federal holiday", TypeNational),
			makeEvent("US", nthWeekday(y, time.January, time.Monday, 3).Format("2006-01-02"), "", "Martin Luther King Jr. Day", "Federal holiday", TypeNational),
			makeEvent("US", nthWeekday(y, time.February, time.Monday, 3).Format("2006-01-02"), "", "Presidents' Day", "Federal holiday", TypeNational),
			makeEvent("US", lastWeekday(y, time.May, time.Monday).Format("2006-01-02"), "", "Memorial Day", "Federal holiday", TypeNational),
			makeEvent("US", observeNearestWeekday(time.Date(y, 6, 19, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Juneteenth", "Federal holiday", TypeNational),
			makeEvent("US", observeNearestWeekday(time.Date(y, 7, 4, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Independence Day", "Federal holiday", TypeNational),
			makeEvent("US", nthWeekday(y, time.September, time.Monday, 1).Format("2006-01-02"), "", "Labor Day", "Federal holiday", TypeNational),
			makeEvent("US", nthWeekday(y, time.October, time.Monday, 2).Format("2006-01-02"), "", "Columbus Day", "Federal holiday", TypeNational),
			makeEvent("US", observeNearestWeekday(time.Date(y, 11, 11, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Veterans Day", "Federal holiday", TypeNational),
			makeEvent("US", nthWeekday(y, time.November, time.Thursday, 4).Format("2006-01-02"), "", "Thanksgiving Day", "Federal holiday", TypeNational),
			makeEvent("US", observeNearestWeekday(time.Date(y, 12, 25, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Christmas Day", "Federal holiday", TypeNational),
		)
	}
	return out
}

func buildGB(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		xmas := observeMonday(time.Date(y, 12, 25, 0, 0, 0, 0, time.UTC))
		boxing := time.Date(y, 12, 26, 0, 0, 0, 0, time.UTC)
		if !boxing.After(xmas) {
			boxing = xmas.AddDate(0, 0, 1)
		} else {
			boxing = observeMonday(boxing)
			if boxing.Equal(xmas) {
				boxing = xmas.AddDate(0, 0, 1)
			}
		}
		out = append(out,
			makeEvent("GB", observeMonday(time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "New Year's Day", "Bank holiday (England and Wales)", TypeNational),
			makeEvent("GB", addDaysYMD(e, -2), "", "Good Friday", "Bank holiday", TypeReligious),
			makeEvent("GB", addDaysYMD(e, 1), "", "Easter Monday", "Bank holiday", TypeReligious),
			makeEvent("GB", nthWeekday(y, time.May, time.Monday, 1).Format("2006-01-02"), "", "Early May Bank Holiday", "Bank holiday", TypeNational),
			makeEvent("GB", lastWeekday(y, time.May, time.Monday).Format("2006-01-02"), "", "Spring Bank Holiday", "Bank holiday", TypeNational),
			makeEvent("GB", lastWeekday(y, time.August, time.Monday).Format("2006-01-02"), "", "Summer Bank Holiday", "Bank holiday", TypeNational),
			makeEvent("GB", xmas.Format("2006-01-02"), "", "Christmas Day", "Bank holiday", TypeReligious),
			makeEvent("GB", boxing.Format("2006-01-02"), "", "Boxing Day", "Bank holiday", TypeNational),
		)
	}
	return out
}

func buildCA(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		may25 := time.Date(y, time.May, 25, 0, 0, 0, 0, time.UTC)
		offset := (int(may25.Weekday()) - int(time.Monday) + 7) % 7
		if offset == 0 {
			offset = 7
		}
		victoria := may25.AddDate(0, 0, -offset)
		out = append(out,
			makeEvent("CA", observeMonday(time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "New Year's Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", addDaysYMD(e, -2), "", "Good Friday", "Federal statutory holiday", TypeReligious),
			makeEvent("CA", victoria.Format("2006-01-02"), "", "Victoria Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", observeMonday(time.Date(y, 7, 1, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Canada Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", nthWeekday(y, time.September, time.Monday, 1).Format("2006-01-02"), "", "Labour Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", dateYMD(y, 9, 30), "", "National Day for Truth and Reconciliation", "Federal statutory holiday", TypeNational),
			makeEvent("CA", nthWeekday(y, time.October, time.Monday, 2).Format("2006-01-02"), "", "Thanksgiving Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", dateYMD(y, 11, 11), "", "Remembrance Day", "Federal statutory holiday", TypeNational),
			makeEvent("CA", dateYMD(y, 12, 25), "", "Christmas Day", "Federal statutory holiday", TypeReligious),
			makeEvent("CA", dateYMD(y, 12, 26), "", "Boxing Day", "Federal statutory holiday", TypeNational),
		)
	}
	return out
}

func buildAU(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		xmas := observeMonday(time.Date(y, 12, 25, 0, 0, 0, 0, time.UTC))
		boxing := observeMonday(time.Date(y, 12, 26, 0, 0, 0, 0, time.UTC))
		if !boxing.After(xmas) {
			boxing = xmas.AddDate(0, 0, 1)
		}
		out = append(out,
			makeEvent("AU", observeMonday(time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "New Year's Day", "National public holiday", TypeNational),
			makeEvent("AU", observeMonday(time.Date(y, 1, 26, 0, 0, 0, 0, time.UTC)).Format("2006-01-02"), "", "Australia Day", "National public holiday", TypeNational),
			makeEvent("AU", addDaysYMD(e, -2), "", "Good Friday", "National public holiday", TypeReligious),
			makeEvent("AU", addDaysYMD(e, 1), "", "Easter Monday", "National public holiday", TypeReligious),
			makeEvent("AU", dateYMD(y, 4, 25), "", "Anzac Day", "National public holiday", TypeNational),
			makeEvent("AU", xmas.Format("2006-01-02"), "", "Christmas Day", "National public holiday", TypeReligious),
			makeEvent("AU", boxing.Format("2006-01-02"), "", "Boxing Day", "National public holiday", TypeNational),
		)
	}
	return out
}

func buildJP(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		out = append(out,
			makeEvent("JP", dateYMD(y, 1, 1), "", "New Year's Day", "National holiday", TypeNational),
			makeEvent("JP", nthWeekday(y, time.January, time.Monday, 2).Format("2006-01-02"), "", "Coming of Age Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 2, 11), "", "National Foundation Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 2, 23), "", "Emperor's Birthday", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 3, jpVernalEquinoxDay(y)), "", "Vernal Equinox Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 4, 29), "", "Showa Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 5, 3), "", "Constitution Memorial Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 5, 4), "", "Greenery Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 5, 5), "", "Children's Day", "National holiday", TypeNational),
			makeEvent("JP", nthWeekday(y, time.July, time.Monday, 3).Format("2006-01-02"), "", "Marine Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 8, 11), "", "Mountain Day", "National holiday", TypeNational),
			makeEvent("JP", nthWeekday(y, time.September, time.Monday, 3).Format("2006-01-02"), "", "Respect for the Aged Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 9, jpAutumnalEquinoxDay(y)), "", "Autumnal Equinox Day", "National holiday", TypeNational),
			makeEvent("JP", nthWeekday(y, time.October, time.Monday, 2).Format("2006-01-02"), "", "Sports Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 11, 3), "", "Culture Day", "National holiday", TypeNational),
			makeEvent("JP", dateYMD(y, 11, 23), "", "Labour Thanksgiving Day", "National holiday", TypeNational),
		)
	}
	return out
}

func buildAE(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		out = append(out,
			makeEvent("AE", dateYMD(y, 1, 1), "", "New Year's Day", "Public holiday", TypeNational),
			makeEvent("AE", dateYMD(y, 12, 2), "", "UAE National Day", "Union Day", TypeNational),
			makeEvent("AE", dateYMD(y, 12, 3), "", "UAE National Day (Day 2)", "Union Day holiday", TypeNational),
		)
	}
	for _, r := range trReligiousDates {
		t, err := ParseDate(r.start)
		if err != nil || t.Year() < startYear || t.Year() > endYear {
			continue
		}
		if r.name == "Ramazan Bayramı" {
			out = append(out, makeEvent("AE", r.start, addDaysYMD(t, 3), "Eid al-Fitr", "Approximate astronomical Hijri date; update via custom .ics if moon-sighting shifts", TypeReligious))
		} else {
			out = append(out, makeEvent("AE", r.arefe, "", "Arafat Day", "Approximate astronomical Hijri date", TypeReligious))
			out = append(out, makeEvent("AE", r.start, addDaysYMD(t, 3), "Eid al-Adha", "Approximate astronomical Hijri date; update via custom .ics if moon-sighting shifts", TypeReligious))
		}
	}
	return out
}

func buildSA(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		out = append(out,
			makeEvent("SA", dateYMD(y, 2, 22), "", "Founding Day", "National holiday", TypeNational),
			makeEvent("SA", dateYMD(y, 9, 23), "", "Saudi National Day", "National holiday", TypeNational),
		)
	}
	for _, r := range trReligiousDates {
		t, err := ParseDate(r.start)
		if err != nil || t.Year() < startYear || t.Year() > endYear {
			continue
		}
		if r.name == "Ramazan Bayramı" {
			out = append(out, makeEvent("SA", r.start, addDaysYMD(t, 4), "Eid al-Fitr", "Approximate astronomical Hijri date; update via custom .ics if moon-sighting shifts", TypeReligious))
		} else {
			out = append(out, makeEvent("SA", r.arefe, "", "Day of Arafat", "Approximate astronomical Hijri date", TypeReligious))
			out = append(out, makeEvent("SA", r.start, addDaysYMD(t, 4), "Eid al-Adha", "Approximate astronomical Hijri date; update via custom .ics if moon-sighting shifts", TypeReligious))
		}
	}
	return out
}
