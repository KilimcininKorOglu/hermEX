package holidays

import "time"

type trReligiousRange struct {
	arefe string
	start string
	days  int
	name  string
	note  string
}

// trReligiousDates lists Diyanet-published Ramazan and Kurban Bayramı dates for 2024-2035.
// 2033 contains two Ramazan Bayramı observances (January and December).
var trReligiousDates = []trReligiousRange{
	{"2024-04-09", "2024-04-10", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2024-06-15", "2024-06-16", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2025-03-29", "2025-03-30", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2025-06-05", "2025-06-06", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2026-03-19", "2026-03-20", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2026-05-26", "2026-05-27", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2027-03-08", "2027-03-09", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2027-05-15", "2027-05-16", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2028-02-25", "2028-02-26", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2028-05-04", "2028-05-05", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2029-02-13", "2029-02-14", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2029-04-23", "2029-04-24", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2030-02-03", "2030-02-04", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2030-04-12", "2030-04-13", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2031-01-23", "2031-01-24", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2031-04-01", "2031-04-02", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2032-01-13", "2032-01-14", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2032-03-21", "2032-03-22", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2033-01-01", "2033-01-02", 3, "Ramazan Bayramı", "Resmi dini bayram (1. dönem)"},
	{"2033-03-10", "2033-03-11", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2033-12-22", "2033-12-23", 3, "Ramazan Bayramı", "Resmi dini bayram (2. dönem)"},
	{"2034-02-28", "2034-03-01", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2034-12-11", "2034-12-12", 3, "Ramazan Bayramı", "Resmi dini bayram"},
	{"2035-02-17", "2035-02-18", 4, "Kurban Bayramı", "Resmi dini bayram"},
	{"2035-11-30", "2035-12-01", 3, "Ramazan Bayramı", "Resmi dini bayram"},
}

func buildTR(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		out = append(out,
			makeEvent("TR", dateYMD(y, 1, 1), "", "Yılbaşı", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 4, 23), "", "Ulusal Egemenlik ve Çocuk Bayramı", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 5, 1), "", "Emek ve Dayanışma Günü", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 5, 19), "", "Atatürk'ü Anma, Gençlik ve Spor Bayramı", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 7, 15), "", "Demokrasi ve Milli Birlik Günü", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 8, 30), "", "Zafer Bayramı", "Resmi tatil", TypeNational),
			makeEvent("TR", dateYMD(y, 10, 28), "", "Cumhuriyet Bayramı Arifesi", "13:00 sonrası yarım gün resmi tatil", TypeHalfDay),
			makeEvent("TR", dateYMD(y, 10, 29), "", "Cumhuriyet Bayramı", "Resmi tatil", TypeNational),
		)
	}
	for _, r := range trReligiousDates {
		t, err := ParseDate(r.start)
		if err != nil || t.Year() < startYear || t.Year() > endYear {
			continue
		}
		out = append(out, makeEvent("TR", r.arefe, "", r.name+" Arifesi", "13:00 sonrası yarım gün resmi tatil", TypeHalfDay))
		out = append(out, makeEvent("TR", r.start, addDaysYMD(t, r.days), r.name, r.note+" (Diyanet takvimi)", TypeReligious))
	}
	return out
}

func buildDE(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("DE", dateYMD(y, 1, 1), "", "Neujahr", "Federal public holiday", TypeNational),
			makeEvent("DE", addDaysYMD(e, -2), "", "Karfreitag", "Good Friday", TypeReligious),
			makeEvent("DE", addDaysYMD(e, 1), "", "Ostermontag", "Easter Monday", TypeReligious),
			makeEvent("DE", dateYMD(y, 5, 1), "", "Tag der Arbeit", "Labour Day", TypeNational),
			makeEvent("DE", addDaysYMD(e, 39), "", "Christi Himmelfahrt", "Ascension Day", TypeReligious),
			makeEvent("DE", addDaysYMD(e, 50), "", "Pfingstmontag", "Whit Monday", TypeReligious),
			makeEvent("DE", dateYMD(y, 10, 3), "", "Tag der Deutschen Einheit", "German Unity Day", TypeNational),
			makeEvent("DE", dateYMD(y, 12, 25), "", "1. Weihnachtstag", "Christmas Day", TypeReligious),
			makeEvent("DE", dateYMD(y, 12, 26), "", "2. Weihnachtstag", "Second Day of Christmas", TypeReligious),
		)
	}
	return out
}

func buildFR(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("FR", dateYMD(y, 1, 1), "", "Jour de l'an", "New Year's Day", TypeNational),
			makeEvent("FR", addDaysYMD(e, 1), "", "Lundi de Pâques", "Easter Monday", TypeReligious),
			makeEvent("FR", dateYMD(y, 5, 1), "", "Fête du Travail", "Labour Day", TypeNational),
			makeEvent("FR", dateYMD(y, 5, 8), "", "Victoire 1945", "Victory in Europe Day", TypeNational),
			makeEvent("FR", addDaysYMD(e, 39), "", "Ascension", "Ascension Day", TypeReligious),
			makeEvent("FR", addDaysYMD(e, 50), "", "Lundi de Pentecôte", "Whit Monday", TypeReligious),
			makeEvent("FR", dateYMD(y, 7, 14), "", "Fête nationale", "Bastille Day", TypeNational),
			makeEvent("FR", dateYMD(y, 8, 15), "", "Assomption", "Assumption Day", TypeReligious),
			makeEvent("FR", dateYMD(y, 11, 1), "", "Toussaint", "All Saints' Day", TypeReligious),
			makeEvent("FR", dateYMD(y, 11, 11), "", "Armistice 1918", "Armistice Day", TypeNational),
			makeEvent("FR", dateYMD(y, 12, 25), "", "Noël", "Christmas Day", TypeReligious),
		)
	}
	return out
}

func buildNL(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		kingsDay := time.Date(y, time.April, 27, 0, 0, 0, 0, time.UTC)
		if kingsDay.Weekday() == time.Sunday {
			kingsDay = kingsDay.AddDate(0, 0, -1)
		}
		out = append(out,
			makeEvent("NL", dateYMD(y, 1, 1), "", "Nieuwjaarsdag", "New Year's Day", TypeNational),
			makeEvent("NL", addDaysYMD(e, 0), "", "Eerste Paasdag", "Easter Sunday", TypeReligious),
			makeEvent("NL", addDaysYMD(e, 1), "", "Tweede Paasdag", "Easter Monday", TypeReligious),
			makeEvent("NL", kingsDay.Format("2006-01-02"), "", "Koningsdag", "King's Day", TypeNational),
			makeEvent("NL", dateYMD(y, 5, 5), "", "Bevrijdingsdag", "Liberation Day", TypeNational),
			makeEvent("NL", addDaysYMD(e, 39), "", "Hemelvaartsdag", "Ascension Day", TypeReligious),
			makeEvent("NL", addDaysYMD(e, 49), "", "Eerste Pinksterdag", "Whit Sunday", TypeReligious),
			makeEvent("NL", addDaysYMD(e, 50), "", "Tweede Pinksterdag", "Whit Monday", TypeReligious),
			makeEvent("NL", dateYMD(y, 12, 25), "", "Eerste Kerstdag", "Christmas Day", TypeReligious),
			makeEvent("NL", dateYMD(y, 12, 26), "", "Tweede Kerstdag", "Second Day of Christmas", TypeReligious),
		)
	}
	return out
}

func buildES(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("ES", dateYMD(y, 1, 1), "", "Año Nuevo", "New Year's Day", TypeNational),
			makeEvent("ES", dateYMD(y, 1, 6), "", "Epifanía del Señor", "Epiphany", TypeReligious),
			makeEvent("ES", addDaysYMD(e, -2), "", "Viernes Santo", "Good Friday", TypeReligious),
			makeEvent("ES", dateYMD(y, 5, 1), "", "Fiesta del Trabajo", "Labour Day", TypeNational),
			makeEvent("ES", dateYMD(y, 8, 15), "", "Asunción de la Virgen", "Assumption Day", TypeReligious),
			makeEvent("ES", dateYMD(y, 10, 12), "", "Fiesta Nacional de España", "National Day", TypeNational),
			makeEvent("ES", dateYMD(y, 11, 1), "", "Todos los Santos", "All Saints' Day", TypeReligious),
			makeEvent("ES", dateYMD(y, 12, 6), "", "Día de la Constitución", "Constitution Day", TypeNational),
			makeEvent("ES", dateYMD(y, 12, 8), "", "Inmaculada Concepción", "Immaculate Conception", TypeReligious),
			makeEvent("ES", dateYMD(y, 12, 25), "", "Navidad", "Christmas Day", TypeReligious),
		)
	}
	return out
}

func buildIT(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("IT", dateYMD(y, 1, 1), "", "Capodanno", "New Year's Day", TypeNational),
			makeEvent("IT", dateYMD(y, 1, 6), "", "Epifania", "Epiphany", TypeReligious),
			makeEvent("IT", addDaysYMD(e, 1), "", "Lunedì dell'Angelo", "Easter Monday", TypeReligious),
			makeEvent("IT", dateYMD(y, 4, 25), "", "Festa della Liberazione", "Liberation Day", TypeNational),
			makeEvent("IT", dateYMD(y, 5, 1), "", "Festa dei Lavoratori", "Labour Day", TypeNational),
			makeEvent("IT", dateYMD(y, 6, 2), "", "Festa della Repubblica", "Republic Day", TypeNational),
			makeEvent("IT", dateYMD(y, 8, 15), "", "Ferragosto", "Assumption Day", TypeReligious),
			makeEvent("IT", dateYMD(y, 11, 1), "", "Ognissanti", "All Saints' Day", TypeReligious),
			makeEvent("IT", dateYMD(y, 12, 8), "", "Immacolata Concezione", "Immaculate Conception", TypeReligious),
			makeEvent("IT", dateYMD(y, 12, 25), "", "Natale", "Christmas Day", TypeReligious),
			makeEvent("IT", dateYMD(y, 12, 26), "", "Santo Stefano", "St. Stephen's Day", TypeReligious),
		)
	}
	return out
}

func buildAT(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("AT", dateYMD(y, 1, 1), "", "Neujahr", "New Year's Day", TypeNational),
			makeEvent("AT", dateYMD(y, 1, 6), "", "Heilige Drei Könige", "Epiphany", TypeReligious),
			makeEvent("AT", addDaysYMD(e, 1), "", "Ostermontag", "Easter Monday", TypeReligious),
			makeEvent("AT", dateYMD(y, 5, 1), "", "Staatsfeiertag", "Labour Day", TypeNational),
			makeEvent("AT", addDaysYMD(e, 39), "", "Christi Himmelfahrt", "Ascension Day", TypeReligious),
			makeEvent("AT", addDaysYMD(e, 50), "", "Pfingstmontag", "Whit Monday", TypeReligious),
			makeEvent("AT", addDaysYMD(e, 60), "", "Fronleichnam", "Corpus Christi", TypeReligious),
			makeEvent("AT", dateYMD(y, 8, 15), "", "Mariä Himmelfahrt", "Assumption Day", TypeReligious),
			makeEvent("AT", dateYMD(y, 10, 26), "", "Nationalfeiertag", "National Day", TypeNational),
			makeEvent("AT", dateYMD(y, 11, 1), "", "Allerheiligen", "All Saints' Day", TypeReligious),
			makeEvent("AT", dateYMD(y, 12, 8), "", "Mariä Empfängnis", "Immaculate Conception", TypeReligious),
			makeEvent("AT", dateYMD(y, 12, 25), "", "Christtag", "Christmas Day", TypeReligious),
			makeEvent("AT", dateYMD(y, 12, 26), "", "Stefanitag", "St. Stephen's Day", TypeReligious),
		)
	}
	return out
}

func buildCH(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("CH", dateYMD(y, 1, 1), "", "Neujahr", "New Year's Day", TypeNational),
			makeEvent("CH", addDaysYMD(e, -2), "", "Karfreitag", "Good Friday", TypeReligious),
			makeEvent("CH", addDaysYMD(e, 1), "", "Ostermontag", "Easter Monday", TypeReligious),
			makeEvent("CH", addDaysYMD(e, 39), "", "Auffahrt", "Ascension Day", TypeReligious),
			makeEvent("CH", addDaysYMD(e, 50), "", "Pfingstmontag", "Whit Monday", TypeReligious),
			makeEvent("CH", dateYMD(y, 8, 1), "", "Bundesfeiertag", "Swiss National Day", TypeNational),
			makeEvent("CH", dateYMD(y, 12, 25), "", "Weihnachtstag", "Christmas Day", TypeReligious),
			makeEvent("CH", dateYMD(y, 12, 26), "", "Stephanstag", "St. Stephen's Day", TypeReligious),
		)
	}
	return out
}

func buildBE(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("BE", dateYMD(y, 1, 1), "", "Nieuwjaar", "New Year's Day", TypeNational),
			makeEvent("BE", addDaysYMD(e, 1), "", "Paasmaandag", "Easter Monday", TypeReligious),
			makeEvent("BE", dateYMD(y, 5, 1), "", "Feest van de Arbeid", "Labour Day", TypeNational),
			makeEvent("BE", addDaysYMD(e, 39), "", "O.L.H. Hemelvaart", "Ascension Day", TypeReligious),
			makeEvent("BE", addDaysYMD(e, 50), "", "Pinkstermaandag", "Whit Monday", TypeReligious),
			makeEvent("BE", dateYMD(y, 7, 21), "", "Nationale feestdag", "Belgian National Day", TypeNational),
			makeEvent("BE", dateYMD(y, 8, 15), "", "O.L.V. Hemelvaart", "Assumption Day", TypeReligious),
			makeEvent("BE", dateYMD(y, 11, 1), "", "Allerheiligen", "All Saints' Day", TypeReligious),
			makeEvent("BE", dateYMD(y, 11, 11), "", "Wapenstilstand", "Armistice Day", TypeNational),
			makeEvent("BE", dateYMD(y, 12, 25), "", "Kerstmis", "Christmas Day", TypeReligious),
		)
	}
	return out
}

func buildPL(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("PL", dateYMD(y, 1, 1), "", "Nowy Rok", "New Year's Day", TypeNational),
			makeEvent("PL", dateYMD(y, 1, 6), "", "Święto Trzech Króli", "Epiphany", TypeReligious),
			makeEvent("PL", addDaysYMD(e, 0), "", "Wielkanoc", "Easter Sunday", TypeReligious),
			makeEvent("PL", addDaysYMD(e, 1), "", "Poniedziałek Wielkanocny", "Easter Monday", TypeReligious),
			makeEvent("PL", dateYMD(y, 5, 1), "", "Święto Pracy", "Labour Day", TypeNational),
			makeEvent("PL", dateYMD(y, 5, 3), "", "Święto Konstytucji 3 Maja", "Constitution Day", TypeNational),
			makeEvent("PL", addDaysYMD(e, 60), "", "Boże Ciało", "Corpus Christi", TypeReligious),
			makeEvent("PL", dateYMD(y, 8, 15), "", "Wniebowzięcie NMP", "Assumption Day", TypeReligious),
			makeEvent("PL", dateYMD(y, 11, 1), "", "Wszystkich Świętych", "All Saints' Day", TypeReligious),
			makeEvent("PL", dateYMD(y, 11, 11), "", "Narodowe Święto Niepodległości", "Independence Day", TypeNational),
			makeEvent("PL", dateYMD(y, 12, 25), "", "Boże Narodzenie (1. dzień)", "Christmas Day", TypeReligious),
			makeEvent("PL", dateYMD(y, 12, 26), "", "Boże Narodzenie (2. dzień)", "Second Day of Christmas", TypeReligious),
		)
	}
	return out
}

func buildSE(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		midsummer := weekdayInRange(y, time.June, time.Saturday, 20, 26)
		allSaints := weekdayInRange(y, time.October, time.Saturday, 31, 31)
		if allSaints.Month() != time.October || allSaints.Weekday() != time.Saturday {
			allSaints = weekdayInRange(y, time.November, time.Saturday, 1, 6)
		}
		out = append(out,
			makeEvent("SE", dateYMD(y, 1, 1), "", "Nyårsdagen", "New Year's Day", TypeNational),
			makeEvent("SE", dateYMD(y, 1, 6), "", "Trettondedag jul", "Epiphany", TypeReligious),
			makeEvent("SE", addDaysYMD(e, -2), "", "Långfredagen", "Good Friday", TypeReligious),
			makeEvent("SE", addDaysYMD(e, 1), "", "Annandag påsk", "Easter Monday", TypeReligious),
			makeEvent("SE", dateYMD(y, 5, 1), "", "Första maj", "May Day", TypeNational),
			makeEvent("SE", addDaysYMD(e, 39), "", "Kristi himmelsfärdsdag", "Ascension Day", TypeReligious),
			makeEvent("SE", dateYMD(y, 6, 6), "", "Sveriges nationaldag", "National Day", TypeNational),
			makeEvent("SE", midsummer.Format("2006-01-02"), "", "Midsommardagen", "Midsummer Day", TypeNational),
			makeEvent("SE", allSaints.Format("2006-01-02"), "", "Alla helgons dag", "All Saints' Day", TypeReligious),
			makeEvent("SE", dateYMD(y, 12, 25), "", "Juldagen", "Christmas Day", TypeReligious),
			makeEvent("SE", dateYMD(y, 12, 26), "", "Annandag jul", "Boxing Day", TypeReligious),
		)
	}
	return out
}

func buildNO(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("NO", dateYMD(y, 1, 1), "", "Nyttårsdag", "New Year's Day", TypeNational),
			makeEvent("NO", addDaysYMD(e, -3), "", "Skjærtorsdag", "Maundy Thursday", TypeReligious),
			makeEvent("NO", addDaysYMD(e, -2), "", "Langfredag", "Good Friday", TypeReligious),
			makeEvent("NO", addDaysYMD(e, 0), "", "1. påskedag", "Easter Sunday", TypeReligious),
			makeEvent("NO", addDaysYMD(e, 1), "", "2. påskedag", "Easter Monday", TypeReligious),
			makeEvent("NO", dateYMD(y, 5, 1), "", "Arbeidernes dag", "Labour Day", TypeNational),
			makeEvent("NO", dateYMD(y, 5, 17), "", "Grunnlovsdag", "Constitution Day", TypeNational),
			makeEvent("NO", addDaysYMD(e, 39), "", "Kristi himmelfartsdag", "Ascension Day", TypeReligious),
			makeEvent("NO", addDaysYMD(e, 49), "", "1. pinsedag", "Whit Sunday", TypeReligious),
			makeEvent("NO", addDaysYMD(e, 50), "", "2. pinsedag", "Whit Monday", TypeReligious),
			makeEvent("NO", dateYMD(y, 12, 25), "", "1. juledag", "Christmas Day", TypeReligious),
			makeEvent("NO", dateYMD(y, 12, 26), "", "2. juledag", "Boxing Day", TypeReligious),
		)
	}
	return out
}

func buildDK(startYear, endYear int) []Event {
	var out []Event
	for y := startYear; y <= endYear; y++ {
		e := easterSunday(y)
		out = append(out,
			makeEvent("DK", dateYMD(y, 1, 1), "", "Nytårsdag", "New Year's Day", TypeNational),
			makeEvent("DK", addDaysYMD(e, -3), "", "Skærtorsdag", "Maundy Thursday", TypeReligious),
			makeEvent("DK", addDaysYMD(e, -2), "", "Langfredag", "Good Friday", TypeReligious),
			makeEvent("DK", addDaysYMD(e, 0), "", "Påskedag", "Easter Sunday", TypeReligious),
			makeEvent("DK", addDaysYMD(e, 1), "", "2. påskedag", "Easter Monday", TypeReligious),
			makeEvent("DK", addDaysYMD(e, 39), "", "Kristi himmelfartsdag", "Ascension Day", TypeReligious),
			makeEvent("DK", addDaysYMD(e, 49), "", "Pinsedag", "Whit Sunday", TypeReligious),
			makeEvent("DK", addDaysYMD(e, 50), "", "2. pinsedag", "Whit Monday", TypeReligious),
			makeEvent("DK", dateYMD(y, 12, 25), "", "Juledag", "Christmas Day", TypeReligious),
			makeEvent("DK", dateYMD(y, 12, 26), "", "2. juledag", "Boxing Day", TypeReligious),
		)
	}
	return out
}
