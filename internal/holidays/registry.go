package holidays

type builtinSpec struct {
	meta  Pack
	build func(startYear, endYear int) []Event
}

var builtinCatalog = []builtinSpec{
	{Pack{Code: "TR", Name: "Turkey Public Holidays", NativeName: "Türkiye Resmi Tatilleri", Timezone: "Europe/Istanbul", DefaultColor: "#e11d48", Source: SourceBuiltin, Enabled: true, Version: 1}, buildTR},
	{Pack{Code: "US", Name: "United States Federal Holidays", NativeName: "United States", Timezone: "America/New_York", DefaultColor: "#2563eb", Source: SourceBuiltin, Enabled: true, Version: 1}, buildUS},
	{Pack{Code: "GB", Name: "United Kingdom Bank Holidays", NativeName: "United Kingdom", Timezone: "Europe/London", DefaultColor: "#4f46e5", Source: SourceBuiltin, Enabled: true, Version: 1}, buildGB},
	{Pack{Code: "DE", Name: "Germany Public Holidays", NativeName: "Deutschland", Timezone: "Europe/Berlin", DefaultColor: "#d97706", Source: SourceBuiltin, Enabled: true, Version: 1}, buildDE},
	{Pack{Code: "FR", Name: "France Public Holidays", NativeName: "France", Timezone: "Europe/Paris", DefaultColor: "#0284c7", Source: SourceBuiltin, Enabled: true, Version: 1}, buildFR},
	{Pack{Code: "NL", Name: "Netherlands Public Holidays", NativeName: "Nederland", Timezone: "Europe/Amsterdam", DefaultColor: "#ea580c", Source: SourceBuiltin, Enabled: true, Version: 1}, buildNL},
	{Pack{Code: "ES", Name: "Spain Public Holidays", NativeName: "España", Timezone: "Europe/Madrid", DefaultColor: "#dc2626", Source: SourceBuiltin, Enabled: true, Version: 1}, buildES},
	{Pack{Code: "IT", Name: "Italy Public Holidays", NativeName: "Italia", Timezone: "Europe/Rome", DefaultColor: "#16a34a", Source: SourceBuiltin, Enabled: true, Version: 1}, buildIT},
	{Pack{Code: "AT", Name: "Austria Public Holidays", NativeName: "Österreich", Timezone: "Europe/Vienna", DefaultColor: "#b91c1c", Source: SourceBuiltin, Enabled: true, Version: 1}, buildAT},
	{Pack{Code: "CH", Name: "Switzerland Public Holidays", NativeName: "Schweiz", Timezone: "Europe/Zurich", DefaultColor: "#dc2626", Source: SourceBuiltin, Enabled: true, Version: 1}, buildCH},
	{Pack{Code: "BE", Name: "Belgium Public Holidays", NativeName: "België", Timezone: "Europe/Brussels", DefaultColor: "#ca8a04", Source: SourceBuiltin, Enabled: true, Version: 1}, buildBE},
	{Pack{Code: "PL", Name: "Poland Public Holidays", NativeName: "Polska", Timezone: "Europe/Warsaw", DefaultColor: "#e11d48", Source: SourceBuiltin, Enabled: true, Version: 1}, buildPL},
	{Pack{Code: "SE", Name: "Sweden Public Holidays", NativeName: "Sverige", Timezone: "Europe/Stockholm", DefaultColor: "#0369a1", Source: SourceBuiltin, Enabled: true, Version: 1}, buildSE},
	{Pack{Code: "NO", Name: "Norway Public Holidays", NativeName: "Norge", Timezone: "Europe/Oslo", DefaultColor: "#be123c", Source: SourceBuiltin, Enabled: true, Version: 1}, buildNO},
	{Pack{Code: "DK", Name: "Denmark Public Holidays", NativeName: "Danmark", Timezone: "Europe/Copenhagen", DefaultColor: "#dc2626", Source: SourceBuiltin, Enabled: true, Version: 1}, buildDK},
	{Pack{Code: "CA", Name: "Canada Federal Holidays", NativeName: "Canada", Timezone: "America/Toronto", DefaultColor: "#dc2626", Source: SourceBuiltin, Enabled: true, Version: 1}, buildCA},
	{Pack{Code: "AU", Name: "Australia Public Holidays", NativeName: "Australia", Timezone: "Australia/Sydney", DefaultColor: "#0d9488", Source: SourceBuiltin, Enabled: true, Version: 1}, buildAU},
	{Pack{Code: "JP", Name: "Japan Public Holidays", NativeName: "日本", Timezone: "Asia/Tokyo", DefaultColor: "#e11d48", Source: SourceBuiltin, Enabled: true, Version: 1}, buildJP},
	{Pack{Code: "AE", Name: "United Arab Emirates Public Holidays", NativeName: "الإمارات", Timezone: "Asia/Dubai", DefaultColor: "#059669", Source: SourceBuiltin, Enabled: true, Version: 1}, buildAE},
	{Pack{Code: "SA", Name: "Saudi Arabia Public Holidays", NativeName: "السعودية", Timezone: "Asia/Riyadh", DefaultColor: "#15803d", Source: SourceBuiltin, Enabled: true, Version: 1}, buildSA},
}

// BuiltinPacks returns metadata for all built-in country public holiday packs.
func BuiltinPacks() []Pack {
	out := make([]Pack, 0, len(builtinCatalog))
	for i := range builtinCatalog {
		spec := builtinCatalog[i]
		p := spec.meta
		p.EventCount = len(spec.build(BuiltinStartYear, BuiltinEndYear))
		out = append(out, p)
	}
	return out
}

// BuiltinEvents returns deterministic sorted events for one built-in pack code.
func BuiltinEvents(code string, startYear, endYear int) ([]Event, bool) {
	norm, err := NormalizeCode(code)
	if err != nil {
		return nil, false
	}
	for i := range builtinCatalog {
		if builtinCatalog[i].meta.Code == norm {
			evs := builtinCatalog[i].build(startYear, endYear)
			sortEvents(evs)
			return evs, true
		}
	}
	return nil, false
}
