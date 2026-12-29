// Package holidays provides built-in country public holiday packs,
// RFC 5545 iCalendar serialization, and bounded custom .ics import parsing.
package holidays

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// Holiday event classification values.
const (
	TypeNational   = "national"
	TypeReligious  = "religious"
	TypeObservance = "observance"
	TypeHalfDay    = "half_day"
)

// Built-in catalog bounds and source identifiers.
const (
	SourceBuiltin    = "builtin"
	SourceCustom     = "custom"
	BuiltinStartYear = 2024
	BuiltinEndYear   = 2035
	MaxImportBytes   = 5 * 1024 * 1024
	MaxImportEvents  = 2000
	CollectionPrefix = "holidays-"
)

var (
	// ErrInvalidCode signals a malformed country or region holiday pack code.
	ErrInvalidCode = errors.New("holidays: invalid pack code")
	// ErrEmptyICS signals an imported calendar with no valid holiday events.
	ErrEmptyICS = errors.New("holidays: calendar contains no valid VEVENT entries")
	// ErrTooLarge signals an imported .ics payload exceeding MaxImportBytes.
	ErrTooLarge = errors.New("holidays: calendar payload exceeds maximum size")
)

// Pack describes metadata for one country or regional public holiday calendar.
type Pack struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	NativeName   string `json:"native_name"`
	Timezone     string `json:"timezone"`
	DefaultColor string `json:"default_color"`
	Source       string `json:"source"`
	Enabled      bool   `json:"enabled"`
	Version      uint64 `json:"version"`
	EventCount   int    `json:"event_count"`
	UpdatedAt    int64  `json:"updated_at"`
}

// Event describes one all-day or half-day public holiday entry.
// StartDate and EndDate use ISO YYYY-MM-DD format; EndDate is exclusive per RFC 5545.
type Event struct {
	ID          int64  `json:"id,omitempty"`
	PackCode    string `json:"pack_code"`
	UID         string `json:"uid"`
	Summary     string `json:"summary"`
	Description string `json:"description,omitempty"`
	StartDate   string `json:"start_date"`
	EndDate     string `json:"end_date"`
	HolidayType string `json:"holiday_type"`
}

// NormalizeCode uppercases and validates a country or region pack code
// (2..16 characters of A-Z, 0-9, or single internal hyphens, e.g. TR, US, DE-BY).
func NormalizeCode(raw string) (string, error) {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if len(code) < 2 || len(code) > 16 {
		return "", ErrInvalidCode
	}
	if code[0] == '-' || code[len(code)-1] == '-' {
		return "", ErrInvalidCode
	}
	prevDash := false
	for i := range len(code) {
		ch := code[i]
		if !isCodeChar(ch) || (ch == '-' && prevDash) {
			return "", ErrInvalidCode
		}
		prevDash = ch == '-'
	}
	return code, nil
}

func isCodeChar(ch byte) bool {
	return (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-'
}

// NormalizeHexColor validates a 7-byte #rrggbb color string, returning fallback otherwise.
func NormalizeHexColor(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if len(s) != 7 || s[0] != '#' {
		return fallback
	}
	for i := 1; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return fallback
		}
	}
	return strings.ToLower(s)
}

func isHexDigit(ch byte) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

// NormalizeHolidayType returns a recognized holiday type, defaulting to national.
func NormalizeHolidayType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TypeReligious:
		return TypeReligious
	case TypeObservance:
		return TypeObservance
	case TypeHalfDay:
		return TypeHalfDay
	default:
		return TypeNational
	}
}

// CollectionName returns the virtual CalDAV collection segment for a pack code.
func CollectionName(code string) string {
	return CollectionPrefix + strings.ToLower(strings.TrimSpace(code))
}

// ParseCollection extracts and normalizes the pack code from a CalDAV segment
// matching holidays-<code>.
func ParseCollection(coll string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(coll))
	rest, ok := strings.CutPrefix(lower, CollectionPrefix)
	if !ok {
		return "", false
	}
	code, err := NormalizeCode(rest)
	if err != nil {
		return "", false
	}
	return code, true
}

// ObjectName returns the safe CalDAV .ics filename for one holiday event.
func ObjectName(ev Event) string {
	base := strings.TrimSpace(ev.UID)
	if base == "" {
		base = ev.PackCode + "-" + ev.StartDate
	}
	base = strings.Map(sanitizeObjectRune, base)
	if base == "" || base == "." || base == ".." {
		base = "holiday"
	}
	name := path.Base(base)
	if !strings.HasSuffix(strings.ToLower(name), ".ics") {
		name += ".ics"
	}
	return name
}

func sanitizeObjectRune(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return r
	case r == '-', r == '_', r == '.', r == '@':
		return r
	default:
		return '-'
	}
}

// ParseDate parses a strict YYYY-MM-DD holiday date in UTC.
func ParseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("holidays: invalid date %q", s)
	}
	return time.Parse("2006-01-02", s)
}

func slugify(s string) string {
	lower := strings.ToLower(s)
	out := make([]byte, 0, min(len(lower), 48))
	prevDash := false
	for _, r := range lower {
		ch := foldLatinRune(r)
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			out = append(out, ch)
			prevDash = false
		} else if !prevDash && len(out) > 0 {
			out = append(out, '-')
			prevDash = true
		}
		if len(out) >= 48 {
			break
		}
	}
	return strings.Trim(string(out), "-")
}

func foldLatinRune(r rune) byte {
	if r < 128 {
		// #nosec G115 -- rune is bounded to ASCII byte range above
		return byte(r)
	}
	repl := map[rune]byte{
		'ç': 'c', 'ğ': 'g', 'ı': 'i', 'ö': 'o', 'ş': 's', 'ü': 'u',
		'á': 'a', 'à': 'a', 'ä': 'a', 'â': 'a', 'ã': 'a', 'å': 'a', 'ą': 'a',
		'é': 'e', 'è': 'e', 'ë': 'e', 'ê': 'e', 'ę': 'e',
		'í': 'i', 'ì': 'i', 'ï': 'i', 'î': 'i',
		'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ø': 'o',
		'ú': 'u', 'ù': 'u', 'û': 'u', 'ñ': 'n', 'ń': 'n',
		'ł': 'l', 'ś': 's', 'ź': 'z', 'ż': 'z', 'ć': 'c', 'ß': 's',
	}
	if b, ok := repl[r]; ok {
		return b
	}
	return '-'
}

func makeEvent(code, date, endDate, summary, desc, htype string) Event {
	if endDate == "" {
		t, err := ParseDate(date)
		if err == nil {
			endDate = t.AddDate(0, 0, 1).Format("2006-01-02")
		}
	}
	slug := slugify(summary)
	if slug == "" {
		slug = "day"
	}
	uid := fmt.Sprintf("holiday-%s-%s-%s@hermex", strings.ToLower(code), strings.ReplaceAll(date, "-", ""), slug)
	return Event{
		PackCode:    code,
		UID:         uid,
		Summary:     summary,
		Description: desc,
		StartDate:   date,
		EndDate:     endDate,
		HolidayType: htype,
	}
}

func dateYMD(year int, month time.Month, day int) string {
	return fmt.Sprintf("%04d-%02d-%02d", year, int(month), day)
}
