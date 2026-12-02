// Package dlp implements Data Loss Prevention detection, attachment text
// extraction, masking, and scoped policy rule evaluation for hermEX.
package dlp

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"hermex/internal/directory"
)

// TextSegment is one extracted plain-text region scanned by DLP detectors.
type TextSegment struct {
	Source string
	Text   string
}

const maxRegexMatchesPerRule = 50

var (
	reCardCandidate = regexp.MustCompile(`(?:^|[^0-9])([0-9](?:[ -]?[0-9]){12,18})(?:$|[^0-9])`)
	reIBANCandidate = regexp.MustCompile(`(?i)\b([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]){11,30})\b`)
	reElevenDigits  = regexp.MustCompile(`(?:^|[^0-9])([1-9][0-9]{10})(?:$|[^0-9])`)
	reTenDigits     = regexp.MustCompile(`(?:^|[^0-9])([0-9]{10})(?:$|[^0-9])`)
	reUSSSNCand     = regexp.MustCompile(`(?:^|[^0-9])([0-9]{3}[- ][0-9]{2}[- ][0-9]{4})(?:$|[^0-9])`)
)

// ibanCountryLen maps ISO 13616 country codes to fixed IBAN lengths.
var ibanCountryLen = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
	"BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
	"CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
	"FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
	"GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
	"IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
	"LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24,
	"ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
	"PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22,
	"SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
	"ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22,
	"VG": 24, "XK": 20,
}

type matchAccum struct {
	matchType string
	source    string
	firstMask string
	count     int
}

// ScanSegments scans all segments using the rule's configured detectors and
// returns grouped matches with masked previews plus the total match count.
func ScanSegments(det directory.DLPDetectors, segs []TextSegment) ([]directory.DLPIncidentMatch, int) {
	compiled := compileRuleRegexes(det.Regexes)
	var acc []matchAccum
	index := make(map[string]int)
	total := 0

	addHit := func(mType, src, masked string, n int) {
		if n <= 0 {
			return
		}
		total += n
		key := mType + "|" + src
		if pos, ok := index[key]; ok {
			acc[pos].count += n
			return
		}
		index[key] = len(acc)
		acc = append(acc, matchAccum{matchType: mType, source: src, firstMask: masked, count: n})
	}

	for i := range segs {
		scanSegmentBuiltins(det.Builtin, segs[i], addHit)
		scanSegmentKeywords(det.Keywords, segs[i], addHit)
		scanSegmentRegexes(compiled, segs[i], addHit)
	}

	out := make([]directory.DLPIncidentMatch, len(acc))
	for i := range acc {
		out[i] = directory.DLPIncidentMatch{
			Type:          acc[i].matchType,
			Source:        acc[i].source,
			MaskedPreview: acc[i].firstMask,
			Count:         acc[i].count,
		}
	}
	return out, total
}

func scanSegmentBuiltins(builtins []string, seg TextSegment, add func(string, string, string, int)) {
	for i := range builtins {
		preview, n := detectBuiltin(builtins[i], seg.Text)
		if n > 0 {
			add(builtins[i], seg.Source, preview, n)
		}
	}
}

func detectBuiltin(kind, text string) (string, int) {
	switch kind {
	case directory.DLPDetectorCreditCard:
		return scanCreditCards(text)
	case directory.DLPDetectorIBAN:
		return scanIBANs(text)
	case directory.DLPDetectorTRTCKN:
		return scanTRTCKNs(text)
	case directory.DLPDetectorTRVKN:
		return scanTRVKNs(text)
	case directory.DLPDetectorUSSSN:
		return scanUSSSNs(text)
	default:
		return "", 0
	}
}

func scanSegmentKeywords(keywords []string, seg TextSegment, add func(string, string, string, int)) {
	if len(keywords) == 0 || seg.Text == "" {
		return
	}
	low := strings.ToLower(seg.Text)
	for i := range keywords {
		kw := strings.ToLower(strings.TrimSpace(keywords[i]))
		if kw == "" {
			continue
		}
		n := strings.Count(low, kw)
		if n > 0 {
			add("keyword", seg.Source, MaskGeneric(kw), n)
		}
	}
}

type namedRegex struct {
	pattern string
	re      *regexp.Regexp
}

func compileRuleRegexes(patterns []string) []namedRegex {
	out := make([]namedRegex, 0, len(patterns))
	for i := range patterns {
		re, err := regexp.Compile(patterns[i])
		if err != nil {
			continue
		}
		out = append(out, namedRegex{pattern: patterns[i], re: re})
	}
	return out
}

func scanSegmentRegexes(regexes []namedRegex, seg TextSegment, add func(string, string, string, int)) {
	for i := range regexes {
		hits := regexes[i].re.FindAllString(seg.Text, maxRegexMatchesPerRule)
		if len(hits) > 0 {
			add("regex", seg.Source, MaskGeneric(hits[0]), len(hits))
		}
	}
}

func scanCreditCards(text string) (string, int) {
	return scanCaptured(text, reCardCandidate, isValidCreditCardDigits, MaskCreditCard)
}

func scanIBANs(text string) (string, int) {
	matches := reIBANCandidate.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return "", 0
	}
	first := ""
	count := 0
	for i := range matches {
		cand := cleanAlnumUpper(text[matches[i][2]:matches[i][3]])
		if IsValidIBAN(cand) {
			if first == "" {
				first = MaskIBAN(cand)
			}
			count++
		}
	}
	return first, count
}

func scanTRTCKNs(text string) (string, int) {
	return scanCaptured(text, reElevenDigits, IsValidTRTCKN, MaskIdentifier)
}

func scanTRVKNs(text string) (string, int) {
	return scanCaptured(text, reTenDigits, IsValidTRVKN, MaskIdentifier)
}

func scanUSSSNs(text string) (string, int) {
	return scanCaptured(text, reUSSSNCand, IsValidUSSSN, MaskUSSSN)
}

func scanCaptured(text string, re *regexp.Regexp, check func(string) bool, mask func(string) string) (string, int) {
	idxs := re.FindAllStringSubmatchIndex(text, -1)
	if len(idxs) == 0 {
		return "", 0
	}
	first := ""
	count := 0
	for i := range idxs {
		cand := text[idxs[i][2]:idxs[i][3]]
		if check(cand) {
			if first == "" {
				first = mask(cand)
			}
			count++
		}
	}
	return first, count
}

func isValidCreditCardDigits(raw string) bool {
	digits := digitsOnly(raw)
	if !validCardPrefixAndLength(digits) || allSameByte(digits) {
		return false
	}
	return passesLuhn(digits)
}

func validCardPrefixAndLength(digits string) bool {
	n := len(digits)
	if n < 13 || n > 19 {
		return false
	}
	switch {
	case digits[0] == '4':
		return n == 13 || n == 16 || n == 19
	case isAmexIIN(digits):
		return n == 15
	case strings.HasPrefix(digits, "9792") || isMastercardIIN(digits):
		return n == 16
	case isDiscoverIIN(digits):
		return n >= 16
	default:
		return false
	}
}

func isAmexIIN(digits string) bool {
	return strings.HasPrefix(digits, "34") || strings.HasPrefix(digits, "37")
}

func isMastercardIIN(digits string) bool {
	if len(digits) < 4 {
		return false
	}
	p2, err := strconv.Atoi(digits[:2])
	if err == nil && p2 >= 51 && p2 <= 55 {
		return true
	}
	p4, err := strconv.Atoi(digits[:4])
	return err == nil && p4 >= 2221 && p4 <= 2720
}

func isDiscoverIIN(digits string) bool {
	if strings.HasPrefix(digits, "6011") || strings.HasPrefix(digits, "65") {
		return true
	}
	if len(digits) < 3 {
		return false
	}
	p3, err := strconv.Atoi(digits[:3])
	return err == nil && p3 >= 644 && p3 <= 649
}

func passesLuhn(digits string) bool {
	sum := 0
	dbl := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	return sum%10 == 0
}

// IsValidIBAN validates an IBAN against ISO 13616 country lengths and ISO 7064 MOD-97-10.
func IsValidIBAN(raw string) bool {
	s := cleanAlnumUpper(raw)
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	expectedLen, ok := ibanCountryLen[s[:2]]
	if !ok || len(s) != expectedLen {
		return false
	}
	if !isDigit(s[2]) || !isDigit(s[3]) {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		rem = feedIBANMod97(rem, rearranged[i])
		if rem < 0 {
			return false
		}
	}
	return rem == 1
}

func feedIBANMod97(rem int, ch byte) int {
	if ch >= '0' && ch <= '9' {
		return (rem*10 + int(ch-'0')) % 97
	}
	if ch >= 'A' && ch <= 'Z' {
		val := int(ch-'A') + 10
		rem = (rem*10 + val/10) % 97
		return (rem*10 + val%10) % 97
	}
	return -1
}

// IsValidTRTCKN validates an 11-digit Turkish Republic Identification Number.
func IsValidTRTCKN(s string) bool {
	if len(s) != 11 || s[0] == '0' {
		return false
	}
	for i := range 11 {
		if !isDigit(s[i]) {
			return false
		}
	}
	odd := int(s[0]-'0') + int(s[2]-'0') + int(s[4]-'0') + int(s[6]-'0') + int(s[8]-'0')
	even := int(s[1]-'0') + int(s[3]-'0') + int(s[5]-'0') + int(s[7]-'0')
	d10 := ((odd*7-even)%10 + 10) % 10
	if int(s[9]-'0') != d10 {
		return false
	}
	sum10 := 0
	for i := range 10 {
		sum10 += int(s[i] - '0')
	}
	return int(s[10]-'0') == sum10%10
}

// IsValidTRVKN validates a 10-digit Turkish Tax Identification Number (Vergi Kimlik No).
func IsValidTRVKN(s string) bool {
	if len(s) != 10 || strings.HasPrefix(s, "05") || allSameByte(s) {
		return false
	}
	sum := 0
	for i := range 9 {
		if !isDigit(s[i]) {
			return false
		}
		v1 := (int(s[i]-'0') + (9 - i)) % 10
		if v1 == 0 {
			continue
		}
		v2 := (v1 * (1 << (9 - i))) % 9
		if v2 == 0 {
			v2 = 9
		}
		sum += v2
	}
	if !isDigit(s[9]) {
		return false
	}
	last := (10 - (sum % 10)) % 10
	return int(s[9]-'0') == last
}

// IsValidUSSSN validates formatted AAA-GG-SSSS / AAA GG SSSS US SSNs per SSA rules.
func IsValidUSSSN(raw string) bool {
	d := digitsOnly(raw)
	if len(d) != 9 {
		return false
	}
	area, err := strconv.Atoi(d[:3])
	if err != nil {
		return false
	}
	group, err := strconv.Atoi(d[3:5])
	if err != nil {
		return false
	}
	serial, err := strconv.Atoi(d[5:])
	if err != nil {
		return false
	}
	if area == 0 || area == 666 || area >= 900 {
		return false
	}
	if group == 0 || serial == 0 {
		return false
	}
	return true
}

// MaskCreditCard returns a PCI-DSS truncated preview keeping at most 4 leading
// and 4 trailing digits.
func MaskCreditCard(raw string) string {
	d := digitsOnly(raw)
	if len(d) <= 8 {
		return strings.Repeat("*", len(d))
	}
	return d[:4] + " **** **** " + d[len(d)-4:]
}

// MaskIBAN returns a masked IBAN keeping country code, check digits, and last 4 characters.
func MaskIBAN(raw string) string {
	s := cleanAlnumUpper(raw)
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + " **** **** " + s[len(s)-4:]
}

// MaskIdentifier masks TCKN/VKN keeping at most first 2 and last 2 characters.
func MaskIdentifier(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= 4 {
		return strings.Repeat("*", len(s))
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// MaskUSSSN masks SSN keeping only the last 4 digits.
func MaskUSSSN(raw string) string {
	d := digitsOnly(raw)
	if len(d) < 4 {
		return "***-**-****"
	}
	return "***-**-" + d[len(d)-4:]
}

// MaskGeneric hides sensitive keyword or regex matches so raw matched text is
// never exposed verbatim in logs or incident tables.
func MaskGeneric(raw string) string {
	r := []rune(strings.TrimSpace(raw))
	n := len(r)
	switch {
	case n == 0:
		return "***"
	case n <= 2:
		return string(r[0]) + "***"
	case n <= 6:
		return string(r[0]) + strings.Repeat("*", n-2) + string(r[n-1])
	default:
		return string(r[:2]) + strings.Repeat("*", min(n-4, 8)) + string(r[n-2:])
	}
}

// FormatMatchSummary formats matches into a concise ASCII summary safe for headers.
func FormatMatchSummary(matches []directory.DLPIncidentMatch) string {
	parts := make([]string, 0, len(matches))
	for i := range matches {
		m := matches[i]
		parts = append(parts, fmt.Sprintf("%s(%d)", m.Type, m.Count))
	}
	return strings.Join(parts, ", ")
}

func digitsOnly(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func cleanAlnumUpper(s string) string {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			out = utf8.AppendRune(out, unicode.ToUpper(r))
		}
	}
	return string(out)
}

func allSameByte(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return len(s) > 0
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
