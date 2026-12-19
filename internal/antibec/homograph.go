package antibec

import (
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Match kind constants returned by Evaluate and MatchLookalike.
const (
	MatchDisplayEmailSpoof = "display_email_spoof"
	MatchVIPImpersonation  = "vip_impersonation"
	MatchHomographDomain   = "homograph_domain"
	MatchLookalikeDomain   = "lookalike_domain"
)

// confusableRuneMap maps Cyrillic, Greek, and common visual confusables onto
// canonical Latin base letters per UTS #39 skeleton semantics.
var confusableRuneMap = map[rune]rune{
	// Cyrillic lowercase/uppercase folded values.
	'а': 'a', 'е': 'e', 'і': 'i', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
	'х': 'x', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ɡ': 'g', 'ѵ': 'v',
	'ӏ': 'i', 'п': 'n', 'т': 't', 'м': 'm', 'к': 'k', 'в': 'b',
	// Greek lowercase/uppercase folded values.
	'α': 'a', 'β': 'b', 'ε': 'e', 'ζ': 'z', 'η': 'n', 'ι': 'i', 'κ': 'k',
	'μ': 'm', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'ς': 's', 'τ': 't', 'υ': 'u',
	'χ': 'x',
	// Turkish / Latin extra lookalikes.
	'ı': 'i', 'ℓ': 'l', 'ß': 'b',
}

// NormalizeDomain converts a domain to lowercase ASCII (A-label) and Unicode (U-label).
func NormalizeDomain(dom string) (ascii, uni string) {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
	if clean == "" {
		return "", ""
	}
	a, aErr := idna.Lookup.ToASCII(clean)
	if aErr != nil || a == "" {
		a = clean
	}
	u, uErr := idna.Display.ToUnicode(a)
	if uErr != nil || u == "" {
		u = clean
	}
	return strings.ToLower(a), strings.ToLower(u)
}

// StripInvisibleAndFold decomposes Unicode text (NFKD), strips zero-width/bidi
// controls and combining marks, folds confusable scripts, and lowercases.
func StripInvisibleAndFold(s string) string {
	decomposed := norm.NFKD.String(strings.ToLower(strings.TrimSpace(s)))
	out := make([]rune, 0, len(decomposed))
	for _, r := range decomposed {
		if isIgnoredOrMark(r) {
			continue
		}
		if mapped, ok := confusableRuneMap[r]; ok {
			r = mapped
		}
		out = append(out, r)
	}
	return string(out)
}

func isIgnoredOrMark(r rune) bool {
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) {
		return true
	}
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u200e', '\u200f', '\ufeff', '\u00ad':
		return true
	default:
		return false
	}
}

// ConfusableSkeleton reduces a domain label or name token to a visual ASCII
// skeleton suitable for homograph and visual typosquatting comparisons.
func ConfusableSkeleton(label string) string {
	folded := StripInvisibleAndFold(label)
	folded = strings.ReplaceAll(folded, "rn", "m")
	folded = strings.ReplaceAll(folded, "vv", "w")
	out := make([]rune, 0, len(folded))
	for _, r := range folded {
		out = append(out, asciiFoldRune(r))
	}
	return string(out)
}

func asciiFoldRune(r rune) rune {
	switch r {
	case '0':
		return 'o'
	case '1', 'l':
		return 'i'
	case '5':
		return 's'
	case '3':
		return 'e'
	case '4':
		return 'a'
	case '8':
		return 'b'
	default:
		return r
	}
}

func containsNonASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// DamerauLevenshtein computes the optimal string alignment distance over runes.
func DamerauLevenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	dp := make([][]int, la+1)
	for i := range la + 1 {
		dp[i] = make([]int, lb+1)
		dp[i][0] = i
	}
	for j := range lb + 1 {
		dp[0][j] = j
	}
	fillDamerauMatrix(dp, ra, rb)
	return dp[la][lb]
}

func fillDamerauMatrix(dp [][]int, ra, rb []rune) {
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			val := min(dp[i-1][j]+1, dp[i][j-1]+1, dp[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				val = min(val, dp[i-2][j-2]+1)
			}
			dp[i][j] = val
		}
	}
}

// primaryDomainLabel returns the leftmost registrable-style label (for example
// "hermesdns" from "hermesdns.com" or "mail.hermesdns.com" -> "hermesdns" when two labels).
func primaryDomainLabel(dom string) string {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
	parts := strings.Split(clean, ".")
	if len(parts) <= 1 {
		return clean
	}
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 2 && len(parts[len(parts)-2]) <= 3 {
		return parts[len(parts)-3]
	}
	return parts[len(parts)-2]
}

// MatchLookalike checks whether senderDomain impersonates any protected domain
// via IDN/punycode homograph, visual confusable skeleton, Damerau-Levenshtein
// distance, or brand-combination prefix/suffix.
func MatchLookalike(senderDomain string, protectedDomains []string, maxDist int) (kind, target, reason string) {
	sASCII, sUni := NormalizeDomain(senderDomain)
	if sASCII == "" {
		return "", "", ""
	}
	if maxDist < 1 {
		maxDist = 1
	}
	if maxDist > 2 {
		maxDist = 2
	}
	for i := range protectedDomains {
		k, t, r := compareLookalikePair(sASCII, sUni, protectedDomains[i], maxDist)
		if k != "" {
			return k, t, r
		}
	}
	return "", "", ""
}

func compareLookalikePair(sASCII, sUni, prot string, maxDist int) (string, string, string) {
	pASCII, pUni := NormalizeDomain(prot)
	if pASCII == "" || sASCII == pASCII || strings.HasSuffix(sASCII, "."+pASCII) {
		return "", "", ""
	}
	sLabel := primaryDomainLabel(sUni)
	pLabel := primaryDomainLabel(pUni)
	if sLabel == "" || pLabel == "" || len([]rune(pLabel)) < 4 {
		return "", "", ""
	}
	sSkel := ConfusableSkeleton(sLabel)
	pSkel := ConfusableSkeleton(pLabel)
	if sSkel == pSkel {
		return classifySkeletonMatch(sASCII, sUni, pASCII)
	}
	return checkDistanceOrCombo(sLabel, pLabel, sASCII, pASCII, maxDist)
}

func classifySkeletonMatch(sASCII, sUni, pASCII string) (string, string, string) {
	if containsNonASCII(sUni) || strings.Contains(sASCII, "xn--") {
		return MatchHomographDomain, pASCII, fmt.Sprintf("IDN/homograph domain %s mimics %s", sASCII, pASCII)
	}
	return MatchLookalikeDomain, pASCII, fmt.Sprintf("Confusable lookalike domain %s mimics %s", sASCII, pASCII)
}

func checkDistanceOrCombo(sLabel, pLabel, sASCII, pASCII string, maxDist int) (string, string, string) {
	effMax := maxDist
	if len([]rune(pLabel)) <= 6 {
		effMax = 1
	}
	dist := DamerauLevenshtein(StripInvisibleAndFold(sLabel), StripInvisibleAndFold(pLabel))
	if dist > 0 && dist <= effMax {
		return MatchLookalikeDomain, pASCII, fmt.Sprintf("Lookalike domain %s is edit distance %d from %s", sASCII, dist, pASCII)
	}
	if isBrandCombo(sLabel, pLabel) {
		return MatchLookalikeDomain, pASCII, fmt.Sprintf("Brand-combo domain %s impersonates %s", sASCII, pASCII)
	}
	return "", "", ""
}

func isBrandCombo(sLabel, pLabel string) bool {
	if len([]rune(pLabel)) < 4 || sLabel == pLabel {
		return false
	}
	return strings.HasPrefix(sLabel, pLabel+"-") || strings.HasSuffix(sLabel, "-"+pLabel)
}
